// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients of the name service, for the tables `names` and `names-slow`
//! (C23; ADR 0078), in the order in which they start:
//!
//! 1. [`crowd`] keeps the service's queue full, until [`HERE`] is there.
//! 2. [`a`] is granted meanwhile. The first thing that it makes is [`HERE`].
//!    It changes the tree in every way, and goes on with [`TICK`].
//! 3. [`b`] watches that, and may change nothing.
//!
//! `a` and `b` reach the service through the namespace that the root server
//! gave them, as any program does. **Every loop has a bound,** and a client
//! that reaches it panics, which fails the run.
//!
//! The clients of stored directories are in the tables of
//! `tools/boot-manifest/src/test_names.rs` (C23b): [`kept`], whose changes are
//! those of [`script`], and [`lives`] beside it; [`full`], which is another
//! manager of the store too; and [`before`], which comes before the node's
//! authority.

pub mod a;
pub mod b;
pub mod before;
pub mod crowd;
pub mod full;
pub mod kept;
pub mod lives;
pub mod script;

use aspis_interfaces::aspis::{
    collection::v1::{self as collection, methods as listing},
    directory::v1::{errors, methods, types},
};
use aspis_names::client::Client;
use aspis_rt::time;
use aspis_session::{Rt, Session};
use idl_rt::channel::CallOptions;
use idl_rt::error::CallError;
use idl_rt::view::{Bytes, Unknown};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::{Calls, Process, opts, until_ms};

/// The first directory that `a` makes. `crowd` waits for it.
const HERE: &[u8] = b"here";
/// What `a` makes and removes by turns, for as long as `b` may need.
const TICK: &[u8] = b"tick";

/// A directory that a client has open.
type Dir<'a> = Client<'a, Rt>;
/// The changes and the pages of one.
type List<'a> = collection::Client<Session<'a, Rt>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The name of the error that a call on a directory ended with.
fn why(e: CallError<'_, errors::Error<'_>>) -> &'static str {
    let name = match (e.app(), e.rpc()) {
        (Some(e), _) => e.name(),
        (_, Some(e)) => e.name(),
        _ => None,
    };
    name.unwrap_or("another interface's error")
}

/// How long a client waits for a change: longer than the 50 s that the service
/// may take for one with a stored directory, when storage is slow. So the
/// client hears what became of it.
const CHANGE_MS: u64 = 60_000;

/// The options of a call that changes something.
fn change_opts() -> CallOptions {
    CallOptions::new(until_ms(CHANGE_MS).deadline())
}

/// What a change came to.
type Came = Result<(), &'static str>;

fn came<R>(r: Result<R, CallError<'_, errors::Error<'_>>>) -> Came {
    r.map(drop).map_err(why)
}

fn make_directory(d: &mut Dir<'_>, name: &[u8]) -> Came {
    let name = Bytes::Borrowed(name);
    came(d.make_directory(
        &change_opts(),
        methods::make_directory::Request {
            name,
            unknown_: u(),
        },
    ))
}

fn link(d: &mut Dir<'_>, name: &[u8], object: [u8; 32]) -> Came {
    let name = Bytes::Borrowed(name);
    let unknown_ = u();
    let req = methods::link::Request {
        name,
        object,
        unknown_,
    };
    came(d.link(&change_opts(), req))
}

fn unlink(d: &mut Dir<'_>, name: &[u8], directory: bool) -> Came {
    let name = Bytes::Borrowed(name);
    let unknown_ = u();
    let req = methods::unlink::Request {
        name,
        directory,
        unknown_,
    };
    came(d.unlink(&change_opts(), req))
}

/// Opens a directory's collection. The path has no link in it.
fn list<'a>(d: &mut Dir<'a>, caller: &Calls<'a>, path: &[u8]) -> Result<List<'a>, &'static str> {
    let req = methods::open_collection::Request {
        path: Bytes::Borrowed(path),
        min_minor: 0,
        unknown_: u(),
    };
    let mut got = d.open_collection(&opts(), req).map_err(why)?;
    let r = got.reply;
    let (types::Opened::Directory(_), Some(session)) = (&r.result, r.session) else {
        panic!("open_collection led elsewhere: {r:?}");
    };
    match got.caps.take_session(session, &collection::META, 0) {
        Ok(cap) => Ok(collection::Client {
            channel: Session::new(caller, cap, r.minor.unwrap_or(0)),
        }),
        Err(e) => panic!("the collection's session: {e:?}"),
    }
}

/// Opens a stream of a collection's changes, and gives its ID and its start.
fn watch(l: &mut List<'_>, after: Option<u64>) -> (u32, u64) {
    let unknown_ = u();
    match l.watch(&opts(), listing::watch::Request { after, unknown_ }) {
        Ok(o) => (o.id, o.start),
        Err(e) => panic!("watch: {e:?}"),
    }
}

/// A member's last change, from an entry of a stream.
fn change(item: &[u8]) -> collection::types::Change<'_> {
    let mut cx = DecodeCx::new(collection::MINOR, Mode::Tolerant, 0);
    match decode_all(item, &mut cx, collection::types::Change::decode) {
        Ok(c) => c,
        Err(e) => panic!("a change doesn't decode: {e:?}"),
    }
}

/// The most calls that [`Times`] has room for.
const MOST: usize = 400;

/// What calls took, as their caller sees it: the server's turn, and the wait
/// for its budget and for the caller's own.
struct Times {
    us: [u32; MOST],
    len: usize,
}

impl Times {
    fn new() -> Times {
        Times {
            us: [0; MOST],
            len: 0,
        }
    }

    /// Makes a call, and keeps how long it took.
    fn of<R>(&mut self, call: impl FnOnce() -> R) -> R {
        let now = || match time::now().and_then(time::to_nanos) {
            Ok(ns) => ns / 1_000,
            Err(e) => panic!("no clock: {e:?}"),
        };
        let began = now();
        let r = call();
        if let Some(to) = self.us.get_mut(self.len) {
            *to = (now() - began) as u32;
            self.len += 1;
        }
        r
    }

    fn say(&mut self, p: &Process<'_, '_>, what: &str) {
        let us = self.us.get_mut(..self.len).unwrap_or(&mut []);
        us.sort_unstable();
        let all: u64 = us.iter().copied().map(u64::from).sum();
        let median = us.get(us.len() / 2).copied().unwrap_or(0);
        let longest = us.last().copied().unwrap_or(0);
        say!(
            p,
            "{} times {what}: {} ms in all, the median {median} us, the longest {longest} us",
            us.len(),
            all / 1_000
        );
    }
}
