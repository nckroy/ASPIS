// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes the changes of [`script`] in stored directories, one after the other,
//! and finds after each start how far they had come (C23b; ADR 0078, rule 11).
//!
//! **Each run does the same.** It reads all that is there but [`OTHERS`], and
//! says `found N`: the tree is the one after change N. If it is no tree of the
//! script, the run panics, so whatever is lost or half made fails the test. It
//! goes on from there with `changes` more, and says `made N` when each has its
//! answer. With `changes=0` it goes on without an end.
//!
//! **So the next `found` is the last `made`, or one more:** a change whose
//! answer was lost with the service is made or not, and the log may end between
//! an answer and its line. `xtask/src/names_kept.rs` compares them.
//!
//! The root server ends it together with the name service, and starts a new run
//! when that is back. Its last call may fail before that. Then it waits for its
//! end, and says nothing.
//!
//! A change that takes a second or more is told of, `waited`: another client of
//! storage has its turn (`full`), or the machine is slow.
//!
//! With `times=1` it says what each kind of change took, once `changes` are
//! made.

use aspis_interfaces::aspis::{
    collection::v1::{methods as listing, types::MemberKind},
    directory::v1::methods,
};
use aspis_names::client::{Failed, From, Namespace};
use aspis_session::Rt;
use idl_rt::error::Disposition;
use idl_rt::view::{Bytes, Str};

use super::a::{link_to, rename};
use super::script::{Change, MOST, Path, TARGET, Tree, What, change};
use super::{Came, Dir, Times, full, link, list, make_directory, u, unlink};
use crate::waits::now_us;
use crate::{Calls, Process, limit, opts, sleep_ms, stay};

pub const GROUPS: &[Str<'static>] = &[
    Str::Borrowed("lookup"),
    Str::Borrowed("list"),
    Str::Borrowed("change"),
];

/// The directory of the client beside it, `lives`.
pub const BESIDE: &[u8] = b"lives";
/// Those that are none of this client's: `full` has one too.
const OTHERS: [&[u8]; 2] = [BESIDE, full::DIRECTORY];

/// How long a change takes that is told of.
const LONG_MS: u64 = 1_000;

/// How long a client waits before it asks again, and how often it does, for a
/// service that isn't ready or not there: 60 s at the least.
pub const AGAIN_MS: u64 = 500;
pub const TRIES: u32 = 120;

/// The errors after which nobody knows whether a change was made. The service
/// ends itself, or has ended.
const GONE: [&str; 2] = ["storage_failed", ENDED];
/// The session's end, with the service's run.
pub const ENDED: &str = "session_ended";
/// The one after which it surely wasn't.
pub const LATER: &str = "not_ready";

/// The namespace, and `/`.
pub struct Names<'p> {
    pub space: Namespace<'p, Rt>,
    pub root: Dir<'p>,
}

impl<'p> Names<'p> {
    /// Opens `/`, as soon as the service has read it.
    pub fn new(p: &Process<'p, '_>) -> Names<'p> {
        let Some(mut space) = Namespace::new(p.start, p.caller, p.name, GROUPS) else {
            panic!("its namespace names a capability that isn't there");
        };
        let mut last = None;
        for _ in 0..TRIES {
            match space.open(b"/", From::Table, limit()) {
                Ok(d) => {
                    let root = d.client;
                    return Names { space, root };
                }
                Err(e) => last = Some(e),
            }
            sleep_ms(AGAIN_MS);
        }
        panic!("open /: {last:?}");
    }

    /// Whether there is a name at this path from `/`.
    pub fn finds(&mut self, path: &Path) -> bool {
        let req = methods::walk::Request {
            path: Bytes::Borrowed(path.octets()),
            unknown_: u(),
        };
        self.root.walk(&opts(), req).is_ok()
    }

    /// Opens a directory below it. The errors are those of a change.
    pub fn open(&mut self, dir: &Path) -> Result<Dir<'p>, &'static str> {
        let Some(path) = Path::new(&[b"/", dir.octets()]) else {
            panic!("the path of {dir:?} is too long");
        };
        let opened = self.space.open(path.octets(), From::Table, limit());
        opened.map(|d| d.client).map_err(|e| match e {
            Failed::Call { disposition, .. } if disposition == Disposition::REBIND => ENDED,
            Failed::Call { disposition, .. } if disposition == Disposition::LATER => LATER,
            e => panic!("open {dir:?}: {e:?}"),
        })
    }
}

/// Adds what is in the directory `dir` to `tree`.
fn read<'a>(root: &mut Dir<'a>, caller: &Calls<'a>, dir: &Path, tree: &mut Tree) {
    let mut l = match list(root, caller, dir.octets()) {
        Ok(l) => l,
        Err(e) => panic!("open {dir:?}: {e}"),
    };
    let mut after: Option<Path> = None;
    loop {
        let req = listing::list::Request {
            after_key: after.as_ref().map(|p| Bytes::Borrowed(p.octets())),
            limit: None,
            unknown_: u(),
        };
        let r = match l.list(&opts(), req) {
            Ok(r) => r,
            Err(e) => panic!("list {dir:?}: {e:?}"),
        };
        for row in r.rows.iter() {
            let key: &[u8] = &row.key;
            after = Path::new(&[key]);
            assert!(after.is_some(), "a name in {dir:?} is too long");
            if dir.octets().is_empty() && OTHERS.contains(&key) {
                continue;
            }
            let what = match (row.kind, row.object) {
                (MemberKind::OBJECT, Some(id)) => What::Object(id),
                (MemberKind::COLLECTION, _) => What::Directory,
                (MemberKind::SYMBOLIC_LINK, _) => What::Link,
                other => panic!("in {dir:?}: {} is {other:?}", key.escape_ascii()),
            };
            let slash: &[u8] = if dir.octets().is_empty() { b"" } else { b"/" };
            let path = Path::new(&[dir.octets(), slash, key]);
            let added = path.is_some_and(|p| tree.add(p, what));
            assert!(added, "in {dir:?}: {} is too much", key.escape_ascii());
        }
        if !r.more {
            return;
        }
    }
}

/// Reads all that is there. After how many changes that is.
fn found<'a>(root: &mut Dir<'a>, caller: &Calls<'a>) -> u32 {
    let mut tree = Tree::EMPTY;
    if let Some(top) = Path::new(&[]) {
        read(root, caller, &top, &mut tree);
    }
    // What is added below comes after its directory.
    for n in 0..MOST {
        let next = tree.entries().nth(n).copied();
        if let Some((dir, What::Directory)) = next {
            read(root, caller, &dir, &mut tree);
        }
    }
    match tree.number() {
        Some(n) => n,
        None => panic!("no tree of the script: {tree:?}"),
    }
}

/// Makes a change, and puts what it took into `times`.
fn make(names: &mut Names<'_>, c: &Change, times: &mut Times) -> Came {
    let (path, what) = match c {
        Change::Rename(from, to) => {
            return times.of(|| rename(&mut names.root, from.octets(), to.octets()));
        }
        Change::Make(path, what) | Change::Remove(path, what) => (path, what),
    };
    let (dir, name) = path.split();
    let mut dir = names.open(&dir)?;
    times.of(|| match (c, what) {
        (Change::Remove(..), what) => unlink(&mut dir, name, *what == What::Directory),
        (_, What::Directory) => make_directory(&mut dir, name),
        (_, What::Object(id)) => link(&mut dir, name, *id),
        (_, What::Link) => link_to(&mut dir, false, name, TARGET),
    })
}

/// The kinds of change whose times are told apart.
const KINDS: [&str; 6] = [
    "make_directory",
    "link",
    "rename an entry",
    "rename a directory",
    "unlink",
    "remove a directory",
];

fn kind(c: &Change) -> usize {
    match c {
        Change::Make(_, What::Directory) => 0,
        Change::Make(..) => 1,
        // Of the script's, the one directory that moves.
        Change::Rename(_, to) if to.octets() == b"moved" => 3,
        Change::Rename(..) => 2,
        Change::Remove(_, What::Directory) => 5,
        Change::Remove(..) => 4,
    }
}

/// Makes change `n`. A service that isn't ready did nothing, and is asked
/// again.
fn make_one(names: &mut Names<'_>, n: u32, times: &mut [Times; KINDS.len()]) {
    let c = change(n);
    let Some(times) = times.get_mut(kind(&c)) else {
        return;
    };
    for _ in 0..TRIES {
        match make(names, &c, times) {
            Ok(()) => return,
            Err(LATER) => sleep_ms(AGAIN_MS),
            Err(e) if GONE.contains(&e) => stay(),
            Err(e) => panic!("change {n}, {c:?}: {e}"),
        }
    }
    panic!("change {n}: the service isn't ready");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let more = p.number("changes") as u32;
    let mut names = Names::new(p);
    let from = found(&mut names.root, p.caller);
    say!(p, "found {from}");
    p.ready();
    let end = match more {
        0 => u32::MAX,
        more => from + more,
    };
    let mut times = core::array::from_fn(|_| Times::new());
    for n in from + 1..=end {
        let began = now_us();
        make_one(&mut names, n, &mut times);
        let ms = (now_us() - began) / 1_000;
        if ms >= LONG_MS {
            say!(p, "waited {ms} ms for change {n}");
        }
        say!(p, "made {n}");
    }
    if p.text("times") == "1" {
        for (t, what) in times.iter_mut().zip(KINDS) {
            t.say(p, what);
        }
    }
    say!(p, "made all of its {more}");
    stay()
}
