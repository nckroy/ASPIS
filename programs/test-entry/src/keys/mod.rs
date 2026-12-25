// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's clients (C25; ADR 0086). They believe no signature that
//! they haven't verified themselves with the public key, which takes a heap.
//! So they are in the program only with its feature `keys`.

pub mod dry;
pub mod purposes;
pub mod signs;
pub mod waits;

extern crate alloc;

use alloc::{string::String, vec, vec::Vec};

use aspis_crypto::composite::{CompositeSignature, CompositeVerifyingKey, prehash};
use aspis_interfaces::aspis::keys::{
    manage::v1::{self as manage, methods as managing},
    v1::{self as keys, methods as signing},
};
use aspis_object_id::Uuid;
use aspis_rt::heap::{Arenas, Heap};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Copier};
use aspis_session::{Binder, Kernel as _, Long, NotBound, Rt, Session, Until, Want};
use idl_rt::error::RpcError;
use idl_rt::view::{Array, Seq, Unknown};
use idl_rt::wire::Id;

use crate::{Calls, Process, limit, opts, sleep_ms, until_ms};

/// How often a client asks for a session, and how often at the most: for 40 s,
/// as the storage server's clients do (`crate::stored`).
const EVERY_MS: u64 = 500;
const TRIES: u32 = 80;

/// For what verifies a signature. The entry has one thread, so nobody takes
/// the second arena.
#[global_allocator]
static HEAP: Heap<{ 512 << 10 }, 4_096> = Heap::new(Arenas::new());

/// The longest answers: a certificate, and a signature.
const LONGEST: usize = 8_192;
const PAGES: u64 = LONGEST as u64 / 4_096 + 1;

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// Lowercase hexadecimal digits.
fn hex(octets: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    for o in octets {
        let _ = write!(s, "{o:02x}");
    }
    s
}

fn text(node: Uuid) -> String {
    String::from_utf8_lossy(&node.to_text()).into_owned()
}

/// Why a bind brought no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// The service has no key for the grant's purpose, or doesn't say yet.
    NoKey,
    /// The service has another run, or none.
    Gone,
}

/// Addresses for long answers, one piece for each session that the client
/// ever has.
struct Room(Option<Area>);

/// A key's session.
type Signer<'p> = keys::Client<Session<'p, Rt>>;
/// A session of the service's management.
type Manager<'p> = manage::Client<Session<'p, Rt>>;

impl Room {
    fn new(p: &mut Process<'_, '_>, sessions: u64) -> Room {
        Room(Some(p.addresses(sessions * PAGES)))
    }

    /// Gives a session what its long answers need, for good.
    fn give(&mut self, session: &mut Session<'_, Rt>) {
        let Some(Ok((there, rest))) = self.0.take().map(|a| a.split(PAGES)) else {
            panic!("no addresses for one more session");
        };
        self.0 = rest;
        let long = Long {
            copier: Copier::new(there),
            answer: vec![0; LONGEST].leak(),
            out: None,
        };
        assert!(session.set_long(Some(long)).is_none(), "it had one");
    }
}

/// Binds the grant for an interface.
fn bind<'p>(
    caller: &'p Calls<'p>,
    grant: CSlot,
    want: &Want<'_>,
) -> Result<Session<'p, Rt>, Refused> {
    match Binder::new(caller, grant).bind(want, limit()) {
        Ok(s) => Ok(s),
        Err(NotBound::Call(e)) if matches!(e.rpc(), Some(RpcError::NoSuchObject(_))) => {
            Err(Refused::NoKey)
        }
        Err(_) => Err(Refused::Gone),
    }
}

/// A session of the management, as soon as the service has a run that gives
/// one.
fn manager<'p>(p: &Process<'p, '_>, room: &mut Room) -> Manager<'p> {
    let want = Want::all(&manage::META, "test-keys");
    for _ in 0..TRIES {
        if let Ok(mut channel) = bind(p.caller, p.named("manage"), &want) {
            room.give(&mut channel);
            return manage::Client { channel };
        }
        sleep_ms(EVERY_MS);
    }
    panic!("the key service gives no session");
}

/// A session of the grant's key.
fn signer<'p>(p: &Process<'p, '_>, grant: &str) -> Result<Signer<'p>, Refused> {
    let want = Want::all(&keys::META, "test-keys");
    bind(p.caller, p.named(grant), &want).map(|channel| keys::Client { channel })
}

/// What `status` said, as far as the tests look at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Status {
    phase: manage::types::Phase,
    waits_for: Option<manage::types::u1::WaitsFor>,
    node: Option<Uuid>,
    boots: u64,
    counted: bool,
    incarnation: u32,
    detects: u8,
}

/// None if the service has another run by now, or none.
fn status(manager: &mut Manager<'_>) -> Option<Status> {
    let r = manager
        .status(&opts(), managing::status::Request { unknown_: u() })
        .ok()?;
    assert_eq!(r.sealing.0, 0, "the keys aren't sealed, and it says so");
    Some(Status {
        phase: r.phase,
        waits_for: r.waits_for,
        node: r.node.map(Uuid::from_octets),
        boots: r.boots,
        counted: r.counted,
        incarnation: r.incarnation,
        detects: r.detects.0,
    })
}

/// How many keys there are.
fn count(manager: &mut Manager<'_>) -> Option<usize> {
    let r = manager
        .list(&opts(), managing::list::Request { unknown_: u() })
        .ok()?;
    Some(r.rows.iter().count())
}

/// The eventcount that advances when `status` or `list` would say something
/// else.
struct Changes<'p> {
    caller: &'p Calls<'p>,
    changed: CSlot,
}

impl<'p> Changes<'p> {
    fn of(caller: &'p Calls<'p>, manager: &mut Manager<'_>) -> Option<Changes<'p>> {
        let req = managing::wait_points::Request { unknown_: u() };
        let mut r = manager.wait_points(&opts(), req).ok()?;
        let changed = r.caps.take(r.reply.changed)?;
        Some(Changes { caller, changed })
    }

    /// None once the service's run has ended, and its eventcount with it.
    fn now(&self) -> Option<u64> {
        self.caller.kernel.count(self.changed)
    }

    /// Waits for a change since `seen` was read, for `ms` at the most. If the
    /// service's run ends meanwhile, its eventcount is gone, and so this is
    /// over too.
    fn wait(&self, seen: u64, ms: u64) {
        let Until::At(until) = until_ms(ms) else {
            panic!("no end");
        };
        let kernel = &self.caller.kernel;
        let _ = kernel.wait_count(self.changed, seen + 1, Some(until));
    }
}

/// Has the key of `signer` sign `message`. None if the service ended.
fn sign(signer: &mut Signer<'_>, message: &[u8]) -> Option<Vec<u8>> {
    let digest = prehash(message);
    let req = signing::sign::Request {
        digest: Array(Seq::Slice(&digest)),
        unknown_: u(),
    };
    match signer.sign(&opts(), req) {
        Ok(r) => Some(r.signature.to_vec()),
        Err(e) if e.app().is_some() => panic!("no signature: {e:?}"),
        Err(_) => None,
    }
}

/// Checks that `signature` is one of `message` by the key `public`, and none
/// of another message. The context of an operational key's signatures, and of
/// the two certificate authorities', is empty.
fn check(public: &CompositeVerifyingKey, message: &[u8], signature: &[u8]) {
    let signature = match CompositeSignature::from_bytes(signature) {
        Ok(s) => s,
        Err(e) => panic!("no signature: {e:?}"),
    };
    if let Err(e) = public.verify(message, b"", &signature) {
        panic!("a wrong signature: {e:?}");
    }
    let mut other = message.to_vec();
    other.push(b'!');
    assert!(
        public.verify(&other, b"", &signature).is_err(),
        "the signature is another message's too"
    );
}

/// A key's public half: the one of the ID `key`, or the genesis key's.
fn public_key(
    manager: &mut Manager<'_>,
    key: Option<Id>,
) -> Option<(Vec<u8>, CompositeVerifyingKey)> {
    let req = managing::public_key::Request { key, unknown_: u() };
    let r = manager.public_key(&opts(), req).ok()?;
    let octets = r.public_key.to_vec();
    match CompositeVerifyingKey::from_bytes(&octets) {
        Ok(k) => Some((octets, k)),
        Err(e) => panic!("no public key: {e:?}"),
    }
}
