// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The genesis slot as the key service meets it, and everybody else: over
//! the call runtime, on the fake kernel, with sessions that were bound with
//! a grant. A slot goes through in pieces, and the staging area is empty
//! whenever it isn't being filled.

#[path = "common/site.rs"]
mod site;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    sequence::v1 as sequence,
    store::genesis::v1::{self as genesis, consts, methods as m},
    store::v1 as store,
};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Session, Until, Want,
    testing::{Node, Thread},
};
use aspis_storage::{
    disk::{Line, Serial},
    genesis::{PIECE, ROLE, Staging},
    handed::{PAGE_LEN, Relock},
    open::Table,
    pager::Storage,
    serve::Server,
    testing::{Plain, cache::slots_from, whole::Around},
    wire::{GENESIS, LIFECYCLE, LIMITS, SERVED},
};
use aspis_store::{
    Block, IoError,
    format::root::{MAX_COUNTERS, MAX_GENESIS},
    testing::{self as testing_store, Rng, Room, runs},
};
use idl_rt::{
    channel::CallOptions,
    error::{Disposition, ErrorKind, Outcome},
    meta::InterfaceMeta,
    view::{Bytes, Unknown},
};
use site::{Process, Site};

const BLOCKS: u64 = 2048;
/// The key service's grant, and those of two other managers.
const ROLES: [Option<u32>; 3] = [Some(ROLE), Some(8), None];
const KEYS: u64 = 0;
const AUTHORITY: [u8; 16] = *b"a node\x80\x01\x80authori";

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn now() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

fn leak<T>(t: T) -> &'static mut T {
    Box::leak(Box::new(t))
}

/// What an error says: its name, its number of octets if it gives one, the
/// outcome and the disposition.
type Said = (&'static str, Option<u16>, Outcome, Disposition);

fn refused(name: &'static str) -> Said {
    (name, None, Outcome::Refused, Disposition::NONE)
}

/// One that says how much is staged.
fn has(name: &'static str, filled: usize) -> Said {
    (
        name,
        Some(filled as u16),
        Outcome::Refused,
        Disposition::NONE,
    )
}

const OFFLINE: Said = ("volume_offline", None, Outcome::Refused, Disposition::LATER);

macro_rules! said {
    () => {
        |e| {
            use genesis::errors::Error as E;
            let (name, filled) = match &e.kind {
                ErrorKind::App(k) => (
                    k.name().unwrap(),
                    match k {
                        E::OutOfOrder(d) => Some(d.filled),
                        E::Incomplete(d) => Some(d.filled),
                        _ => None,
                    },
                ),
                ErrorKind::Rpc(k) => (k.name().unwrap(), None),
                k => panic!("{k:?}"),
            };
            (name, filled, e.outcome, e.disposition)
        }
    };
}

type Volume = RefCell<Storage<'static, Plain>>;

/// A node with the storage server, which can restart.
struct World {
    node: Node,
    site: Site,
    around: Around,
    run: Cell<Option<&'static Volume>>,
    runs: Cell<u16>,
    /// For each message, whether the server said that it had a piece.
    pieces: Rc<RefCell<Vec<bool>>>,
}

impl World {
    fn new() -> World {
        testing_store::restart(0);
        let node = Node::new();
        let w = World {
            site: Site::new(&node, &SERVED).offers(LIFECYCLE),
            node,
            around: Around::new(1, BLOCKS, 8),
            run: Cell::new(None),
            runs: Cell::new(0),
            pieces: Rc::default(),
        };
        w.start();
        w
    }

    fn start(&self) {
        self.runs.set(self.runs.get() + 1);
        let room = leak(Room::new(BLOCKS, 64));
        let disk = self.around.disk.clone();
        let (mounted, _) = testing_store::mount(disk, room.memory()).unwrap();
        let table = Table::new(self.runs.get(), slots_from(1_000)).unwrap();
        let (cache, outside) = (self.around.cache.clone(), self.around.outside.clone());
        let storage = Storage::<Plain>::new(
            mounted,
            leak(Line::new()),
            leak(Block::ZERO),
            table,
            cache,
            outside.clone(),
            outside,
        );
        let relock = Relock::nothing(leak([0; PAGE_LEN]));
        let storage = storage.with_slot(relock, leak(Staging::NEW));
        let storage: &'static Volume = leak(RefCell::new(storage));
        self.run.set(Some(storage));
        let pieces = self.pieces.clone();
        self.site.start_as::<8, 11, 58, 1, 40, 0, _>(
            LIMITS,
            &ROLES,
            |_| Server::new(storage).unwrap(),
            move |server: &mut Server<'static, 'static, Plain>, _, numbers| {
                let live = numbers(GENESIS, ROLE).into_iter();
                pieces.borrow_mut().push(server.forget_staged(live));
                server.message();
            },
        );
    }

    fn restart(&self) {
        self.site.stop();
        self.start();
    }

    fn with<R>(&self, f: impl FnOnce(&mut Storage<'static, Plain>) -> R) -> R {
        f(&mut self.run.get().unwrap().borrow_mut())
    }

    fn is_clear(&self) -> bool {
        self.with(|s| s.is_staging_clear())
    }

    fn stored(&self) -> Vec<u8> {
        self.with(|s| s.store().genesis().to_vec())
    }

    fn keys(&self) -> Client {
        Client::new(self, KEYS)
    }
}

fn bind(process: &Process, interface: &'static InterfaceMeta) -> Session<'static, Thread> {
    let mut binder = Binder::new(&process.caller(), process.k.slot(1));
    binder
        .bind(&Want::all(interface, "client"), Until::Never)
        .unwrap()
}

/// A process with a session of the slot.
struct Client {
    process: Process,
    c: genesis::Client<Session<'static, Thread>>,
}

impl Client {
    fn new(w: &World, role: u64) -> Client {
        let process = Process::new(&w.node);
        w.site.grant_of(role, (&process.k, process.k.slot(1)));
        let c = genesis::Client {
            channel: bind(&process, &genesis::META),
        };
        Client { process, c }
    }

    fn facts(&mut self) -> Result<(bool, Option<Vec<u8>>), Said> {
        let req = m::facts::Request { unknown_: u() };
        let got = self.c.facts(&now(), req).map_err(said!())?;
        Ok((got.counters, got.serial.map(|s| s.to_vec())))
    }

    fn read(&mut self, at: usize) -> Result<(Vec<u8>, u16), Said> {
        let req = m::read::Request {
            at: at as u16,
            unknown_: u(),
        };
        let got = self.c.read(&now(), req).map_err(said!())?;
        Ok((got.part.to_vec(), got.length))
    }

    /// The whole slot, a piece at a time.
    fn slot(&mut self) -> Result<Vec<u8>, Said> {
        let mut all = Vec::new();
        loop {
            let (part, len) = self.read(all.len())?;
            assert!(part.len() == PIECE || all.len() + part.len() == usize::from(len));
            all.extend(part);
            if all.len() == usize::from(len) {
                return Ok(all);
            }
        }
    }

    fn put(&mut self, at: usize, part: &[u8]) -> Result<(), Said> {
        let req = m::put::Request {
            at: at as u16,
            part: Bytes::Borrowed(part),
            unknown_: u(),
        };
        self.c.put(&now(), req).map(drop).map_err(said!())
    }

    fn fill(&mut self, record: &[u8]) {
        for (n, part) in record.chunks(PIECE).enumerate() {
            self.put(n * PIECE, part).unwrap();
        }
    }

    fn replace(&mut self, length: usize) -> Result<(), Said> {
        let req = m::replace::Request {
            length: length as u16,
            unknown_: u(),
        };
        self.c.replace(&now(), req).map(drop).map_err(said!())
    }

    fn renew(&mut self, length: usize, authority: [u8; 16]) -> Result<(), Said> {
        let req = m::renew::Request {
            length: length as u16,
            authority,
            unknown_: u(),
        };
        self.c.renew(&now(), req).map(drop).map_err(said!())
    }
}

/// A record whose pieces are all different.
fn record(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| tag ^ (i / PIECE) as u8 ^ (i as u8 | 1))
        .collect()
}

/// A slot of each length goes in and out, and is there after a restart.
#[test]
fn a_record_goes_through_in_pieces() {
    let w = World::new();
    let mut c = w.keys();
    let pieces = w.pieces.clone();
    pieces.take();
    assert_eq!(c.read(0), Ok((vec![], 0)));
    assert_eq!(c.read(1), Err(refused("out_of_range")));
    for (tag, len) in [
        (1, 1),
        (2, PIECE),
        (3, PIECE + 1),
        (4, 5_172),
        (5, MAX_GENESIS),
    ] {
        let new = record(tag, len);
        c.fill(&new);
        assert!(!w.is_clear());
        assert_ne!(w.stored(), new, "a put changed the slot");
        c.replace(len).unwrap();
        assert!(w.is_clear());
        assert_eq!(c.slot().unwrap(), new);
        assert_eq!(c.read(len), Ok((vec![], len as u16)));
        assert_eq!(c.read(len + 1), Err(refused("out_of_range")));
    }
    // Each of these messages is one that the program clears its memory after,
    // and no other is.
    assert!(!pieces.borrow().is_empty() && pieces.take().iter().all(|had| *had));
    drop(bind(&c.process, &store::META));
    assert_eq!(pieces.take(), [false; 2], "a bind and a close");
    w.restart();
    assert_eq!(w.keys().slot().unwrap(), record(5, MAX_GENESIS));
}

#[test]
fn the_pieces_come_in_order() {
    let w = World::new();
    let mut c = w.keys();
    let all = record(9, 3 * PIECE);
    let part = |n: usize| &all[n * PIECE..(n + 1) * PIECE];
    let order = |filled| has("out_of_order", filled);
    // Not the first one, and none at all.
    assert_eq!(c.put(PIECE, part(1)), Err(order(0)));
    assert_eq!(c.put(0, b""), Err(order(0)));
    assert!(w.is_clear());
    c.put(0, part(0)).unwrap();
    // A gap, an overlap, and nothing.
    assert_eq!(c.put(PIECE + 1, part(1)), Err(order(PIECE)));
    assert_eq!(c.put(PIECE - 1, part(1)), Err(order(PIECE)));
    assert_eq!(c.put(PIECE, b""), Err(order(PIECE)));
    // The same piece again, also after the next one was refused.
    c.put(0, part(0)).unwrap();
    c.put(PIECE, part(1)).unwrap();
    c.put(PIECE, part(1)).unwrap();
    // Another one at its place, and a part of it.
    assert_eq!(c.put(PIECE, part(2)), Err(order(2 * PIECE)));
    assert_eq!(c.put(PIECE, &part(1)[1..]), Err(order(2 * PIECE)));
    c.put(2 * PIECE, part(2)).unwrap();
    c.replace(3 * PIECE).unwrap();
    assert_eq!(c.slot().unwrap(), all);

    // One at 0 starts over, whatever is there. Nothing of the last record
    // stays behind it.
    c.fill(&all);
    c.put(0, b"short").unwrap();
    assert_eq!(c.replace(3 * PIECE), Err(has("incomplete", 5)));
    assert!(w.is_clear());
    c.fill(&all);
    c.put(0, b"short").unwrap();
    c.replace(5).unwrap();
    assert_eq!(c.slot().unwrap(), b"short");
}

#[test]
fn a_record_has_its_length() {
    let w = World::new();
    let mut c = w.keys();
    let long = refused("out_of_range");
    // Too long, at the end and far past it.
    let whole = record(1, MAX_GENESIS);
    c.fill(&whole);
    assert_eq!(c.put(MAX_GENESIS, b"x"), Err(long));
    assert_eq!(c.put(usize::from(u16::MAX), &[7; PIECE]), Err(long));
    // They changed nothing.
    c.replace(MAX_GENESIS).unwrap();
    assert_eq!(c.slot().unwrap(), whole);
    c.fill(&whole[..MAX_GENESIS - 1]);
    let end = MAX_GENESIS - 1;
    assert_eq!(c.put(end, b"xy"), Err(long));
    c.put(end, b"x").unwrap();

    // A change of another length than what is there does nothing, and clears
    // what is there: a client puts it all again.
    for (filled, length) in [(100, 99), (100, 101), (100, 0), (0, 0), (0, 5)] {
        for renews in [false, true] {
            c.fill(&whole[..filled]);
            let changed = match renews {
                true => c.renew(length, AUTHORITY),
                false => c.replace(length),
            };
            assert_eq!(changed, Err(has("incomplete", filled)));
            assert!(w.is_clear());
            assert_eq!(c.replace(100), Err(has("incomplete", 0)));
        }
    }
    assert_eq!(w.stored(), whole);
    assert_eq!(c.facts(), Ok((false, None)));
}

/// What one session stages is gone with it, and as soon as another one begins
/// or asks for anything.
#[test]
fn the_staging_area_is_one_sessions() {
    let w = World::new();
    let all = record(3, 2_000);
    let mut one = w.keys();
    one.fill(&all);
    // A session of another interface is nobody's here.
    let other = bind(&one.process, &store::META);
    assert!(!w.is_clear());
    drop(other);
    assert!(!w.is_clear());
    // Nor is one of this interface that another role has.
    let other = Client::new(&w, 1);
    assert!(!w.is_clear());
    drop(other);
    assert!(!w.is_clear());
    // Another session begins, and asks for nothing.
    let mut two = w.keys();
    assert!(w.is_clear());
    assert_eq!(one.put(2 * PIECE, &all[..9]), Err(has("out_of_order", 0)));
    assert_eq!(one.replace(all.len()), Err(has("incomplete", 0)));
    one.fill(&all);
    two.put(0, b"two").unwrap();
    assert_eq!(one.replace(all.len()), Err(has("incomplete", 0)));
    assert_eq!(two.replace(3), Err(has("incomplete", 0)));

    // The session that fills it ends halfway. Another one is still there.
    one.put(0, &all[..PIECE]).unwrap();
    assert!(!w.is_clear());
    drop(one);
    assert!(w.is_clear());
    // One that isn't the one that fills it ends.
    let three = w.keys();
    two.fill(&all);
    drop(three);
    two.replace(all.len()).unwrap();
    assert_eq!(w.stored(), all);

    // The server's run ends.
    two.put(0, b"x").unwrap();
    w.restart();
    assert!(w.is_clear());
    let mut four = w.keys();
    assert_eq!(four.replace(1), Err(has("incomplete", 0)));
    assert_eq!(four.slot().unwrap(), all);
}

/// Every other role is refused, whatever its grant names, and can't even
/// disturb the key service.
#[test]
fn only_the_key_service_gets_the_slot() {
    let w = World::new();
    let mut keys = w.keys();
    let slot = record(6, 900);
    keys.fill(&slot);
    keys.replace(900).unwrap();
    keys.fill(&slot[..800]);
    let not_granted = refused("method_not_granted");
    for (role, is) in ROLES.iter().enumerate().skip(1) {
        let mut c = Client::new(&w, role as u64);
        assert_eq!(c.facts(), Err(not_granted), "{is:?}");
        assert_eq!(c.read(0), Err(not_granted), "{is:?}");
        assert_eq!(c.put(0, b"mine"), Err(not_granted), "{is:?}");
        assert_eq!(c.replace(800), Err(not_granted), "{is:?}");
        assert_eq!(c.renew(800, AUTHORITY), Err(not_granted), "{is:?}");
    }
    assert_eq!(w.stored(), slot);
    assert_eq!(keys.facts(), Ok((false, None)));
    keys.replace(800).unwrap();
    assert_eq!(w.stored(), slot[..800]);
}

/// A renewal, and each reason why there is none.
#[test]
fn a_new_authority_comes_with_the_slot() {
    let w = World::new();
    let mut c = w.keys();
    let mut numbers = sequence::Client {
        channel: bind(&c.process, &sequence::META),
    };
    let mut reserve = |authority| {
        let req = sequence::methods::reserve::Request {
            authority,
            count: 1,
            unknown_: u(),
        };
        let got = numbers.reserve(&now(), req);
        got.map(|r| r.first).map_err(|e| e.outcome)
    };
    assert!(reserve(AUTHORITY).is_err());
    let (old, new) = (record(1, 3_000), record(2, 2_820));
    c.fill(&old);
    c.renew(old.len(), AUTHORITY).unwrap();
    assert!(w.is_clear());
    assert_eq!(c.slot().unwrap(), old);
    assert_eq!(c.facts(), Ok((true, None)));
    assert_eq!(reserve(AUTHORITY), Ok(1 << 16));

    let mut refuses = |authority, why: Said| {
        c.fill(&new);
        assert_eq!(c.renew(new.len(), authority), Err(why));
        assert!(w.is_clear());
        assert_eq!(c.slot().unwrap(), old, "{why:?}");
    };
    refuses(AUTHORITY, refused("has_row"));
    refuses([0; 16], refused("no_authority"));
    refuses([0xff; 16], refused("no_authority"));
    for n in 1..MAX_COUNTERS as u8 {
        let id = Uuid::from_octets([n; 16]);
        w.with(|s| s.store().add_authority(&id)).unwrap();
    }
    refuses([200; 16], refused("full"));
    refuses(AUTHORITY, refused("has_row"));
    // Its counter went on from where it was.
    assert_eq!(reserve(AUTHORITY), Ok((1 << 16) + 1));
}

/// A volume that takes no changes, and one whose disk fails in the middle of
/// one. From then on nobody can say what the slot holds, until the server has
/// started again.
#[test]
fn a_volume_that_fails() {
    for renews in [false, true] {
        for flushes in 0..4 {
            let w = World::new();
            let mut c = w.keys();
            let (old, new) = (record(1, 1_000), record(2, 5_000));
            c.fill(&old);
            c.replace(old.len()).unwrap();
            c.fill(&new);
            w.around.disk.fault(|d| d.fail_flush(flushes, true));
            let changed = match renews {
                true => c.renew(new.len(), AUTHORITY),
                false => c.replace(new.len()),
            };
            let failed = ("media_error", None, Outcome::Failed, Disposition::NONE);
            assert_eq!(changed, Err(failed), "{flushes}");
            assert!(w.is_clear());
            assert_eq!(c.read(0), Err(OFFLINE), "it said what nobody knows");
            c.fill(&new);
            assert_eq!(c.replace(new.len()), Err(OFFLINE));
            assert!(w.is_clear());
            c.fill(&new);
            assert_eq!(c.renew(new.len(), [9; 16]), Err(OFFLINE));
            assert!(w.is_clear());
            w.around.disk.mend();
            w.restart();
            let mut c = w.keys();
            let found = c.slot().unwrap();
            assert!(found == old || found == new);
            // The counter is there exactly with the new slot.
            assert_eq!(c.facts().unwrap().0, renews && found == new);
        }
    }

    // One that failed before: it says what the slot holds, since that never
    // changed.
    let w = World::new();
    let mut c = w.keys();
    let old = record(1, 1_000);
    c.fill(&old);
    c.replace(old.len()).unwrap();
    w.around.disk.fault(|d| d.fail_flush(0, true));
    let id = Uuid::from_octets(AUTHORITY);
    assert!(w.with(|s| s.store().add_authority(&id)).is_err());
    assert_eq!(c.slot().unwrap(), old);
    c.fill(&old);
    assert_eq!(c.replace(old.len()), Err(OFFLINE));
    assert_eq!(c.slot().unwrap(), old);
}

/// The end of the process: nothing stays staged, and nothing is changed.
#[test]
fn a_server_that_finishes() {
    let w = World::new();
    let mut c = w.keys();
    let old = record(4, 700);
    c.fill(&old);
    c.replace(old.len()).unwrap();
    c.fill(&old[..600]);
    let root = Process::new(&w.node);
    let at: CSlot = root.k.slot(1);
    w.site.offered((&root.k, at));
    let mut stops = lifecycle::Client {
        channel: Session::<_>::new(&root.caller(), at, 0),
    };
    let req = lifecycle::methods::stop::Request { unknown_: u() };
    stops.stop(&now(), req).unwrap();
    assert!(w.is_clear());
    c.fill(&old[..600]);
    assert_eq!(c.replace(600), Err(OFFLINE));
    assert!(w.is_clear());
    assert_eq!(c.slot().unwrap(), old);
}

/// Whether the volume has counters, and the disk's serial number: a disk
/// that couldn't be asked is never one without.
#[test]
fn what_the_volume_knows() {
    let w = World::new();
    let mut c = w.keys();
    assert_eq!(c.facts(), Ok((false, None)));
    let serial = b"0123456789abcdef0123";
    let disk = &w.around.disk;
    disk.says(Ok(Serial::from_slice(serial)));
    assert_eq!(c.facts(), Ok((false, Some(serial.to_vec()))));
    disk.says(Err(IoError::Device));
    let unknown = ("unknown_serial", None, Outcome::Failed, Disposition::LATER);
    assert_eq!(c.facts(), Err(unknown));
    // The volume goes on.
    let id = Uuid::from_octets(AUTHORITY);
    w.with(|s| s.store().add_authority(&id)).unwrap();
    disk.says(Ok(None));
    assert_eq!(c.facts(), Ok((true, None)));
}

/// Nothing of a piece is ever printed.
#[test]
fn a_staging_area_prints_nothing() {
    assert_eq!(format!("{:?}", Staging::NEW), "Staging { .. }");
    assert_eq!(PIECE, 688);
    assert_eq!(consts::MAX_RECORD, 8_192);
}

/// Seeded requests of two sessions, against what the interface says of each.
#[test]
fn seeded_requests() {
    for seed in 0..runs(20) {
        let w = World::new();
        let mut rng = Rng::new(seed);
        let mut all = [w.keys(), w.keys()];
        // Who fills, what is staged, and where the last piece began.
        let mut staged: Option<(usize, Vec<u8>, usize)> = None;
        let mut slot: Vec<u8> = Vec::new();
        for _ in 0..120 {
            let who = usize::from(rng.one_in(12));
            if staged.as_ref().is_some_and(|(by, _, _)| *by != who) {
                staged = None;
            }
            let (_, held, last) = staged.clone().unwrap_or((who, vec![], 0));
            let c = &mut all[who];
            match rng.below(10) {
                0 => {
                    let len = match rng.below(3) {
                        0 => rng.below(3_000) as usize,
                        _ => held.len(),
                    };
                    let done = c.replace(len);
                    if len == held.len() && len > 0 {
                        assert_eq!(done, Ok(()));
                        slot = held;
                    } else {
                        assert_eq!(done, Err(has("incomplete", held.len())));
                    }
                    staged = None;
                }
                1 => assert!(c.slot().unwrap() == slot),
                2 if !held.is_empty() => {
                    c.put(last, &held[last..]).unwrap();
                }
                _ => {
                    let at = match rng.below(8) {
                        0 => 0,
                        1 => rng.below(9_000) as usize,
                        _ => held.len(),
                    };
                    let len = 1 + rng.below(PIECE as u64) as usize;
                    let part = record(rng.below(256) as u8, len);
                    let done = c.put(at, &part);
                    if at + len > MAX_GENESIS {
                        assert_eq!(done, Err(refused("out_of_range")));
                    } else if at == 0 || at == held.len() {
                        assert_eq!(done, Ok(()));
                        let mut now = if at == 0 { vec![] } else { held };
                        now.extend(part);
                        staged = Some((who, now, at));
                    } else if at == last && held[last..] == part[..] {
                        assert_eq!(done, Ok(()));
                    } else {
                        assert_eq!(done, Err(has("out_of_order", held.len())));
                    }
                }
            }
            assert_eq!(w.is_clear(), staged.is_none());
        }
        assert!(w.stored() == slot);
    }
}
