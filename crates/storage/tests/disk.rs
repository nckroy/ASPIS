// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk over a session with its driver: what a lost session does to
//! each operation, that a lost write is always reported, once, and never by
//! a read, and what a driver that doesn't answer costs.

use std::collections::{BTreeMap, BTreeSet};

use aspis_gpt::{
    BACK_SECTORS, FRONT_SECTORS, Guid, NewPartition, Partition, ReadError, SECTOR_SIZE, Scratch,
    SectorReader, find, write,
};
use aspis_object_id::Uuid;
use aspis_storage::{
    disk::{Disk, HasSerial, Line, Serial, Unfit, Unusable, Volume},
    testing::{Driver, Hit, Session, Trouble},
};
use aspis_store::{
    BLOCK_SIZE, Block, BlockDevice, IoError,
    format::MIN_BLOCKS,
    mount::{Probe, probe},
    testing::{Rng, Room, format, mount, runs},
};

/// The partition's first sector, and its length.
const FIRST: u64 = 2_048;
const SECTORS: u64 = MIN_BLOCKS * 8;
const DISK: u64 = FIRST + SECTORS + 2_048;

fn partition(first: u64, sectors: u64) -> Partition {
    Partition {
        unique: Guid::new(7),
        first,
        last: first + sectors - 1,
        attributes: 0,
    }
}

fn block(tag: u64) -> Block {
    let mut b = Block::ZERO;
    if tag != 0 {
        for (i, o) in b.0.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            o.copy_from_slice(&(tag << 16 | i as u64).to_be_bytes());
        }
    }
    b
}

/// A disk that is open, with its session to look at and its volume.
fn open(seed: u64, line: &Line) -> (Session, Volume<'_, Session>) {
    open_with(seed, line, None)
}

/// The same with this serial number.
fn open_with(seed: u64, line: &Line, serial: Option<Serial>) -> (Session, Volume<'_, Session>) {
    let mut driver = Driver::new(DISK, seed);
    driver.serial = serial;
    let session = Session::new(driver);
    let disk = Disk::open(session.clone(), line).unwrap();
    let volume = disk.volume(&partition(FIRST, SECTORS)).unwrap();
    session.world().asked.clear();
    (session, volume)
}

fn read(v: &mut impl BlockDevice, at: u64) -> Result<[u8; BLOCK_SIZE], IoError> {
    let mut b = Block::ZERO;
    v.read(at, &mut b).map(|()| b.0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Read,
    Write,
    Flush,
}

impl Op {
    /// Does it, on block 5. A write writes 9.
    fn run(self, v: &mut impl BlockDevice) -> Result<(), IoError> {
        match self {
            Op::Read => read(v, 5).map(drop),
            Op::Write => v.write(5, &block(9)),
            Op::Flush => v.flush(),
        }
    }
}

const NEW: [&str; 5] = ["bind", "open", "info", "serial", "info"];

/// The whole table of the module's text, at each request of each operation.
#[test]
fn a_lost_session_is_replaced_once() {
    let hits = [Hit::EndsBefore, Hit::EndsAfter, Hit::TakenOver];
    let mut cases = 0;
    for op in [Op::Read, Op::Write, Op::Flush] {
        let requests: &[&str] = match op {
            Op::Read => &["read"],
            Op::Write => &["info", "write"],
            Op::Flush => &["flush"],
        };
        for (at, _) in requests.iter().enumerate() {
            for hit in hits {
                for dirty in [false, true] {
                    let line = Line::new();
                    let (s, mut v) = open(cases, &line);
                    cases += 1;
                    if dirty {
                        v.write(1, &block(3)).unwrap();
                    }
                    s.world().asked.clear();
                    let none = std::iter::repeat_n(None, at);
                    s.world().hits = none.chain([Some(hit)]).collect();
                    let case = format!("{op:?}, {hit:?} at {at}, dirty: {dirty}");
                    let r = op.run(&mut v);
                    let asked = s.world().asked.clone();
                    let mut want: Vec<_> = requests[..=at].to_vec();
                    if dirty && op != Op::Read {
                        assert_eq!(r, Err(IoError::Device), "{case}");
                        assert_eq!(asked, want, "{case}");
                        // Reported. All goes on afresh.
                        v.write(1, &block(3)).unwrap();
                        v.flush().unwrap();
                    } else {
                        assert_eq!(r, Ok(()), "{case}");
                        want.extend(NEW);
                        // The last info is the write's.
                        want.push(requests[requests.len() - 1]);
                        assert_eq!(asked, want, "{case}");
                    }
                    if dirty && op == Op::Read {
                        // The read said nothing. The next change does, and
                        // the disk isn't even asked.
                        s.world().asked.clear();
                        assert_eq!(read(&mut v, 7).map(drop), Ok(()), "{case}");
                        assert_eq!(s.world().asked, ["read"], "{case}");
                        assert_eq!(v.flush(), Err(IoError::Device), "{case}");
                        assert_eq!(s.world().asked, ["read"], "{case}");
                        assert_eq!(v.flush(), Ok(()), "{case}");
                    }
                    assert!(line.is_reachable());
                }
            }
        }
    }
    assert_eq!(cases, 24);
}

/// A loss that waits to be reported isn't forgotten when a second session
/// is lost, with nothing unflushed on it.
#[test]
fn a_second_loss_doesnt_hide_the_first() {
    let line = Line::new();
    let (s, mut v) = open(1, &line);
    v.write(1, &block(3)).unwrap();
    for _ in 0..3 {
        s.world().restart();
        read(&mut v, 5).unwrap();
    }
    assert_eq!(v.write(1, &block(4)), Err(IoError::Device));
    v.write(1, &block(4)).unwrap();
    v.flush().unwrap();
    assert_eq!(read(&mut v, 1).unwrap(), block(4).0);
}

/// An operation makes one new session and not two.
#[test]
fn a_driver_that_keeps_ending_fails_the_operation() {
    let line = Line::new();
    for (op, first) in [
        (Op::Read, "read"),
        (Op::Write, "info"),
        (Op::Flush, "flush"),
    ] {
        let (s, mut v) = open(1, &line);
        s.world().hits = vec![Some(Hit::EndsBefore); 20].into();
        assert_eq!(op.run(&mut v), Err(IoError::Device));
        // The bind reaches the next run, which ends before the open.
        assert_eq!(s.world().asked, [first, "bind", "open"]);
        assert!(!line.is_reachable());
        // It ends right before the second request of the operation too.
        s.world().hits = [None, None, None, Some(Hit::EndsAfter), None].into();
        assert_eq!(op.run(&mut v), Err(IoError::Device));
        s.world().hits.clear();
        assert_eq!(op.run(&mut v), Ok(()));
        assert!(line.is_reachable());
    }
}

/// A driver that nobody can bind to fails each operation at once, and the
/// server can tell that from a bad sector.
#[test]
fn no_driver_is_no_bad_sector() {
    let line = Line::new();
    let (s, mut v) = open(1, &line);
    s.world().driver.next = vec![Some(Trouble::Refused)];
    assert_eq!(read(&mut v, 1).map(drop), Err(IoError::Device));
    assert!(line.is_reachable());
    s.world().refuses = true;
    s.world().restart();
    for _ in 0..3 {
        assert_eq!(read(&mut v, 1).map(drop), Err(IoError::Device));
        assert!(!line.is_reachable());
    }
    s.world().refuses = false;
    read(&mut v, 1).unwrap();
    assert!(line.is_reachable());
}

/// No answer costs one limit in a turn, whatever the turn asks for, and the
/// request isn't made again.
#[test]
fn a_silent_driver_costs_a_turn_one_limit() {
    for op in [Op::Read, Op::Write, Op::Flush] {
        for does in [false, true] {
            for dirty in [false, true] {
                let line = Line::new();
                let (s, mut v) = open(1, &line);
                if dirty {
                    v.write(1, &block(3)).unwrap();
                }
                for turn in 0..3 {
                    line.turn();
                    let from = s.world().now;
                    if turn == 0 && does {
                        // It does what it was asked, and says nothing.
                        let hit = Some(Hit::Silent { does });
                        let at = usize::from(op == Op::Write);
                        let none = std::iter::repeat_n(None, at);
                        s.world().hits = none.chain([hit]).collect();
                    } else {
                        s.world().silent = true;
                    }
                    s.world().asked.clear();
                    // The first turn's reads leave a loss to report, which
                    // needs no request.
                    assert_eq!(op.run(&mut v), Err(IoError::Device));
                    let asked = s.world().asked.len();
                    for _ in 0..50 {
                        assert_eq!(read(&mut v, 3).map(drop), Err(IoError::Device));
                        assert_eq!(v.write(3, &block(1)), Err(IoError::Device));
                        assert_eq!(v.flush(), Err(IoError::Device));
                    }
                    let w = s.world();
                    assert_eq!(w.asked.len(), asked, "asked again: {:?}", w.asked);
                    assert_eq!(w.now - from, Session::LIMIT);
                    drop(w);
                    assert!(line.is_stuck() && !line.is_reachable());
                }
                // It answers again, and all that was lost has been told.
                s.world().silent = false;
                line.turn();
                v.write(3, &block(1)).unwrap();
                v.flush().unwrap();
                assert_eq!(read(&mut v, 3).unwrap(), block(1).0);
            }
        }
    }
}

/// The serial number: one that the disk has, none, and one that nobody could
/// ask for. Whatever comes of it, what was written stays, and is reported by
/// nobody as lost unless the session itself went.
#[test]
fn the_serial_number() {
    let line = Line::new();
    let (s, mut v) = open(1, &line);
    assert_eq!(v.serial(), Ok(None));
    s.world().driver.serial = Serial::from_slice(b"");
    assert_eq!(v.serial(), Ok(None), "an empty one is none");
    let serial = Serial::from_slice(b"ASPIS-0123456789abcd").unwrap();
    assert_eq!(s.world().asked, ["serial"; 2]);
    let (s, mut v) = open_with(1, &line, Some(serial));
    assert_eq!(v.serial(), Ok(Some(serial)));
    assert_eq!(s.world().asked, ["serial"]);

    // A write that isn't flushed yet, and each thing that can happen to the
    // question.
    let troubles = [Trouble::Refused, Trouble::Reset];
    for trouble in troubles {
        v.write(1, &block(3)).unwrap();
        s.world().driver.next = vec![Some(trouble)];
        assert_eq!(v.serial(), Err(IoError::Device), "{trouble:?}");
        assert!(line.is_reachable() && !line.is_stuck());
        assert_eq!(v.serial(), Ok(Some(serial)));
        // A reset of the disk is reported by the next change, as after a read.
        let lost = trouble == Trouble::Reset;
        assert_eq!(v.flush().is_err(), lost, "{trouble:?}");
        assert_eq!(v.flush(), Ok(()));
    }
    for does in [false, true] {
        line.turn();
        v.write(1, &block(4)).unwrap();
        s.world().hits = [Some(Hit::Silent { does })].into();
        s.world().asked.clear();
        assert_eq!(v.serial(), Err(IoError::Device));
        assert!(line.is_stuck() && !line.is_reachable());
        // It isn't waited for again in this turn.
        assert_eq!(v.serial(), Err(IoError::Device));
        assert_eq!(s.world().asked, ["serial"]);
        line.turn();
        // The session is the same one, and so is what was written.
        assert_eq!(v.flush(), Ok(()), "a question lost a write");
        assert_eq!(s.world().asked, ["serial", "flush"]);
        assert_eq!(v.serial(), Ok(Some(serial)));
        assert!(line.is_reachable());
    }

    // A session that is gone is replaced, and its loss is told by the next
    // change, not here.
    for hit in [Hit::EndsBefore, Hit::EndsAfter] {
        for dirty in [false, true] {
            if dirty {
                v.write(1, &block(5)).unwrap();
            }
            s.world().hits = [Some(hit)].into();
            s.world().asked.clear();
            assert_eq!(v.serial(), Ok(Some(serial)), "{hit:?}");
            let asked = [&["serial"][..], &NEW, &["serial"]].concat();
            assert_eq!(s.world().asked, asked, "{hit:?}");
            assert_eq!(v.flush().is_err(), dirty, "{hit:?}");
            assert_eq!(v.flush(), Ok(()));
        }
    }
    // It needs no open disk, so another client that has it changes nothing.
    s.world().take_over();
    assert_eq!(v.serial(), Ok(Some(serial)));
    // And no driver at all is an error, never a disk without one.
    s.world().refuses = true;
    s.world().restart();
    assert_eq!(v.serial(), Err(IoError::Device));
    assert!(!line.is_reachable());
}

/// What the driver answers reaches the store as the interface means it.
#[test]
fn the_drivers_errors() {
    let line = Line::new();
    let (s, mut v) = open(1, &line);
    let fail = |t| s.world().driver.next = vec![Some(t)];
    // A read that fails says nothing of writes.
    v.write(1, &block(3)).unwrap();
    fail(Trouble::Refused);
    assert_eq!(read(&mut v, 1).map(drop), Err(IoError::Device));
    v.flush().unwrap();
    // One that reset the disk does, by the next change, and once.
    v.write(1, &block(4)).unwrap();
    fail(Trouble::Reset);
    assert_eq!(read(&mut v, 1).map(drop), Err(IoError::Device));
    read(&mut v, 1).unwrap();
    assert_eq!(v.flush(), Err(IoError::Device));
    assert_eq!(v.flush(), Ok(()));
    // A write that the disk refused leaves the others to be flushed, so a
    // session that ends then still has something to report.
    v.write(1, &block(5)).unwrap();
    fail(Trouble::Refused);
    assert_eq!(v.write(2, &block(5)), Err(IoError::Device));
    s.world().restart();
    assert_eq!(v.flush(), Err(IoError::Device));
    // After one that reset the disk, all has been reported.
    v.write(1, &block(5)).unwrap();
    fail(Trouble::Reset);
    assert_eq!(v.write(2, &block(5)), Err(IoError::Device));
    s.world().restart();
    assert_eq!(v.flush(), Ok(()));
    // So has it after a flush, of either kind.
    for t in [Trouble::Refused, Trouble::Reset] {
        v.write(1, &block(6)).unwrap();
        fail(t);
        assert_eq!(v.flush(), Err(IoError::Device));
        s.world().restart();
        assert_eq!(v.flush(), Ok(()));
    }
    s.world().driver.read_only = true;
    assert_eq!(v.write(1, &block(1)), Err(IoError::Device));
    assert_eq!(v.flush(), Ok(()));
    s.world().driver.read_only = false;
    // Blocks past the partition's end never reach the driver.
    s.world().asked.clear();
    assert_eq!(read(&mut v, MIN_BLOCKS).map(drop), Err(IoError::OutOfRange));
    assert_eq!(v.write(u64::MAX, &block(1)), Err(IoError::OutOfRange));
    assert!(s.world().asked.is_empty());
    // A disk that shrank between two runs isn't used.
    s.world().driver.sectors = FIRST + 8;
    assert_eq!(
        read(&mut v, 1).map(drop),
        Err(IoError::OutOfRange),
        "the driver itself says so"
    );
    s.world().restart();
    assert_eq!(read(&mut v, 0).map(drop), Err(IoError::Device));
    assert!(!line.is_reachable());
}

/// Somebody puts another disk of the same size, or of a larger one, in the place
/// of the volume's while the driver starts again. Nothing is written to it. The
/// old one is used once more when it is back.
#[test]
fn a_disk_that_was_changed_isnt_written() {
    let number = |s: &[u8]| Serial::from_slice(s);
    let ours = number(b"card-1");
    // Another one, one without a number, and one that has one where ours had none.
    for (first, then) in [(ours, number(b"card-2")), (ours, None), (None, ours)] {
        for larger in [0, 4_096] {
            for op in [Op::Read, Op::Write, Op::Flush] {
                let line = Line::new();
                let (s, mut v) = open_with(3, &line, first);
                v.write(5, &block(1)).unwrap();
                v.flush().unwrap();
                let all = |s: &Session| s.world().driver.shows(FIRST, SECTORS as u32);
                let before = all(&s);
                s.world().asked.clear();
                s.world().restart();
                s.world().driver.serial = then;
                s.world().driver.sectors = DISK + larger;
                for _ in 0..3 {
                    line.turn();
                    assert_eq!(op.run(&mut v), Err(IoError::Device), "{op:?}");
                    assert!(!line.is_reachable());
                }
                assert!(all(&s) == before, "{op:?} wrote to another disk");
                assert!(!s.world().asked.contains(&"write"));

                s.world().restart();
                s.world().driver.serial = first;
                line.turn();
                assert_eq!(op.run(&mut v), Ok(()), "{op:?}");
            }
        }
    }
}

/// A disk whose number nobody could tell at first is known by its size alone.
#[test]
fn a_disk_that_didnt_tell_its_number() {
    let line = Line::new();
    let mut driver = Driver::new(DISK, 1);
    driver.serial = Serial::from_slice(b"card-1");
    driver.next = vec![Some(Trouble::Refused)];
    let s = Session::new(driver);
    let disk = Disk::open(s.clone(), &line).unwrap();
    let mut v = disk.volume(&partition(FIRST, SECTORS)).unwrap();
    s.world().restart();
    assert_eq!(v.write(1, &block(1)), Ok(()));
}

#[test]
fn what_cant_hold_a_volume_is_refused() {
    let line = Line::new();
    let disk = |f: fn(&mut Driver)| {
        let mut d = Driver::new(DISK, 1);
        f(&mut d);
        Disk::open(Session::new(d), &line)
    };
    let e = disk(|d| d.max_sectors = 7).unwrap_err();
    assert_eq!(e, Unusable::ShortRequests);
    let whole = || disk(|d| d.max_sectors = 8).unwrap();
    let refused = |first, sectors| {
        let r = whole().volume(&partition(first, sectors));
        r.map(drop).unwrap_err()
    };
    assert_eq!(refused(FIRST + 1, SECTORS), Unfit::Unaligned);
    assert_eq!(refused(FIRST + 4, SECTORS), Unfit::Unaligned);
    assert_eq!(refused(FIRST, SECTORS - 1), Unfit::TooSmall);
    assert_eq!(refused(FIRST + 4_096, SECTORS), Unfit::PastEnd);
    assert_eq!(refused(DISK - 8, 16), Unfit::PastEnd);
    // Sectors that make no whole block are left alone.
    let v = whole().volume(&partition(FIRST, SECTORS + 7)).unwrap();
    assert_eq!(v.blocks(), MIN_BLOCKS);
    let s = Session::new(Driver::new(DISK, 1));
    s.world().refuses = true;
    let e = Disk::open(s.clone(), &line).unwrap_err();
    assert_eq!(e, Unusable::Unreachable);
    // A turn that has waited for the disk doesn't open it again.
    s.world().silent = true;
    let e = Disk::open(s.clone(), &line).unwrap_err();
    assert_eq!((e, line.is_stuck()), (Unusable::Unreachable, true));
    let n = s.world().asked.len();
    Disk::open(s.clone(), &line).unwrap_err();
    assert_eq!(s.world().asked.len(), n);
}

/// The partition is found on the disk that the driver shows, and a volume
/// formats and mounts on it, with a driver that ends now and then.
#[test]
fn a_volume_on_the_disk() {
    let mut d = Driver::new(DISK, 5);
    let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
    let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
    let p = NewPartition {
        kind: Guid::ASPIS_STORE,
        unique: Guid::new(7),
        first: FIRST,
        last: FIRST + SECTORS - 1,
        attributes: 0,
        name: "store",
    };
    write(DISK, Guid::new(1), &[p], &mut front, &mut back).unwrap();
    d.put(0, &front);
    d.put(DISK - BACK_SECTORS as u64, &back);
    let session = Session::new(d);
    let line = Line::new();
    let mut disk = Disk::open(session.clone(), &line).unwrap();
    assert_eq!(disk.sectors(), DISK);
    let mut scratch = Scratch::new();
    session.world().restart();
    let found = find(&mut disk, &mut scratch, Guid::ASPIS_STORE).unwrap();
    assert_eq!(found.partition, partition(FIRST, SECTORS));
    session.world().refuses = true;
    session.world().restart();
    let mut sector = [0; SECTOR_SIZE];
    assert_eq!(disk.read(0, &mut sector), Err(ReadError));
    session.world().refuses = false;

    let mut v = disk.volume(&found.partition).unwrap();
    let mut room = Room::new(MIN_BLOCKS, 64);
    assert_eq!(probe(&mut v, room.work()), Ok(Probe::Empty));
    format(&mut v, room.work(), Uuid::from_octets([0x4A; 16])).unwrap();
    session.world().restart();
    assert_eq!(probe(&mut v, room.work()), Ok(Probe::Formatted));
    let (mut store, _) = mount(v, room.memory()).unwrap();
    // With nothing unflushed, a restart is no matter.
    session.world().restart();
    store.checkpoint().unwrap();
    assert!(!store.info().offline);
    // The front of the disk is as it was, and what is after the partition.
    let d = session.driver();
    assert_eq!(d.shows(0, FRONT_SECTORS as u32), front);
    let back_at = DISK - BACK_SECTORS as u64;
    assert_eq!(d.shows(back_at, BACK_SECTORS as u32), back);
}

const BLOCKS: u64 = 12;

/// What the store may count on, beside the disk.
struct Reference {
    /// What each block holds. None: nobody knows.
    known: BTreeMap<u64, Option<u64>>,
    unflushed: BTreeSet<u64>,
    /// Whether a write that answered ok waits for a flush. It may be of a
    /// block that nobody knows any more, since a later write of it failed.
    dirty: bool,
    /// A loss that no change has reported yet.
    pending: bool,
}

impl Reference {
    fn lose(&mut self) {
        self.dirty = false;
        for b in std::mem::take(&mut self.unflushed) {
            self.known.insert(b, None);
        }
    }
}

/// Every write that was lost is reported by the next change, no read reports
/// one, none is reported twice, and what a flush said is durable is.
#[test]
fn seeded_runs() {
    let mut seen = BTreeMap::<&str, u64>::new();
    for seed in 0..runs(1_000) {
        let mut rng = Rng::new(seed);
        let line = Line::new();
        let (s, mut v) = open(seed, &line);
        let mut r = Reference {
            known: (0..BLOCKS).map(|b| (b, Some(0))).collect(),
            unflushed: BTreeSet::new(),
            dirty: false,
            pending: false,
        };
        let mut tag = 0;
        let mut waited = 0;
        for n in 0..200 {
            let what = format!("seed {seed}, operation {n}");
            if rng.one_in(4) {
                line.turn();
                waited = s.world().waited;
            }
            let ends = s.world().ends;
            let resets = s.world().driver.resets;
            let troubles = s.world().driver.troubles;
            if rng.one_in(30) {
                s.world().restart();
            }
            if rng.one_in(30) {
                s.world().take_over();
            }
            s.world().hits = (0..6)
                .map(|_| {
                    rng.one_in(25).then(|| match rng.below(8) {
                        0..3 => Hit::EndsBefore,
                        3..5 => Hit::EndsAfter,
                        5..7 => Hit::TakenOver,
                        _ => Hit::Silent {
                            does: rng.one_in(2),
                        },
                    })
                })
                .collect();
            s.world().driver.next = (0..2)
                .map(|_| {
                    rng.one_in(25).then(|| match rng.below(2) {
                        0 => Trouble::Refused,
                        _ => Trouble::Reset,
                    })
                })
                .collect();
            s.world().refuses = rng.one_in(50);
            let stuck = line.is_stuck();
            let refuses = s.world().refuses;
            // The driver counts a write that the disk refused, which was
            // reported, among those that a reset may lose. So it may report
            // that one again.
            let doubt = s.driver().is_in_doubt();
            let had = r.dirty;
            let at = rng.below(BLOCKS);
            let op = rng.below(10);
            let got = match op {
                0..4 => read(&mut v, at).map(Some),
                4..8 => {
                    tag += 1;
                    v.write(at, &block(tag)).map(|()| None)
                }
                _ => v.flush().map(|()| None),
            };
            let mut w = s.world();
            w.hits.clear();
            w.driver.next.clear();
            w.refuses = false;
            let lost = w.ends > ends;
            let reset = w.driver.resets > resets;
            let trouble = w.driver.troubles > troubles;
            assert!(w.waited - waited <= Session::LIMIT, "{what}");
            drop(w);
            let excused = stuck || lost || trouble || refuses || doubt;
            let mut count = |what| *seen.entry(what).or_default() += 1;
            match op {
                0..4 => {
                    if had && (lost || (trouble && got.is_err() && reset)) {
                        r.pending = true;
                        r.lose();
                        count("read past a loss");
                    }
                    match got {
                        Ok(b) => {
                            if let Some(tag) = r.known[&at] {
                                assert!(b == Some(block(tag).0), "{what}: another block");
                            }
                        }
                        Err(e) => {
                            assert_eq!(e, IoError::Device);
                            assert!(excused, "{what}: a read reports a loss");
                        }
                    }
                }
                _ => {
                    let reported = got.is_err();
                    if r.pending {
                        assert!(reported, "{what}: a loss was forgotten");
                        count("loss reported later");
                    } else if had && lost {
                        assert!(reported, "{what}: a loss was missed");
                        count("loss reported at once");
                    } else if reported {
                        assert!(excused, "{what}: a loss was reported twice");
                        count("change failed");
                    } else if lost {
                        count("change repeated");
                    }
                    let write = op < 8;
                    if reported {
                        // One that the disk refused is about its own block.
                        let own = write && trouble && !lost && !reset && !r.pending && !stuck;
                        if !own {
                            r.lose();
                        }
                        if write {
                            r.known.insert(at, None);
                            r.unflushed.remove(&at);
                        }
                        r.pending = false;
                    } else if write {
                        r.known.insert(at, Some(tag));
                        r.unflushed.insert(at);
                        r.dirty = true;
                    } else {
                        r.unflushed.clear();
                        r.dirty = false;
                        assert_eq!(s.driver().cached(), 0, "{what}: not flushed");
                        count("flushed");
                    }
                }
            }
            // What was never lost is there. After a flush, for good.
            for (b, tag) in &r.known {
                if let Some(tag) = tag
                    && !r.pending
                {
                    let shows = s.driver().shows(FIRST + b * 8, 8);
                    assert!(shows == block(*tag).0, "{what}: block {b} was lost");
                }
            }
        }
    }
    // The runs met all of it.
    for what in [
        "read past a loss",
        "loss reported later",
        "loss reported at once",
        "change failed",
        "change repeated",
        "flushed",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 500), "{what}: {seen:?}");
    }
}
