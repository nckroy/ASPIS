// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A whole server, one case at a time: sizes, deletions, commits that a
//! power cut follows, the bounds of a turn, what a hostile client can try,
//! and a volume that stops. `tests/objects.rs` has the seeded clients.

use std::cell::RefCell;

use aspis_gpt::{Guid, Partition};
use aspis_interfaces::aspis::page_error::v1 as page_error;
use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::clock::{Phase, Wanted};
use aspis_storage::{
    clock::{CHECKPOINT_SECONDS, FLOOD, Piece, WORK},
    disk::{Disk, Line, Volume},
    open::{MOST_EACH, ROWS, Table},
    pager::{GROUP, Machine, Pager, Storage, WRITE_BACK_MS},
    serve::{LARGEST, Refused, Server, Step},
    start::Process,
    testing::{
        Cache, Driver, Outside, Point, Session, Whole,
        cache::{Call, Memory, Not, slots_from},
        whole::Around,
    },
};
use aspis_store::{
    Block, format,
    testing::{
        KEY, Room, Seeded, SimDisk, audit,
        objects::engine,
        rig::forget_frames,
        samples,
        scan::{self, Kind},
    },
};

const PAGE: u64 = 4096;
/// The volume's blocks: enough for an object as large as the cache.
const BLOCKS: u64 = 4096;
/// The volume's UUID, which [`Around`] gives it.
const UUID: Uuid = Uuid::from_octets([1; 16]);
/// The two managers.
const A: u32 = 1;
const B: u32 = 2;

fn id(n: u64) -> ObjectId {
    samples::object(n, [3; 5])
}

fn around(frames: usize) -> Around {
    aspis_store::testing::restart(0);
    Around::new(1, BLOCKS, frames)
}

/// The blocks that a page was written to since the format, in order. The
/// disk alone doesn't show which they are: a sealed page looks like any
/// other block.
fn pages(disk: &SimDisk) -> Vec<u64> {
    let volume = format::Volume {
        uuid: UUID,
        blocks: BLOCKS,
    };
    let written = scan::writes(disk, &KEY, &volume).into_iter();
    let pages = written.filter(|(kind, _)| *kind == Kind::Page);
    pages.map(|(_, entry)| entry.address).collect()
}

/// Makes an object of A's and opens it to grow to `most`.
fn make(w: &mut Whole<'_, '_>, n: u64, size: u64, most: u64) -> Memory {
    w.turn(|s| s.create(id(n), A, size, most)).unwrap();
    w.memory(id(n)).unwrap()
}

fn commit(w: &mut Whole<'_, '_>, n: u64) -> Result<(), Refused> {
    w.turn(|s| s.commit(&[id(n)], A))
}

fn resize(w: &mut Whole<'_, '_>, n: u64, size: u64) {
    w.turn(|s| s.resize(id(n), A, size)).unwrap();
}

/// Checks that these octets of an open object are all the same.
fn holds(w: &mut Whole<'_, '_>, m: Memory, of: std::ops::Range<u64>, octet: u8) {
    for page in of.start / PAGE..of.end.div_ceil(PAGE) {
        let octets = w.read(m, page).unwrap();
        for (i, o) in octets.iter().enumerate() {
            let at = page * PAGE + i as u64;
            assert!(!of.contains(&at) || *o == octet, "{o:#x} at {at}");
        }
    }
}

/// The code of the page-error key that a client's access ends with.
fn code<R: std::fmt::Debug>(r: Result<R, Option<[u8; 36]>>) -> u16 {
    let key = r.unwrap_err().expect("a key");
    assert_eq!(key[..32], page_error::ID);
    assert_eq!(key[32..34], page_error::MAJOR.to_be_bytes());
    u16::from_be_bytes([key[34], key[35]])
}

const MEDIA_ERROR: u16 = 1;
const CHECKSUM_MISMATCH: u16 = 2;
const VOLUME_OFFLINE: u16 = 4;
const PAST_END: u16 = 6;

#[test]
fn the_manifest_makes_room_for_every_row() {
    assert_eq!(ROWS as u64, aspis_boot::check::CACHE_ROWS);
}

// ---- Sizes ------------------------------------------------------------------

/// An object shrinks and grows again. What it gains is zeros, before a
/// commit, after it and after a restart, whatever a client wrote past the
/// end and whenever.
#[test]
fn what_an_object_gains_is_zeros() {
    // From, to and to again: in one page, over several, over a group, and to
    // the end of a page.
    let sizes = [
        (3000, 100, 4000),
        (PAGE, 1, PAGE),
        (5 * PAGE + 7, PAGE + 9, 6 * PAGE),
        (4 * PAGE, 2 * PAGE, 4 * PAGE),
        (100 * PAGE, 3 * PAGE + 1, 90 * PAGE + 5),
        (PAGE, 0, 2 * PAGE),
    ];
    /// When a client writes past the end.
    #[derive(Clone, Copy, Debug)]
    enum Past {
        Never,
        Before,
        Between,
        Pinned,
        Evicting,
    }
    for (from, to, again) in sizes {
        for past in [
            Past::Never,
            Past::Before,
            Past::Between,
            Past::Pinned,
            Past::Evicting,
        ] {
            println!("{from} {to} {again} {past:?}");
            let mut a = around(200);
            a.run(|w| {
                let most = from.max(again);
                let m = make(w, 1, from, most);
                w.write(m, 0, &vec![0xaa; from as usize]).unwrap();
                commit(w, 1).unwrap();
                let last = from.div_ceil(PAGE) - 1;
                match past {
                    Past::Before => {
                        // In the last page, past the first size.
                        let at = (from - 1) % PAGE;
                        let rest = vec![0xbb; (PAGE - at - 1) as usize];
                        let page = |c: &Cache| c.write(m, last, at as usize + 1, &rest);
                        w.access(m, last, page).unwrap();
                    }
                    Past::Pinned => {
                        w.read(m, last).unwrap();
                        assert!(w.cache.pin(m, last, true));
                    }
                    Past::Evicting => w.cache.race(Point::Evicting, move |c| {
                        // The last page, which the shrink takes away.
                        c.write(m, last, 0, &[0xcc; PAGE as usize]).unwrap();
                    }),
                    Past::Never | Past::Between => {}
                }
                resize(w, 1, to);
                let left = w.cache.resident_pages(m);
                let gone = left.iter().all(|&p| p < to.div_ceil(PAGE));
                let stays = matches!(past, Past::Pinned | Past::Evicting);
                assert!(gone || stays, "{left:?}");
                if let Past::Between = past
                    && !to.is_multiple_of(PAGE)
                    && let Some(&page) = left.last()
                {
                    // The page with the new end is there still.
                    let at = (to % PAGE) as usize;
                    let rest = vec![0xdd; PAGE as usize - at];
                    w.cache.write(m, page, at, &rest).unwrap();
                }
                w.cache.no_races();
                holds(w, m, 0..to, 0xaa);
                resize(w, 1, again);
                holds(w, m, 0..to, 0xaa);
                holds(w, m, to..again, 0);
                commit(w, 1).unwrap();
                holds(w, m, to..again, 0);
                // As the volume has them, and not the memory.
                w.cache.pin(m, last, false);
                w.turn(|s| s.close(id(1), A)).unwrap();
                w.turn(|s| s.open(id(1), A, 0)).unwrap();
                let m = w.memory(id(1)).unwrap();
                holds(w, m, 0..to, 0xaa);
                holds(w, m, to..again, 0);
            });
            a.run(|w| {
                let o = w.turn(|s| s.open_read_only(id(1), A)).unwrap();
                assert_eq!(o.size, again);
                let m = w.memory(id(1)).unwrap();
                holds(w, m, 0..to, 0xaa);
                holds(w, m, to..again, 0);
            });
        }
    }
}

/// A page past the end can't be had, and can once the object has grown.
#[test]
fn a_page_past_the_end() {
    around(8).run(|w| {
        let m = make(w, 1, 5000, 4 * PAGE);
        assert_eq!(w.cache.pages(m), 4);
        assert_eq!(code(w.read(m, 2)), PAST_END);
        assert_eq!(code(w.write(m, 3 * PAGE, &[1])), PAST_END);
        w.turn(|s| {
            let e = s.resize(id(1), A, 4 * PAGE + 1).unwrap_err();
            assert_eq!(e, Refused::OverMaximum(4 * PAGE));
        });
        resize(w, 1, 4 * PAGE);
        holds(w, m, 0..4 * PAGE, 0);
        // An object of no octets has a memory object too.
        let m = make(w, 2, 0, 0);
        assert_eq!(w.cache.pages(m), 1);
        assert_eq!(code(w.read(m, 0)), PAST_END);
    });
}

/// `aspis.store/1`: what the memory was made for counts in octets, and more
/// only once the object is closed.
#[test]
fn the_maximum_of_an_open_object() {
    around(8).run(|w| {
        make(w, 1, 10, 100);
        w.turn(|s| {
            let over = Err(Refused::OverMaximum(100));
            assert_eq!(s.resize(id(1), A, 101), over);
            assert_eq!(s.open(id(1), A, 101).map(|_| ()), over);
            assert_eq!(s.open(id(1), A, 100).unwrap().size, 10);
            s.close(id(1), A).unwrap();
            // Closed, it has none.
            s.resize(id(1), A, 5000).unwrap();
            s.open(id(1), A, 0).unwrap();
            assert_eq!(s.resize(id(1), A, 5001), Err(Refused::OverMaximum(5000)));
        });
    });
}

// ---- Deletions, and whose object it is ------------------------------------------

#[test]
fn a_deletion_is_committed_or_undone() {
    let mut a = around(8);
    a.run(|w| {
        for n in [1, 2, 3] {
            let m = make(w, n, PAGE, 0);
            w.write(m, 0, &[n as u8; PAGE as usize]).unwrap();
            commit(w, n).unwrap();
            w.turn(|s| s.delete(id(n), A)).unwrap();
            // Its memory went with it.
            assert_eq!(w.cache.read(m, 0), Err(Not::Gone));
        }
        w.turn(|s| {
            let gone = Err(Refused::NoSuchObject);
            assert_eq!(s.open(id(1), A, 0).map(|_| ()), gone);
            assert_eq!(s.delete(id(1), A), gone);
            assert_eq!(s.close(id(1), A), gone);
            assert_eq!(s.resize(id(1), A, 1), gone);
            // B learns nothing of it, and changes nothing.
            assert_eq!(s.commit(&[id(1)], B), gone);
            assert_eq!(s.revert(id(1), B), gone);
            let taken = s.create(id(1), A, 0, 0).map(|_| ());
            assert_eq!(taken, Err(Refused::Exists));
            // Committed, the ID is free, for anybody.
            s.commit(&[id(1)], A).unwrap();
            assert_eq!(s.commit(&[id(1)], A), gone);
            s.create(id(1), B, 7, 0).unwrap();
            // Reverted, the object is back.
            s.revert(id(2), A).unwrap();
            assert_eq!(s.open(id(2), A, 0).unwrap().size, PAGE);
        });
        let m = w.memory(id(2)).unwrap();
        holds(w, m, 0..PAGE, 2);
    });
    // Neither B's object nor the third's deletion was committed.
    a.run(|w| {
        w.turn(|s| {
            assert_eq!(s.open(id(1), B, 0).map(|_| ()), Err(Refused::NoSuchObject));
            s.open(id(2), A, 0).unwrap();
            s.open(id(3), A, 0).unwrap();
        });
        let m = w.memory(id(3)).unwrap();
        holds(w, m, 0..PAGE, 3);
    });
}

/// Every call that names another manager's object says that there is none,
/// and nothing happens to it.
#[test]
fn anothers_object() {
    around(8).run(|w| {
        let m = make(w, 1, PAGE, 0);
        w.write(m, 0, &[1; 64]).unwrap();
        w.turn(|s| {
            let none = Err(Refused::NoSuchObject);
            let mut value = [0; 512];
            s.set_attribute(id(1), A, 0x100, &[5]).unwrap();
            for n in [1, 9] {
                let id = id(n);
                assert_eq!(s.open(id, B, 0).map(|_| ()), none);
                assert_eq!(s.open_read_only(id, B).map(|_| ()), none);
                assert_eq!(s.resize(id, B, 0), none);
                assert_eq!(s.commit(&[id], B), none);
                assert_eq!(s.delete(id, B), none);
                assert_eq!(s.close(id, B), none);
                assert_eq!(s.revert(id, B), none);
                let read = s.attribute(id, B, 0x100, &mut value);
                assert_eq!(read.map(|_| ()), none);
                assert_eq!(s.set_attribute(id, B, 0x100, &[]), none);
                assert_eq!(s.remove_attribute(id, B, 0x100), none);
            }
            // With one of its own beside it, a set of B's commits neither.
            s.create(id(2), B, 0, 0).unwrap();
            assert_eq!(s.commit(&[id(2), id(1)], B), none);
            let read = s.attribute(id(1), A, 0x100, &mut value);
            assert_eq!(read, Ok(&[5][..]));
        });
        assert_eq!(w.cache.state(m, 0), Some(true), "its page is dirty still");
        let mut room = Room::new(BLOCKS, 48);
        Around::after_a_cut(&w.disk.clone(), &mut room, |s| {
            assert_eq!(s.next_object(None).unwrap(), None);
        });
    });
}

#[test]
fn a_set_that_isnt_one() {
    around(8).run(|w| {
        w.turn(|s| {
            for n in 1..=17 {
                s.create(id(n), if n == 17 { B } else { A }, 0, 0).unwrap();
            }
            let all: Vec<_> = (1..=17).map(id).collect();
            let invalid = Err(Refused::InvalidSet);
            assert_eq!(s.commit(&[], A), invalid);
            assert_eq!(s.commit(&all, A), invalid);
            assert_eq!(s.commit(&[id(1), id(2), id(1)], A), invalid);
            s.commit(&all[..16], A).unwrap();
        });
    });
}

// ---- Commits ------------------------------------------------------------------

/// Once a commit is answered, a power cut that loses every write which no
/// flush covered leaves it on the disk.
#[test]
fn the_answer_to_a_commit_is_true_when_it_is_given() {
    for asks in [None, Some(Phase::Clean), Some(Phase::Dirty)] {
        true_when_it_is_given(asks);
    }
}

/// With a request of the memory server's whenever it can ask, or none.
fn true_when_it_is_given(asks: Option<Phase>) {
    let mut room = Room::new(BLOCKS, 48);
    around(64).run(|w| {
        let pair = [make(w, 1, 3 * PAGE, 0), make(w, 2, 3 * PAGE, 0)];
        if let Some(phase) = asks {
            w.asks.at_looks(move |a| {
                if !a.waits() {
                    a.ask(2, phase, 5_000);
                }
            });
        }
        let mut evicted = 0;
        for n in 1..=60u8 {
            for m in pair {
                let at = u64::from(n % 3) * PAGE;
                w.write(m, at, &[n; PAGE as usize]).unwrap();
            }
            w.turn(|s| s.set_attribute(id(1), A, 0x100, &[n])).unwrap();
            let disk = w.disk.clone();
            // The cut comes as the server answers, within its turn.
            w.turn(|s| {
                s.commit(&[id(1), id(2)], A).unwrap();
                Around::after_a_cut(&disk, &mut room, |s| {
                    let mut page = Box::new(Block::ZERO);
                    for o in [1, 2] {
                        s.read_page(id(o), u64::from(n % 3), &mut page).unwrap();
                        assert!(page.0 == [n; PAGE as usize], "commit {n} of {o}");
                    }
                    let mut value = [0; 512];
                    let value = s.attribute(id(1), 0x100, &mut value).unwrap();
                    assert_eq!(value, Some(&[n][..]));
                });
            });
            let told = w.asks.told();
            evicted += told.iter().map(|(done, _)| done.evicted).sum::<u32>();
        }
        assert_eq!(evicted > 60, asks.is_some(), "{evicted} pages");
    });
}

/// What a client writes beside a commit may be in it or not, and is dirty
/// after it either way. So the next commit has it.
#[test]
fn a_write_beside_a_commit() {
    for point in [Point::Cleaned, Point::Copying] {
        let mut a = around(8);
        a.run(|w| {
            let m = make(w, 1, PAGE, 0);
            w.write(m, 0, &[1; PAGE as usize]).unwrap();
            w.cache.race(point, move |c| {
                c.write(m, 0, 0, &[2; PAGE as usize]).unwrap();
            });
            commit(w, 1).unwrap();
            assert_eq!(w.cache.races_left(), 0);
            assert_eq!(w.cache.state(m, 0), Some(true));
            commit(w, 1).unwrap();
            assert_eq!(w.cache.state(m, 0), Some(false));
        });
        a.run(|w| {
            w.turn(|s| s.open(id(1), A, 0)).unwrap();
            let m = w.memory(id(1)).unwrap();
            holds(w, m, 0..PAGE, 2);
        });
    }
}

// ---- Bounds ---------------------------------------------------------------------

/// The cache's limit in the manifest: the most that a commit writes.
const LIMIT: usize = 1024;

/// An object with every page of the cache dirty.
fn full(w: &mut Whole<'_, '_>) -> Memory {
    let m = make(w, 1, LIMIT as u64 * PAGE, 0);
    commit(w, 1).unwrap();
    for page in 0..LIMIT as u64 {
        w.write(m, page * PAGE, &[page as u8; PAGE as usize])
            .unwrap();
    }
    m
}

#[test]
fn a_commit_writes_the_cache_once() {
    around(LIMIT).run(|w| {
        let m = full(w);
        let writes = |w: &Whole<'_, '_>| w.disk.sim(|d| d.calls().1);
        w.cache.turn();
        let before = writes(w);
        w.server.commit(&[id(1)], A).unwrap();
        let turn = w.cache.turn();
        assert_eq!(turn.copied, LIMIT as u64);
        // Each page once, and the tree's nodes and the log besides.
        let more = writes(w) - before - LIMIT as u64;
        assert!(more < 100, "{more} blocks besides");
        assert!((0..LIMIT as u64).all(|p| w.cache.state(m, p) == Some(false)));
        // Nothing is dirty now, so nothing is written.
        w.server.commit(&[id(1)], A).unwrap();
        assert_eq!(w.cache.turn().copied, 0);
    });
}

/// With a disk on which a full commit takes 60 s, no turn is long, the
/// volume stays online, and the client's next tries finish the commit.
#[test]
fn a_slow_disk() {
    let mut room = Room::new(BLOCKS, 48);
    around(LIMIT).run(|w| {
        full(w);
        w.disk.takes(60_000 / LIMIT as u64);
        let mut tries = 0;
        loop {
            let from = w.outside.now();
            let is = commit(w, 1);
            let took = w.outside.now() - from;
            tries += 1;
            assert!(tries < 10, "{tries} tries");
            assert!(w.server.storage().unwrap().takes_changes());
            if is.is_ok() {
                break;
            }
            assert_eq!(is, Err(Refused::Unfinished));
            // The time, and the one group that was under way.
            let group = u64::from(GROUP + 40) * 60_000 / LIMIT as u64;
            assert!((WRITE_BACK_MS..WRITE_BACK_MS + group).contains(&took));
            // A close is no way around it, and leaves the object open.
            if tries == 1 {
                let is = w.turn(|s| s.close(id(1), A));
                assert_eq!(is, Err(Refused::Unfinished));
                assert!(w.memory(id(1)).is_some());
            }
            // Nothing is committed of what was written.
            Around::after_a_cut(&w.disk.clone(), &mut room, |s| {
                let mut page = Box::new(Block::ZERO);
                s.read_page(id(1), 1, &mut page).unwrap();
                assert!(page.is_zero());
            });
        }
        assert!(tries >= 2, "it was in time at once");
        Around::after_a_cut(&w.disk.clone(), &mut room, |s| {
            let mut page = Box::new(Block::ZERO);
            for p in [1, LIMIT as u64 - 1] {
                s.read_page(id(1), p, &mut page).unwrap();
                assert!(page.0 == [p as u8; PAGE as usize]);
            }
        });
    });
}

/// An eviction goes in turns of at most a group, and page requests are
/// answered between them. A second request takes the first one's place.
#[test]
fn an_eviction_goes_in_steps() {
    around(LIMIT).run(|w| {
        let m = full(w);
        let key = w.server.key();
        let wanted = |pages| Wanted {
            pages,
            phase: Phase::Dirty,
            until: u64::MAX,
        };
        w.server.evict(key, 1, wanted(1000));
        w.server.evict(key, 2, wanted(300));
        // The first turn of the hand spares what was used.
        let mut steps = 0;
        let done = loop {
            steps += 1;
            assert!(steps < 100, "{steps} steps");
            w.cache.turn();
            let done = w.server.work(Piece::Evict);
            let turn = w.cache.turn();
            assert!(turn.evicted <= u64::from(GROUP), "{turn:?}");
            assert!(turn.copied <= u64::from(GROUP), "{turn:?}");
            if let Some(done) = done {
                break done;
            }
            // A client in between.
            holds(w, m, 1023 * PAGE..1024 * PAGE, 0xff);
        };
        assert_eq!((done.ask, done.evicted), (2, 300));
        assert!(steps > LIMIT / GROUP as usize);
        assert_eq!(w.cache.resident_pages(m).len(), LIMIT - 300);
        // More than there is, and a phase that spares what is dirty: the
        // sweep ends all the same.
        commit(w, 1).unwrap();
        w.write(m, 0, &[0]).unwrap();
        let dirty = |w: &Whole<'_, '_>| {
            let pages = w.cache.resident_pages(m);
            pages
                .iter()
                .filter(|p| w.cache.state(m, **p) == Some(true))
                .count() as u32
        };
        let (all, stay) = (w.cache.resident_pages(m).len() as u32, dirty(w));
        assert!(stay > 0 && stay < all);
        assert_eq!(w.reclaim(u32::MAX, Phase::Clean, 1_000), all - stay);
        assert_eq!(w.reclaim(u32::MAX, Phase::Dirty, 1_000), stay);
        // The time is over at once, or nothing is there.
        assert_eq!(w.reclaim(1, Phase::Dirty, 0), 0);
        assert_eq!(w.reclaim(1, Phase::Dirty, 1_000), 0);
        holds(w, m, 5 * PAGE..6 * PAGE, 5);
    });
}

/// How many steps an eviction of this many clean pages takes, and how many
/// it evicts.
fn steps(w: &mut Whole<'_, '_>, pages: u32) -> (u32, u32) {
    let wanted = Wanted {
        pages,
        phase: Phase::Clean,
        until: u64::MAX,
    };
    let key = w.server.key();
    w.server.evict(key, 1, wanted);
    for steps in 1..100_000 {
        w.cache.turn();
        if let Some(done) = w.server.work(Piece::Evict) {
            return (steps, done.evicted);
        }
    }
    panic!("the sweep has no end");
}

/// One manager's long objects with nothing in them don't put off the
/// eviction of another's pages, whatever the manager did to them before.
#[test]
fn an_eviction_beside_long_objects() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Were {
        Empty,
        /// They had all of the volume in turn, with the last page used.
        Long,
        /// The same, and a page in the middle is an IPC buffer, which stays.
        Pinned,
    }
    for were in [Were::Empty, Were::Long, Were::Pinned] {
        around(64).run(|w| {
            // The hand is at the first row, so it passes A's before B's.
            for n in 1..=MOST_EACH as u64 {
                let m = make(w, n, 0, LARGEST);
                if were == Were::Empty {
                    continue;
                }
                let free = w.server.storage().unwrap().store().info().available;
                let pages = free - 200;
                assert!(pages > 1_000, "{pages} pages");
                resize(w, n, pages * PAGE);
                w.read(m, pages - 1).unwrap();
                if were == Were::Pinned {
                    w.read(m, 100).unwrap();
                    assert!(w.cache.pin(m, 100, true));
                }
                resize(w, n, 0);
                // What it had is free again after two checkpoints.
                for _ in 0..3 {
                    w.outside.sleep_ms(CHECKPOINT_SECONDS * 1_000);
                    w.idle();
                }
                let stays: &[u64] = if were == Were::Pinned { &[100] } else { &[] };
                assert_eq!(w.cache.resident_pages(m), stays);
                // What it gains again is looked for again.
                resize(w, n, PAGE);
                holds(w, m, 0..PAGE, 0);
                resize(w, n, 0);
            }
            w.turn(|s| s.create(id(99), B, 8 * PAGE, 0)).unwrap();
            let m = w.memory(id(99)).unwrap();
            holds(w, m, 0..8 * PAGE, 0);
            // Two turns, of which each passes an object in one step. A page
            // that stays costs the way to it.
            let pinned = if were == Were::Pinned { MOST_EACH } else { 0 };
            let (took, evicted) = steps(w, 8);
            println!("{were:?}: {took} steps");
            assert_eq!(evicted, 8);
            assert!(took <= 4 + 2 * 2 * pinned as u32, "{took} steps");
        });
    }
}

/// A fault reads the page and the way to it, and nothing else.
#[test]
fn what_a_fault_reads() {
    let mut a = around(LIMIT);
    a.run(|w| {
        full(w);
        commit(w, 1).unwrap();
        w.disk.takes(0);
        w.idle();
        // Some pages have a newer version, and are looked up twice.
        w.turn(|s| s.close(id(1), A)).unwrap();
    });
    a.run(|w| {
        let height = {
            let mut s = w.server.storage().unwrap();
            audit(engine(s.store())).unwrap().height
        };
        assert!(height >= 2);
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        let mut most = 0;
        for page in (0..LIMIT as u64).step_by(37) {
            // Nothing of the tree is in memory, as after a long rest.
            forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
            let before = w.disk.sim(|d| d.calls().0);
            w.read(m, page).unwrap();
            let reads = w.disk.sim(|d| d.calls().0) - before;
            assert_eq!(w.cache.resident_pages(m).len() as u64, page / 37 + 1);
            most = most.max(reads);
        }
        // One way down the tree is to the object's header, one to the page.
        assert!((2..=1 + 2 * height).contains(&most), "{most} reads");
    });
}

// ---- What a client can try ----------------------------------------------------

/// A manager has at most half of the rows, whatever it does, and the
/// others' are still there.
#[test]
fn opening_without_end() {
    around(8).run(|w| {
        w.turn(|s| {
            for n in 1..=40 {
                let is = s.create(id(n), A, 0, 0).map(|_| ());
                let fits = n <= MOST_EACH as u64;
                let should = if fits {
                    Ok(())
                } else {
                    Err(Refused::TooManyOpen)
                };
                assert_eq!(is, should);
            }
            for n in 41..=80 {
                let is = s.create(id(n), B, 0, 0).is_ok();
                assert_eq!(is, n <= 40 + MOST_EACH as u64);
            }
            // Every row is taken now.
            let is = s.create(id(99), 3, 0, 0).map(|_| ());
            assert_eq!(is, Err(Refused::TooManyOpen));
            // What was refused was not made.
            assert_eq!(s.delete(id(17), A), Err(Refused::NoSuchObject));
            // The same one again and again takes no other row.
            for _ in 0..100 {
                s.open(id(1), A, 0).unwrap();
                s.open_read_only(id(1), A).unwrap();
            }
            s.close(id(1), A).unwrap();
            s.create(id(17), A, 0, 0).unwrap();
            let is = s.open_read_only(id(1), A).map(|_| ());
            assert_eq!(is, Err(Refused::TooManyOpen));
        });
    });
}

#[test]
fn more_octets_than_there_are() {
    around(8).run(|w| {
        let free = w.server.storage().unwrap().store().info().available * PAGE;
        w.turn(|s| {
            for (size, most) in [(1 << 48, 0), (0, 1 << 48), (u64::MAX, 0), (LARGEST + 1, 0)] {
                let is = s.create(id(1), A, size, most).map(|_| ());
                assert_eq!(is, Err(Refused::TooLarge));
            }
            let is = s.create(id(1), A, free + PAGE, 0).map(|_| ());
            assert_eq!(is, Err(Refused::NoSpace(free)));
            let row = s.storage().unwrap().table().find(&id(1));
            assert_eq!(row, None, "no row was taken");
            // Memory costs nothing until it is used.
            s.create(id(1), A, 0, LARGEST).unwrap();
            assert_eq!(s.resize(id(1), A, LARGEST + 1), Err(Refused::TooLarge));
            let is = s.resize(id(1), A, free + PAGE);
            assert!(matches!(is, Err(Refused::NoSpace(_))), "{is:?}");
            let is = s.open(id(1), A, LARGEST + 1).map(|_| ());
            assert_eq!(is, Err(Refused::TooLarge));
        });
        // A commit of a long object with one page looks at one group.
        w.turn(|s| s.resize(id(1), A, 1000 * PAGE)).unwrap();
        let m = w.memory(id(1)).unwrap();
        w.write(m, 5, &[1]).unwrap();
        w.cache.turn();
        w.server.commit(&[id(1)], A).unwrap();
        let calls = w.cache.turn().calls;
        assert!(calls < 50, "{calls} calls");
    });
}

#[test]
fn an_id_that_no_object_has() {
    around(8).run(|w| {
        let is = w.turn(|s| s.create(ObjectId::from_octets([0; 32]), A, 0, 0));
        assert_eq!(is.map(|_| ()), Err(Refused::InvalidObject));
    });
}

/// Requests that name no page that is open: a wrong offset, one of an object
/// that was closed, one of an earlier run, and one of no row at all.
#[test]
fn page_requests_that_lead_nowhere() {
    let mut a = around(8);
    let old = a.run(|w| {
        let m = make(w, 1, PAGE, 0);
        commit(w, 1).unwrap();
        assert_eq!(w.cache.read(m, 0), Err(Not::Waits));
        w.cache.request().unwrap()
    });
    a.run(|w| {
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        assert_eq!(w.cache.read(m, 0), Err(Not::Waits));
        let new = w.cache.request().unwrap();
        assert_ne!(old.badge, new.badge);
        w.outside.lines();
        w.cache.turn();
        for (badge, offset) in [
            (old.badge, 0),
            (new.badge + 1, 0),
            (new.badge ^ 1 << 10, 0),
            (0, 0),
            (u64::MAX, 0),
            (new.badge | 1023, 0),
        ] {
            w.server.fault(badge, offset);
        }
        assert!(w.outside.lines().is_empty());
        for offset in [1, PAGE, PAGE - 1, u64::MAX, 1 << 60] {
            w.server.fault(new.badge, offset);
            assert_eq!(w.outside.lines().len(), 1, "{offset}");
        }
        let turn = w.cache.turn();
        assert_eq!((turn.supplied, turn.failed, turn.calls), (0, 0, 0));
        // The page that waits is still to be had, and only once.
        w.server.fault(new.badge, 0);
        w.server.fault(new.badge, 0);
        assert_eq!(w.cache.turn().supplied, 1);
        // The row is used again, by the next object.
        w.turn(|s| s.close(id(1), A)).unwrap();
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        assert_eq!(w.cache.read(m, 0), Err(Not::Waits));
        w.cache.turn();
        w.server.fault(new.badge, 0);
        assert_eq!(w.cache.turn().supplied, 0);
        w.serve();
        assert!(w.cache.read(m, 0).is_ok());
    });
}

/// Whoever has an object's memory loses it when the object is closed.
#[test]
fn a_close_takes_the_memory_from_everybody() {
    let mut a = around(8);
    a.run(|w| {
        let m = make(w, 1, PAGE, 0);
        w.write(m, 0, &[4; PAGE as usize]).unwrap();
        w.turn(|s| s.close(id(1), A)).unwrap();
        assert_eq!(w.cache.write(m, 0, 0, &[5]), Err(Not::Gone));
        // Its changes stay, uncommitted.
        w.turn(|s| s.close(id(1), A)).unwrap();
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        holds(w, m, 0..PAGE, 4);
        w.turn(|s| s.close(id(1), A)).unwrap();
        // A commit needs no memory.
        commit(w, 1).unwrap();
    });
    a.run(|w| {
        w.turn(|s| s.open_read_only(id(1), A)).unwrap();
        let m = w.memory(id(1)).unwrap();
        holds(w, m, 0..PAGE, 4);
    });
}

/// A manager that crashed finds its old changes, and gets rid of them.
#[test]
fn a_revert() {
    around(8).run(|w| {
        let m = make(w, 1, PAGE, 0);
        w.write(m, 0, &[1; PAGE as usize]).unwrap();
        commit(w, 1).unwrap();
        w.write(m, 0, &[2; PAGE as usize]).unwrap();
        w.turn(|s| s.revert(id(1), A)).unwrap();
        assert_eq!(w.cache.read(m, 0), Err(Not::Gone));
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        holds(w, m, 0..PAGE, 1);
        // One that was never committed is gone.
        make(w, 2, PAGE, 0);
        w.turn(|s| s.revert(id(2), A)).unwrap();
        let is = w.turn(|s| s.revert(id(2), A));
        assert_eq!(is, Err(Refused::NoSuchObject));
    });
}

/// The kernel makes no memory object. The object isn't there then, and its
/// row is free.
#[test]
fn no_memory_object() {
    around(8).run(|w| {
        w.cache.makes_only(0);
        w.turn(|s| {
            for _ in 0..40 {
                let is = s.create(id(1), A, PAGE, 0).map(|_| ());
                assert_eq!(is, Err(Refused::System));
            }
        });
        w.cache.makes_only(1);
        make(w, 1, PAGE, 0);
    });
}

/// An object of so many pages whose commit isn't promoted, with its first
/// page dirty again. The commit's promotion is work for later, and nothing
/// here gives the server time for it.
fn unpromoted(w: &mut Whole<'_, '_>, pages: u64) -> Memory {
    let m = make(w, 1, pages * PAGE, 0);
    commit(w, 1).unwrap();
    w.idle();
    for page in 0..pages {
        w.write(m, page * PAGE, &[1; PAGE as usize]).unwrap();
    }
    commit(w, 1).unwrap();
    w.write(m, 0, &[2; PAGE as usize]).unwrap();
    assert!(promotes(w));
    // Nothing of the tree is in memory, so the disk is asked.
    forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
    m
}

/// Whether a commit isn't promoted yet.
fn promotes(w: &Whole<'_, '_>) -> bool {
    let mut s = w.server.storage().unwrap();
    s.store().info().promoting > 0
}

/// Before it writes a page back, the server promotes what the object's last
/// commit left over. That can take longer than a turn has, and then the
/// page is as dirty as before.
#[test]
fn a_promotion_that_takes_long() {
    around(LIMIT).run(|w| {
        let m = unpromoted(w, 1_000);
        w.disk.takes(2_000);
        let mut tries = 0;
        while let Err(e) = commit(w, 1) {
            tries += 1;
            assert!(tries < 100, "no end");
            assert_eq!(e, Refused::Unfinished);
            assert!(w.server.storage().unwrap().takes_changes());
            if promotes(w) {
                assert_eq!(w.cache.state(m, 0), Some(true));
            }
        }
        println!("{tries} tries were in vain");
        assert!(tries > 0);
        assert_eq!(w.cache.state(m, 0), Some(false));
    });
}

/// A read that fails while the server promotes harms nothing, whichever it
/// is.
#[test]
fn a_promotion_that_cant_be_read() {
    let mut failed = 0;
    for nth in 0..200 {
        let promoted = around(LIMIT).run(|w| {
            let m = unpromoted(w, 300);
            w.disk.fault(|d| d.fail_read(nth, false));
            let is = commit(w, 1);
            if is.is_ok() || !promotes(w) {
                return true;
            }
            assert_eq!(is, Err(Refused::Failed), "read {nth}");
            assert!(w.server.storage().unwrap().takes_changes(), "read {nth}");
            assert_eq!(w.cache.state(m, 0), Some(true), "read {nth}");
            w.disk.mend();
            commit(w, 1).unwrap();
            assert_eq!(w.cache.state(m, 0), Some(false));
            false
        });
        if promoted {
            break;
        }
        failed += 1;
    }
    println!("{failed} reads");
    assert!((3..200).contains(&failed), "{failed} reads");
}

// ---- A volume that stops ----------------------------------------------------------

/// Each thing that can go wrong between a page's clean and its write stops
/// the volume. A page in memory may be the only copy then: none is evicted,
/// all can still be read, and no commit says yes.
#[test]
fn a_lost_change_stops_the_volume() {
    for call in [Some(Call::Clean), Some(Call::Look), Some(Call::Copy), None] {
        println!("{call:?}");
        for evicts in [false, true] {
            let mut a = around(16);
            a.run(|w| {
                let m = make(w, 1, 8 * PAGE, 0);
                w.write(m, 0, &[1; 8 * PAGE as usize]).unwrap();
                commit(w, 1).unwrap();
                w.write(m, 0, &[2; 8 * PAGE as usize]).unwrap();
                match call {
                    Some(call) => w.cache.refuse(call, 0),
                    None => w.disk.fault(|d| d.fail_write(2, false)),
                }
                if evicts {
                    // Accessed pages stay for one turn of the hand.
                    let evicted = w.reclaim(8, Phase::Dirty, 1_000);
                    assert_eq!(evicted, 0);
                } else {
                    assert_eq!(commit(w, 1), Err(Refused::Failed));
                }
                assert!(!w.server.storage().unwrap().takes_changes());
                // By then the disk is well again, which changes nothing.
                w.disk.mend();
                let all: Vec<_> = (0..8).collect();
                assert_eq!(w.cache.resident_pages(m), all);
                for phase in [Phase::Clean, Phase::Dirty] {
                    assert_eq!(w.reclaim(8, phase, 1_000), 0);
                }
                assert_eq!(w.cache.resident_pages(m), all);
                holds(w, m, 0..8 * PAGE, 2);
                w.turn(|s| {
                    let offline = Err(Refused::Offline);
                    assert_eq!(s.commit(&[id(1)], A), offline);
                    assert_eq!(s.close(id(1), A), offline);
                    assert_eq!(s.delete(id(1), A), offline);
                    assert_eq!(s.revert(id(1), A), offline);
                    assert_eq!(s.resize(id(1), A, 1), offline);
                    assert_eq!(s.set_attribute(id(1), A, 0x100, &[]), offline);
                    assert_eq!(s.remove_attribute(id(1), A, 0x100), offline);
                    assert_eq!(s.create(id(2), A, 0, 0).map(|_| ()), offline);
                    assert_eq!(s.open(id(1), A, 0).map(|_| ()), offline);
                    let authority = aspis_object_id::Uuid::from_octets([1; 16]);
                    let e = s.reserve(&authority, 1).unwrap_err();
                    assert_eq!(e, aspis_store::Error::Offline);
                    // Who only reads gets on.
                    assert_eq!(s.open_read_only(id(1), A).unwrap().size, 8 * PAGE);
                });
                // It says so once, and has nothing else to do.
                w.idle();
                w.outside.sleep_ms(60_000);
                w.idle();
                assert_eq!(w.reports, 1);
                assert_eq!(w.server.step(), Step::Receive { until: None });
            });
            a.run(|w| {
                w.turn(|s| s.open(id(1), A, 0)).unwrap();
                let m = w.memory(id(1)).unwrap();
                holds(w, m, 0..8 * PAGE, 1);
            });
        }
    }
}

/// The disk fails in a commit, after every page was written. The volume goes
/// offline by itself, and that is the same to the server.
#[test]
fn a_flush_that_fails() {
    around(16).run(|w| {
        let m = make(w, 1, PAGE, 0);
        w.write(m, 0, &[1; PAGE as usize]).unwrap();
        w.disk.fault(|d| d.fail_flush(0, true));
        assert_eq!(commit(w, 1), Err(Refused::Failed));
        assert_eq!(commit(w, 1), Err(Refused::Offline));
        assert!(!w.server.storage().unwrap().is_stopped());
        assert_eq!(w.reclaim(1, Phase::Dirty, 1_000), 0);
        assert_eq!(w.reports, 1);
        holds(w, m, 0..PAGE, 1);
    });
}

/// A page that can't be read, and one that is damaged: the client gets a
/// key, all else goes on, and `aspis.page_error/1` says the same.
#[test]
fn a_page_that_cant_be_read() {
    let mut a = around(16);
    a.run(|w| {
        let m = make(w, 1, 4 * PAGE, 0);
        w.write(m, 0, &[1; 4 * PAGE as usize]).unwrap();
        commit(w, 1).unwrap();
        w.idle();
    });
    // The pages' blocks, by the writes that made them.
    let blocks = a.disk.sim(|d| pages(d));
    assert_eq!(blocks.len(), 4, "{blocks:?}");
    a.run(|w| {
        w.turn(|s| s.open(id(1), A, 0)).unwrap();
        let m = w.memory(id(1)).unwrap();
        w.read(m, 0).unwrap();
        w.disk.fault(|d| d.fail_read(0, false));
        assert_eq!(code(w.read(m, 1)), MEDIA_ERROR);
        assert!(w.server.storage().unwrap().takes_changes());
        // Trying again helps, here.
        holds(w, m, PAGE..2 * PAGE, 1);
        w.disk.fault(|d| {
            let mut image = d.image().clone();
            for &b in &blocks {
                image.flip(b, 7, 1);
            }
            *d = SimDisk::from_image(image);
        });
        assert_eq!(code(w.read(m, 3)), CHECKSUM_MISMATCH);
        holds(w, m, 0..2 * PAGE, 1);
        // Others aren't concerned.
        make(w, 2, PAGE, 0);
        commit(w, 2).unwrap();
    });
}

/// The server over a session with the driver.
struct Driven;

impl Machine for Driven {
    type Device = Volume<'static, Session>;
    type Source = Seeded;
    type Memory = Cache;
    type Process = Outside;
    type Random = Outside;
}

/// The driver doesn't answer: a page can't be had for that, which isn't what
/// a bad sector says. Nothing that was lost is lost by a read, so the volume
/// goes on when the driver does. A write that it doesn't answer stops it.
#[test]
fn a_driver_that_is_gone() {
    const FIRST: u64 = 2_048;
    let sectors = BLOCKS * 8;
    let session = Session::new(Driver::new(FIRST + sectors, 1));
    let line: &'static Line = Box::leak(Box::new(Line::new()));
    let part = Partition {
        unique: Guid::new(7),
        first: FIRST,
        last: FIRST + sectors - 1,
        attributes: 0,
    };
    let disk = Disk::open(session.clone(), line).unwrap();
    let mut volume = disk.volume(&part).unwrap();
    let mut room = Room::new(BLOCKS, 48);
    let uuid = Uuid::from_octets([1; 16]);
    aspis_store::testing::format(&mut volume, room.work(), uuid).unwrap();
    let (mounted, _) = aspis_store::testing::mount(volume, room.memory()).unwrap();
    let mut page = Block::ZERO;
    let (cache, outside) = (Cache::new(8), Outside::new(1));
    let table = Table::new(1, slots_from(1_000)).unwrap();
    let s = Storage::<Driven>::new(
        mounted,
        line,
        &mut page,
        table,
        cache.clone(),
        outside.clone(),
        outside.clone(),
    );
    let s = RefCell::new(s);
    let mut server = Server::new(&s).unwrap();
    server.create(id(1), A, 2 * PAGE, 0).unwrap();
    server.commit(&[id(1)], A).unwrap();
    let server = RefCell::new(server);
    let takes = || s.borrow().takes_changes();
    let slots = slots_from(1_000)[0];
    let m = cache.of(&slots).unwrap();
    let ask = |page| {
        assert_eq!(cache.read(m, page), Err(Not::Waits));
        let asks = cache.request().unwrap();
        server.borrow_mut().fault(asks.badge, asks.offset);
        cache.failed(m, page)
    };
    // Its first write, so that the page has a block.
    assert_eq!(ask(0), None);
    cache.write(m, 0, 0, &[7; PAGE as usize]).unwrap();
    let commit = || {
        let mut server = server.borrow_mut();
        server.turn().unwrap();
        server.commit(&[id(1)], A)
    };
    commit().unwrap();
    assert!(cache.clone().evict(&slots, 0, 1));
    session.world().refuses = true;
    session.world().restart();
    for _ in 0..2 {
        assert_eq!(code(Err::<(), _>(ask(0))), VOLUME_OFFLINE);
    }
    assert!(takes());
    session.world().refuses = false;
    assert_eq!(ask(0), None);
    assert_eq!(cache.read(m, 0).unwrap()[0], 7);

    // One that doesn't answer costs each turn one limit, and the turn after
    // it answers finds it.
    assert!(cache.clone().evict(&slots, 0, 1));
    session.world().silent = true;
    for _ in 0..2 {
        let before = session.world().now;
        assert_eq!(code(Err::<(), _>(ask(0))), VOLUME_OFFLINE);
        assert_eq!(session.world().now - before, Session::LIMIT);
    }
    session.world().silent = false;
    assert_eq!(ask(0), None);
    assert_eq!(cache.read(m, 0).unwrap()[0], 7);
    assert!(takes());
    cache.write(m, 0, 0, &[6; PAGE as usize]).unwrap();
    commit().unwrap();

    cache.write(m, 0, 0, &[8; PAGE as usize]).unwrap();
    session.world().silent = true;
    assert_eq!(commit(), Err(Refused::Failed));
    assert!(s.borrow().is_stopped());
    session.world().silent = false;
    assert_eq!(commit(), Err(Refused::Offline));
    assert_eq!(cache.read(m, 0).unwrap()[0], 8);
}

// ---- The loop -------------------------------------------------------------------

#[test]
fn an_idle_server_waits_without_a_deadline() {
    around(16).run(|w| {
        w.idle();
        // The older root record gets what the newer one has.
        w.outside.sleep_ms(CHECKPOINT_SECONDS * 1_000);
        w.idle();
        assert_eq!(w.server.step(), Step::Receive { until: None });
        let generation = |w: &Whole<'_, '_>| w.server.storage().unwrap().store().info().generation;
        let before = generation(w);
        // A change that nobody commits gets a checkpoint 5 s after it, then
        // the second, and then there is nothing more.
        make(w, 1, PAGE, 0);
        let at = w.outside.now() + CHECKPOINT_SECONDS * 1_000;
        assert_eq!(w.server.step(), Step::Receive { until: Some(at) });
        w.idle();
        assert_eq!(generation(w), before);
        for _ in 0..4 {
            w.outside.sleep_ms(CHECKPOINT_SECONDS * 1_000);
            w.idle();
        }
        let after = generation(w);
        assert!((1..=2).contains(&(after - before)), "{before} to {after}");
        assert_eq!(w.server.step(), Step::Receive { until: None });
        // So does a page that is written by a call, to an object that isn't
        // open.
        w.turn(|s| s.close(id(1), A)).unwrap();
        w.outside.sleep_ms(CHECKPOINT_SECONDS * 2_000);
        w.idle();
        assert_eq!(w.server.step(), Step::Receive { until: None });
        w.turn(|s| s.write_page(id(1), A, 0, b"x")).unwrap();
        let at = w.outside.now() + CHECKPOINT_SECONDS * 1_000;
        assert_eq!(w.server.step(), Step::Receive { until: Some(at) });
    });
}

/// The work that a large commit leaves over, on a slow machine, keeps no
/// request of the memory server waiting, whenever it comes.
#[test]
fn a_request_to_evict_arrives_while_a_commit_leaves_work() {
    const PAGES: u64 = 128;
    const SLOW_MS: u64 = 60;
    let mut asks_after = 0;
    loop {
        assert!(asks_after < 1_000, "the work has no end");
        let some_is_left = around(PAGES as usize + 16).run(|w| {
            w.idle();
            let m = make(w, 1, PAGES * PAGE, 0);
            w.write(m, 0, &[1; (PAGES * PAGE) as usize]).unwrap();
            commit(w, 1).unwrap();
            let (mut from, mut pieces) = (None, 0);
            for _ in 0..10_000 {
                match w.server.step() {
                    Step::Receive { until } => {
                        // It never waits while there is something to do.
                        if until.is_none_or(|at| at > w.outside.now()) {
                            assert!(from.is_none(), "it waits, and was asked");
                            return false;
                        }
                        w.server.nothing();
                    }
                    Step::Do(piece) => {
                        // The request comes as the piece begins.
                        if pieces == asks_after {
                            from = Some(w.outside.now());
                            w.asks.ask(8, Phase::Clean, 5_000);
                        }
                        pieces += 1;
                        w.server.work(piece);
                        w.outside.pass(SLOW_MS);
                    }
                    Step::Report => panic!("the volume has stopped"),
                }
                if let [(done, _)] = w.asks.told()[..] {
                    assert_eq!(done.evicted, 8);
                    // The piece under way, and two turns of the hand, of two
                    // steps each.
                    let took = w.outside.now() - from.expect("a request");
                    assert!(took <= 5 * SLOW_MS, "{took} ms after {asks_after}");
                    return true;
                }
            }
            panic!("the server never rests");
        });
        if !some_is_left {
            break;
        }
        asks_after += 1;
    }
    assert!(asks_after >= PAGES / WORK, "{asks_after} pieces");
}

/// Messages that never end can't put off an eviction, a checkpoint or the
/// store's own work. A step of an eviction follows each message, and one of
/// the others 32 of them.
#[test]
fn a_flood_of_messages() {
    around(16).run(|w| {
        let m = make(w, 1, 8 * PAGE, 0);
        w.write(m, 0, &[1; 8 * PAGE as usize]).unwrap();
        commit(w, 1).unwrap();
        let key = w.server.key();
        let wanted = Wanted {
            pages: 8,
            phase: Phase::Clean,
            until: u64::MAX,
        };
        w.server.evict(key, 1, wanted);
        let (mut messages, mut pieces) = (0, Vec::new());
        for _ in 0..1_000 {
            match w.server.step() {
                Step::Receive { .. } => {
                    messages += 1;
                    w.outside.sleep_ms(50);
                    w.turn(|s| s.storage().unwrap().store().info());
                }
                Step::Do(piece) => {
                    w.server.work(piece);
                    pieces.push(piece);
                    let steps = pieces.iter().filter(|&&p| p == Piece::Evict).count();
                    // The first had messages before the loop.
                    let others = pieces.len() - steps;
                    assert!(messages >= FLOOD as usize * others.saturating_sub(1));
                    assert!(messages + 1 >= steps);
                }
                Step::Report => panic!("nothing stopped"),
            }
        }
        for piece in [Piece::Evict, Piece::Checkpoint, Piece::Work] {
            assert!(pieces.contains(&piece), "{piece:?} of {pieces:?}");
        }
    });
}

// ---- What is on the disk ------------------------------------------------------------

/// No block of the disk ever has what a client wrote: not the whole disk as
/// it is after each step, and no write that a later one covered.
#[test]
fn nothing_readable() {
    const MARKER: &[u8; 32] = b"what a client keeps from others!";
    let has = |octets: &[u8]| octets.windows(16).any(|w| w == &MARKER[..16]);
    let mut a = around(4);
    let look = |w: &Whole<'_, '_>| {
        w.disk.sim(|d| {
            for block in 0..d.image().blocks() {
                assert!(!has(d.image().block(block)), "block {block}");
            }
            for (block, octets) in d.written() {
                assert!(!has(octets), "a write of block {block}");
            }
        });
    };
    a.run(|w| {
        let m = make(w, 1, 8 * PAGE, 0);
        for page in 0..8 {
            w.write(m, page * PAGE + 100, MARKER).unwrap();
            // The search does find it where it is in the open.
            assert!(has(&w.read(m, page).unwrap()[..]));
            look(w);
        }
        w.turn(|s| s.set_attribute(id(1), A, 0x100, MARKER))
            .unwrap();
        commit(w, 1).unwrap();
        look(w);
        assert_eq!(w.disk.sim(|d| pages(d)).len(), 8);
        for _ in 0..3 {
            w.outside.sleep_ms(CHECKPOINT_SECONDS * 1_000);
            w.idle();
            look(w);
        }
        w.turn(|s| s.delete(id(1), A)).unwrap();
        commit(w, 1).unwrap();
        w.idle();
        look(w);
    });
}
