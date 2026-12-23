// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server asks for pages while the server is in a call. It gets
//! some in time, and what a commit promises holds all the same: with a power
//! cut at each write, a write that fails, and requests without end.
//! `tests/objects.rs` has the seeded clients with such requests too.

use std::{cell::Cell, ops::Range, rc::Rc};

use aspis_object_id::ObjectId;
use aspis_pager::clock::Phase;
use aspis_storage::{
    calls::LONGEST_TURN_MS,
    pager::{GROUP, PART, WRITE_BACK_MS},
    serve::{HEAR_MS, Refused},
    testing::{
        Disk, Reference, Whole,
        cache::{Call, Memory},
        reference::{Object, Version},
        whole::Around,
    },
};
use aspis_store::testing::{
    Loss, Rng, Room, SimDisk, mount, objects::engine, rig::forget_frames, runs, samples,
};

const PAGE: u64 = 4096;
const BLOCKS: u64 = 4096;
/// The manager.
const A: u32 = 1;
/// How long the memory server waits for a pager in all, and for clean pages.
const PATIENCE_MS: u64 = 5_000;
const CLEAN_MS: u64 = 2_500;

fn id(n: u64) -> ObjectId {
    samples::object(n, [5; 5])
}

fn around(blocks: u64, frames: usize) -> Around {
    aspis_store::testing::restart(0);
    Around::new(1, blocks, frames)
}

/// The same with as much memory for the store's tree as the program has.
fn as_the_program(blocks: u64, frames: usize) -> Around {
    aspis_store::testing::restart(0);
    Around::with_nodes(1, blocks, frames, 192)
}

/// Makes an object whose pages are all dirty, with this octet.
fn dirty(w: &mut Whole<'_, '_>, n: u64, pages: u64, octet: u8) -> Memory {
    if w.memory(id(n)).is_none() {
        w.turn(|s| s.create(id(n), A, pages * PAGE, 0)).unwrap();
    }
    let m = w.memory(id(n)).unwrap();
    for page in 0..pages {
        w.write(m, page * PAGE, &[octet; PAGE as usize]).unwrap();
    }
    m
}

fn commit(w: &mut Whole<'_, '_>, ids: &[ObjectId]) -> Result<(), Refused> {
    w.turn(|s| s.commit(ids, A))
}

/// Asks once, just after the look of this number from now, so that it waits
/// as long as it can.
fn ask_after(w: &Whole<'_, '_>, look: u64, pages: u32, phase: Phase, within: u64) -> Rc<Cell<u64>> {
    let (outside, came) = (w.outside.clone(), Rc::new(Cell::new(0)));
    let (at, is) = (w.asks.looks() + look, came.clone());
    w.asks.at_looks(move |a| {
        if a.looks() == at {
            is.set(outside.now());
            a.ask(pages, phase, within);
        }
    });
    came
}

/// The number of pages and the time that the server's line says.
fn line(w: &Whole<'_, '_>) -> Option<(u32, u64)> {
    let lines = w.outside.lines();
    let found = lines.iter().filter_map(|l| {
        let (pages, rest) = l.split_once(" pages went back during a commit, the first after ")?;
        let ms = rest.strip_suffix(" ms").unwrap();
        Some((pages.parse().unwrap(), ms.parse().unwrap()))
    });
    let found: Vec<_> = found.collect();
    assert!(found.len() <= 1, "{found:?} in one commit");
    found.first().copied()
}

/// A commit of a thousand pages at 20 ms for each takes four times as long as
/// the memory server waits. Whenever it asks, it has the first pages soon and
/// the answer in time, and the commit succeeds.
#[test]
fn an_ask_at_each_part_of_a_commit() {
    const PAGES: u64 = 1_000;
    const PAGE_MS: u64 = 20;
    for (phase, within) in [(Phase::Clean, CLEAN_MS), (Phase::Dirty, PATIENCE_MS)] {
        let (mut longest, mut slowest) = (0, 0);
        // The first look is before the first part.
        for look in 1..=PAGES / u64::from(PART) {
            as_the_program(BLOCKS, PAGES as usize + 24).run(|w| {
                let m = dirty(w, 1, PAGES, 3);
                w.outside.lines();
                w.disk.takes(PAGE_MS);
                let came = ask_after(w, look, 8, phase, within);
                let from = w.outside.now();
                commit(w, &[id(1)]).unwrap();
                let took = w.outside.now() - from;
                assert!(took > 3 * PATIENCE_MS, "{took} ms is no long commit");
                assert!(took < LONGEST_TURN_MS);

                let what = format!("{phase:?}, after look {look}");
                let told = w.asks.told();
                let &[(done, at)] = &told[..] else {
                    panic!("{what}: {told:?}");
                };
                assert_eq!(done.evicted, 8, "{what}");
                let took = at - came.get();
                assert!(took <= within, "{what}: {took} ms");
                let (pages, first) = line(w).expect("a line");
                assert_eq!(pages, 8, "{what}");
                assert!(first <= 2_000 && first <= took, "{what}: {first} ms");
                (longest, slowest) = (longest.max(took), slowest.max(first));
                // It never looked away for longer than one part and one step.
                let most = u64::from(PART + GROUP + 40) * PAGE_MS;
                assert!(w.server.deaf() <= most, "{what}: {}", w.server.deaf());

                w.disk.takes(0);
                w.asks.no_looks();
                for page in (0..PAGES).step_by(9) {
                    assert_eq!(w.read(m, page).unwrap()[..], [3; PAGE as usize]);
                }
            });
        }
        println!("{phase:?}: first page after {slowest} ms, all after {longest} ms");
    }
}

/// Every other call that takes long is heard through too: a close as a
/// commit, and the rest before and after their work.
#[test]
fn an_ask_in_other_calls() {
    type Call = fn(&mut Whole<'_, '_>) -> Result<(), Refused>;
    let calls: [(&str, u64, Call); 6] = [
        ("close", 10, |w| w.turn(|s| s.close(id(1), A))),
        ("resize", 2, |w| w.turn(|s| s.resize(id(1), A, PAGE))),
        ("delete", 2, |w| w.turn(|s| s.delete(id(1), A))),
        ("revert", 2, |w| w.turn(|s| s.revert(id(1), A))),
        ("set_attribute", 2, |w| {
            w.turn(|s| s.set_attribute(id(1), A, 0x100, b"x"))
        }),
        ("remove_attribute", 2, |w| {
            w.turn(|s| s.remove_attribute(id(1), A, 0x101))
        }),
    ];
    for (what, looks, call) in calls {
        around(BLOCKS, 300).run(|w| {
            dirty(w, 1, 200, 1);
            w.turn(|s| s.set_attribute(id(1), A, 0x101, b"y")).unwrap();
            commit(w, &[id(1)]).unwrap();
            let other = dirty(w, 2, 20, 2);
            dirty(w, 1, 200, 3);
            let before = w.asks.looks();
            w.asks.ask(8, Phase::Dirty, PATIENCE_MS);
            call(w).unwrap();
            assert!(w.asks.looks() - before >= looks, "{what}");
            // One step before the work, and one after it, at the least.
            assert!(w.server.storage().unwrap().takes_changes());
            let done = w.asks.told().pop().or_else(|| {
                w.idle();
                w.asks.told().pop()
            });
            let (done, _) = done.expect("an answer");
            assert_eq!(done.evicted, 8, "{what}");
            for page in 0..20 {
                assert_eq!(w.read(other, page).unwrap()[..], [2; PAGE as usize]);
            }
        });
    }
}

/// The commit of an object that takes all that the volume has leaves more work
/// than fits between two looks, and the next change of the object has to have
/// it done. It is done in pieces. What is left between two looks is the
/// store's own commit, and the shrink of an object that isn't in memory. The
/// store writes its tree in pieces too: a change that found no room in memory
/// would have to write all of it.
#[test]
fn what_a_commit_leaves_is_done_in_pieces() {
    /// The most calls of the disk's between two looks: 1.6 s at 20 ms each.
    const MOST: u64 = 80;
    as_the_program(16_384, 1_024).run(|w| {
        let free = w.server.storage().unwrap().store().info().available;
        let pages = free - 100;
        assert!(pages > 5_000, "{pages} pages");
        dirty(w, 1, pages, 3);
        let calls = |disk: &Disk| {
            let (reads, writes, flushes) = disk.sim(|d| d.calls());
            reads + writes + flushes
        };
        let mut all = [0; 4];
        for (n, size) in [None, Some(pages * PAGE / 2), Some(0), None]
            .into_iter()
            .enumerate()
        {
            // Nothing of the tree is in memory, as after a long rest.
            forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
            let (disk, most) = (w.disk.clone(), Rc::new(Cell::new(0)));
            let (first, longest) = (calls(&disk), most.clone());
            let last = Rc::new(Cell::new(first));
            let looked = last.clone();
            w.asks.at_looks(move |_| {
                let now = calls(&disk);
                longest.set(longest.get().max(now - looked.replace(now)));
            });
            let disk = w.disk.clone();
            all[n] = w.turn(|s| {
                match size {
                    None => s.commit(&[id(1)], A).unwrap(),
                    Some(size) => s.resize(id(1), A, size).unwrap(),
                }
                most.set(most.get().max(calls(&disk) - last.get()));
                calls(&disk) - first
            });
            w.asks.no_looks();
            println!("{size:?}: {} calls, {} between looks", all[n], most.get());
            assert!(most.get() <= MOST, "{} calls, no look", most.get());
        }
        assert!(all[1] > 4 * MOST, "the first shrink had little to do");
    });
}

/// The objects of a set, all with one octet and an attribute that says it.
struct Set {
    pages: [u64; 3],
}

impl Set {
    fn write(&self, w: &mut Whole<'_, '_>, n: u8) {
        for (o, &pages) in (1..).zip(&self.pages) {
            dirty(w, o, pages, n);
            let set = w.turn(|s| s.set_attribute(id(o), A, 0x100, &[n]));
            set.unwrap();
        }
    }

    fn ids(&self) -> [ObjectId; 3] {
        [id(1), id(2), id(3)]
    }

    /// The reference after the commit of `n`, or with none.
    fn holds(&self, n: Option<u8>) -> Reference {
        let mut all = Reference::default();
        for (id, &pages) in self.ids().into_iter().zip(&self.pages) {
            let version = n.map(|n| {
                let mut v = Version::zeros(pages * PAGE);
                v.write(0, &vec![n; (pages * PAGE) as usize]);
                v.attributes.insert(0x100, vec![n]);
                v
            });
            let object = Object {
                manager: A,
                committed: version,
                ..Object::default()
            };
            all.objects.insert(id, object);
        }
        all
    }
}

/// What a power cut leaves at each of these events of the disk.
fn cut(disk: &Disk, events: Range<usize>, rng: &mut Rng, mut check: impl FnMut(usize, SimDisk)) {
    for event in events {
        let loss = match rng.below(4) {
            0 => Loss::All,
            1 => Loss::None,
            2 => Loss::AllButLast,
            _ => Loss::Random(rng.draw()),
        };
        let image = disk.sim(|d| d.crash(event, loss));
        check(event, SimDisk::from_image(image));
    }
}

/// Seeded: requests at the looks of a commit of three objects, and a power
/// cut at each of its writes. Every object of the set is as last committed or
/// every one as committed now, and as committed now from the answer on.
#[test]
fn a_cut_at_each_write_of_a_commit() {
    let (mut old, mut new, mut evicted) = (0, 0, 0);
    for seed in 0..runs(12) {
        println!("seed {seed}");
        let mut rng = Rng::new(seed);
        let set = Set {
            pages: [0; 3].map(|_| 1 + rng.below(40)),
        };
        let mut room = Room::new(2_048, 48);
        let frames = [150, 300][rng.below(2) as usize];
        around(2_048, frames).run(|w| {
            // Others' changes, which go to the disk beside the commit.
            dirty(w, 9, 20, 0x99);
            let mut last = None;
            for n in 1..=3 {
                set.write(w, n);
                let mut asks = Rng::new(rng.draw());
                w.asks.at_looks(move |a| {
                    if asks.one_in(2) {
                        let phase = [Phase::Clean, Phase::Dirty][asks.below(2) as usize];
                        a.ask(1 + asks.below(30) as u32, phase, PATIENCE_MS);
                    }
                });
                let from = w.disk.sim(|d| d.events());
                let disk = w.disk.clone();
                let answered = w.turn(|s| {
                    s.commit(&set.ids(), A).unwrap();
                    disk.sim(|d| d.events())
                });
                w.asks.no_looks();
                let told = w.asks.told();
                evicted += told.iter().map(|(d, _)| d.evicted).sum::<u32>();
                cut(&disk, from..answered + 1, &mut rng, |event, image| {
                    let mut store = mount(image, room.memory()).unwrap().0;
                    // One of the set says which it has to be.
                    let mut value = [0; 512];
                    let is_new = match store.owner(id(1)).unwrap() {
                        None => false,
                        Some(_) => {
                            let v = store.attribute(id(1), 0x100, &mut value).unwrap();
                            v == Some(&[n])
                        }
                    };
                    assert!(is_new || event < answered, "it was told as done");
                    let holds = if is_new { Some(n) } else { last };
                    set.holds(holds).check_mounted(&mut store);
                    (old, new) = (old + u32::from(!is_new), new + u32::from(is_new));
                });
                last = Some(n);
            }
        });
    }
    println!("{old} cuts before, {new} after, {evicted} pages evicted");
    assert!(old > 100 && new > 12 && evicted > 100);
}

/// A page that is evicted between two parts can't be written: the disk
/// refuses it, or the kernel refuses what comes before. The commit fails,
/// whichever part it was after and whosever page it was, the volume has
/// stopped, and nothing is evicted from then on.
#[test]
fn an_eviction_that_fails_in_a_commit() {
    for call in [None, Some(Call::Clean), Some(Call::Look), Some(Call::Copy)] {
        fails_in_a_commit(call);
    }
}

fn fails_in_a_commit(call: Option<Call>) {
    const PAGES: u64 = 60;
    let parts = PAGES.div_ceil(PART.into());
    // The set's own pages go, or another object's.
    for own in [true, false] {
        let mut failed_last = false;
        for look in 1..=parts {
            let mut a = around(BLOCKS, 200);
            a.run(|w| {
                // The hand meets the first row first.
                let (first, second) = if own { (1, 2) } else { (2, 1) };
                dirty(w, first, PAGES, 1);
                dirty(w, second, PAGES, 1);
                commit(w, &[id(1), id(2)]).unwrap();
                w.idle();
                // Nobody has used them since, so they go at once.
                w.reclaim(1, Phase::Clean, 1_000);
                dirty(w, 2, PAGES, 2);
                let m = dirty(w, 1, PAGES, 2);

                let (disk, cache) = (w.disk.clone(), w.cache.clone());
                let (at, left) = (w.asks.looks() + look, Rc::new(Cell::new(None)));
                let resident = left.clone();
                w.asks.at_looks(move |a| {
                    let now = a.looks();
                    if now == at {
                        a.ask(100, Phase::Dirty, PATIENCE_MS);
                    } else if now == at + 1 {
                        // It is this look's eviction that writes next.
                        match call {
                            Some(call) => cache.refuse(call, 0),
                            None => disk.fault(|d| d.fail_write(2, false)),
                        }
                        resident.set(Some(cache.used()));
                    }
                });
                let is = commit(w, &[id(1)]);
                w.asks.no_looks();
                assert!(left.get().is_some(), "it was over before");
                let stopped = !w.server.storage().unwrap().takes_changes();
                if !stopped {
                    // The set had no more to write than the clean ones.
                    assert!(own, "after look {look}");
                    w.disk.mend();
                    return;
                }
                assert_eq!(is, Err(Refused::Failed), "{call:?}, own {own}, look {look}");
                failed_last |= look == parts;
                w.disk.mend();
                let used = w.cache.used();
                assert_eq!(w.reclaim(50, Phase::Dirty, 1_000), 0);
                assert_eq!(w.cache.used(), used);
                assert_eq!(commit(w, &[id(1)]), Err(Refused::Offline));
                for page in w.cache.resident_pages(m) {
                    assert_eq!(w.read(m, page).unwrap()[0], 2);
                }
                assert_eq!(w.reports, 1);
            });
            // The set is as it was, unless the commit was in time.
            a.run(|w| {
                w.turn(|s| s.open(id(1), A, 0)).unwrap();
                let m = w.memory(id(1)).unwrap();
                let octets = w.read(m, 0).unwrap()[0];
                assert!((1..=2).contains(&octets));
                for page in 0..PAGES {
                    assert_eq!(w.read(m, page).unwrap()[0], octets, "page {page}");
                }
            });
        }
        assert!(own || failed_last, "none failed after the last part");
    }
}

/// The memory server asks at every look, and a client makes every page dirty
/// again that is still there. The commit ends, or says that it isn't over,
/// and no later than without all that but for the step under way.
#[test]
fn asks_and_changes_without_end() {
    const PAGES: u64 = 1_000;
    for takes in [1, 5, 19, 58] {
        around(BLOCKS, PAGES as usize + 24).run(|w| {
            let m = dirty(w, 1, PAGES, 1);
            w.disk.takes(takes);
            let cache = w.cache.clone();
            w.asks.at_looks(move |a| {
                a.ask(GROUP, Phase::Dirty, PATIENCE_MS);
                for page in cache.resident_pages(m) {
                    cache.write(m, page, 0, &[2]).unwrap();
                }
            });
            // An eviction writes a page of its own, and the commit another.
            w.again = PAGES;
            let outside = w.outside.clone();
            let (is, took) = w.turn(|s| {
                let from = outside.now();
                (s.commit(&[id(1)], A), outside.now() - from)
            });
            println!("{takes} ms: {is:?} after {took} ms");
            w.asks.no_looks();
            assert!(matches!(is, Ok(()) | Err(Refused::Unfinished)), "{is:?}");
            // A part and a step with the store's own, and its commit.
            let step = u64::from(PART + GROUP + 80) * takes + HEAR_MS;
            assert!(took <= WRITE_BACK_MS + step, "{took} ms");
            assert!(w.server.storage().unwrap().takes_changes());
            assert!(is.is_ok() || takes > 5, "{is:?} at {takes} ms");
            w.disk.takes(0);
            commit(w, &[id(1)]).unwrap();
        });
    }
}
