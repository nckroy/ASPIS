// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server asks for pages while the server is in a call. It gets
//! some in time, and what a commit promises holds all the same: with a power
//! cut at each write, a write that fails, and requests without end. No call
//! and no step of an eviction keeps it waiting for long, however large the
//! object is.
//! `tests/objects.rs` has the seeded clients with such requests too.

use std::{cell::Cell, ops::Range, rc::Rc};

use aspis_object_id::ObjectId;
use aspis_pager::clock::Phase;
use aspis_storage::{
    calls::LONGEST_TURN_MS,
    pager::{GROUP, PART, WRITE_BACK_MS},
    serve::{DROPS, HEAR_MS, Refused, Step},
    start::Process,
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
    let calls: [(&str, u64, Call); 7] = [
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
        ("write_page", 2, |w| {
            w.turn(|s| s.write_page(id(3), A, 0, b"x"))
        }),
    ];
    for (what, looks, call) in calls {
        around(BLOCKS, 300).run(|w| {
            dirty(w, 1, 200, 1);
            w.turn(|s| s.set_attribute(id(1), A, 0x101, b"y")).unwrap();
            commit(w, &[id(1)]).unwrap();
            let other = dirty(w, 2, 20, 2);
            dirty(w, 1, 200, 3);
            w.turn(|s| s.create(id(3), A, PAGE, 0)).unwrap();
            w.turn(|s| s.close(id(3), A)).unwrap();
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
            if n == 1 {
                // That commit had the time to leave nothing over.
                commit_late(w, 1, pages, |_| ());
            }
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

/// A client writes on while its object is closed. What it wrote before the
/// last page went is kept: the server doesn't look for the memory server, or
/// do anything else, between that page and the end of the memory.
#[test]
fn a_write_beside_a_close_is_kept_until_the_last_part() {
    around(BLOCKS, 200).run(|w| {
        for (n, parts) in [(1, 0), (2, 1), (3, 3)] {
            let pages = (parts * u64::from(PART)).max(1);
            let m = dirty(w, n, pages, 2);
            let (cache, wrote) = (w.cache.clone(), Rc::new(Cell::new(2)));
            let last = wrote.clone();
            w.asks.at_looks(move |a| {
                a.ask(1, Phase::Dirty, PATIENCE_MS);
                last.set(last.get() + 1);
                cache.write(m, pages - 1, 0, &[last.get()]).unwrap();
            });
            w.again = pages;
            w.turn(|s| s.close(id(n), A)).unwrap();
            w.asks.no_looks();
            assert!(wrote.get() > 2);
            w.turn(|s| s.open(id(n), A, 0)).unwrap();
            let m = w.memory(id(n)).unwrap();
            let is = w.read(m, pages - 1).unwrap()[0];
            assert_eq!(is, wrote.get(), "{pages} pages");
        }
    });
}

/// The longest time from now on in which the server didn't look, in
/// milliseconds. The caller takes the looks away again.
struct Deaf {
    last: Rc<Cell<u64>>,
    most: Rc<Cell<u64>>,
}

impl Deaf {
    fn from_now(w: &Whole<'_, '_>) -> Self {
        let (last, most) = (Rc::new(Cell::new(w.outside.now())), Rc::new(Cell::new(0)));
        let (outside, l, m) = (w.outside.clone(), last.clone(), most.clone());
        w.asks.at_looks(move |_| {
            let now = outside.now();
            m.set(m.get().max(now - l.replace(now)));
        });
        Self { last, most }
    }

    fn ends(&self, w: &Whole<'_, '_>) -> u64 {
        w.asks.no_looks();
        self.most.get().max(w.outside.now() - self.last.get())
    }
}

/// Commits so many pages of an object, more than the cache holds, with
/// hardly any time left in the turn for what the commit leaves over. Then the
/// client writes every page again that is in memory.
///
/// `others` comes before the commit, so that it changes nothing after it.
fn commit_late(
    w: &mut Whole<'_, '_>,
    n: u64,
    pages: u64,
    others: impl FnOnce(&mut Whole<'_, '_>),
) -> Memory {
    let m = dirty(w, n, pages, 3);
    others(w);
    let (cache, mut outside) = (w.cache.clone(), w.outside.clone());
    let late = outside.now() + WRITE_BACK_MS - 500;
    w.asks.at_looks(move |_| {
        let dirty = |&page: &u64| cache.state(m, page) == Some(true);
        if !cache.resident_pages(m).iter().any(dirty) {
            let now = outside.now();
            outside.sleep_ms(late.saturating_sub(now).max(200));
        }
    });
    commit(w, &[id(n)]).unwrap();
    w.asks.no_looks();
    assert!(w.server.storage().unwrap().store().info().promoting > 0);
    for page in w.cache.resident_pages(m) {
        w.write(m, page * PAGE, &[4; 8]).unwrap();
    }
    // Nothing of the tree is in memory, as after a long rest.
    forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
    m
}

/// Goes on with the server's loop until pages are free or the request is
/// answered. Says how long it took, and whether there are any.
fn first_page(w: &mut Whole<'_, '_>, mut message: impl FnMut(&mut Whole<'_, '_>)) -> (u64, bool) {
    let (from, used) = (w.outside.now(), w.cache.used());
    for _ in 0..100_000 {
        if w.cache.used() < used || !w.asks.waits() {
            return (w.outside.now() - from, w.cache.used() < used);
        }
        match w.server.step() {
            Step::Receive { .. } => message(w),
            Step::Do(piece) => drop(w.server.work(piece)),
            Step::Report => panic!("the volume has stopped"),
        }
    }
    panic!("no end");
}

/// The most time without a look, at so many milliseconds for each call of
/// the disk: a step of an eviction that writes, with the tree's nodes.
fn most_deaf(takes: u64) -> u64 {
    u64::from(GROUP + 40) * takes
}

/// The memory server asks for pages, and the pages in memory are those of an
/// object whose large commit left work, which has to be done before one of
/// them can be written. The eviction does it in pieces, looks between them,
/// and takes others' pages first. If there are no others, the work decides
/// whether a page comes in time: what a full cache leaves does, on a disk
/// three times as slow too, and what 5,000 pages leave doesn't.
#[test]
fn an_eviction_after_a_large_commit() {
    for (pages, takes, others, during, in_time) in [
        (5_000, 20, true, false, true),
        (5_000, 20, true, true, true),
        (5_000, 60, true, false, true),
        (900, 20, false, false, true),
        (900, 60, false, false, true),
        (5_000, 20, false, false, false),
        (5_000, 60, false, false, false),
    ] {
        as_the_program(16_384, 1_024).run(|w| {
            let what = format!("{pages} pages, {takes} ms, others {others}, during {during}");
            commit_late(w, 1, pages, |w| {
                if others {
                    dirty(w, 2, 100, 5);
                    dirty(w, 3, 1, 6);
                }
            });
            w.asks.told();
            w.disk.takes(takes);
            let (from, used) = (w.outside.now(), w.cache.used());
            let deaf = Deaf::from_now(w);
            w.asks.ask(8, Phase::Dirty, PATIENCE_MS);
            if during {
                commit(w, &[id(3)]).unwrap();
            }
            let any = w.cache.used() < used || first_page(w, |w| w.server.nothing()).1;
            let took = w.outside.now() - from;
            let deaf = deaf.ends(w);
            println!("{what}: {any} after {took} ms, deaf for {deaf} ms");
            assert!(deaf <= most_deaf(takes), "{what}: deaf for {deaf} ms");
            assert_eq!(any, in_time, "{what}");
            assert!(!others || took <= 3_000, "{what}: {took} ms");
            assert!(took <= PATIENCE_MS + most_deaf(takes), "{what}: {took} ms");
            // The work was done meanwhile, or goes on.
            w.idle();
            assert_eq!(w.reclaim(8, Phase::Dirty, PATIENCE_MS), 8, "{what}");
            w.disk.takes(0);
            let m = w.memory(id(1)).unwrap();
            for page in (0..pages).step_by(97) {
                let octets = w.read(m, page).unwrap();
                assert!(octets[8..] == [3; 4088] && [3, 4].contains(&octets[0]));
            }
        });
    }
}

/// While memory is short, a commit does what it leaves over before it says
/// that it is done, as far as its time goes. So the pages that are written
/// next can go as soon as they are asked for. Without that need it doesn't
/// take the time.
#[test]
fn a_commit_under_pressure_leaves_nothing_over() {
    for short in [false, true] {
        as_the_program(BLOCKS, 1_024).run(|w| {
            let m = dirty(w, 1, 900, 3);
            if short {
                w.reclaim(8, Phase::Dirty, PATIENCE_MS);
                dirty(w, 1, 900, 3);
            }
            commit(w, &[id(1)]).unwrap();
            let left = w.server.storage().unwrap().store().info().promoting;
            assert_eq!(left, usize::from(!short));
            // The next one is as before: nobody asked since.
            dirty(w, 1, 900, 4);
            commit(w, &[id(1)]).unwrap();
            let left = w.server.storage().unwrap().store().info().promoting;
            assert_eq!(left, 1);
            assert_eq!(w.read(m, 5).unwrap()[..], [4; PAGE as usize]);
        });
    }
}

/// Messages without end, while every page was used a moment ago. The memory
/// server has its page long before its time is over, whatever a message
/// costs.
#[test]
fn an_ask_in_a_flood_of_messages() {
    for cost in [1, 5, 10, 20, 100] {
        around(BLOCKS, 1_024).run(|w| {
            let m = dirty(w, 1, 900, 3);
            commit(w, &[id(1)]).unwrap();
            w.idle();
            for page in w.cache.resident_pages(m) {
                w.write(m, page * PAGE, &[4; 8]).unwrap();
            }
            w.asks.told();
            w.disk.takes(20);
            w.asks.ask(1, Phase::Dirty, PATIENCE_MS);
            let mut messages = 0;
            let (took, any) = first_page(w, |w| {
                w.turn(|_| ());
                w.outside.clone().sleep_ms(cost);
                messages += 1;
            });
            println!("{cost} ms a message: {any} after {took} ms, {messages} messages");
            assert!(any && took <= 2_500, "{cost} ms: {any}, {took} ms");
            // The messages have their turn too.
            assert!(messages >= 10, "{messages}");
            w.disk.takes(0);
        });
    }
}

/// Every change of an object of 5,000 pages, committed or not, with a disk
/// like a developer's machine's and with one three times as slow. No change
/// looks away for longer than a part of a commit does. One that hasn't the time says so, and the next
/// try goes on.
#[test]
fn long_changes_are_heard_through() {
    const PAGES: u64 = 5_000;
    type Change = fn(&mut Whole<'_, '_>) -> Result<(), Refused>;
    let calls: [(&str, Change); 8] = [
        ("shrink to none", |w| w.turn(|s| s.resize(id(1), A, 0))),
        ("shrink", |w| w.turn(|s| s.resize(id(1), A, 100 * PAGE + 7))),
        ("revert", |w| w.turn(|s| s.revert(id(1), A))),
        ("revert of a deletion", |w| {
            if w.memory(id(1)).is_some() {
                w.turn(|s| s.delete(id(1), A))?;
            }
            w.turn(|s| s.revert(id(1), A))
        }),
        ("delete", |w| w.turn(|s| s.delete(id(1), A))),
        ("set_attribute", |w| {
            w.turn(|s| s.set_attribute(id(1), A, 0x100, b"x"))
        }),
        ("remove_attribute", |w| {
            w.turn(|s| s.remove_attribute(id(1), A, 0x101))
        }),
        ("write_page", |w| {
            w.turn(|s| s.write_page(id(1), A, 7, b"x"))
        }),
    ];
    for (committed, takes) in [(false, 20), (false, 60), (true, 20), (true, 60)] {
        for (what, call) in calls {
            as_the_program(16_384, 1_024).run(|w| {
                let what = format!("{what}, committed {committed}, {takes} ms");
                if committed {
                    dirty(w, 1, 1, 1);
                    w.turn(|s| s.resize(id(1), A, 0)).unwrap();
                    w.turn(|s| s.close(id(1), A)).unwrap();
                    w.turn(|s| s.open(id(1), A, PAGES * PAGE)).unwrap();
                    w.turn(|s| s.resize(id(1), A, PAGES * PAGE)).unwrap();
                } else {
                    w.turn(|s| s.create(id(1), A, PAGES * PAGE, 0)).unwrap();
                }
                w.turn(|s| s.set_attribute(id(1), A, 0x101, b"y")).unwrap();
                if committed {
                    commit_late(w, 1, PAGES, |_| ());
                } else {
                    dirty(w, 1, PAGES, 3);
                }
                if what.starts_with("write_page") {
                    // It is for an object that isn't open. A commit on a slow
                    // disk leaves work for it.
                    w.turn(|s| s.close(id(1), A)).unwrap();
                    w.disk.takes(if committed { 200 } else { 0 });
                    commit(w, &[id(1)]).unwrap();
                    w.disk.takes(0);
                    let mut s = w.server.storage().unwrap();
                    let left = s.store().info().promoting;
                    assert_eq!(left > 0, committed, "{left}");
                }
                forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
                w.disk.takes(takes);
                let (from, deaf) = (w.outside.now(), Deaf::from_now(w));
                let mut tries = 1;
                while let Err(e) = call(w) {
                    assert_eq!(e, Refused::Unfinished, "{what}");
                    assert!(committed && takes > 20 && tries < 5, "{what}: {tries}");
                    tries += 1;
                }
                let (took, deaf) = (w.outside.now() - from, deaf.ends(w));
                println!("{what}: {took} ms in {tries} tries, deaf for {deaf} ms");
                // Nobody asks here, so no step of an eviction is in it.
                assert!(deaf <= 24 * takes, "{what}: deaf for {deaf} ms");
                w.disk.takes(0);
                assert!(w.server.storage().unwrap().takes_changes(), "{what}");
                if what.starts_with("shrink,") {
                    let m = w.memory(id(1)).unwrap();
                    let last = w.read(m, 100).unwrap();
                    // What was written last, or before that.
                    assert!([[3; 6], [4; 6]].contains(&last[1..7].try_into().unwrap()));
                    w.turn(|s| s.resize(id(1), A, 200 * PAGE)).unwrap();
                    assert_eq!(w.read(m, 100).unwrap()[7..], [0; 4089], "{what}");
                    assert_eq!(w.read(m, 101).unwrap()[..], [0; 4096], "{what}");
                }
                if what.starts_with("revert") {
                    let is = w.turn(|s| s.open(id(1), A, 0)).map(|o| o.size);
                    let want = if committed {
                        Ok(PAGES * PAGE)
                    } else {
                        Err(Refused::NoSuchObject)
                    };
                    assert_eq!(is, want, "{what}");
                }
            });
        }
    }
}

/// An ID is free once the deletion of its object is committed, and space is
/// free then too. Whoever takes either finds the work of the deletion left,
/// and does it in pieces. Another manager's object costs nobody anything.
#[test]
fn a_new_object_after_a_large_deletion() {
    const TAKES: u64 = 20;
    const PAGES: u64 = 6_000;
    type Take = fn(&mut Whole<'_, '_>) -> Result<(), Refused>;
    let calls: [(&str, Take); 3] = [
        ("the same ID", |w| {
            w.turn(|s| s.create(id(1), A, PAGE, 0)).map(drop)
        }),
        ("the space", |w| {
            w.turn(|s| s.create(id(2), A, PAGES * PAGE, 0)).map(drop)
        }),
        ("the space, to grow", |w| {
            w.turn(|s| s.resize(id(3), A, PAGES * PAGE))
        }),
    ];
    for (what, call) in calls {
        as_the_program(16_384, 1_024).run(|w| {
            w.turn(|s| s.create(id(3), A, 0, PAGES * PAGE)).unwrap();
            dirty(w, 1, PAGES, 3);
            commit(w, &[id(1)]).unwrap();
            w.idle();
            w.turn(|s| s.delete(id(1), A)).unwrap();
            // Nobody asks now, so the commit leaves the work.
            commit(w, &[id(1)]).unwrap();
            assert_eq!(w.server.storage().unwrap().store().info().promoting, 1);
            forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
            w.disk.takes(TAKES);
            let from = w.outside.now();
            call(w).unwrap();
            let (took, deaf) = (w.outside.now() - from, w.server.deaf());
            println!("{what}: {took} ms, deaf for {deaf} ms");
            assert!(took > 2 * most_deaf(TAKES), "{what}: {took} ms is short");
            assert!(deaf <= most_deaf(TAKES), "{what}: deaf for {deaf} ms");
            w.disk.takes(0);
        });
    }
}

/// The disk gives nothing any more in the middle of a long shrink and of a long revert. The
/// shrink that got part of the way leaves a shorter object, or a volume that
/// has stopped. After half of a revert nothing can be committed any more: the
/// object is neither what its client made nor what was committed. The next
/// run has what was committed.
#[test]
fn a_long_change_that_fails_halfway() {
    const PAGES: u64 = 5_000;
    let (mut stopped, mut shorter) = (0, 0);
    for reverts in [false, true] {
        for look in [2, 5, 9, 14] {
            let what = format!("reverts {reverts}, look {look}");
            let mut a = as_the_program(16_384, 1_024);
            a.run(|w| {
                dirty(w, 1, PAGES, 1);
                commit(w, &[id(1)]).unwrap();
                w.idle();
                let m = dirty(w, 1, PAGES, 2);
                // Nothing is left to write but by the change itself.
                w.reclaim(1_024, Phase::Dirty, 1 << 40);
                forget_frames(engine(w.server.storage().unwrap().store())).unwrap();
                let (disk, at) = (w.disk.clone(), w.asks.looks() + look);
                w.asks.at_looks(move |a| {
                    if a.looks() == at {
                        disk.fault(|d| d.fail_read(0, true));
                    }
                });
                let is = match reverts {
                    true => w.turn(|s| s.revert(id(1), A)),
                    false => w.turn(|s| s.resize(id(1), A, 0)),
                };
                w.asks.no_looks();
                w.disk.mend();
                assert_eq!(is, Err(Refused::Failed), "{what}");
                let takes = w.server.storage().unwrap().takes_changes();
                if reverts || !takes {
                    stopped += 1;
                    assert!(!takes, "{what}");
                    assert_eq!(commit(w, &[id(1)]), Err(Refused::Offline));
                    return;
                }
                shorter += 1;
                let stat = w.server.storage().unwrap().store().stat(id(1), A);
                let pages = stat.unwrap().size / PAGE;
                assert!(pages < PAGES && (PAGES - pages).is_multiple_of(DROPS));
                assert!(w.cache.resident_pages(m).iter().all(|&p| p < pages));
                for page in (0..pages).step_by(31) {
                    assert_eq!(w.read(m, page).unwrap()[..], [2; PAGE as usize]);
                }
                // The next try goes on.
                w.turn(|s| s.resize(id(1), A, 0)).unwrap();
            });
            a.run(|w| {
                // One that was dropped in full isn't committed either.
                let is = w.turn(|s| s.open(id(1), A, 0)).unwrap();
                assert_eq!(is.size, PAGES * PAGE, "{what}");
                let m = w.memory(id(1)).unwrap();
                for page in (0..PAGES).step_by(31) {
                    assert_eq!(w.read(m, page).unwrap()[..], [1; PAGE as usize]);
                }
            });
        }
    }
    println!("{stopped} stopped, {shorter} shorter");
    assert!(stopped >= 4 && shorter > 0);
}
