// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager's search for its own objects (`aspis.store/1`'s `objects`),
//! among thousands of another's. No call looks at more than its share, on a
//! slow disk each still gets on, and the memory server is looked for after
//! every object.

use aspis_object_id::ObjectId;
use aspis_storage::{
    serve::{MOST_LISTED, MOST_LOOKED_AT, SEARCH_MS},
    testing::{Whole, whole::Around},
};
use aspis_store::{memory::MIN_FRAMES, testing::samples};

const BLOCKS: u64 = 4096;
const MANAGER: u32 = 1;
const OTHER: u32 = 2;

fn id(n: u64) -> ObjectId {
    samples::object(n, [7; 5])
}

/// Makes these objects, and commits them.
fn make(w: &mut Whole<'_, '_>, manager: u32, all: impl Iterator<Item = u64>) {
    let mut storage = w.server.storage().unwrap();
    let store = storage.store();
    let ids: Vec<_> = all.map(id).collect();
    for set in ids.chunks(16) {
        for id in set {
            store.create(*id, manager, 0).unwrap();
        }
        store.commit(set).unwrap();
    }
}

/// A search, part by part. `each` sees where every part ended.
fn search(
    w: &mut Whole<'_, '_>,
    manager: u32,
    mut each: impl FnMut(&mut Whole<'_, '_>, u32),
) -> (Vec<ObjectId>, u32) {
    let (mut all, mut place, mut calls) = (Vec::new(), None, 0);
    loop {
        calls += 1;
        let part = w.turn(|s| s.objects(manager, place)).unwrap();
        assert!(part.done || part.last() > place, "it stands still");
        assert!(!part.missing, "nothing is damaged");
        all.extend(part.ids());
        place = part.last();
        if part.done {
            return (all, calls);
        }
        each(w, calls);
        assert!(calls < 10_000, "no end");
    }
}

/// The first of a manager's own objects comes after thousands of another's.
/// Each call looks at 256, so how many there are is known.
#[test]
fn thousands_of_anothers_objects_come_first() {
    let most = MOST_LOOKED_AT as u64;
    // With one of its own at the end. The end is seen by the call that looks
    // past the last one.
    for (others, calls) in [(3_000, 12), (12 * most - 2, 12), (12 * most - 1, 13)] {
        let mut around = Around::new(1, BLOCKS, 8);
        around.run(|w| {
            make(w, OTHER, 0..others);
            make(w, MANAGER, others..others + 1);
            let looks = w.asks.looks();
            let mut last = 0;
            let found = search(w, MANAGER, |w, _| {
                // It looked for the memory server after each object.
                let now = w.asks.looks() - looks;
                assert!(now >= last + most, "{} looks", now - last);
                last = now;
            });
            assert_eq!(found, (vec![id(others)], calls), "{others}");
            // The other one has a full answer in each call.
            let all: Vec<_> = (0..others).map(id).collect();
            let (found, parts) = search(w, OTHER, |_, _| ());
            assert_eq!(found, all);
            assert_eq!(u64::from(parts), others / MOST_LISTED as u64 + 1);
        });
    }
}

/// Two managers search at once, and between two parts one of them makes,
/// commits and deletes objects. Neither misses one that was there all along,
/// nor sees one twice, nor another's.
#[test]
fn two_searches_at_once() {
    let mut around = Around::new(1, BLOCKS, 8);
    around.run(|w| {
        make(w, MANAGER, (0..1_000).map(|n| 4 * n));
        make(w, OTHER, (0..1_000).map(|n| 4 * n + 1));
        let mut places = [Some(None); 2];
        let mut found = [vec![], vec![]];
        let mut n = 0;
        while places.iter().any(Option::is_some) {
            for (i, place) in places.iter_mut().enumerate() {
                let Some(at) = *place else { continue };
                let part = w.turn(|s| s.objects(i as u32 + 1, at)).unwrap();
                found[i].extend(part.ids().iter().copied());
                *place = (!part.done).then_some(part.last());
            }
            // One that comes, and one that is made and goes again.
            n += 1;
            let [comes, goes] = [4 * (37 * n % 1_000) + 2, 4 * (53 * n % 1_000) + 3].map(id);
            if w.turn(|s| s.create(comes, MANAGER, 0, 0)).is_ok() {
                w.turn(|s| s.close(comes, MANAGER)).unwrap();
            }
            w.turn(|s| s.create(goes, MANAGER, 0, 0)).unwrap();
            w.turn(|s| s.delete(goes, MANAGER)).unwrap();
            w.turn(|s| s.commit(&[goes], MANAGER)).unwrap();
        }
        assert!(n > 60, "{n}");
        for (found, at) in found.iter().zip(0..) {
            assert!(found.is_sorted_by(|a, b| a < b));
            let stayed: Vec<_> = (0..1_000).map(|n| id(4 * n + at)).collect();
            let of = |id: &&ObjectId| id.sequence() % 4 == at;
            let is: Vec<_> = found.iter().filter(of).copied().collect();
            assert_eq!(is, stayed);
            // Beside those, only some of its own that came.
            let more = found.len() - is.len();
            assert!(at == 0 || more == 0, "{more} of the first one's");
        }
    });
}

/// An object whose deletion is committed, and not yet done, is looked at like
/// any other, and is nobody's. One whose deletion isn't committed is still its
/// manager's.
#[test]
fn deleted_objects_are_looked_at_one_by_one() {
    let mut around = Around::new(1, BLOCKS, 8);
    around.run(|w| {
        make(w, MANAGER, 0..20);
        {
            let mut storage = w.server.storage().unwrap();
            let store = storage.store();
            let ids: Vec<_> = (0..16).map(id).collect();
            ids.iter().for_each(|id| store.delete(*id).unwrap());
            store.commit(&ids).unwrap();
            store.delete(id(17)).unwrap();
        }
        let looks = w.asks.looks();
        let found = w.server.objects(MANAGER, None).unwrap();
        assert_eq!(found.ids(), [16, 17, 18, 19].map(id));
        assert!(found.done);
        assert_eq!(w.asks.looks() - looks, 16 + 4);
        // Once it is done, nothing is left to look at.
        w.idle();
        let looks = w.asks.looks();
        assert_eq!(search(w, MANAGER, |_, _| ()).0, [16, 17, 18, 19].map(id));
        assert_eq!(w.asks.looks() - looks, 4);
    });
}

/// On a disk so slow that a call has time for a few objects, or for less than
/// one, it always looks at one, and stops after a second and that one. The
/// server is deaf for no longer than one object takes.
#[test]
fn a_slow_disk_ends_a_call_and_not_the_search() {
    for takes in [0, 30, 400, 2_500] {
        let mut around = Around::with_nodes(1, BLOCKS, 8, MIN_FRAMES);
        around.run(|w| {
            // Their attributes are in more nodes than are kept in memory.
            make(w, OTHER, 0..100);
            make(w, MANAGER, 100..101);
            let mut storage = w.server.storage().unwrap();
            for n in 0..100 {
                for attribute in 0..14 {
                    let value = [7; 512];
                    let set = storage
                        .store()
                        .set_attribute(id(n), attribute + 256, &value);
                    set.unwrap();
                }
                storage.store().commit(&[id(n)]).unwrap();
            }
        });
        around.disk.takes(takes);
        around.run(|w| {
            let mut from = w.outside.now();
            let mut longest = 0;
            let (found, calls) = search(w, MANAGER, |w, _| {
                let now = w.outside.now();
                longest = longest.max(now - from);
                from = now;
            });
            // An object is a way down the tree, and another for whose it is.
            let one = 8 * takes;
            println!("{takes} ms: {calls} calls, the longest took {longest} ms");
            assert_eq!(found, [id(100)]);
            assert!(longest <= SEARCH_MS + one, "{longest}");
            assert!(calls > 1 || takes == 0);
            assert!(calls <= 101);
            assert!(w.server.deaf() <= one, "{}", w.server.deaf());
        });
    }
}
