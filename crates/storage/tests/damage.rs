// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Damaged nodes of the store's tree, as a manager meets them that writes
//! pages by calls (`aspis.store/1`'s `write_page`) or searches for its
//! objects. A search says that something is missing exactly where a node is
//! damaged, and not where the device fails.

use std::collections::BTreeSet;

use aspis_object_id::{ObjectId, Uuid};
use aspis_storage::{
    serve::Refused,
    testing::{Whole, whole::Around},
};
use aspis_store::{
    Block, BlockDevice, format,
    memory::MIN_FRAMES,
    testing::{
        self as store,
        objects::engine,
        rig::{forget_frames, free_a_named_block},
        samples,
        scan::{self, Kind},
    },
};

const BLOCKS: u64 = 4096;
const MANAGER: u32 = 1;
const OTHER: u32 = 2;
/// The volume, as [`Around`] makes it.
const VOLUME: format::Volume = format::Volume {
    uuid: Uuid::from_octets([1; 16]),
    blocks: BLOCKS,
};

fn id(n: u64) -> ObjectId {
    samples::object(n, [7; 5])
}

/// Every node of the tree is on the disk, and none in memory.
fn forget(w: &mut Whole<'_, '_>) {
    let mut storage = w.server.storage().unwrap();
    forget_frames(engine(storage.store())).unwrap();
}

/// Where something of this kind was ever written, in order.
fn written(w: &Whole<'_, '_>, kind: Kind) -> Vec<u64> {
    w.disk.sim(|d| {
        let all = scan::writes(d, &store::KEY, &VOLUME);
        let of = all.iter().filter(|(k, _)| *k == kind);
        of.map(|(_, e)| e.address).collect()
    })
}

/// Where a node of the tree was ever written.
fn nodes(w: &Whole<'_, '_>) -> BTreeSet<u64> {
    written(w, Kind::Node).into_iter().collect()
}

/// Something else is in this block. What was there comes back.
fn damage(w: &Whole<'_, '_>, node: u64) -> Block {
    let mut was = Block::ZERO;
    w.disk.sim(|d| {
        d.read(node, &mut was).unwrap();
        d.write(node, &Block([5; 4096])).unwrap();
    });
    was
}

/// A write of a page meets a damaged node. If something was changed by then,
/// the volume has stopped: the manager hears that the store failed, and that
/// the volume is offline from then on. It never hears that this one page is
/// damaged, for which it would go on with the others.
#[test]
fn a_write_that_stops_the_volume() {
    let mut around = Around::with_nodes(1, BLOCKS, 8, MIN_FRAMES);
    around.run(|w| {
        w.server.create(id(1), MANAGER, 300 * 4096, 0).unwrap();
        w.server.close(id(1), MANAGER).unwrap();
        for page in 0..300 {
            w.server.write_page(id(1), MANAGER, page, &[1]).unwrap();
        }
        w.server.commit(&[id(1)], MANAGER).unwrap();
        w.idle();
        w.server.storage().unwrap().finish().unwrap();
    });
    let image = around.disk.sim(|d| d.image().clone());
    let mut trial = |n: usize| {
        around.disk.put(image.clone());
        around.run(|w| {
            // A commit whose pages aren't in their places yet. The next
            // change of the object puts them there first.
            for page in 0..300 {
                w.server.write_page(id(1), MANAGER, page, &[2]).unwrap();
            }
            w.server.commit(&[id(1)], MANAGER).unwrap();
            forget(w);
            let node = nodes(w).into_iter().nth(n)?;
            damage(w, node);
            let r = w.server.write_page(id(1), MANAGER, 0, &[3]);
            // Another object, which has nothing to do with it.
            let next = w.server.create(id(2), MANAGER, 0, 0).map(drop);
            Some((r, next.err()))
        })
    };
    let (mut stopped, mut goes_on) = (0, 0);
    for n in 0..1_000 {
        let Some((r, next)) = trial(n) else {
            break;
        };
        match (r, next) {
            (Ok(()), None) => {}
            (Err(e), Some(Refused::Offline)) => {
                assert_eq!(e, Refused::Failed, "node {n}");
                stopped += 1;
            }
            // Nothing was changed. Either error says so.
            (Err(e), None) => {
                assert!(
                    matches!(e, Refused::Damaged | Refused::Failed),
                    "{n}: {e:?}"
                );
                goes_on += u32::from(e == Refused::Damaged);
            }
            other => {
                // The other object's place is in the damaged node too.
                assert!(matches!(other.1, Some(Refused::Failed)), "{n}: {other:?}");
            }
        }
    }
    println!("{stopped} nodes stopped the volume, {goes_on} didn't");
    assert!(stopped > 0 && goes_on > 0, "{stopped} {goes_on}");
}

/// A write of a page finds that the store is wrong, once the new page is in
/// its place: the block of the old one was freed before. The volume stops in
/// that call, so the manager hears that the store failed, and not that a page
/// is damaged.
#[test]
fn a_write_that_finds_the_store_wrong() {
    let mut around = Around::new(1, BLOCKS, 8);
    around.run(|w| {
        w.server.create(id(1), MANAGER, 4096, 0).unwrap();
        w.server.close(id(1), MANAGER).unwrap();
        w.server.write_page(id(1), MANAGER, 0, &[1]).unwrap();
        // What names the page is only in memory, so it is a block of its own
        // for the scan.
        let block = *written(w, Kind::Unknown).last().unwrap();
        {
            let mut storage = w.server.storage().unwrap();
            free_a_named_block(engine(storage.store()), block);
        }
        let r = w.server.write_page(id(1), MANAGER, 0, &[2]);
        assert_eq!(r, Err(Refused::Failed));
        let r = w.server.write_page(id(1), MANAGER, 0, &[2]);
        assert_eq!(r, Err(Refused::Offline));
        let r = w.server.commit(&[id(1)], MANAGER);
        assert_eq!(r, Err(Refused::Offline));
        assert!(w.server.storage().unwrap().has_failed());
    });
    // Nothing of it is on the disk.
    around.run(|w| {
        let r = w.server.read_page(id(1), MANAGER, 0).map(drop);
        assert_eq!(r, Err(Refused::NoSuchObject));
    });
}

/// What a search gave, and how it ended: whether something is missing, or the
/// error.
fn search(w: &mut Whole<'_, '_>) -> (Vec<ObjectId>, Result<bool, Refused>) {
    let (mut found, mut place) = (Vec::new(), None);
    for _ in 0..10 {
        match w.server.objects(MANAGER, place) {
            Ok(part) => {
                found.extend(part.ids().iter().copied());
                assert!(part.done || !part.missing, "a server that goes on");
                place = part.last();
                if part.done {
                    // It is over, and so is every later call.
                    let again = w.server.objects(MANAGER, place).unwrap();
                    assert_eq!((again.ids(), again.done), (&[][..], true));
                    assert_eq!(again.missing, part.missing);
                    return (found, Ok(part.missing));
                }
            }
            Err(e) => {
                assert_eq!(w.server.objects(MANAGER, place).err(), Some(e));
                return (found, Err(e));
            }
        }
    }
    panic!("no end");
}

/// One node of the tree after the other is damaged, or can't be read. A
/// manager's objects are the first, one in the middle and the last. A search
/// gives those that come before the damaged node, and says that something is
/// missing: also where the node has other managers' objects alone, and where
/// it comes after the manager's last. At a device that fails it is an error,
/// and never says that.
#[test]
fn a_search_up_to_a_damaged_node() {
    let mut around = Around::with_nodes(1, BLOCKS, 8, MIN_FRAMES);
    let its = [0, 50, 98];
    around.run(|w| {
        let mut storage = w.server.storage().unwrap();
        let s = storage.store();
        for n in 0..100 {
            let manager = if its.contains(&n) { MANAGER } else { OTHER };
            s.create(id(n), manager, 0).unwrap();
            for attribute in 0..14 {
                s.set_attribute(id(n), attribute + 256, &[7; 512]).unwrap();
            }
            s.commit(&[id(n)]).unwrap();
        }
        drop(storage);
        w.idle();
        forget(w);
        // How many searches ended before each of the manager's objects, and
        // after the last.
        let mut ended = [0; 4];
        let mut whole = 0;
        for node in nodes(w) {
            w.cache.turn();
            forget(w);
            let was = damage(w, node);
            let (found, end) = search(w);
            w.disk.sim(|d| d.write(node, &was).unwrap());
            assert_eq!(found, its.map(id)[..found.len()], "{node}");
            match end {
                Ok(true) => ended[found.len()] += 1,
                Ok(false) => {
                    assert_eq!(found.len(), 3, "{node}");
                    whole += 1;
                }
                Err(e) => panic!("{node}: {e:?}"),
            }
            // The same node in a device that fails there.
            forget(w);
            w.disk.sim(|d| d.break_block(node));
            let (before, end) = search(w);
            w.disk.mend();
            assert_eq!(before, found, "{node}");
            let failed = found.len() < 3 || end.is_err();
            assert_eq!(
                end,
                if failed {
                    Err(Refused::Failed)
                } else {
                    Ok(false)
                }
            );
        }
        println!("{ended:?} searches ended at a damaged node, {whole} met none");
        assert!(
            ended.iter().all(|n| *n > 0) && whole > 0,
            "{ended:?} {whole}"
        );
        // Nothing is damaged now.
        forget(w);
        assert_eq!(search(w), (its.map(id).to_vec(), Ok(false)));
    });
}
