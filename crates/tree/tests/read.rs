// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads: ranges against the model, a sweep that stops and goes on, and
//! stores whose nodes are damaged.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_tree::{
    Addr, Cursor, Found, Hash, Item, Link, Node, Path, Prefix, Proof, ReadError, Sweep, Swept,
    apply, get, prove, root,
};
use common::{
    Rng,
    model::bits,
    runs,
    store::{Fail, Store},
    world::{World, changes, everything, items, plain, record, some_world},
};

/// A cursor gives the model's items that cover a path under the prefix and
/// after the path, in order, and goes on from any of them.
#[test]
fn cursors() {
    let (mut given, mut left_out) = (0, 0);
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed ^ 0x6375_7273);
        let mut world = some_world(&mut rng);
        let all = items(&world.model);
        let paths = world.paths(&mut rng, true);
        for _ in 0..12 {
            let near = *rng.pick(&paths);
            let most = *rng.pick(&[24, 264]);
            let under = Prefix::new(&near, rng.below(most + 1) as u16).unwrap();
            let after = (rng.below(2) == 0).then(|| *rng.pick(&paths));
            // By strings: one of the two begins with the other, and the
            // item's last path is after `after`.
            let text = &bits(under.as_octets())[..usize::from(under.bits())];
            let want: Vec<_> = all
                .iter()
                .filter(|item| {
                    let (at, _) = plain(item);
                    let last = format!("{at:1<264}");
                    (at.starts_with(text) || text.starts_with(&at))
                        && after.is_none_or(|a| last > bits(a.as_octets()))
                })
                .copied()
                .collect();
            assert_eq!(world.list(under, after), want, "seed {seed}");
            given += want.len();
            left_out += all.len() - want.len();
            // From each item on, as after a restart.
            for (i, item) in want.iter().enumerate() {
                let rest = world.list(under, Some(item.place().last()));
                assert_eq!(rest, want[i + 1..], "seed {seed}");
            }
        }
    }
    let runs = runs() as usize;
    assert!(
        given > 10 * runs && left_out > 10 * runs,
        "{given}, {left_out}"
    );
}

/// A list that goes on in a newer tree is told of a wider revocation that
/// began before the place where it stopped.
#[test]
fn a_cursor_goes_on_in_a_newer_tree() {
    let mut rng = Rng(0x6e65_7765);
    let mut world = World::default();
    let paths = [1, 2, 3].map(|n| Path::new(1, [n; 32]).unwrap());
    let under = Prefix::new(&paths[0], 8).unwrap();
    let leaves = paths.map(|path| Item::Leaf {
        path,
        record: record(&mut rng),
    });
    let changes = leaves.map(|leaf| {
        let Item::Leaf { path, record } = leaf else {
            unreachable!()
        };
        let was = aspis_tree::Was::Absent;
        aspis_tree::Change::Put { path, record, was }
    });
    world.apply(1, &changes).unwrap();
    let stop = leaves[1].place().last();
    assert_eq!(world.list(under, Some(stop)), leaves[2..]);
    let prefix = Prefix::new(&paths[1], 16).unwrap();
    world
        .apply(2, &[aspis_tree::Change::Revoke { prefix }])
        .unwrap();
    let marker = Item::Marker { prefix, epoch: 2 };
    assert_eq!(world.list(under, Some(stop)), [marker, leaves[2]]);
    // Once the marker has been seen, its last path is where it stopped.
    assert_eq!(world.list(under, Some(prefix.last())), leaves[2..]);

    // A marker that ends where the last item did covers nothing that is
    // left, so going on doesn't tell of it. A new list does.
    let paths = [[2; 32], [0xff; 32]].map(|key| Path::new(2, key).unwrap());
    let changes = paths.map(|path| aspis_tree::Change::Put {
        path,
        record: record(&mut rng),
        was: aspis_tree::Was::Absent,
    });
    world.apply(3, &changes).unwrap();
    let under = Prefix::new(&paths[0], 8).unwrap();
    assert_eq!(world.list(under, None).len(), 2);
    let prefix = Prefix::new(&paths[1], 8 * 17).unwrap();
    assert_eq!(prefix.last(), paths[1]);
    world
        .apply(4, &[aspis_tree::Change::Revoke { prefix }])
        .unwrap();
    assert_eq!(world.list(under, Some(paths[1])), []);
    let marker = Item::Marker { prefix, epoch: 4 };
    assert_eq!(world.list(under, None)[1..], [marker]);
}

/// A cursor and a sweep stand still when the store fails, and go on.
#[test]
fn failed_reads_can_be_tried_again() {
    for seed in 0..runs() / 10 {
        let mut rng = Rng::seeded(seed ^ 0x7265_7472);
        let mut world = some_world(&mut rng);
        let all = items(&world.model);
        let Some(top) = world.top else { continue };
        // Every second call fails, so each one is made twice.
        let mut cursor = Cursor::new(world.top, everything(), None);
        let mut got = Vec::new();
        for _ in 0..4 * world.store.nodes.len() + 4 {
            world.store.fail_at = Some(world.store.calls + rng.below(3) as usize);
            match cursor.next(&mut world.store) {
                Ok(Some(item)) => got.push(item),
                Ok(None) => break,
                Err(e) => assert_eq!(e, ReadError::Store(Fail)),
            }
        }
        // The loop's bound may end it early, so finish without failures.
        world.store.fail_at = None;
        for _ in 0..=all.len() {
            let Some(item) = cursor.next(&mut world.store).unwrap() else {
                break;
            };
            got.push(item);
        }
        assert_eq!(got, all);
        // A sweep, started again from what it says is left after each step.
        let nodes = world.store.nodes.len();
        let mut sweep = Sweep::new([top]);
        let (mut swept, mut steps) = (Vec::new(), 0);
        for _ in 0..8 * nodes {
            world.store.fail_at = Some(world.store.calls + rng.below(4) as usize);
            match sweep.step(&mut world.store) {
                Ok(Some(step)) => {
                    steps += 1;
                    if let Swept::Item(item) = step {
                        swept.push(item);
                    }
                    sweep = Sweep::new(sweep.left().collect::<Vec<_>>());
                }
                Ok(None) => break,
                Err(e) => assert_eq!(e, ReadError::Store(Fail)),
            }
        }
        world.store.fail_at = None;
        for _ in 0..=nodes {
            let Some(step) = sweep.step(&mut world.store).unwrap() else {
                break;
            };
            steps += 1;
            if let Swept::Item(item) = step {
                swept.push(item);
            }
        }
        assert_eq!((steps, swept), (nodes, all));
        world.store.commit();
        assert!(world.store.nodes.is_empty());
    }
}

/// Every operation on a tree whose store is damaged. Each gives the right
/// answer or `Damaged`, and a walk that meets a wrong node gives `Damaged`.
fn damaged(world: &World, store: &Store, wrong: Addr, paths: &[Path], rng: &mut Rng) {
    let world_root = root(world.top);
    let mut store = store.clone();
    let top = world.top;
    for path in paths {
        let on_path = on_the_way(world, path).contains(&wrong.0);
        let want = get(&mut world.store.clone(), top, path).unwrap();
        let expected = if on_path {
            Err(ReadError::Damaged)
        } else {
            Ok(want)
        };
        assert_eq!(get(&mut store, top, path), expected);
        match prove(&mut store, top, path) {
            Ok(proof) => {
                assert!(!on_path);
                let proof = Proof::decode(&proof).unwrap();
                assert!(proof.check(&world_root, path).is_ok());
            }
            Err(e) => assert!(on_path && e == ReadError::Damaged),
        }
    }
    // A full list meets every node.
    let mut cursor = Cursor::new(top, everything(), None);
    let all = items(&world.model);
    let mut want = all.iter();
    let ended = (0..=all.len()).find_map(|_| match cursor.next(&mut store) {
        Ok(item) => {
            assert_eq!(item.as_ref(), want.next(), "past the wrong node");
            None
        }
        Err(e) => Some(e),
    });
    assert_eq!(ended, Some(ReadError::Damaged));
    // A batch gives the right root, or an error.
    let batch = changes(rng, world, true, 5);
    let want = apply(&mut world.store.clone(), top, 9, &batch);
    match apply(&mut store, top, 9, &batch) {
        Err(aspis_tree::Error::Damaged) => {}
        got => assert_eq!(got.map(root), want.map(root)),
    }
}

/// The addresses that a walk to `path` reads.
fn on_the_way(world: &World, path: &Path) -> BTreeSet<u64> {
    let mut seen = BTreeSet::new();
    let mut at = world.top.map(|top| top.at);
    // At most one node for each bit.
    for _ in 0..=264 {
        let Some(here) = at.take() else { break };
        seen.insert(here.0);
        if let Node::Branch {
            prefix,
            left,
            right,
        } = world.store.node(here)
            && prefix.covers(path)
        {
            let next = if path.bit(prefix.bits()) { right } else { left };
            at = Some(next.at);
        }
    }
    seen
}

/// Each node in turn is replaced by each other node of the tree, by nodes
/// of another tree, and by itself with changed links.
#[test]
fn wrong_nodes_are_seen() {
    let mut replaced = 0;
    for seed in 0..runs() / 30 {
        let mut rng = Rng::seeded(seed ^ 0x6461_6d61);
        let world = some_world(&mut rng);
        let other = some_world(&mut rng);
        let paths = world.paths(&mut rng, true);
        let stored: Vec<_> = world.store.nodes.clone().into_iter().collect();
        for (at, node) in &stored {
            let ours = world.store.nodes.values();
            let mut wrong: Vec<_> = ours.chain(other.store.nodes.values()).copied().collect();
            rng.shuffle(&mut wrong);
            wrong.truncate(8);
            wrong.retain(|w| w != node);
            for wrong in wrong {
                let mut store = world.store.clone();
                store.nodes.insert(*at, wrong);
                damaged(&world, &store, Addr(*at), &paths, &mut rng);
                replaced += 1;
            }
            // One changed bit of the node's place.
            let mut bad = *node;
            let octet = 8 + rng.below(33) as usize;
            bad[octet] ^= 1 << rng.below(8);
            if let Ok(decoded) = Node::decode(&bad) {
                assert_ne!(decoded, Node::decode(node).unwrap());
                let mut store = world.store.clone();
                store.nodes.insert(*at, bad);
                damaged(&world, &store, Addr(*at), &paths, &mut rng);
                replaced += 1;
            }
        }
    }
    assert!(replaced > 300, "{replaced}");
}

/// A branch whose half is at the branch's own address, or its parent's: a
/// walk would go round for ever.
#[test]
fn cycles_are_seen() {
    let mut cycles = 0;
    for seed in 0..runs() / 10 {
        let mut rng = Rng::seeded(seed ^ 0x6379_636c);
        let world = some_world(&mut rng);
        let paths = world.paths(&mut rng, true);
        for (&at, stored) in &world.store.nodes {
            let Node::Branch {
                prefix,
                left,
                right,
            } = Node::decode(stored).unwrap()
            else {
                continue;
            };
            for (here, top) in [(at, false), (world.top.unwrap().at.0, true)] {
                let to = |link: Link| Link {
                    hash: link.hash,
                    at: Addr(here),
                };
                // The hashes are right, so the node itself passes.
                let bad = Node::Branch {
                    prefix,
                    left: to(left),
                    right: to(right),
                };
                let mut store = world.store.clone();
                store.nodes.insert(at, bad.encode().unwrap());
                for path in &paths {
                    let went = on_the_way(&world, path);
                    let through = went.contains(&at) && prefix.covers(path);
                    let got = get(&mut store, world.top, path);
                    assert_eq!(got.is_err(), through, "{top}");
                    assert!(got.is_ok() || got == Err(ReadError::Damaged));
                }
                let mut cursor = Cursor::new(world.top, everything(), None);
                let ended = (0..=world.model.0.len()).find_map(|_| cursor.next(&mut store).err());
                assert_eq!(ended, Some(ReadError::Damaged));
                cycles += 1;
            }
        }
    }
    assert!(cycles > 200, "{cycles}");
}

/// Trees whose hashes are all right and whose shape isn't, as only a broken
/// writer could make them: a half that isn't longer than its branch, one on
/// the wrong side, and one from another place.
#[test]
fn a_right_hash_in_the_wrong_place() {
    let mut rng = Rng(0x7368_6170);
    let path = Path::new(1, [0x55; 32]).unwrap();
    let mut store = Store::default();
    let mut keep = |node: Node| {
        let at = aspis_tree::Nodes::add(&mut store, &node).unwrap();
        Link {
            hash: node.hash().unwrap(),
            at,
        }
    };
    let leaf = |path, rng: &mut Rng| Node::Leaf {
        path,
        record: record(rng),
    };
    let branch = |bits, left, right| Node::Branch {
        prefix: Prefix::new(&path, bits).unwrap(),
        left,
        right,
    };
    // Bit 40 of the path is 0, bit 41 is 1.
    assert!(!path.bit(40) && path.bit(41));
    let here = keep(leaf(path, &mut rng));
    let beside = keep(leaf(common::world::flip(&path, 40), &mut rng));
    let far = keep(leaf(Path::new(3, [9; 32]).unwrap(), &mut rng));
    let good = keep(branch(40, here, beside));
    let marker = keep(Node::Marker {
        prefix: Prefix::new(&path, 40).unwrap(),
        epoch: 3,
    });
    let tops: BTreeMap<&str, Link> = [
        ("sides exchanged", branch(40, beside, here)),
        ("another place", branch(40, far, beside)),
        ("the same bit again", branch(40, good, beside)),
        ("a lower bit", branch(48, good, good)),
        (
            "a marker as short as its branch",
            branch(40, marker, beside),
        ),
    ]
    .map(|(what, node)| (what, keep(node)))
    .into();
    store.commit();
    assert_eq!(
        get(&mut store, Some(good), &path).map(|f| matches!(f, Found::Present(_))),
        Ok(true)
    );
    for (what, top) in tops {
        let top = Some(top);
        assert_eq!(
            get(&mut store, top, &path),
            Err(ReadError::Damaged),
            "{what}"
        );
        assert_eq!(prove(&mut store, top, &path), Err(ReadError::Damaged));
        let mut cursor = Cursor::new(top, everything(), None);
        let ended = (0..4).find_map(|_| cursor.next(&mut store).err());
        assert_eq!(ended, Some(ReadError::Damaged), "{what}");
        let was = aspis_tree::Was::Any;
        let change = aspis_tree::Change::Delete { path, was };
        let got = apply(&mut store, top, 1, &[change]);
        assert_eq!(got, Err(aspis_tree::Error::Damaged), "{what}");
        store.abandon();
    }
    // The empty tree has no node to read.
    assert_eq!(get(&mut store, None, &path), Ok(Found::Absent));
    assert_ne!(root(None), Hash::from_octets([0; 32]));
}
