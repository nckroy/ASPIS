// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Batches of changes, against the model of ADR 0084's rules 2 and 3.

mod common;

use aspis_tree::{
    Builder, Change, Error, Item, Path, Prefix, RECORD_MAX, RecordRef, Was, apply, hash, path,
    proof, prove, root,
};
use common::{
    Rng,
    model::Answer,
    runs,
    store::{Fail, Store},
    world::{World, changes, everything, flip, good_changes, items, record, some_path, some_world},
};

fn put(path: Path, record: RecordRef) -> Change {
    let was = Was::Any;
    Change::Put { path, record, was }
}

fn delete(path: Path) -> Change {
    let was = Was::Any;
    Change::Delete { path, was }
}

fn revoke(path: &Path, octets: u16) -> Change {
    Change::Revoke {
        prefix: Prefix::new(path, 8 * octets).unwrap(),
    }
}

/// Random histories. `World::apply` compares each batch's outcome with the
/// model's, and here every answer, item and proof.
#[test]
fn histories() {
    let (mut applied, mut refused, mut asked) = (0, 0, 0);
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed);
        let dense = seed % 2 == 1;
        let mut world = World::default();
        for epoch in 1..=8 {
            let mut batch = changes(&mut rng, &world, dense, 13);
            // Each refusal takes one change out of the batch.
            while let Err(e) = world.apply(epoch, &batch) {
                let (Error::Revoked(i) | Error::Absent(i) | Error::Conflict(i)) = e else {
                    panic!("seed {seed}: {e:?}");
                };
                batch.remove(i);
                refused += 1;
            }
            applied += batch.len();
            assert_eq!(world.list(everything(), None), items(&world.model));
            for path in world.paths(&mut rng, dense) {
                assert_eq!(world.get(&path), world.answer(&path), "seed {seed}");
                asked += 1;
            }
        }
    }
    let runs = runs() as usize;
    assert!(
        applied > 20 * runs && refused > 5 * runs && asked > 100 * runs,
        "{applied}, {refused}, {asked}"
    );
}

/// The same contents, reached in five ways, have one root.
#[test]
fn one_root_whatever_the_order() {
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed ^ 0x6f72_6465);
        let world = some_world(&mut rng);
        let want = root(world.top);
        let contents = items(&world.model);
        let same = |other: &World, how| {
            assert_eq!(root(other.top), want, "seed {seed}, {how}");
            assert_eq!(items(&other.model), contents);
        };
        // A bulk load.
        same(&World::load(&contents), "a load");
        // One change at a time, in any order. A marker keeps its epoch.
        let change = |item: &Item| match *item {
            Item::Leaf { path, record } => (1, put(path, record)),
            Item::Marker { prefix, epoch } => (epoch, Change::Revoke { prefix }),
        };
        let mut single: Vec<_> = contents.iter().map(change).collect();
        rng.shuffle(&mut single);
        let mut other = World::default();
        for (epoch, change) in &single {
            other.apply(*epoch, &[*change]).unwrap();
        }
        same(&other, "single changes");
        // In shuffled batches, each with the revocations of one epoch.
        let mut other = World::default();
        let mut rest = single.clone();
        rng.shuffle(&mut rest);
        while let Some(&(epoch, _)) = rest.first() {
            let most = 1 + rng.below(6) as usize;
            let (mut batch, mut later) = (Vec::new(), Vec::new());
            for (e, c) in rest {
                let fits = e == epoch || matches!(c, Change::Put { .. });
                if fits && batch.len() < most {
                    batch.push(c);
                } else {
                    later.push((e, c));
                }
            }
            batch.sort_by_key(Change::place);
            other.apply(epoch, &batch).unwrap();
            // Each batch takes at least the first change.
            rest = later;
        }
        same(&other, "batches");
        // With extra records that are deleted again, or that a revocation
        // of the same contents drops.
        let mut other = World::default();
        let mut extra = Vec::new();
        for (epoch, change) in &single {
            for dense in [false, true] {
                let path = match change {
                    Change::Revoke { prefix } if rng.below(2) == 0 => prefix.last(),
                    _ => some_path(&mut rng, dense),
                };
                if other.answer(&path) == Answer::Absent {
                    let record = record(&mut rng);
                    other.apply(1, &[put(path, record)]).unwrap();
                    extra.push(path);
                }
            }
            other.apply(*epoch, &[*change]).unwrap();
        }
        for path in extra {
            let wanted = matches!(world.answer(&path), Answer::Present(_));
            if !wanted && matches!(other.answer(&path), Answer::Present(_)) {
                other.apply(1, &[delete(path)]).unwrap();
            }
        }
        same(&other, "extra records");
    }
}

/// An empty batch reads and writes nothing. Deleting everything leaves the
/// empty tree.
#[test]
fn nothing_and_everything() {
    let mut rng = Rng(0x6e6f_7468);
    let mut world = World::default();
    world.apply(1, &[]).unwrap();
    assert_eq!((world.top, root(world.top)), (None, hash::empty()));
    let mut paths: Vec<_> = (0..40).map(|i| some_path(&mut rng, i % 2 == 0)).collect();
    paths.sort();
    paths.dedup();
    let batch: Vec<_> = paths.iter().map(|p| put(*p, record(&mut rng))).collect();
    world.apply(1, &batch).unwrap();
    let (top, calls) = (world.top, world.store.calls);
    world.apply(2, &[]).unwrap();
    assert_eq!((world.top, world.store.calls), (top, calls));
    let batch: Vec<_> = paths.iter().copied().map(delete).collect();
    world.apply(2, &batch).unwrap();
    assert_eq!(world.top, None);
    assert!(world.store.nodes.is_empty());
}

/// A marker keeps the first epoch, and a wider one takes the place of
/// narrower ones (rule 2).
#[test]
fn revocations() {
    let path = Path::new(1, [7; 32]).unwrap();
    let mut rng = Rng(0x7265_766f);
    let mut world = World::default();
    let record = record(&mut rng);
    world.apply(1, &[put(path, record)]).unwrap();
    world.apply(5, &[revoke(&path, 26)]).unwrap();
    assert_eq!(world.get(&path), Answer::Revoked(5));
    let marked = root(world.top);
    // At the marker, and under it, alone and together.
    for batch in [
        vec![revoke(&path, 26)],
        vec![revoke(&path, 33)],
        vec![
            revoke(&path, 29),
            revoke(&Prefix::new(&path, 8 * 26).unwrap().last(), 29),
        ],
    ] {
        world.apply(6, &batch).unwrap();
        assert_eq!(root(world.top), marked);
    }
    // A record under it, first or after a revocation.
    let beside = Prefix::new(&path, 8 * 26).unwrap().last();
    assert_eq!(world.apply(6, &[put(path, record)]), Err(Error::Revoked(0)));
    assert_eq!(world.apply(6, &[delete(path)]), Err(Error::Revoked(0)));
    assert_eq!(
        world.apply(6, &[revoke(&path, 29), put(beside, record)]),
        Err(Error::Revoked(1))
    );
    // A wider one.
    world.apply(7, &[revoke(&path, 25)]).unwrap();
    assert_eq!(world.get(&path), Answer::Revoked(7));
    assert_eq!(world.store.nodes.len(), 1);
    assert_ne!(root(world.top), marked);
}

/// A lost race is a refusal, and an absent record can't be deleted.
#[test]
fn preconditions() {
    let mut rng = Rng(0x7072_6563);
    let path = rng.path();
    let (old, new) = (record(&mut rng), record(&mut rng));
    let puts = |was| Change::Put {
        path,
        record: new,
        was,
    };
    let deletes = |was| Change::Delete { path, was };
    let (is_old, is_new) = (Was::Record(old.hash), Was::Record(new.hash));
    let empty = World::default();
    let mut full = World::default();
    full.apply(1, &[put(path, old)]).unwrap();
    for (world, change, want) in [
        (&empty, puts(Was::Any), Ok(())),
        (&empty, puts(Was::Absent), Ok(())),
        (&empty, puts(is_old), Err(Error::Conflict(0))),
        (&empty, deletes(Was::Any), Err(Error::Absent(0))),
        (&empty, deletes(Was::Absent), Err(Error::Absent(0))),
        (&empty, deletes(is_old), Err(Error::Absent(0))),
        (&full, puts(Was::Any), Ok(())),
        (&full, puts(Was::Absent), Err(Error::Conflict(0))),
        (&full, puts(is_old), Ok(())),
        (&full, puts(is_new), Err(Error::Conflict(0))),
        (&full, deletes(Was::Any), Ok(())),
        (&full, deletes(Was::Absent), Err(Error::Conflict(0))),
        (&full, deletes(is_old), Ok(())),
        (&full, deletes(is_new), Err(Error::Conflict(0))),
    ] {
        assert_eq!(world.clone().apply(2, &[change]), want, "{change:?}");
    }
}

/// A batch that is wrong whatever the tree is, refused before the store is
/// called.
#[test]
fn batches_refused_by_form() {
    let mut rng = Rng(0x666f_726d);
    let r = record(&mut rng);
    let [a, b] = [1, 2].map(|tree| Path::new(tree, [5; 32]).unwrap());
    let mut world = World::default();
    world.apply(1, &[put(a, r), put(b, r)]).unwrap();
    let too_long = RecordRef {
        len: RECORD_MAX as u32 + 1,
        ..r
    };
    let bits = |path, bits| Change::Revoke {
        prefix: Prefix::new(path, bits).unwrap(),
    };
    let mut check = |epoch, batch: &[Change], want: Error<Fail>| {
        let before = world.store.calls;
        let got = apply(&mut world.store, world.top, epoch, batch);
        assert_eq!(got, Err(want), "{batch:?}");
        assert_eq!(world.store.calls, before);
    };
    check(0, &[], Error::Epoch);
    check(0, &[put(a, r)], Error::Epoch);
    check(2, &[put(b, r), put(a, r)], Error::Order(1));
    check(2, &[put(a, r), put(b, r), put(a, r)], Error::Order(2));
    check(2, &[put(a, r), put(a, r)], Error::Overlap(1));
    check(2, &[put(a, r), delete(a)], Error::Overlap(1));
    check(2, &[revoke(&a, 2), put(a, r)], Error::Overlap(1));
    check(2, &[put(a, r), revoke(&a, 2)], Error::Overlap(1));
    check(2, &[revoke(&a, 2), revoke(&a, 3)], Error::Overlap(1));
    check(2, &[revoke(&a, 9), revoke(&a, 9)], Error::Overlap(1));
    check(2, &[put(a, too_long)], Error::Length(0));
    // No whole tree, and no part of an octet.
    for n in [0, 4, 8, 9, 15, 17, 263] {
        check(2, &[put(a, r), bits(&b, n)], Error::Prefix(1));
    }
    world.sound();
}

/// The builder refuses the same, and an epoch of 0 in a marker.
#[test]
fn loads_refused() {
    let mut rng = Rng(0x6c6f_6164);
    let r = record(&mut rng);
    let [a, b] = [1, 2].map(|tree| Path::new(tree, [5; 32]).unwrap());
    let leaf = |path| Item::Leaf { path, record: r };
    let marker = |path, bits, epoch| Item::Marker {
        prefix: Prefix::new(path, bits).unwrap(),
        epoch,
    };
    let too_long = Item::Leaf {
        path: b,
        record: RecordRef {
            len: RECORD_MAX as u32 + 1,
            ..r
        },
    };
    for (first, second, want) in [
        (leaf(b), leaf(a), Error::Order(1)),
        (leaf(a), leaf(a), Error::Overlap(1)),
        (marker(&a, 16, 1), leaf(a), Error::Overlap(1)),
        (leaf(a), marker(&a, 16, 1), Error::Overlap(1)),
        (leaf(a), marker(&b, 8, 1), Error::Prefix(1)),
        (leaf(a), marker(&b, 20, 1), Error::Prefix(1)),
        (leaf(a), marker(&b, 16, 0), Error::Epoch),
        (leaf(a), too_long, Error::Length(1)),
    ] {
        let (mut store, mut builder) = (Store::default(), Builder::new());
        builder.push(&mut store, &first).unwrap();
        assert_eq!(builder.push(&mut store, &second), Err(want));
    }
}

/// A store that fails at every call in turn: the old tree still answers and
/// proves everything, and the batch then gives the root it would have.
#[test]
fn a_store_that_fails() {
    let mut failures = 0;
    for seed in 0..runs() / 3 {
        let mut rng = Rng::seeded(seed ^ 0x6661_696c);
        let old = some_world(&mut rng);
        let batch = good_changes(&mut rng, &old, seed % 2 == 0, 9);
        let mut new = old.clone();
        new.store.calls = 0;
        apply(&mut new.store, new.top, 9, &batch).unwrap();
        let calls = new.store.calls;
        let paths = old.paths(&mut rng, true);
        for n in 0..calls {
            let mut world = old.clone();
            world.store.calls = 0;
            world.store.fail_at = Some(n);
            let got = apply(&mut world.store, world.top, 9, &batch);
            assert_eq!(got, Err(Error::Store(Fail)), "seed {seed}, call {n}");
            failures += 1;
            world.store.fail_at = None;
            world.store.abandon();
            assert_eq!(world.store.nodes, old.store.nodes);
            for path in &paths {
                let octets = proof_of(&mut world, path);
                let proof = proof::Proof::decode(&octets).unwrap();
                assert!(proof.check(&root(old.top), path).is_ok());
                assert_eq!(world.get(path), old.answer(path));
            }
            // Again, and it works.
            world.apply(9, &batch).unwrap();
        }
    }
    assert!(failures > 1_000, "{failures}");
}

fn proof_of(world: &mut World, path: &Path) -> Vec<u8> {
    prove(&mut world.store, world.top, path).unwrap()
}

/// The old root is readable until the new one is durable: a commit is what
/// takes nodes away.
#[test]
fn the_old_tree_outlives_the_change() {
    for seed in 0..runs() / 3 {
        let mut rng = Rng::seeded(seed ^ 0x6f6c_6421);
        let mut world = some_world(&mut rng);
        let old = world.store.nodes.clone();
        let batch = good_changes(&mut rng, &world, true, 9);
        apply(&mut world.store, world.top, 9, &batch).unwrap();
        for (at, node) in &old {
            assert_eq!(world.store.nodes.get(at), Some(node));
        }
    }
}

/// Revoking an object with many grants reads one path, and hands over the
/// rest unread (ADR 0016, rule 3).
#[test]
fn a_revocation_reads_one_path() {
    let grants = 20_000u32;
    let object = [3; 24];
    let path = |object: [u8; 24], n: u32| {
        let mut key = [0; 32];
        key[..24].copy_from_slice(&object);
        key[24] = 1;
        key[25..28].copy_from_slice(&n.to_be_bytes()[1..]);
        Path::new(1, key).unwrap()
    };
    let mut rng = Rng(0x6d61_6e79);
    let (mut store, mut builder) = (Store::default(), Builder::new());
    for object in [[2; 24], object, [4; 24]] {
        for n in 1..=if object == [3; 24] { grants } else { 50 } {
            let item = Item::Leaf {
                path: path(object, n),
                record: record(&mut rng),
            };
            builder.push(&mut store, &item).unwrap();
        }
    }
    let top = builder.finish(&mut store).unwrap();
    store.commit();
    (store.calls, store.reads) = (0, 0);
    let top = apply(&mut store, top, 2, &[revoke(&path(object, 0), 25)]).unwrap();
    assert!(store.reads <= 4 && store.calls <= 12, "{}", store.calls);
    let removed = store.commit();
    assert_eq!(removed.len(), grants as usize);
    // 50 grants on each side, and the marker.
    assert_eq!(store.nodes.len(), 2 * 101 - 1);
    assert!(top.is_some());
}

/// The deepest tree: a leaf leaves the path at each of its 260 free bits.
#[test]
fn the_deepest_tree() {
    let mut rng = Rng(0x6465_6570);
    for path in [
        Path::new(0, [0; 32]).unwrap(),
        Path::new(15, [0xff; 32]).unwrap(),
        rng.path(),
    ] {
        let mut paths: Vec<_> = (4..path::Path::BITS).map(|n| flip(&path, n)).collect();
        paths.push(path);
        paths.sort();
        let mut world = World::default();
        let batch: Vec<_> = paths.iter().map(|p| put(*p, record(&mut rng))).collect();
        world.apply(1, &batch).unwrap();
        assert_eq!(world.store.nodes.len(), 2 * 261 - 1);
        assert_eq!(world.list(everything(), None), items(&world.model));
        // Its record's proof is the longest there is.
        let proof = proof_of(&mut world, &path);
        assert_eq!(proof.len(), 8_876, "ADR 0084, rule 8");
        assert_eq!(proof.len(), proof::MAX_LEN);
        let shown = proof::Proof::decode(&proof).unwrap();
        assert!(shown.check(&root(world.top), &path).is_ok());
        world.apply(2, &[put(path, record(&mut rng))]).unwrap();
        world.apply(3, &[delete(path)]).unwrap();
        assert_eq!(world.get(&path), Answer::Absent);
        assert_eq!(world.get(&paths[130]), world.answer(&paths[130]));
        // A branch near the top, then one at the bottom beside it.
        world.apply(4, &[revoke(&flip(&path, 200), 33)]).unwrap();
        world.apply(5, &[revoke(&path, 3)]).unwrap();
        assert_eq!(world.model.0.len(), 21);
        assert_eq!(world.get(&path), Answer::Revoked(5));
    }
}
