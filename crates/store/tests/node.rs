// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Changing nodes in place, against a map that says what they hold. After
//! every change the node must still be one that a decoder accepts, so
//! nothing of what it held before is left in the octets it no longer uses.

mod common;

use std::collections::BTreeMap;

use aspis_store::{
    format::{
        EditError,
        key::{Key, Part},
        node::{CAPACITY, CHILD_LEN, Content, MIN_FILL, NodeMut, NodeRef},
        pointer::Pointer,
        record::{MAX_ATTRIBUTE, NO_FLOOR, Value},
    },
    testing::{Rng, roundtrip, runs},
};
use common::*;

/// What an entry holds, owned.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Held {
    Child(Pointer),
    Page(Pointer),
    Attribute(Vec<u8>),
    Tombstone,
}

impl Held {
    fn of(content: &Content<'_>) -> Self {
        match content {
            Content::Child(p) => Self::Child(*p),
            Content::Record(Value::Page(p)) => Self::Page(*p),
            Content::Record(Value::Attribute(o)) => Self::Attribute(o.to_vec()),
            Content::Record(Value::Tombstone) => Self::Tombstone,
            Content::Record(Value::Header(_)) => panic!("these tests put none"),
        }
    }

    fn put(&self, node: &mut NodeMut<'_>, key: &Key) -> Result<usize, EditError> {
        match self {
            Self::Child(p) => node.put_child(key, p),
            Self::Page(p) => node.put_record(key, &Value::Page(*p)),
            Self::Attribute(o) => node.put_record(key, &Value::Attribute(o)),
            Self::Tombstone => node.put_record(key, &Value::Tombstone),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Child(_) => CHILD_LEN,
            Self::Page(_) => 96,
            Self::Attribute(o) => 48 + o.len(),
            Self::Tombstone => 48,
        }
    }
}

type Map = BTreeMap<Key, Held>;

fn used(map: &Map) -> usize {
    map.values().map(Held::len).sum()
}

/// A random entry, whose value fits its key, for a node of generation 7.
fn entry(rng: &mut Rng, leaf: bool) -> (Key, Held) {
    let mut p = pointer(128 + rng.below(1000), 1 + rng.below(7), 0);
    rng.fill(&mut p.seal.number);
    rng.fill(&mut p.seal.tag);
    let object = if rng.one_in(2) { a() } else { b() };
    let working = rng.one_in(3);
    let part = if rng.one_in(2) {
        Part::Page(rng.below(40))
    } else {
        Part::Attribute(0x100 + rng.below(40) as u32)
    };
    let key = Key::new(object, part, working);
    let held = match part {
        _ if !leaf => Held::Child(p),
        Part::Page(_) => Held::Page(p),
        _ if working && rng.one_in(2) => Held::Tombstone,
        _ => {
            let longest = if rng.one_in(3) { MAX_ATTRIBUTE } else { 40 };
            let mut o = vec![0; rng.below(longest as u64 + 1) as usize];
            rng.fill(&mut o);
            Held::Attribute(o)
        }
    };
    (key, held)
}

fn check(block: &Octets, map: &Map) {
    if !NodeRef::new(block).is_leaf() && map.is_empty() {
        return; // An interior node with no child yet.
    }
    assert_eq!(roundtrip::node(&**block), Ok(()));
    let node = NodeRef::new(block);
    assert_eq!((node.count(), node.used()), (map.len(), used(map)));
    let held: Map = node.entries().map(|(k, c)| (k, Held::of(&c))).collect();
    assert!(held == *map);
}

/// Fills `block` until the next entry doesn't fit, and gives that entry.
fn fill(rng: &mut Rng, block: &mut Octets, map: &mut Map) -> (Key, Held) {
    let leaf = NodeRef::new(block).is_leaf();
    loop {
        let (key, held) = entry(rng, leaf);
        match held.put(&mut NodeMut::new(block), &key) {
            Ok(_) => {
                map.insert(key, held);
            }
            Err(e) => {
                assert_eq!(e, EditError::NoRoom);
                return (key, held);
            }
        }
    }
}

fn node(level: u8, address: u64) -> Octets {
    let mut block = blank();
    NodeMut::init(&mut block, level, address, 7);
    block
}

#[test]
fn edits_match_a_map() {
    for run in 0..runs(60) {
        let mut rng = Rng::new(run);
        let leaf = run % 2 == 0;
        let mut block = node(u8::from(!leaf), 200);
        let mut map = Map::new();
        for _ in 0..200 {
            if rng.below(5) < 3 {
                let (key, held) = entry(&mut rng, leaf);
                let before = map.get(&key).map_or(0, Held::len);
                let fits = used(&map) - before + held.len() <= CAPACITY;
                let was = block.clone();
                match held.put(&mut NodeMut::new(&mut block), &key) {
                    Ok(at) => {
                        assert!(fits);
                        map.insert(key, held);
                        assert_eq!(map.range(..key).count(), at);
                    }
                    Err(e) => {
                        assert_eq!(e, EditError::NoRoom);
                        assert!(!fits && was == block);
                    }
                }
            } else if !map.is_empty() {
                let at = rng.below(map.len() as u64) as usize;
                let key = *map.keys().nth(at).unwrap();
                assert_eq!(NodeRef::new(&block).key(at), Some(key));
                NodeMut::new(&mut block).remove(at).unwrap();
                map.remove(&key);
            }
            check(&block, &map);
            // Searches for keys that are there or not.
            let (key, _) = entry(&mut rng, leaf);
            let before = map.range(..key).count();
            let view = NodeRef::new(&block);
            let found = view.search(&key);
            assert_eq!(found.is_ok(), map.contains_key(&key));
            assert_eq!(found.unwrap_or_else(|i| i), before);
            if !leaf {
                let route = map.range(..=key).count().checked_sub(1);
                assert_eq!(view.route(&key), route);
            }
        }
    }
}

/// A full node splits into two that both have more than the least fill and
/// room for the entry that didn't fit.
#[test]
fn splits() {
    for run in 0..runs(200) {
        let mut rng = Rng::new(run);
        let level = (run % 2) as u8;
        let (mut left, mut right) = (node(level, 200), node(level, 201));
        let mut map = Map::new();
        let (key, held) = fill(&mut rng, &mut left, &mut map);
        let first = NodeMut::new(&mut left)
            .share(&mut NodeMut::new(&mut right))
            .unwrap();
        let mut high = map.split_off(&first);
        check(&left, &map);
        check(&right, &high);
        for block in [&left, &right] {
            assert!(!NodeRef::new(block).is_underfull());
        }
        let (block, map) = if key < first {
            (&mut left, &mut map)
        } else {
            (&mut right, &mut high)
        };
        held.put(&mut NodeMut::new(block), &key).unwrap();
        map.insert(key, held);
        check(block, map);
    }
}

/// Two neighbors, one of them too empty, merge if both fit in one node,
/// and otherwise share their entries, which leaves neither too empty.
#[test]
fn merges_and_shares() {
    let (mut merged, mut shared) = (0, 0);
    for run in 0..runs(300) {
        let mut rng = Rng::new(run);
        let level = (run % 2) as u8;
        let (mut left, mut right) = (node(level, 200), node(level, 201));
        let mut low = Map::new();
        fill(&mut rng, &mut left, &mut low);
        let first = NodeMut::new(&mut left)
            .share(&mut NodeMut::new(&mut right))
            .unwrap();
        let mut high = low.split_off(&first);
        // One is emptied to just under the least fill, and the other is
        // filled some more or emptied a little.
        let (thin, thin_map, other, other_map) = if rng.one_in(2) {
            (&mut left, &mut low, &mut right, &mut high)
        } else {
            (&mut right, &mut high, &mut left, &mut low)
        };
        while used(thin_map) >= MIN_FILL {
            let at = rng.below(thin_map.len() as u64) as usize;
            NodeMut::new(thin).remove(at).unwrap();
            let key = *thin_map.keys().nth(at).unwrap();
            thin_map.remove(&key);
        }
        let thin_low = thin_map
            .last_key_value()
            .is_some_and(|(k, _)| other_map.last_key_value().is_some_and(|(o, _)| k < o));
        for _ in 0..rng.below(80) {
            let (key, held) = entry(&mut rng, level == 0);
            let outside = if thin_low { key < first } else { key >= first };
            if !outside && held.put(&mut NodeMut::new(other), &key).is_ok() {
                other_map.insert(key, held);
            }
        }
        check(&left, &low);
        check(&right, &high);

        let fits = used(&low) + used(&high) <= CAPACITY;
        let was = left.clone();
        match NodeMut::new(&mut left).merge(&NodeRef::new(&right)) {
            Ok(()) => {
                assert!(fits);
                low.append(&mut high);
                check(&left, &low);
                merged += 1;
            }
            Err(e) => {
                assert_eq!(e, EditError::NoRoom);
                assert!(!fits && was == left);
                let first = NodeMut::new(&mut left)
                    .share(&mut NodeMut::new(&mut right))
                    .unwrap();
                low.append(&mut high);
                let high = low.split_off(&first);
                check(&left, &low);
                check(&right, &high);
                assert!(!NodeRef::new(&left).is_underfull());
                assert!(!NodeRef::new(&right).is_underfull());
                shared += 1;
            }
        }
    }
    assert!(
        merged > 20 && shared > 20,
        "{merged} merged, {shared} shared"
    );
}

/// Copy-on-write's copy, and the pointers a flush puts right.
#[test]
fn relocation_and_pointers() {
    let mut block = interior();
    let mut n = NodeMut::new(&mut block);
    n.relocate(777, 12);
    n.set_pointer(1, &pointer(500, 12, 9)).unwrap();
    assert_eq!(n.view().address(), 777);
    assert_eq!(n.view().generation(), 12);
    let (key, p) = n.view().child(1).unwrap();
    assert_eq!(p, pointer(500, 12, 9));
    assert_eq!(key, Key::new(a(), Part::Page(1), false));
    assert_eq!(roundtrip::node(&*block), Ok(()));
}

/// What a decoder would refuse can't be put in, and leaves no trace.
#[test]
fn misuse_changes_nothing() {
    let key = |part, working| Key::new(a(), part, working);
    let head = key(Part::Header, false);
    let (mut l, mut i) = (leaf(), interior());
    let (l_was, i_was) = (l.clone(), i.clone());
    let no = Err(EditError::Misuse);
    let mut n = NodeMut::new(&mut l);
    let young = pointer(300, 8, 1);
    for (key, value) in [
        (Key::MIN, Value::Attribute(b"")),
        (key(Part::Attribute(2), false), Value::Attribute(b"")),
        (key(Part::Attribute(0x100), false), Value::Tombstone),
        (
            key(Part::Attribute(0x100), false),
            Value::Attribute(&[0; 513]),
        ),
        (key(Part::Page(0), false), Value::Attribute(b"")),
        (key(Part::Page(0), false), Value::Page(young)),
        (key(Part::Page(0), false), Value::Page(pointer(127, 1, 1))),
        (head, Value::Header(header(1, 0, 0, 0))),
        (head, Value::Header(header(1 << 49, NO_FLOOR, 0, 0))),
        (key(Part::Header, true), Value::Header(header(1, 0, 0, 4))),
    ] {
        assert_eq!(n.put_record(&key, &value), no, "{key:?}");
    }
    assert_eq!(n.put_child(&head, &pointer(300, 1, 1)), no);
    assert_eq!(
        n.set_pointer(0, &pointer(300, 1, 1)),
        Err(EditError::Misuse)
    );
    assert_eq!(n.remove(8), Err(EditError::Misuse));
    let mut n = NodeMut::new(&mut i);
    let bad = key(Part::Attribute(2), false);
    assert_eq!(n.put_record(&head, &Value::Attribute(b"")), no);
    assert_eq!(n.put_child(&bad, &pointer(300, 1, 1)), no);
    assert_eq!(n.put_child(&head, &pointer(300, 9, 1)), no);
    assert_eq!(
        n.set_pointer(1, &pointer(300, 9, 1)),
        Err(EditError::Misuse)
    );
    assert_eq!(
        n.set_pointer(3, &pointer(300, 1, 1)),
        Err(EditError::Misuse)
    );

    // Neighbors that aren't: another level, another generation, or keys
    // that aren't past this node's.
    let mut leaf_of_8 = blank();
    NodeMut::init(&mut leaf_of_8, 0, 300, 8);
    let mut again = l.clone();
    for other in [&mut i, &mut leaf_of_8, &mut again] {
        let was = other.clone();
        let mut n = NodeMut::new(&mut l);
        assert_eq!(n.merge(&NodeRef::new(other)), Err(EditError::Misuse));
        let shared = n.share(&mut NodeMut::new(other));
        assert_eq!(shared, Err(EditError::Misuse));
        assert!(was == *other);
    }
    // One entry can't be shared.
    let mut one = node(0, 200);
    let value = Value::Attribute(b"x");
    let k = key(Part::Attribute(0x100), false);
    NodeMut::new(&mut one).put_record(&k, &value).unwrap();
    let was = one.clone();
    let shared = NodeMut::new(&mut one).share(&mut NodeMut::new(&mut node(0, 201)));
    assert_eq!(shared, Err(EditError::Misuse));
    assert!(l_was == l && i_was == i && was == one);
}
