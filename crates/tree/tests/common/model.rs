// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The model: the authorization tree as ADR 0084's rules 2 and 3 define
//! it, slow and plain. It is written from the record and takes nothing
//! from the library but SHA3-256's wrapper, so the two check each other.
//! It keeps every item in one sorted map, and computes a root by the
//! recursive definition, over strings of `0` and `1`.

use std::collections::BTreeMap;

use aspis_crypto::hash::sha3_256;

pub type Digest = [u8; 32];

/// What is at a place of the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    /// A record's hash.
    Leaf(Digest),
    /// The epoch of a revocation.
    Marker(u64),
}

/// A change of one place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// Writes a record with this hash.
    Put(Digest),
    Delete,
    /// Marks the place as revoked in this epoch.
    Revoke(u64),
}

/// Why a change can't be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    Revoked,
    Absent,
    Conflict,
}

/// What the tree says about a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Present(Digest),
    Revoked(u64),
    Absent,
}

fn h(kind: u8, parts: &[&[u8]]) -> Digest {
    sha3_256(&[&b"aspis.tree/1"[..], &[kind], &parts.concat()].concat())
}

pub fn record_hash(record: &[u8]) -> Digest {
    h(4, &[record])
}

pub fn derived(tree: u8, kind: u8, input: &[u8]) -> Digest {
    h(7, &[&[tree, kind], input])
}

/// Octets as `0` and `1`, the most significant bit first.
pub fn bits(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:08b}")).collect()
}

/// Bits as 33 octets, with zeros after them.
pub fn octets(bits: &str) -> [u8; 33] {
    let padded = format!("{bits:0<264}");
    std::array::from_fn(|i| u8::from_str_radix(&padded[8 * i..8 * i + 8], 2).unwrap())
}

/// A tree's contents, by the bits of each path or prefix.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Model(pub BTreeMap<String, Item>);

impl Model {
    /// Adds an item. Nothing may lie under a marker.
    pub fn add(&mut self, place: &[u8], item: Item) {
        let new = bits(place);
        assert!(place[0] <= 15);
        match item {
            Item::Leaf(_) => assert_eq!(place.len(), 33),
            Item::Marker(epoch) => assert!((2..=33).contains(&place.len()) && epoch != 0),
        }
        for old in self.0.keys() {
            assert!(!old.starts_with(&new) && !new.starts_with(old.as_str()));
        }
        self.0.insert(new, item);
    }

    /// Changes one place, as rule 2 says, and gives the items that a
    /// revocation took away. `was`, if given, is the record that must be
    /// there now, or none.
    pub fn change(
        &mut self,
        place: &[u8],
        op: Op,
        was: Option<Option<Digest>>,
    ) -> Result<Vec<(String, Item)>, Refused> {
        let at = bits(place);
        let covered = self
            .0
            .iter()
            .any(|(old, item)| matches!(item, Item::Marker(_)) && at.starts_with(old));
        if let Op::Revoke(epoch) = op {
            if covered {
                return Ok(Vec::new());
            }
            let gone: Vec<_> = self
                .0
                .iter()
                .filter(|(old, _)| old.starts_with(&at))
                .map(|(old, item)| (old.clone(), *item))
                .collect();
            self.0.retain(|old, _| !old.starts_with(&at));
            self.0.insert(at, Item::Marker(epoch));
            return Ok(gone);
        }
        if covered {
            return Err(Refused::Revoked);
        }
        let now = match self.0.get(&at) {
            Some(Item::Leaf(record)) => Some(*record),
            _ => None,
        };
        if op == Op::Delete && now.is_none() {
            return Err(Refused::Absent);
        }
        if was.is_some_and(|was| was != now) {
            return Err(Refused::Conflict);
        }
        match op {
            Op::Put(record) => self.0.insert(at, Item::Leaf(record)),
            _ => self.0.remove(&at),
        };
        Ok(Vec::new())
    }

    pub fn root(&self) -> Digest {
        let items: Vec<_> = self.0.iter().collect();
        if items.is_empty() {
            return h(3, &[]);
        }
        root(&items)
    }

    pub fn answer(&self, path: &[u8; 33]) -> Answer {
        let path = bits(path);
        match self.0.iter().find(|(place, _)| path.starts_with(*place)) {
            Some((_, Item::Leaf(record))) => Answer::Present(*record),
            Some((_, Item::Marker(epoch))) => Answer::Revoked(*epoch),
            None => Answer::Absent,
        }
    }
}

/// The root of one item or more, sorted.
fn root(items: &[(&String, &Item)]) -> Digest {
    if let [(place, item)] = items {
        let at = octets(place);
        return match item {
            Item::Leaf(record) => h(0, &[&at, record]),
            Item::Marker(epoch) => h(2, &[&[(place.len() / 8) as u8], &at, &epoch.to_be_bytes()]),
        };
    }
    let first = items[0].0;
    let shared = (0..).find(|&n| {
        items
            .iter()
            .any(|(p, _)| p.as_bytes()[n] != first.as_bytes()[n])
    });
    let bit = shared.unwrap();
    let (left, right): (Vec<_>, Vec<_>) =
        items.iter().partition(|(p, _)| p.as_bytes()[bit] == b'0');
    h(
        1,
        &[
            &(bit as u16).to_be_bytes(),
            &octets(&first[..bit]),
            &root(&left),
            &root(&right),
        ],
    )
}
