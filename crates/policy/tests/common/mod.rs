// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a tree in memory, IDs, and one maker for each kind
//! of record.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::{collections::BTreeMap, num::NonZeroU8, ops::ControlFlow};

use aspis_object_id::{Class, ObjectId, Random, Uuid, authority, well_known};
use aspis_policy::{
    Change, Records,
    records::{Each, Place},
    shipped::{Names, Shipped},
};
use aspis_tree::{
    Hash, Key, Path, Prefix, hash,
    key::{Levels, ObjectKey},
    record::{
        Date, Entry, Grant, GroupRecord, ObjectHead, PrincipalKind, PrincipalRecord,
        PrincipalState, RealmRecord, StaticPolicy, Template, encode,
    },
};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

/// SplitMix64: seeded, so a failure repeats.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

pub const fn id(sequence: u64, class: Class) -> ObjectId {
    let authority = Uuid::v8_from_hash(&[1; 16]);
    let random = Random::from_octets([1, 2, 3, 4, 5]);
    ObjectId::from_parts(authority, sequence, 1, class, random)
}

pub fn person(n: u64) -> ObjectId {
    id(0x20_0000 + n, Class::PRINCIPAL)
}

pub fn group(n: u64) -> ObjectId {
    id(0x30_0000 + n, Class::GROUP)
}

pub fn object(n: u64) -> ObjectId {
    id(0x10_0000 + n, Class::GENERAL)
}

fn node_key(n: u8) -> [u8; 2350] {
    [n; 2350]
}

/// A node's ID, which its key gives.
pub fn node(n: u8) -> ObjectId {
    well_known::node_object(authority::node(&node_key(n))).unwrap()
}

/// A tree in memory: a plain map of records and one of markers.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Flat {
    pub records: BTreeMap<Path, Vec<u8>>,
    pub markers: BTreeMap<Prefix, u64>,
}

impl Flat {
    pub fn put(&mut self, (path, record): (Path, Vec<u8>)) -> &mut Self {
        self.records.insert(path, record);
        self
    }

    /// Revokes a branch, in place of all that is in it.
    pub fn revoke(&mut self, prefix: Prefix) -> &mut Self {
        self.records.retain(|path, _| !prefix.covers(path));
        self.markers.retain(|m, _| !prefix.covers(m.first()));
        self.markers.insert(prefix, 9);
        self
    }

    pub fn revoke_id(&mut self, id: &ObjectId) -> &mut Self {
        self.revoke(Prefix::whole(&Key::Principal(*id).path()))
    }
}

impl Records for Flat {
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        let marker = self.markers.iter().find(|(p, _)| p.covers(path));
        Ok(match (self.records.get(path), marker) {
            (Some(octets), _) => Held::Record(octets),
            (None, Some((&prefix, &epoch))) => Held::Revoked { prefix, epoch },
            (None, None) => Held::Absent,
        })
    }

    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged> {
        let records = self.records.iter().map(|(path, octets)| Place::Record {
            path: *path,
            octets,
        });
        let markers = self.markers.iter().map(|(prefix, epoch)| Place::Marker {
            prefix: *prefix,
            epoch: *epoch,
        });
        let mut all: Vec<Place<'a>> = records.chain(markers).collect();
        all.sort_by_key(Place::prefix);
        for place in all {
            let at = place.prefix();
            let wanted = at.overlaps(&under) && after.is_none_or(|after| at.last() > after);
            if wanted && each(place) == ControlFlow::Break(()) {
                break;
            }
        }
        Ok(())
    }
}

/// Sorts changes as a set has them.
pub fn set<'a>(changes: impl IntoIterator<Item = Change<'a>>) -> Vec<Change<'a>> {
    let mut changes: Vec<_> = changes.into_iter().collect();
    changes.sort_by_key(Change::place);
    changes
}

pub fn put(at: &(Path, Vec<u8>)) -> Change<'_> {
    Change::Put {
        path: at.0,
        record: &at.1,
    }
}

pub fn revoke(id: &ObjectId) -> Change<'static> {
    Change::Revoke {
        prefix: Prefix::whole(&Key::Principal(*id).path()),
    }
}

fn octets(entry: &Entry<'_>) -> Vec<u8> {
    encode(entry).unwrap()
}

/// **The only maker of a realm's record in these tests.**
pub fn realm_record(realm: ObjectId) -> (Path, Vec<u8>) {
    let record = Entry::Realm(RealmRecord {
        realm: realm.octets(),
        domain: "realm.test".into(),
        staleness_s: 600,
        keep_log_days: 365,
        emergency_key: None,
        founding_node: None,
        unknown_: Unknown::default(),
    });
    (Key::Realm.path(), octets(&record))
}

fn sorted(groups: &[ObjectId]) -> Vec<[u8; 32]> {
    let mut groups: Vec<_> = groups.iter().map(ObjectId::octets).collect();
    groups.sort_unstable();
    groups
}

/// A principal's record.
pub fn principal(
    id: ObjectId,
    kind: PrincipalKind,
    state: PrincipalState,
    groups: &[ObjectId],
) -> (Path, Vec<u8>) {
    let groups = sorted(groups);
    let is_node = kind == PrincipalKind::NODE;
    // The key of the node with this ID.
    let key = (0..=u8::MAX)
        .find(|n| is_node && node(*n) == id)
        .map(node_key);
    let record = Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state,
        groups: Seq::Slice(&groups),
        issuer: (kind == PrincipalKind::EXTERNAL).then_some(object(77).octets()),
        genesis_key: key.as_ref().map(|k| Bytes::from(&k[..])),
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    });
    (Key::Principal(id).path(), octets(&record))
}

/// An active person in these groups.
pub fn active(id: ObjectId, groups: &[ObjectId]) -> (Path, Vec<u8>) {
    principal(id, PrincipalKind::PERSON, PrincipalState::ACTIVE, groups)
}

pub fn group_record(id: ObjectId, groups: &[ObjectId]) -> (Path, Vec<u8>) {
    let groups = sorted(groups);
    let record = Entry::Group(GroupRecord {
        group: id.octets(),
        name: "a group".into(),
        groups: Seq::Slice(&groups),
        unknown_: Unknown::default(),
    });
    (Key::Principal(id).path(), octets(&record))
}

pub fn policy(name: &str, text: &str) -> (Path, Vec<u8>) {
    let record = Entry::Policy(StaticPolicy {
        name: name.into(),
        text: text.into(),
        unknown_: Unknown::default(),
    });
    (Key::policy(name).path(), octets(&record))
}

/// What the shipped policies name in these tests: these administrators, and
/// the root directory of node 1.
pub fn names(administrators: ObjectId) -> Names {
    Names {
        administrators,
        root_directory: root_directory(1),
    }
}

/// A node's root directory.
pub fn root_directory(n: u8) -> ObjectId {
    well_known::root_directory(node(n).authority()).unwrap()
}

/// A shipped policy for these administrators.
pub fn shipped(policy_of: &Shipped, administrators: ObjectId) -> (Path, Vec<u8>) {
    policy(policy_of.name, &policy_of.text(&names(administrators)))
}

/// The type of every object of these tests that doesn't say another.
pub fn some_type() -> ObjectId {
    id(0x40_0000, Class::TYPE)
}

pub fn head(object: ObjectId, generation: u8) -> (Path, Vec<u8>) {
    head_of(object, some_type(), generation)
}

pub fn head_of(object: ObjectId, object_type: ObjectId, generation: u8) -> (Path, Vec<u8>) {
    let record = Entry::Object(ObjectHead {
        object: object.octets(),
        object_type: object_type.octets(),
        generation,
        highest_grant: 0xff_ffff,
        unknown_: Unknown::default(),
    });
    (Key::Head(ObjectKey::of(&object)).path(), octets(&record))
}

/// A template, its record and its hash.
pub fn template(name: &str, actions: &[&str], narrows: Option<Hash>) -> (Path, Vec<u8>, Hash) {
    let actions: Vec<_> = actions.iter().map(|a| (*a).into()).collect();
    let narrows = narrows.map(|h| h.octets());
    let record = octets(&Entry::Template(Template {
        name: name.into(),
        actions: Seq::Slice(&actions),
        text: "permit (principal in ?principal, action, resource == ?resource);".into(),
        narrows: narrows.as_ref().map(|h| Array(Seq::Slice(&h[..]))),
        unknown_: Unknown::default(),
    }));
    let hash = hash::record(&record);
    (Key::template(&hash).path(), record, hash)
}

/// Where a grant is: its generation and levels.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct At(pub u8, pub u32, pub u16, pub u16);

impl At {
    pub fn path(&self, object: &ObjectId) -> Path {
        let key = Key::Grant {
            object: ObjectKey::of(object),
            generation: NonZeroU8::new(self.0).unwrap(),
            levels: Levels::new(self.1, self.2, self.3).unwrap(),
        };
        key.path()
    }

    /// The branch with this grant and all beneath it.
    pub fn branch(&self, object: &ObjectId) -> Prefix {
        let levels = Levels::new(self.1, self.2, self.3).unwrap();
        let bits = 8 * (27 + 2 * u16::from(levels.depth()));
        Prefix::new(&self.path(object), bits).unwrap()
    }
}

/// A grant's fields.
#[derive(Clone, Copy, Debug)]
pub struct GrantAt {
    pub object: ObjectId,
    pub at: At,
    pub grantee: ObjectId,
    pub template: Hash,
    pub passes: u8,
    pub expires: Option<(i64, u32)>,
}

impl GrantAt {
    pub fn record(&self) -> (Path, Vec<u8>) {
        let template = self.template.octets();
        let record = Entry::Grant(Grant {
            object: self.object.octets(),
            grantee: self.grantee.octets(),
            template: Array(Seq::Slice(&template)),
            issuer: person(999).octets(),
            epoch: 1,
            may_pass_on: self.passes,
            highest_child: 0,
            expires: self.expires.map(|(seconds, nanos)| Date { seconds, nanos }),
            unknown_: Unknown::default(),
        });
        (self.at.path(&self.object), octets(&record))
    }
}
