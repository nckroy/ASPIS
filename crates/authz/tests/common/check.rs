// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What must be on the disk: the same tree as a plain map, a log whose chain
//! holds, and no slot that is both free and used, nor used by nothing.

use std::collections::{BTreeMap, BTreeSet};

use aspis_authz::{
    bitmap::Bitmap,
    limits::*,
    log::{Entry, Link as LogLink},
    state::State,
};
use aspis_interfaces::aspis::audit::v1::types::What;
use aspis_object_id::ObjectId;
use aspis_tree::{Addr, Item, Key, Link, Node, Path, Prefix, ReadNodes, RecordRef, hash, record};

use super::{
    records::{Ask, Asks},
    sim::{Files, Octets, Sim},
};

/// The tree as a plain map.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Plain {
    pub records: BTreeMap<Path, Vec<u8>>,
    pub markers: BTreeMap<Prefix, u64>,
}

/// What a revocation cut off, which the log must say later.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Gone {
    /// The path, and the record's hash.
    Leaf([u8; 33], [u8; 32]),
    /// The first octets of a branch that was revoked before, and when.
    Marker(Vec<u8>, u64),
}

impl Plain {
    pub fn is_revoked(&self, path: &Path) -> bool {
        // The few prefixes that `Unit` knows are at most the whole path.
        let mut before = self.markers.range(..=Prefix::whole(path)).rev();
        before.next().is_some_and(|(p, _)| p.covers(path))
    }

    /// Whether a marker is on a part of this branch, and not on all of it.
    fn has_beneath(&self, prefix: &Prefix) -> bool {
        let mut from = self.markers.range(prefix..);
        from.next()
            .is_some_and(|(m, _)| m.bits() > prefix.bits() && prefix.covers(m.first()))
    }

    /// Makes a set, which is known to be right, and gives what its
    /// revocations cut off.
    pub fn apply(&mut self, set: &Asks, epoch: u64) -> Vec<Gone> {
        let mut gone = Vec::new();
        for change in &set.changes {
            match change {
                Ask::Put { path, record, .. } => {
                    let path = Path::from_octets(*path).unwrap();
                    self.records.insert(path, record.clone());
                }
                Ask::Delete { path, .. } => {
                    self.records.remove(&Path::from_octets(*path).unwrap());
                }
                Ask::Revoke(octets) => {
                    let mut whole = [0; Path::LEN];
                    whole[..octets.len()].copy_from_slice(octets);
                    let bits = octets.len() as u16 * 8;
                    let prefix = Prefix::from_octets(bits, whole).unwrap();
                    if self.is_revoked(prefix.first()) && !self.has_beneath(&prefix) {
                        continue;
                    }
                    let under = |path: &Path| prefix.covers(path);
                    let places = *prefix.first()..=prefix.last();
                    let marks = prefix..=Prefix::whole(&prefix.last());
                    for (path, record) in self.records.extract_if(places, |path, _| under(path)) {
                        gone.push(Gone::Leaf(path.octets(), hash::record(&record).octets()));
                    }
                    for (m, epoch) in self.markers.extract_if(marks, |m, _| under(m.first())) {
                        let len = usize::from(m.bits() / 8);
                        gone.push(Gone::Marker(m.as_octets()[..len].to_vec(), epoch));
                    }
                    self.markers.insert(prefix, epoch);
                }
            }
        }
        gone
    }

    /// The days that the realm keeps its log.
    pub fn keeps(&self) -> i64 {
        let record = &self.records[&Key::Realm.path()];
        let Ok(record::Entry::Realm(realm)) = record::decode(record) else {
            panic!("the realm's record");
        };
        realm.keep_log_days.into()
    }
}

/// The files, read past the service.
struct Raw<'a> {
    files: &'a Files,
    state: &'a State,
    /// The slots that were read, each of which must be some node's own.
    seen: BTreeSet<u32>,
    /// The units of the records that were met.
    units: BTreeSet<u32>,
}

impl Raw<'_> {
    fn file(&self, id: &ObjectId) -> &Octets {
        self.files.get(id).expect("a file that the state names")
    }

    fn record(&mut self, record: &RecordRef) -> Vec<u8> {
        let first = record.at.0 as u32;
        for unit in first..first + record.len.div_ceil(UNIT) {
            assert!(self.units.insert(unit), "unit {unit} has two records");
        }
        let file = self.file(&self.state.ids.records);
        let octets = file.get(record.at.0 * u64::from(UNIT), record.len as usize);
        assert_eq!(hash::record(&octets), record.hash, "a record's octets");
        octets
    }
}

impl ReadNodes for Raw<'_> {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        self.seen.insert(at.0 as u32);
        let file = self.file(&self.state.ids.nodes);
        let stored = file.get(at.0 * 128, 128);
        Ok(Node::decode(&stored.try_into().unwrap()).unwrap())
    }
}

/// Everything under a link, in order.
fn walk(raw: &mut Raw<'_>, link: Link, out: &mut dyn FnMut(&mut Raw<'_>, Item)) {
    let node = raw.read(link.at).unwrap();
    assert_eq!(node.hash().unwrap(), link.hash, "a node's hash");
    match node {
        Node::Branch { left, right, .. } => {
            walk(raw, left, out);
            walk(raw, right, out);
        }
        Node::Leaf { path, record } => out(raw, Item::Leaf { path, record }),
        Node::Marker { prefix, epoch } => out(raw, Item::Marker { prefix, epoch }),
    }
}

fn used(bitmap: &Bitmap, all: u32) -> BTreeSet<u32> {
    let used: BTreeSet<_> = (0..all).filter(|n| bitmap.is_used(*n)).collect();
    assert_eq!(used.len() as u32, bitmap.used(), "the count of used slots");
    used
}

/// The entries of the log that were compared before, so that each start
/// needn't hash them all again.
#[derive(Default)]
pub struct Seen(pub BTreeMap<u64, LogLink>);

/// The disk as it was last committed is what the plain map is.
pub fn disk(sim: &Sim, plain: &Plain, seen: &mut Seen) {
    let state = sim.durable_state().unwrap();
    let mut raw = Raw {
        files: &sim.durable,
        state: &state,
        seen: BTreeSet::new(),
        units: BTreeSet::new(),
    };
    let mut got = Plain::default();
    let Some(realm) = state.realm else {
        assert_eq!(*plain, got);
        return;
    };
    if let Some(top) = realm.top {
        walk(&mut raw, top, &mut |raw, item| match item {
            Item::Leaf { path, record } => {
                let octets = raw.record(&record);
                got.records.insert(path, octets);
            }
            Item::Marker { prefix, epoch } => {
                got.markers.insert(prefix, epoch);
            }
        });
    }
    assert_eq!(*plain, got, "the tree");
    let live = raw.seen.len();
    for branch in &state.sweeps {
        let before = raw.seen.len();
        walk(&mut raw, *branch, &mut |raw, item| {
            if let Item::Leaf { record, .. } = item {
                raw.record(&record);
            }
        });
        assert!(raw.seen.len() > before, "a branch waits twice");
    }
    assert!(live <= raw.seen.len());
    // Used is what is reached, neither more nor less.
    assert_eq!(raw.seen, used(&state.nodes, NODES), "the slots");
    assert_eq!(raw.units, used(&state.records, UNITS), "the units");
    log(sim, &state, seen);
}

/// The newest link, and its entry's octets.
pub fn newest(sim: &Sim, state: &State) -> (LogLink, Vec<u8>) {
    let number = state.realm.unwrap().newest.number;
    let links = &sim.durable[&state.ids.links];
    let stored = links.get((number - 1) % LINKS * 128, 128);
    let link = LogLink::decode(&stored.try_into().unwrap()).unwrap();
    assert_eq!(link.number, number);
    let (_, segment) = state.segment_of(number).unwrap();
    let file = &sim.durable[&segment.id];
    let octets = file.get(link.at.into(), link.entry_len() as usize);
    (link, octets)
}

/// The log's chain holds, from what was folded to the newest link.
fn log(sim: &Sim, state: &State, seen: &mut Seen) {
    let realm = state.realm.unwrap();
    let links = &sim.durable[&state.ids.links];
    let mut before = realm.folded.hash;
    let mut epoch = 0;
    if let Some(folded) = seen.0.get(&realm.folded.number) {
        assert_eq!(folded.link, before, "the folded link");
    }
    for number in realm.folded.number + 1..=realm.newest.number {
        let stored = links.get((number - 1) % LINKS * 128, 128);
        let link = LogLink::decode(&stored.try_into().unwrap()).unwrap();
        assert_eq!(link.number, number);
        assert!(link.epoch >= epoch, "an epoch goes down");
        epoch = link.epoch;
        if let Some(old) = seen.0.get(&number) {
            assert_eq!(*old, link, "a link of the log changed");
        } else {
            assert!(link.follows(&before), "link {number} doesn't follow");
            if let Some((_, segment)) = state.segment_of(number) {
                let file = &sim.durable[&segment.id];
                let octets = file.get(link.at.into(), link.entry_len() as usize);
                let entry = Entry::decode(&octets).unwrap();
                assert_eq!((entry.head.number, entry.head.kind), (number, link.kind));
                // As `aspis.audit` numbers them.
                let kind = match entry.what {
                    What::ChangeSet(_) => 1,
                    What::Removed(_) => 2,
                    What::NewKey(_) => 3,
                    What::NewCrl(_) => 4,
                    What::Erased(_) => 5,
                    other => panic!("{other:?}"),
                };
                assert_eq!(link.kind, kind, "link {number}");
                assert_eq!((entry.what_hash(), entry.who_hash()), (link.what, link.who));
            }
            seen.0.insert(number, link);
        }
        before = link.link;
    }
    assert_eq!(before, realm.newest.hash, "the newest link");
    assert_eq!(epoch, state.epoch());
    let body_link = &seen.0[&realm.body_link];
    assert_eq!(body_link.link, realm.body.contents().audit);
}
