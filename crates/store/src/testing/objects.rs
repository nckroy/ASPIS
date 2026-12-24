// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A volume's objects beside a reference model of them.
//!
//! [`Model`] is what every object should be, committed and with its
//! changes, in maps. [`Model::apply`] makes a call on both and compares
//! what they say, and [`Model::check`] compares everything they hold.
//! [`Workload`] is a seeded sequence of calls.
//!
//! The model knows the reservation's rule too, from the numbers in
//! [`reserve`](mod@crate::reserve)'s table and not from its code. So it
//! says of every call whether there is space for it.

use std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

use aspis_object_id::{ObjectId, Uuid};

use super::{Forced, Rng, TreeModel, audit, rig::Audit};
use crate::{
    BLOCK_SIZE, Block, BlockDevice, Error, MAX_SEQUENCE_BLOCK, Source, Stat, Store,
    engine::Engine,
    format::{
        key::Part,
        record::{COMMITTED, MAX_ATTRIBUTE},
    },
    intent::Limits,
    reserve::Reservation,
    testing::Held,
};

/// The attributes that the objects of a [`Workload`] may have.
const ATTRIBUTES: u32 = 12;
const PAGE: u64 = BLOCK_SIZE as u64;

/// The octets of the page that `tag` stands for.
pub fn fill(tag: u64, block: &mut Block) {
    let (words, _) = block.0.as_chunks_mut();
    for (i, word) in words.iter_mut().enumerate() {
        let n = (tag << 9 | i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        *word = (n ^ (n >> 29)).to_be_bytes();
    }
}

/// One version of an object.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Version {
    /// The size in octets.
    pub size: u64,
    /// How often it was committed.
    pub commits: u64,
    /// The pages that aren't zeros: what [`fill`] makes of the tag, up to
    /// this many octets, and zeros after them.
    pub pages: BTreeMap<u64, (u64, usize)>,
    /// The attributes.
    pub attributes: BTreeMap<u32, Vec<u8>>,
}

impl Version {
    fn page_count(&self) -> u64 {
        self.size.div_ceil(PAGE)
    }

    fn resize(&mut self, size: u64) {
        self.size = size;
        let count = self.page_count();
        self.pages.retain(|p, _| *p < count);
        if let Some((_, octets)) = self.pages.get_mut(&(size / PAGE)) {
            *octets = (*octets).min((size % PAGE) as usize);
        }
    }

    /// The page as a read should give it.
    pub fn page(&self, page: u64, into: &mut Block) {
        match self.pages.get(&page) {
            Some(&(tag, octets)) => {
                fill(tag, into);
                into.0[octets..].fill(0);
            }
            None => into.clear(),
        }
    }
}

/// The changes of an object since its last commit.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Working {
    version: Version,
    deleted: bool,
    /// The attributes that were given a value.
    set: BTreeSet<u32>,
}

/// One object.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Object {
    /// The manager that made it.
    pub manager: u32,
    /// As it was last committed.
    pub committed: Option<Version>,
    working: Option<Working>,
}

impl Object {
    /// The version that calls see.
    pub fn live(&self) -> Option<&Version> {
        match &self.working {
            Some(w) => (!w.deleted).then_some(&w.version),
            None => self.committed.as_ref(),
        }
    }

    /// The working version, made if there is none.
    fn open(&mut self) -> &mut Working {
        let committed = &self.committed;
        self.working.get_or_insert_with(|| Working {
            version: committed.clone().unwrap_or_default(),
            deleted: false,
            set: BTreeSet::new(),
        })
    }

    /// What it reserves: pages, and octets of records.
    fn reserved(&self) -> (u64, u64) {
        let committed = self.committed.as_ref();
        let working = self.working.as_ref();
        let pages = committed.map_or(0, Version::page_count);
        let pages = pages.max(working.map_or(0, |w| w.version.page_count()));
        let of = |value: &Vec<u8>| value.len() as u64 + 96;
        let mut octets = 224;
        for value in committed.iter().flat_map(|c| c.attributes.values()) {
            octets += of(value);
        }
        if let Some(w) = working {
            octets += w
                .set
                .iter()
                .map(|a| of(&w.version.attributes[a]))
                .sum::<u64>();
        }
        (pages, octets)
    }
}

/// Every object as it was last committed.
pub type Committed = BTreeMap<ObjectId, (u32, Version)>;

/// One call on a volume.
#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(missing_docs)]
pub enum Op {
    Create(ObjectId, u32, u64),
    /// The page of this number becomes the one of this tag.
    Write(ObjectId, u64, u64),
    Resize(ObjectId, u64),
    Delete(ObjectId),
    SetAttribute(ObjectId, u32, Vec<u8>),
    RemoveAttribute(ObjectId, u32),
    Revert(ObjectId),
    Commit(Vec<ObjectId>),
    Work(u64),
    Checkpoint,
    AddAuthority(Uuid),
    /// Reserve so many of the authority's numbers.
    Reserve(Uuid, u32),
}

impl Op {
    /// The call, on a volume. `true` stands for an answer of its own.
    pub fn call<D: BlockDevice, S: Source>(
        &self,
        store: &mut Store<'_, D, S>,
    ) -> Result<bool, Error> {
        let done = match self {
            Self::Create(id, manager, size) => store.create(*id, *manager, *size),
            Self::Write(id, page, tag) => {
                let mut block = Box::new(Block::ZERO);
                fill(*tag, &mut block);
                store.write_page(*id, *page, &block)
            }
            Self::Resize(id, size) => store.resize(*id, *size),
            Self::Delete(id) => store.delete(*id),
            Self::SetAttribute(id, a, value) => store.set_attribute(*id, *a, value),
            Self::RemoveAttribute(id, a) => return store.remove_attribute(*id, *a),
            Self::Revert(id) => store.revert(*id),
            Self::Commit(set) => store.commit(set),
            Self::Work(budget) => store.work(*budget).map(|_| ()),
            Self::Checkpoint => store.checkpoint(),
            Self::AddAuthority(authority) => store.add_authority(authority),
            Self::Reserve(authority, count) => store.reserve_block(authority, *count).map(|_| ()),
        };
        done.map(|()| true)
    }
}

/// What a volume's objects should be.
#[derive(Clone, Default, Debug)]
pub struct Model {
    /// Every object that is there, or whose deletion nobody committed.
    pub objects: BTreeMap<ObjectId, Object>,
    /// The authorities of the counter table, each with the last number that
    /// was ever issued for it, or 0.
    pub issued: BTreeMap<Uuid, u64>,
}

impl Model {
    /// The objects that a mount should find.
    pub fn mounted(committed: &Committed) -> Self {
        let objects = committed.iter().map(|(id, (manager, version))| {
            let object = Object {
                manager: *manager,
                committed: Some(version.clone()),
                working: None,
            };
            (*id, object)
        });
        Self {
            objects: objects.collect(),
            issued: BTreeMap::new(),
        }
    }

    /// Every object as it was last committed.
    pub fn committed(&self) -> Committed {
        let objects = self.objects.iter();
        let committed = objects.filter_map(|(id, o)| {
            let version = o.committed.clone()?;
            Some((*id, (o.manager, version)))
        });
        committed.collect()
    }

    /// Whether everything fits a volume of `blocks`.
    fn fits(&self, blocks: u64) -> bool {
        let (mut pages, mut octets) = (0, 0);
        for object in self.objects.values() {
            let (p, o) = object.reserved();
            pages += p;
            octets += o;
        }
        let capacity = blocks - 128;
        let slop = (capacity / 32).max(512);
        2 * pages + (192 * pages + octets).div_ceil(896) + 16 + slop <= capacity
    }

    /// What the call should say, and the objects after it.
    pub fn expect(&self, op: &Op, blocks: u64) -> (Self, Result<bool, Error>) {
        let mut after = self.clone();
        let result = after.change(op).and_then(|answer| {
            if !after.fits(blocks) {
                return Err(Error::NoSpace);
            }
            Ok(answer)
        });
        match result {
            Ok(answer) => (after, Ok(answer)),
            Err(e) => (self.clone(), Err(e)),
        }
    }

    fn live(&mut self, id: &ObjectId) -> Result<&mut Object, Error> {
        let object = self.objects.get_mut(id).filter(|o| o.live().is_some());
        object.ok_or(Error::NoSuchObject)
    }

    /// Makes the call on the model, as if there were space for everything.
    fn change(&mut self, op: &Op) -> Result<bool, Error> {
        match op {
            Op::Create(id, manager, size) => {
                if self.objects.contains_key(id) {
                    return Err(Error::Exists);
                }
                let mut object = Object {
                    manager: *manager,
                    committed: None,
                    working: None,
                };
                object.open().version.size = *size;
                self.objects.insert(*id, object);
            }
            Op::Write(id, page, tag) => {
                let object = self.live(id)?;
                let size = object.live().map_or(0, |v| v.size);
                if *page >= size.div_ceil(PAGE) {
                    return Err(Error::PastEnd);
                }
                let octets = (size - page * PAGE).min(PAGE) as usize;
                let version = &mut object.open().version;
                version.pages.insert(*page, (*tag, octets));
            }
            Op::Resize(id, size) => {
                let object = self.live(id)?;
                if object.live().is_some_and(|v| v.size != *size) {
                    object.open().version.resize(*size);
                }
            }
            Op::Delete(id) => self.live(id)?.open().deleted = true,
            Op::SetAttribute(id, a, value) => {
                let working = self.live(id)?.open();
                working.version.attributes.insert(*a, value.clone());
                working.set.insert(*a);
            }
            Op::RemoveAttribute(id, a) => {
                let object = self.live(id)?;
                if !object.live().is_some_and(|v| v.attributes.contains_key(a)) {
                    return Ok(false);
                }
                let working = object.open();
                working.version.attributes.remove(a);
                working.set.remove(a);
            }
            Op::Revert(id) => {
                let object = self.objects.get_mut(id).ok_or(Error::NoSuchObject)?;
                object.working = None;
                if object.committed.is_none() {
                    self.objects.remove(id);
                }
            }
            Op::Commit(set) => {
                let distinct: BTreeSet<_> = set.iter().collect();
                if set.is_empty() || set.len() > 16 || distinct.len() < set.len() {
                    return Err(Error::Invalid);
                }
                if set.iter().any(|id| !self.objects.contains_key(id)) {
                    return Err(Error::NoSuchObject);
                }
                for id in set {
                    let object = self.objects.get_mut(id).expect("it is there");
                    let Some(working) = object.working.take() else {
                        continue;
                    };
                    if working.deleted {
                        self.objects.remove(id);
                        continue;
                    }
                    let mut version = working.version;
                    version.commits += 1;
                    object.committed = Some(version);
                }
            }
            Op::Work(_) | Op::Checkpoint => {}
            Op::AddAuthority(authority) => {
                if self.issued.contains_key(authority) {
                    return Err(Error::Exists);
                }
                self.issued.insert(*authority, 0);
            }
            Op::Reserve(authority, count) => {
                if *count > MAX_SEQUENCE_BLOCK {
                    return Err(Error::Invalid);
                }
                if !self.issued.contains_key(authority) {
                    return Err(Error::NoAuthority);
                }
                if *count == 0 {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(true)
    }

    /// Makes the call on the volume and here, and compares what they say.
    /// What the volume says is given back, for the caller to count.
    ///
    /// `Err(Media)` and `Err(Offline)` come only from a device that fails.
    /// Then the model is as it was. The volume is too, if it is still
    /// online, except that an object may have a working version that is the
    /// same as the committed one, which the model then gets too.
    pub fn apply<D: BlockDevice, S: Source>(
        &mut self,
        store: &mut Store<'_, D, S>,
        op: &Op,
    ) -> Result<bool, Error> {
        let (mut after, expected) = self.expect(op, store.info().blocks);
        let result = match op {
            Op::Reserve(authority, count) => {
                let block = store.reserve_block(authority, *count);
                if let Ok((first, last)) = block {
                    let issued = after.issued.get_mut(authority).expect("a row");
                    assert!(first > *issued, "{first} was issued: {issued}");
                    assert_eq!(last - first + 1, u64::from(*count));
                    *issued = last;
                }
                block.map(|_| true)
            }
            _ => op.call(store),
        };
        if let Err(Error::Media | Error::Offline) = result {
            if !store.info().offline {
                self.reopen(store);
            }
            return result;
        }
        assert_eq!(result, expected, "{op:?}");
        *self = after;
        result
    }

    fn reopen<D: BlockDevice, S: Source>(&mut self, store: &mut Store<'_, D, S>) {
        for (id, object) in &mut self.objects {
            if object.working.is_none() {
                let versions = store.versions(*id);
                if versions.is_ok_and(|v| v.uncommitted().is_some()) {
                    object.open();
                }
            }
        }
    }

    /// Compares every object with the volume, page by page, and audits the
    /// volume.
    pub fn check<D: BlockDevice, S: Source>(&self, store: &mut Store<'_, D, S>) -> Audit {
        let found = check_volume(store);
        let mut after = None;
        for (id, object) in &self.objects {
            let Some(version) = object.live() else {
                let stat = store.stat(*id, object.manager);
                assert_eq!(stat, Err(Error::NoSuchObject));
                continue;
            };
            let stat = Stat {
                size: version.size,
                manager: object.manager,
                commits: version.commits,
                changed: object.working.is_some(),
            };
            assert_eq!(store.next_object(after), Ok(Some((*id, stat))));
            after = Some(*id);
            assert_eq!(store.stat(*id, object.manager), Ok(stat));
            let other = store.stat(*id, object.manager + 1);
            assert_eq!(other, Err(Error::NoSuchObject));
            check_version(store, *id, version);
        }
        assert_eq!(store.next_object(after), Ok(None));

        self.check_owners(store);

        if store.info().promoting == 0 {
            let all = self.objects.values().map(Object::reserved);
            let all = all.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            assert_eq!((store.reserved.pages, store.reserved.octets), all);
        }
        found
    }

    /// Looks at one object after the other ([`Store::next_owner`]), and finds
    /// each of these once, with its manager, in the order of their IDs. Any
    /// other is one whose deletion is committed and not yet done.
    fn check_owners<D: BlockDevice, S: Source>(&self, store: &mut Store<'_, D, S>) {
        let (mut owned, mut nobodys) = (Vec::new(), 0);
        let mut after = None;
        while let Some((id, owner)) = store.next_owner(after).unwrap() {
            assert!(after < Some(id), "{id} comes after {after:?}");
            after = Some(id);
            match owner {
                Some(manager) => owned.push((id, manager)),
                None => nobodys += 1,
            }
        }
        let all = self.objects.iter().map(|(id, o)| (*id, o.manager));
        assert_eq!(owned, all.collect::<Vec<_>>());
        assert!(nobodys <= store.info().promoting, "{nobodys} are nobody's");
    }
}

/// Compares the version of an object that calls see with the volume.
fn check_version<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    id: ObjectId,
    version: &Version,
) {
    let (mut page, mut expected) = (Box::new(Block::ZERO), Box::new(Block::ZERO));
    for n in 0..version.page_count() {
        assert_eq!(store.read_page(id, n, &mut page), Ok(()));
        version.page(n, &mut expected);
        assert!(page.0 == expected.0, "page {n} of {id:?}");
    }
    let end = version.page_count();
    assert_eq!(store.read_page(id, end, &mut page), Err(Error::PastEnd));
    let mut buffer = [0; MAX_ATTRIBUTE];
    for a in 0x100..0x100 + ATTRIBUTES {
        let value = store.attribute(id, a, &mut buffer);
        let expected = version.attributes.get(&a).map(Vec::as_slice);
        assert_eq!(value, Ok(expected), "attribute {a} of {id:?}");
    }
}

/// Audits a volume, and checks that what it says is reserved is what its
/// records reserve, that this covers what they take, and that the volume
/// remembers every object it has to promote.
pub fn check_volume<D: BlockDevice, S: Source>(store: &mut Store<'_, D, S>) -> Audit {
    let found = audit(&mut store.engine).unwrap();
    let mut objects: BTreeMap<ObjectId, u64> = BTreeMap::new();
    let mut reserved = Reservation::NONE;
    let mut promoting = BTreeSet::new();
    for (key, held) in &found.records {
        match (key.part(), held) {
            (Ok(Part::Header), Held::Header(h)) => {
                let pages = objects.entry(key.object).or_default();
                *pages = (*pages).max(h.size.div_ceil(PAGE));
                if h.flags & COMMITTED != 0 {
                    promoting.insert(key.object);
                }
            }
            (_, Held::Attribute(octets)) => reserved.octets += octets.len() as u64 + 96,
            _ => {}
        }
    }
    reserved.pages = objects.values().sum();
    reserved.octets += 224 * objects.len() as u64;
    assert_eq!(store.reserved, reserved);
    let used = found.totals.nodes + found.totals.pages;
    assert!(used <= reserved.blocks(), "{used} blocks, {reserved:?}");
    assert_eq!(store.info().promoting, promoting.len());
    found
}

/// The volume below the objects, to look into or to break.
pub fn engine<'a, 'm, D, S: Source>(store: &'a mut Store<'m, D, S>) -> &'a mut Engine<'m, D, S> {
    &mut store.engine
}

/// The device, to look into or to break.
pub fn device<'a, D: BlockDevice, S: Source>(store: &'a mut Store<'_, D, S>) -> &'a mut D {
    &mut store.engine.tree.device
}

/// Makes a volume take checkpoints that it doesn't need, before its steps.
pub fn force<D, S: Source>(store: &mut Store<'_, D, S>, forced: Forced) {
    store.engine.forced = forced;
}

/// Makes a volume's log, and its transactions, at most so many blocks long,
/// so that small commits are checkpoints too.
pub fn limit_log<D, S: Source>(store: &mut Store<'_, D, S>, log: u64, transaction: usize) {
    store.engine.limits = Limits { log, transaction };
}

/// The counter table: each authority and its mark.
pub fn marks<D, S: Source>(store: &Store<'_, D, S>) -> BTreeMap<Uuid, u64> {
    store.engine.work.root.counters().collect()
}

/// Calls that leave some objects with a commit to promote, as many with a
/// change that nobody committed, and the rest as they are.
pub fn unfinished(model: &Model, each: usize) -> Vec<Op> {
    let live = model.objects.iter().filter(|(_, o)| o.live().is_some());
    let ids: Vec<ObjectId> = live.map(|(id, _)| *id).take(2 * each).collect();
    assert_eq!(ids.len(), 2 * each, "too few objects");
    let set = |id: &ObjectId| Op::SetAttribute(*id, 0x100, vec![3; 30]);
    let mut ops: Vec<Op> = ids.iter().map(set).collect();
    ops.push(Op::Commit(ids[..each].to_vec()));
    ops.push(Op::Checkpoint);
    ops
}

/// What a [`Workload`] is like.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    /// The most objects there are.
    pub objects: u64,
    /// The most pages an object has.
    pub pages: u64,
    /// One call in so many is a commit.
    pub commits: u64,
}

/// Seeded calls, most of which a volume should do and some of which it
/// should refuse.
#[derive(Clone, Debug)]
pub struct Workload {
    rng: Rng,
    shape: Shape,
    tag: u64,
    /// One call in so many is one of the counter table, or none if 0.
    sequences: u64,
}

impl Workload {
    /// The calls that follow from `seed`.
    pub fn new(seed: u64, shape: Shape) -> Self {
        Self {
            rng: Rng::new(seed),
            shape,
            tag: 0,
            sequences: 0,
        }
    }

    /// With calls of the counter table, one in so many.
    #[must_use]
    pub fn with_sequences(mut self, one_in: u64) -> Self {
        self.sequences = one_in;
        self
    }

    fn sequence(&mut self, model: &Model) -> Op {
        let any = Uuid::from_octets([1 + self.rng.below(4) as u8; 16]);
        if model.issued.is_empty() || self.rng.one_in(8) {
            return Op::AddAuthority(any);
        }
        let count = match self.rng.below(12) {
            0 => 0,
            1 => MAX_SEQUENCE_BLOCK + 1,
            2 | 3 => MAX_SEQUENCE_BLOCK,
            _ => 1 + self.rng.below(300) as u32,
        };
        Op::Reserve(any, count)
    }

    fn size(&mut self) -> u64 {
        let pages = self.rng.below(self.shape.pages + 1);
        if pages == 0 || self.rng.one_in(2) {
            return pages * PAGE;
        }
        (pages - 1) * PAGE + 1 + self.rng.below(PAGE)
    }

    /// The next call on a volume whose objects are `model`'s.
    pub fn next(&mut self, model: &Model) -> Op {
        if self.sequences > 0 && self.rng.one_in(self.sequences) {
            return self.sequence(model);
        }
        let ids: Vec<ObjectId> = model.objects.keys().copied().collect();
        let count = ids.len() as u64;
        let fresh = TreeModel::object(&mut self.rng);
        if count == 0 || (count < self.shape.objects && self.rng.one_in(8)) {
            let manager = 1 + self.rng.below(3) as u32;
            let id = match self.rng.below(12) {
                0 if count > 0 => ids[self.rng.below(count) as usize],
                _ => fresh,
            };
            return Op::Create(id, manager, self.size());
        }
        let pick = |rng: &mut Rng| match rng.below(60) {
            0 => fresh,
            _ => ids[rng.below(count) as usize],
        };
        let id = pick(&mut self.rng);
        if self.rng.one_in(self.shape.commits) {
            let most = 1 + self.rng.below(count.min(16));
            let mut set: Vec<ObjectId> = (0..most).map(|_| pick(&mut self.rng)).collect();
            if !self.rng.one_in(12) {
                // Most sets have nothing wrong.
                let mut seen = BTreeSet::new();
                set.retain(|id| ids.contains(id) && seen.insert(*id));
            }
            return Op::Commit(set);
        }
        let attribute = 0x100 + self.rng.below(u64::from(ATTRIBUTES)) as u32;
        match self.rng.below(32) {
            0 => Op::Delete(id),
            1 => Op::Revert(id),
            2..6 => Op::Resize(id, self.size()),
            6..11 => {
                let longest = [20, MAX_ATTRIBUTE as u64][self.rng.below(2) as usize];
                let mut value = vec![0; self.rng.below(longest + 1) as usize];
                self.rng.fill(&mut value);
                Op::SetAttribute(id, attribute, value)
            }
            11..14 => Op::RemoveAttribute(id, attribute),
            14..18 => Op::Work(1 + self.rng.below(4)),
            18 => Op::Checkpoint,
            _ => {
                self.tag += 1;
                let live = model.objects.get(&id).and_then(Object::live);
                let pages = live.map_or(0, Version::page_count);
                let page = match self.rng.below(30) {
                    0 => pages,
                    _ => self.rng.below(pages.max(1)),
                };
                Op::Write(id, page, self.tag)
            }
        }
    }
}
