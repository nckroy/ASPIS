// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A volume's tree beside a reference model of it.
//!
//! [`Room`] is the memory a volume is mounted in. [`TreeModel`] is what the
//! tree should hold, in a `BTreeMap`, and makes seeded changes to both.
//! [`audit`] walks a mounted volume, checks it against its space map, and
//! gives what it holds.

use std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

use aspis_object_id::{Class, ObjectId, Random, Uuid};

use super::{Forced, KEY, Rng, Seeded, numbers};
use crate::{
    BLOCK_SIZE, Block, BlockDevice, Error, Memory, Source, Store, WITNESS_LEN, Work,
    cache::Tag,
    engine::Engine,
    format::{
        DATA_START, Refusal,
        key::{Key, Part},
        node::{Content, NodeRef, Place, belongs},
        pointer::Pointer,
        record::{MAX_ATTRIBUTE, NO_FLOOR, ObjectHeader, Value},
    },
    mount::MountReport,
    reserve::Reservation,
    walk::{Totals, Visitor, walk},
};

/// The memory a volume is mounted in.
pub struct Room {
    frames: Vec<Block>,
    tags: Vec<Tag>,
    bitmaps: Vec<u64>,
    work: Box<Work>,
    witness: Box<[u8; WITNESS_LEN]>,
}

impl Room {
    /// Memory for a volume of `blocks`, with this many frames.
    pub fn new(blocks: u64, frames: usize) -> Self {
        Self {
            frames: (0..frames).map(|_| Block::ZERO).collect(),
            tags: vec![Tag::FREE; frames],
            bitmaps: vec![0; Memory::bitmap_words(blocks)],
            work: Box::new(Work::NEW),
            witness: Box::new([0; WITNESS_LEN]),
        }
    }

    /// The memory, for one mount after a start of the computer: without a
    /// witness.
    pub fn memory(&mut self) -> Memory<'_> {
        self.witness.fill(0);
        self.memory_again()
    }

    /// The memory, for a mount after a restart of the storage server alone:
    /// with the witness that the last mount left.
    pub fn memory_again(&mut self) -> Memory<'_> {
        Memory {
            frames: &mut self.frames,
            tags: &mut self.tags,
            bitmaps: &mut self.bitmaps,
            work: &mut self.work,
            witness: &mut self.witness,
        }
    }

    /// The witness that the last mount left, to keep, compare or put back.
    pub fn witness(&mut self) -> &mut [u8; WITNESS_LEN] {
        &mut self.witness
    }

    /// Whether these octets are anywhere in the memory.
    pub fn has(&self, octets: &[u8]) -> bool {
        let has = |part: &[u8]| part.windows(octets.len()).any(|w| w == octets);
        self.frames.iter().any(|frame| has(&frame.0))
            || has(&self.witness[..])
            || self.work.has(octets)
    }

    /// The buffers alone, for a probe or a format.
    pub fn work(&mut self) -> &mut Work {
        &mut self.work
    }
}

/// A record's value, owned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Held {
    /// A header.
    Header(ObjectHeader),
    /// A page.
    Page(Pointer),
    /// An attribute.
    Attribute(Vec<u8>),
    /// A removed attribute.
    Tombstone,
}

impl Held {
    /// The value, copied.
    pub fn of(value: &Value<'_>) -> Self {
        match value {
            Value::Header(h) => Self::Header(*h),
            Value::Page(p) => Self::Page(*p),
            Value::Attribute(o) => Self::Attribute(o.to_vec()),
            Value::Tombstone => Self::Tombstone,
        }
    }

    /// The value, borrowed.
    pub fn value(&self) -> Value<'_> {
        match self {
            Self::Header(h) => Value::Header(*h),
            Self::Page(p) => Value::Page(*p),
            Self::Attribute(o) => Value::Attribute(o),
            Self::Tombstone => Value::Tombstone,
        }
    }
}

/// Mounts a volume up to the checkpoint that ends a mount, and so writes
/// nothing: what the space map holds for the older root record shows.
pub fn open<D: BlockDevice>(device: D, memory: Memory<'_>) -> Result<Engine<'_, D, Seeded>, Error> {
    crate::mount::open(device, memory, &KEY, numbers()).map(|(engine, _, _)| engine)
}

/// Mounts a volume as a tree of records, whatever they reserve, and leaves
/// every object's versions as they are.
pub fn mount_tree<D: BlockDevice>(
    device: D,
    memory: Memory<'_>,
) -> Result<(Engine<'_, D, Seeded>, MountReport), Error> {
    let (mut engine, report, _) = crate::mount::open(device, memory, &KEY, numbers())?;
    engine.checkpoint()?;
    Ok((engine, report))
}

/// Mounts a volume, with checkpoints before the steps of its recovery that
/// don't need one. The mounted volume then makes none.
pub fn mount_forced<D: BlockDevice>(
    device: D,
    memory: Memory<'_>,
    forced: Forced,
) -> Result<(Store<'_, D, Seeded>, MountReport), Error> {
    let (mut engine, report, reserved) = crate::mount::open(device, memory, &KEY, numbers())?;
    engine.forced = forced;
    let (mut store, report) = crate::mount::finish(engine, report, reserved)?;
    store.engine.forced = Forced::Never;
    Ok((store, report))
}

/// A tree's records.
pub type Records = BTreeMap<Key, Held>;

/// What [`audit`] found.
#[derive(Debug)]
pub struct Audit {
    /// Every record.
    pub records: Records,
    /// The tree's size. Every number of it is counted here too.
    pub totals: Totals,
    /// The tree's levels.
    pub height: u64,
    /// The blocks of the tree's nodes, its pages and the log.
    pub blocks: BTreeSet<u64>,
}

struct Auditor<'a> {
    volume: &'a crate::format::Volume,
    used: BTreeSet<u64>,
    records: Records,
    totals: Totals,
}

impl Visitor for Auditor<'_> {
    fn enter(&mut self, place: &Place) -> Result<bool, Refusal> {
        assert!(self.used.insert(place.pointer.address), "a node used twice");
        Ok(true)
    }

    fn node(&mut self, place: &Place, node: &NodeRef<'_>) -> Result<(), Refusal> {
        // A node that was in a frame wasn't checked when it was loaded.
        belongs(node.octets(), self.volume, place)?;
        self.totals.nodes += 1;
        for (key, content) in node.entries() {
            let Content::Record(value) = content else {
                break;
            };
            self.totals.octets += NodeRef::record_len(&value) as u64;
            if let Value::Page(p) = value {
                assert!(self.used.insert(p.address), "a page used twice");
                self.totals.pages += 1;
            }
            assert!(self.records.insert(key, Held::of(&value)).is_none());
        }
        Ok(())
    }
}

/// Walks a mounted volume, changed or not, and checks that:
///
/// - every node is right by itself and belongs where it is;
/// - the space map has as taken what the tree and the log use and what is
///   held, and nothing else;
/// - the tree has no more nodes than the metadata bound allows.
pub fn audit<D: BlockDevice, S: Source>(engine: &mut Engine<'_, D, S>) -> Result<Audit, Error> {
    let log: BTreeSet<u64> = engine.log_blocks().collect();
    let tree = engine.tree();
    let (volume, root, height) = (*tree.volume(), tree.root(), tree.height());
    let nodes = tree.nodes();
    let mut auditor = Auditor {
        volume: &volume,
        used: BTreeSet::new(),
        records: Records::new(),
        totals: Totals::default(),
    };
    walk(
        &mut tree.device,
        &mut tree.cache,
        (tree.key, &volume),
        &root,
        true,
        &mut auditor,
    )?;
    let Auditor {
        used,
        records,
        mut totals,
        ..
    } = auditor;
    let objects: BTreeSet<_> = records.keys().map(|k| k.object).collect();
    totals.objects = objects.len() as u64;
    let working = |k: &&Key| k.is_working() && k.part() == Ok(Part::Header);
    totals.working = records.keys().filter(working).count() as u64;

    let space = tree.space();
    let mut free = 0;
    for block in DATA_START..volume.blocks {
        let named = used.contains(&block) || log.contains(&block);
        assert!(!(named && space.is_held(block)), "{block} is used and held");
        // A checkpoint that failed leaves the head of its log taken.
        let lost = tree.is_offline() && space.is_taken(block);
        assert_eq!(
            space.is_taken(block),
            named || space.is_held(block) || lost,
            "block {block}"
        );
        free += u64::from(!space.is_taken(block));
    }
    assert!((0..DATA_START).all(|b| space.is_taken(b)));
    assert!(used.is_disjoint(&log));
    assert_eq!(space.free(), free);
    assert_eq!(nodes, totals.nodes);
    assert!(height <= crate::tree::most_height(nodes), "{height} levels");
    assert!(
        totals.nodes <= Reservation::nodes(totals.octets),
        "{totals:?} is past the metadata bound"
    );
    Ok(Audit {
        records,
        totals,
        height,
        blocks: used.union(&log).copied().collect(),
    })
}

/// The size of every object of a [`TreeModel`], in pages.
const PAGES: u64 = 24;
/// The attributes that each object of a [`TreeModel`] may have.
const ATTRIBUTES: u64 = 40;

/// The records a tree should have, and seeded changes to both.
///
/// Every change keeps what mount checks of an object's records: the header
/// comes first and goes last. An error leaves the model as the tree is.
#[derive(Clone)]
pub struct TreeModel {
    /// What the tree should hold.
    pub records: Records,
    rng: Rng,
    objects: Vec<ObjectId>,
}

impl TreeModel {
    /// An empty model, whose changes follow from `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            records: Records::new(),
            rng: Rng::new(seed),
            objects: Vec::new(),
        }
    }

    /// An object ID that a volume may have.
    pub fn object(rng: &mut Rng) -> ObjectId {
        let mut random = [0; 5];
        rng.fill(&mut random);
        let authority = Uuid::from_octets([0x21; 16]);
        ObjectId::from_parts(
            authority,
            rng.below(1 << 20),
            1,
            Class(1),
            Random::from_octets(random),
        )
    }

    /// A key that the tree may or may not have.
    pub fn any_key(&mut self) -> Key {
        let object = match self.objects.len() as u64 {
            0 => Self::object(&mut self.rng),
            _ if self.rng.one_in(10) => Self::object(&mut self.rng),
            n => self.objects[self.rng.below(n) as usize],
        };
        let part = match self.rng.below(8) {
            0 => Part::Header,
            1 => Part::Page(self.rng.below(PAGES)),
            _ => Part::Attribute(0x100 + self.rng.below(ATTRIBUTES) as u32),
        };
        Key::new(object, part, false)
    }

    /// One change. Of 16, `growth` put a record and the others remove one.
    pub fn step<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
        growth: u64,
    ) -> Result<(), Error> {
        if self.objects.is_empty() || self.rng.one_in(40) {
            let object = Self::object(&mut self.rng);
            let header = ObjectHeader {
                size: PAGES * BLOCK_SIZE as u64,
                floor: NO_FLOOR,
                commits: 1,
                manager: 9,
                flags: 0,
            };
            self.put(
                engine,
                Key::new(object, Part::Header, false),
                Held::Header(header),
            )?;
            self.objects.push(object);
        }
        let key = self.any_key();
        if self.rng.below(16) >= growth {
            return self.drop_one(engine, &key);
        }
        if !self.objects.contains(&key.object) {
            return Ok(());
        }
        match key.part() {
            Ok(Part::Page(_)) => {
                let pointer = self.new_page(engine, &key)?;
                let put = self.put(engine, key, Held::Page(pointer));
                if put.is_err() {
                    engine.tree().space.release(pointer.address, true);
                }
                put
            }
            Ok(Part::Attribute(_)) => {
                let longest = [60, 300, MAX_ATTRIBUTE as u64][self.rng.below(3) as usize];
                let mut octets = vec![0; self.rng.below(longest + 1) as usize];
                self.rng.fill(&mut octets);
                self.put(engine, key, Held::Attribute(octets))
            }
            _ => Ok(()),
        }
    }

    /// Writes a page of random octets to a block of its own.
    fn new_page<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
        key: &Key,
    ) -> Result<Pointer, Error> {
        let tree = engine.tree();
        tree.check_online()?;
        let mut page = Box::new(Block::ZERO);
        self.rng.fill(&mut page.0);
        let address = tree.space.allocate().ok_or(Error::NoSpace)?;
        let written = tree.write_page(&key.object, key.offset, address, &page);
        if written.is_err() {
            tree.space.release(address, true);
            tree.take_offline();
        }
        written
    }

    fn put<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
        key: Key,
        held: Held,
    ) -> Result<(), Error> {
        engine.tree().insert_or_replace(&key, &held.value())?;
        if let Some(Held::Page(old)) = self.records.insert(key, held) {
            assert!(engine.tree().space.release(old.address, false));
        }
        Ok(())
    }

    fn take<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
        key: &Key,
    ) -> Result<(), Error> {
        let there = engine.tree().remove(key)?;
        let old = self.records.remove(key);
        assert_eq!(there, old.is_some());
        if let Some(Held::Page(old)) = old {
            assert!(engine.tree().space.release(old.address, false));
        }
        Ok(())
    }

    /// Removes the first record from `key` on. If `key` is a header's, that
    /// is an object, and if it isn't, a header is passed by.
    fn drop_one<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
        key: &Key,
    ) -> Result<(), Error> {
        let whole = key.part() == Ok(Part::Header);
        let mut keys = self.records.range(key..).map(|(k, _)| *k);
        let next = keys.find(|k| whole || k.part() != Ok(Part::Header));
        let Some(first) = next else {
            // Nothing is there, which the tree must say too.
            return self.take(engine, key);
        };
        if first.part() != Ok(Part::Header) {
            return self.take(engine, &first);
        }
        // The header goes last, so an error leaves a whole object.
        let rest: Vec<Key> = self
            .records
            .range(first..)
            .map(|(k, _)| *k)
            .take_while(|k| k.object == first.object)
            .collect();
        for key in rest.iter().rev() {
            self.take(engine, key)?;
        }
        self.objects.retain(|o| *o != first.object);
        Ok(())
    }

    /// Compares every record, and a few searches, with the tree.
    pub fn check<D: BlockDevice, S: Source>(
        &mut self,
        engine: &mut Engine<'_, D, S>,
    ) -> Result<Audit, Error> {
        let found = audit(engine)?;
        assert!(found.records == self.records, "the tree isn't its model");
        for _ in 0..8 {
            let key = self.any_key();
            let tree = engine.tree();
            let owned = |r: Option<(Key, Value<'_>)>| r.map(|(k, v)| (k, Held::of(&v)));
            let there = |r: Option<(&Key, &Held)>| r.map(|(k, v)| (*k, v.clone()));
            assert_eq!(
                tree.get(&key)?.map(|v| Held::of(&v)),
                self.records.get(&key).cloned()
            );
            assert_eq!(
                owned(tree.at_or_after(&key)?),
                there(self.records.range(key..).next())
            );
            let after = (std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded);
            assert_eq!(
                owned(tree.after(&key)?),
                there(self.records.range(after).next())
            );
        }
        Ok(found)
    }
}

/// Writes every dirty node and empties every frame, so that the next change
/// or search reads all it needs.
pub fn forget_frames<D: BlockDevice, S: Source>(
    engine: &mut Engine<'_, D, S>,
) -> Result<(), Error> {
    let tree = engine.tree();
    tree.flush_tree()?;
    tree.cache.clear();
    Ok(())
}

/// Frees a block that the tree still names, as only a bug could. Whoever
/// frees it again is told so.
pub fn free_a_named_block<D: BlockDevice, S: Source>(engine: &mut Engine<'_, D, S>, block: u64) {
    assert!(engine.tree().space.release(block, false), "{block} is free");
}

/// Checks that every page the tree names is on the disk.
pub fn check_pages<D: BlockDevice, S: Source>(
    engine: &mut Engine<'_, D, S>,
    records: &Records,
) -> Result<(), Error> {
    let tree = engine.tree();
    let mut page = Box::new(Block::ZERO);
    for (key, held) in records {
        if let Held::Page(p) = held {
            tree.read_page(&key.object, key.offset, p, &mut page)?;
        }
    }
    Ok(())
}
