// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Probing, formatting and mounting a volume (ADR 0077, rules 2, 5, 9 and
//! 10).
//!
//! **Mount** takes the newest root record that opens with the volume's key
//! and whose whole tree opens, and the older one if it doesn't. It reads
//! every node of the tree, which also rebuilds the space map, and the
//! record's log with every page that the log names. Then it brings the
//! volume to its last commit, as `recover` says. It ends with a checkpoint,
//! over the root record it didn't take.
//!
//! Going back to the older record loses what the newer one had, so mount
//! does it only for blocks that are wrong. A block that can't be read, or a
//! record that this code is too old for, stops the mount, and nothing is
//! written: another try, or newer code, may do better.
//!
//! **If the witness names a state** (`witness`), mount takes that one or a
//! later one, and never goes back. Whoever controls the disk's driver could
//! show an older state to the storage server that he just made restart.
//!
//! **Format** writes a volume only where there is nothing. A crash within
//! it leaves a disk that is still empty to [`probe`], or a volume.

use aspis_object_id::Uuid;

use crate::{
    BlockDevice, Error, KEY_LEN, LOCK_LEN, Memory, Numbers, Source, Work,
    cache::Cache,
    engine::{Engine, read_root, seal_root, slot_blocks},
    format::{
        DATA_START, MAX_BLOCKS, MIN_BLOCKS, Refusal, Volume,
        key::{Key, is_authority},
        node::{self, NodeMut, Place},
        root::{Fields, LogStart, Root},
    },
    intent::hold_log,
    reserve::Reservation,
    seal::{Sealer, key_id},
    space::Space,
    store::Store,
    tree::Tree,
    walk::{Census, Older, Totals, walk},
    witness::{Seen, Witness},
};

/// The first generation that no volume reaches. A checkpoint a millisecond
/// would take 292 million years. So generations never overflow.
const END_OF_GENERATIONS: u64 = 1 << 63;

/// What is on a device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    /// Nothing, or what a crash within [`format`] left. It can be
    /// formatted.
    Empty,
    /// A volume, which may be damaged or of a version that this code
    /// doesn't know. [`mount`] says.
    Formatted,
    /// Something else, or a volume whose root records are both damaged. The
    /// store never writes to it.
    Foreign,
}

/// Says what is on a device, without a key. `Invalid` if it is too small for
/// a volume.
pub fn probe<D: BlockDevice>(device: &mut D, work: &mut Work) -> Result<Probe, Error> {
    if device.blocks() < MIN_BLOCKS {
        return Err(Error::Invalid);
    }
    let work = &mut work.open;
    for slot in [0, 1] {
        let read = read_root(device, &mut work.io, slot, &mut work.other);
        let check = work.other.check(slot);
        work.other.octets_mut().fill(0);
        read?;
        if matches!(check, Ok(()) | Err(Refusal::Unsupported)) {
            return Ok(Probe::Formatted);
        }
    }
    // The first root record that format writes goes to slot 1. If a crash
    // tore it, everything else is still zero.
    for block in (0..DATA_START).filter(|&b| slot_blocks(1).all(|s| s != b)) {
        device.read(block, &mut work.io)?;
        if !work.io.is_zero() {
            work.io.clear();
            return Ok(Probe::Foreign);
        }
    }
    Ok(Probe::Empty)
}

/// What a root record says to anybody who reads the disk: it is open, and
/// the store can't vouch for it. Only a mount can, with the key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shown {
    /// The volume's UUID.
    pub uuid: Uuid,
    /// The record's generation.
    pub generation: u64,
    /// The volume's key, wrapped. What it says is for whoever opens it.
    pub lock: [u8; LOCK_LEN],
    key_id: [u8; 32],
}

impl Shown {
    /// Whether the record says that it is of a volume with this key. So it
    /// tells the right key from another one, for whoever has just opened a
    /// lock.
    ///
    /// This hashes the key, and leaves it on the stack. `aspis_seal`'s
    /// `DiskPage::unlock` runs it where that is overwritten.
    pub fn is_of(&self, key: &[u8; KEY_LEN]) -> bool {
        self.key_id == key_id(key)
    }
}

/// Reads what both root records say in the open, without the key, the newer
/// one first. A record that is damaged isn't there, and neither is one if
/// there is no volume. It writes nothing.
///
/// This is for whoever is to open a lock: the boot stub, and a storage
/// server that has the key of the lock and not the volume's.
///
/// `Invalid` if the device is too small for a volume, `Media` if a record
/// can't be read, and `Unsupported` as [`mount`] says it.
pub fn records<D: BlockDevice>(
    device: &mut D,
    work: &mut Work,
) -> Result<[Option<Shown>; 2], Error> {
    if device.blocks() < MIN_BLOCKS {
        return Err(Error::Invalid);
    }
    let work = &mut work.open;
    let mut read = |slot| {
        let read = read_root(device, &mut work.io, slot, &mut work.other);
        let root = &work.other;
        let shown = match root.check(slot) {
            Ok(()) => Ok(Some(Shown {
                uuid: root.fields().volume.uuid,
                generation: root.fields().generation,
                lock: root.lock(),
                key_id: root.key_id(),
            })),
            Err(Refusal::Unsupported) => Err(Error::Unsupported),
            Err(_) => Ok(None),
        };
        work.other.octets_mut().fill(0);
        read?;
        shown
    };
    let [first, second] = [read(0), read(1)];
    let (first, second) = (first?, second?);
    let of = |shown: &Option<Shown>| shown.map(|shown| shown.generation);
    Ok(if of(&second) > of(&first) {
        [second, first]
    } else {
        [first, second]
    })
}

/// Whether a root record has a second lock. This version knows none, so
/// [`records`] says `Unsupported` for such a volume, and this tells whoever
/// is to open a lock why. It writes nothing.
///
/// `Invalid` and `Media` as [`records`] says them.
pub fn has_second_lock<D: BlockDevice>(device: &mut D, work: &mut Work) -> Result<bool, Error> {
    if device.blocks() < MIN_BLOCKS {
        return Err(Error::Invalid);
    }
    let work = &mut work.open;
    let mut found = false;
    for slot in [0, 1] {
        let read = read_root(device, &mut work.io, slot, &mut work.other);
        found |= read.is_ok() && work.other.has_second_lock();
        work.other.octets_mut().fill(0);
        read?;
    }
    Ok(found)
}

/// Makes an empty volume, with this UUID, on a device that is
/// [`Probe::Empty`]. `Exists` if there is a volume, and `Invalid` if there
/// is something else, if the UUID is Nil or Max, or if the key or the lock
/// is all zeros: anybody could open that volume, or nobody again.
///
/// `key` is the volume key: 32 octets that were drawn for this volume, and
/// `lock` is that key wrapped. `numbers` gives each block that is sealed its
/// number. **The [`mount`] after this takes the same one.**
///
/// After an error the device is still empty, or has the volume.
pub fn format<D: BlockDevice, S: Source>(
    device: &mut D,
    work: &mut Work,
    uuid: Uuid,
    key: &[u8; KEY_LEN],
    lock: &[u8; LOCK_LEN],
    numbers: &mut Numbers<S>,
) -> Result<(), Error> {
    match probe(device, work)? {
        Probe::Empty => {}
        Probe::Formatted => return Err(Error::Exists),
        Probe::Foreign => return Err(Error::Invalid),
    }
    if !is_authority(&uuid) || is_no_key(key) || *lock == [0; LOCK_LEN] {
        return Err(Error::Invalid);
    }
    let volume = Volume {
        uuid,
        blocks: device.blocks().min(MAX_BLOCKS),
    };
    let work = &mut work.open;
    let mut sealer = Sealer { key, numbers };
    let leaf = DATA_START;
    NodeMut::init(&mut work.io.0, 0, leaf, 1);
    let tree = node::seal(&mut sealer, &uuid, leaf, &mut work.io.0)?;
    device.write(leaf, &work.io)?;
    device.flush()?;

    // Each record has a log of its own, both empty.
    work.root.init(key, lock);
    for generation in [1, 2] {
        let fields = Fields {
            minor: crate::format::root::MINOR,
            compatible: 0,
            volume,
            generation,
            tree,
            tree_level: 0,
            log: LogStart::Here(leaf + generation),
        };
        work.root.set_fields(&fields).map_err(|_| Error::Corrupt)?;
        seal_root(device, &mut sealer, &mut work.io, &mut work.root)?;
        device.flush()?;
    }
    Ok(())
}

/// Whether a key is 32 zeros, as the memory is that nobody put a key in. It
/// looks at every octet, so its time says nothing about a real key.
fn is_no_key(key: &[u8; KEY_LEN]) -> bool {
    key.iter().fold(0, |all, octet| all | octet) == 0
}

/// What a mount found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MountReport {
    /// The generation of the root record that was taken.
    pub generation: u64,
    /// Why the newer root record's tree wasn't taken, if there was a newer
    /// one that verified. What it had, and the older one hasn't, is lost.
    pub fell_back: Option<Error>,
    /// What the tree held.
    pub totals: Totals,
    /// Objects whose last commit mount finished putting in place.
    pub finished: u64,
    /// Objects of which mount dropped changes that nobody committed.
    pub dropped: u64,
    /// Transactions of the log that mount replayed.
    pub replayed: u64,
    /// Why the log ended, if it ended in a transaction that isn't whole. A
    /// crash within a commit leaves one, whose caller was never told that
    /// it is durable. So does damage to a transaction that was, and then
    /// it and every commit after it are lost. Mount can't tell the two
    /// apart.
    pub cut: Option<Error>,
    /// Why a root record that is whole was passed over, if one was. It may
    /// have been the newer one.
    ///
    /// - `WrongKey`: it is of another key.
    /// - `Checksum`: its tag is wrong. Somebody changed it.
    /// - `Corrupt`: it opens, and this code would never have written it.
    pub passed_over: Option<Error>,
}

/// Mounts the volume on `device`.
///
/// `key` is the volume key, and `numbers` gives each block that is sealed
/// its number: a new one for each start of the store, or the one that
/// [`format`] had. A mount that fails uses it up. If the witness in
/// `memory` isn't zeros, an earlier mount in this run of the computer left
/// it, and only the state that it names will do, or a later one.
///
/// - `Invalid`: `key` is all zeros, and nothing was read. Or `memory` is too
///   small for the volume, or what it has as the witness is none.
/// - `Media`: a block couldn't be read, or the checkpoint at the end
///   failed.
/// - `Unsupported`: a root record is of a version, or has a feature, that
///   this code doesn't know.
/// - `Corrupt`: no root record opens with its tree, or there is no volume
///   ([`probe`] says which), or the objects reserve more than the volume
///   has, or the log says what no commit does. With a witness, it is the
///   record that the witness names: the other one doesn't count.
/// - `WrongKey`: no root record is of this key, and one is of another.
///   Nothing was written, and nothing is to be: this isn't an empty device.
/// - `Older`: the witness is of a newer state than the device has. Nothing
///   was written.
/// - `NoNumber`: `numbers` has none to give.
pub fn mount<'m, D: BlockDevice, S: Source>(
    device: D,
    memory: Memory<'m>,
    key: &'m [u8; KEY_LEN],
    numbers: Numbers<S>,
) -> Result<(Store<'m, D, S>, MountReport), Error> {
    let (engine, report, reserved) = open(device, memory, key, numbers)?;
    finish(engine, report, reserved)
}

/// The rest of a mount after [`open`].
pub(crate) fn finish<D: BlockDevice, S: Source>(
    engine: Engine<'_, D, S>,
    mut report: MountReport,
    reserved: Reservation,
) -> Result<(Store<'_, D, S>, MountReport), Error> {
    if !reserved.fits(engine.tree.volume().blocks) {
        return Err(Error::Corrupt);
    }
    let mut store = Store::new(engine, reserved);
    match store.recover(&mut report) {
        Ok(()) => Ok((store, report)),
        // What was committed had its space.
        Err(Error::NoSpace) => Err(Error::Corrupt),
        Err(e) => Err(e),
    }
}

/// Mount up to the first thing it writes, with what the objects reserve.
pub(crate) fn open<'m, D: BlockDevice, S: Source>(
    mut device: D,
    memory: Memory<'m>,
    key: &'m [u8; KEY_LEN],
    numbers: Numbers<S>,
) -> Result<(Engine<'m, D, S>, MountReport, Reservation), Error> {
    if is_no_key(key) {
        return Err(Error::Invalid);
    }
    memory.check()?;
    let Memory {
        frames,
        tags,
        bitmaps,
        work: Work { open: work, sealed },
        witness,
    } = memory;
    let mut cache = Cache::new(frames, tags);
    let mut space = Space::new(bitmaps);
    let witness = Witness::new(witness);
    let witnessed = witness.read()?;

    read_root(&mut device, &mut work.io, 0, &mut work.root)?;
    read_root(&mut device, &mut work.io, 1, &mut work.other)?;
    let checks = [work.root.check(0), work.other.check(1)];
    // The record that a witness names, and what it says of its log.
    let (named, seen) = match &witnessed {
        None => (None, None),
        Some((begun, counts)) => {
            let roots = [(&work.root, 0), (&work.other, 1)];
            let find = |seen: Seen| {
                let mut slots = roots.iter().zip(&checks);
                let slot = slots.find(|((root, _), check)| check.is_ok() && seen.is_of(root));
                slot.map(|((_, slot), _)| (*slot, seen))
            };
            let found = begun.and_then(find).or_else(|| find(*counts));
            let (slot, seen) = found.ok_or(Error::Older)?;
            (Some(slot), Some(seen))
        }
    };
    if named.is_none() && checks.contains(&Err(Refusal::Unsupported)) {
        return Err(Error::Unsupported);
    }

    let opened = [
        open_root(&mut work.root, checks[0], key),
        open_root(&mut work.other, checks[1], key),
    ];
    let of = |root: &Root| root.fields().generation;
    let mut both = opened == [Ok(()), Ok(())];
    let second = match (named, opened) {
        (Some(slot), _) => slot == 1,
        (None, [Ok(()), Ok(())]) => of(&work.other) > of(&work.root),
        (None, [Err(_), Ok(())]) => true,
        (None, _) => false,
    };
    let (taken, passed) = if second {
        core::mem::swap(&mut work.root, &mut work.other);
        (opened[1], opened[0])
    } else {
        (opened[0], opened[1])
    };
    if let Err(why) = taken {
        // The other one didn't open either, or the witness doesn't let it
        // count.
        let wrong = [why, passed.err().flatten()].contains(&Some(Error::WrongKey));
        return Err(if wrong {
            Error::WrongKey
        } else {
            Error::Corrupt
        });
    }
    // A newer record than the witness's is none of this run's.
    both &= named.is_none() || of(&work.other) < of(&work.root);

    let mut fell_back = None;
    let (totals, reserved) = loop {
        match survey(&mut device, &mut cache, &mut space, key, &work.root) {
            Ok(found) => break found,
            // Neither says that the tree is wrong.
            Err(e @ (Error::Media | Error::Invalid)) => return Err(e),
            Err(e) if both && fell_back.is_none() && named.is_none() => {
                fell_back = Some(e);
                core::mem::swap(&mut work.root, &mut work.other);
            }
            Err(_) => return Err(Error::Corrupt),
        }
    };
    let fields = work.root.fields();
    let working = fields.generation + 1;
    let place = root_place(&fields);
    let root = (&place, totals.nodes);
    let tree = Tree::new(
        device,
        cache,
        space,
        fields.volume,
        root,
        working,
        (key, numbers, sealed),
    );
    let mut engine = Engine::new(tree, work, witness);
    let cut = engine.find_log(seen.as_ref())?;
    // What was found counts from now on, before anything is written.
    engine.witness_log();
    if both && fell_back.is_none() && engine.work.other.fields().volume == fields.volume {
        hold_older(&mut engine);
    }
    engine.work.other.octets_mut().fill(0);

    let report = MountReport {
        generation: fields.generation,
        fell_back,
        totals,
        finished: 0,
        dropped: 0,
        replayed: 0,
        cut,
        passed_over: passed.err().flatten(),
    };
    Ok((engine, report, reserved))
}

/// Opens a root record that passed the outer check. The error is why a
/// record that is whole doesn't open, or `None` if it isn't whole.
fn open_root(
    root: &mut Root,
    check: Result<(), Refusal>,
    key: &[u8; KEY_LEN],
) -> Result<(), Option<Error>> {
    check.map_err(|_| None)?;
    if !root.is_of(key) {
        return Err(Some(Error::WrongKey));
    }
    root.open(key).map_err(|why| Some(why.into()))
}

fn root_place(fields: &Fields) -> Place {
    Place {
        pointer: fields.tree,
        level: fields.tree_level,
        lower: Key::MIN,
        upper: None,
        root: true,
    }
}

/// Checks the whole tree of a root record, and marks its blocks and the
/// head of its log in a new space map.
fn survey<D: BlockDevice>(
    device: &mut D,
    cache: &mut Cache<'_>,
    space: &mut Space<'_>,
    key: &[u8; KEY_LEN],
    root: &Root,
) -> Result<(Totals, Reservation), Error> {
    let fields = root.fields();
    let volume = fields.volume;
    if volume.blocks > device.blocks() || fields.generation >= END_OF_GENERATIONS {
        return Err(Error::Corrupt);
    }
    if !space.reset(volume.blocks) {
        return Err(Error::Invalid);
    }
    // The frames may have nodes of the tree that was tried before.
    cache.clear();
    if !space.mark(root.log().address) {
        return Err(Error::Corrupt);
    }
    let mut census = Census::new(space);
    let place = root_place(&fields);
    walk(device, cache, (key, &volume), &place, true, &mut census)?;
    Ok(census.finish()?)
}

/// Holds the blocks that only the older root record needs, so that it can
/// still be mounted until the next checkpoint replaces it. If its tree is
/// damaged it can't be anyway, so an error only ends this.
fn hold_older<D: BlockDevice, S: Source>(engine: &mut Engine<'_, D, S>) {
    let older = engine.work.other.fields();
    let tree = &mut engine.tree;
    let place = root_place(&older);
    let mut visitor = Older(&mut tree.space);
    let (device, cache) = (&mut tree.device, &mut tree.cache);
    let volume = (tree.key, &older.volume);
    if walk(device, cache, volume, &place, false, &mut visitor).is_err() {
        // The walk's last nodes are still in their frames.
        cache.clear();
    }
    hold_log(tree, engine.work);
}
