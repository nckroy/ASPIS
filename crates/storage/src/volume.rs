// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one place that formats and mounts a volume. Only
//! [`start`](crate::start) calls it, and tests' helpers.
//!
//! What it adds to `aspis_store`'s own calls: they get the volume's key and
//! the witness out of one page, which outlives a restart of the storage
//! server, while the rest of a mount's memory is the server's ([`Room`]).
//!
//! **The mount after a format takes the same [`Numbers`],** so that the
//! count goes on, and a mount that fails uses them up. Nothing here makes
//! a second one.

use aspis_object_id::Uuid;
use aspis_store::{
    BLOCK_SIZE, Block, BlockDevice, Error, KEY_LEN, LOCK_LEN, Memory, Numbers, Source, Store,
    WITNESS_LEN, Work,
    cache::Tag,
    memory::MIN_FRAMES,
    mount::{self, MountReport, Probe, Shown},
};

/// The largest volume, in blocks: 16 GiB. The memory that the boot manifest
/// gives the server is reckoned for that.
pub const MAX_BLOCKS: u64 = (16 << 30) / BLOCK_SIZE as u64;

/// The server's own memory for a volume: all that a mount takes but the
/// witness (`aspis_store::Memory`).
pub struct Room<'m> {
    /// Frames for tree nodes.
    pub frames: &'m mut [Block],
    /// A tag for each frame.
    pub tags: &'m mut [Tag],
    /// The space map's words.
    pub bitmaps: &'m mut [u64],
    /// Everything else.
    pub work: &'m mut Work,
}

impl Room<'_> {
    /// Whether a volume of so many blocks can be mounted in it.
    pub fn holds(&self, blocks: u64) -> bool {
        blocks <= MAX_BLOCKS
            && self.frames.len().min(self.tags.len()) >= MIN_FRAMES
            && self.bitmaps.len() >= Memory::bitmap_words(blocks)
    }
}

/// Says what is on the device. It writes nothing.
pub fn probe<D: BlockDevice>(device: &mut D, room: &mut Room<'_>) -> Result<Probe, Error> {
    mount::probe(device, room.work)
}

/// Reads what both root records say without the key, the newer one first. It
/// writes nothing.
pub fn records<D: BlockDevice>(
    device: &mut D,
    room: &mut Room<'_>,
) -> Result<[Option<Shown>; 2], Error> {
    mount::records(device, room.work)
}

/// Makes an empty volume on a device that is [`Probe::Empty`].
pub fn format<D: BlockDevice, S: Source>(
    device: &mut D,
    room: &mut Room<'_>,
    uuid: Uuid,
    key: &[u8; KEY_LEN],
    lock: &[u8; LOCK_LEN],
    numbers: &mut Numbers<S>,
) -> Result<(), Error> {
    mount::format(device, room.work, uuid, key, lock, numbers)
}

/// Mounts the volume on the device. `Invalid` if the volume is larger than
/// [`MAX_BLOCKS`], or than the memory is for.
pub fn mount<'m, D: BlockDevice, S: Source>(
    device: D,
    room: Room<'m>,
    key: &'m [u8; KEY_LEN],
    witness: &'m mut [u8; WITNESS_LEN],
    numbers: Numbers<S>,
) -> Result<(Store<'m, D, S>, MountReport), Error> {
    let Room {
        frames,
        tags,
        bitmaps,
        work,
    } = room;
    // Whatever the room has, the store refuses a volume that needs more.
    let words = bitmaps.len().min(Memory::bitmap_words(MAX_BLOCKS));
    let bitmaps = bitmaps.get_mut(..words).unwrap_or_default();
    let memory = Memory {
        frames,
        tags,
        bitmaps,
        work,
        witness,
    };
    mount::mount(device, memory, key, numbers)
}
