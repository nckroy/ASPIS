// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A look at the store's partition of a disk image, for the boot test's runs
//! of the storage server (C22). It needs the disk's key, which nobody knows of
//! a disk that isn't a test's. It only reads, except for
//! [`put_something_else`] and [`put`].

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use aspis_gpt::{Guid, SECTOR_SIZE};
use aspis_object_id::Uuid;
use aspis_store::format::root::{ROOT_LEN, Root, SEED_LEN, SLOTS};
use aspis_store::{BLOCK_SIZE, KEY_LEN};

use crate::image;

/// What both root records of a volume say. Its `Debug` leaves out the seed.
#[derive(Clone, PartialEq, Eq)]
pub struct Volume {
    pub uuid: Uuid,
    /// The newer record's generation.
    pub generation: u64,
    /// The persisted seed, the same in both.
    seed: [u8; SEED_LEN],
}

impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "volume {}, generation {}", self.uuid, self.generation)
    }
}

/// Reads the volume on `disk`, whose key is `key`. Both root records must be
/// whole, of one volume, and with one seed.
pub fn look(disk: &Path, key: &[u8; KEY_LEN]) -> Result<Volume, String> {
    let octets = partition(disk)?;
    let read = |slot: usize| {
        let at = SLOTS[slot] as usize * BLOCK_SIZE;
        let mut root = Root::ZERO;
        let record = octets.get(at..at + ROOT_LEN);
        root.octets_mut()
            .copy_from_slice(record.ok_or("the partition is too small for a volume")?);
        let bad = |e| format!("root record {slot}: {e:?}");
        root.check(slot).map_err(bad)?;
        root.open(key).map_err(bad)?;
        let seed = root
            .seed()
            .ok_or(format!("root record {slot} has no seed"))?;
        let fields = root.fields();
        Ok::<_, String>(Volume {
            uuid: fields.volume.uuid,
            generation: fields.generation,
            seed: *seed,
        })
    };
    let (a, b) = (read(0)?, read(1)?);
    if a.uuid != b.uuid {
        return Err("the root records are of two volumes".into());
    }
    if a.seed != b.seed {
        return Err("the root records have two seeds".into());
    }
    Ok(if a.generation > b.generation { a } else { b })
}

/// Whether `now` is `before` after another run of the server: the same
/// volume, with something new in it, and another seed.
pub fn went_on(before: &Volume, now: &Volume) -> Result<(), String> {
    if now.uuid != before.uuid {
        return Err(format!("{now:?} isn't {before:?}: another UUID"));
    }
    if now.generation <= before.generation {
        return Err(format!("{now:?} isn't newer than {before:?}"));
    }
    if now.seed == before.seed {
        return Err(format!("{now:?} has the seed of {before:?}"));
    }
    Ok(())
}

/// The octets of the store's partition.
pub fn partition(disk: &Path) -> Result<Vec<u8>, String> {
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    let mut octets = vec![0; p.sectors() as usize * SECTOR_SIZE];
    File::open(disk)
        .and_then(|f| f.read_exact_at(&mut octets, p.first * SECTOR_SIZE as u64))
        .map_err(|e| format!("{}: {e}", disk.display()))?;
    Ok(octets)
}

/// Puts octets in the store's partition that are no volume, as another
/// system's would be: a few at its start, and some further on.
pub fn put_something_else(disk: &Path) -> Result<(), String> {
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    let first = p.first * SECTOR_SIZE as u64;
    let write = || {
        let f = File::options().write(true).open(disk)?;
        for at in [0, 5 * BLOCK_SIZE as u64 + 100, 1 << 20] {
            f.write_all_at(b"somebody else's octets", first + at)?;
        }
        Ok(())
    };
    write().map_err(|e: std::io::Error| format!("{}: {e}", disk.display()))
}

/// Puts `octets` in the place of the whole partition.
pub fn put(disk: &Path, octets: &[u8]) -> Result<(), String> {
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    if octets.len() as u64 != p.sectors() * SECTOR_SIZE as u64 {
        return Err(format!("{} octets aren't the partition's", octets.len()));
    }
    File::options()
        .write(true)
        .open(disk)
        .and_then(|f| f.write_all_at(octets, p.first * SECTOR_SIZE as u64))
        .map_err(|e| format!("{}: {e}", disk.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume(uuid: u8, generation: u64, seed: u8) -> Volume {
        Volume {
            uuid: Uuid::from_octets([uuid; 16]),
            generation,
            seed: [seed; SEED_LEN],
        }
    }

    #[test]
    fn a_volume_that_went_on_is_told_from_another() {
        let before = volume(1, 5, 7);
        assert_eq!(went_on(&before, &volume(1, 6, 8)), Ok(()));
        for (now, why) in [
            (volume(2, 6, 8), "another UUID"),
            (volume(1, 5, 8), "isn't newer"),
            (volume(1, 4, 8), "isn't newer"),
            (volume(1, 6, 7), "has the seed of"),
        ] {
            let e = went_on(&before, &now).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(!format!("{before:?}").contains("7, 7"));
    }
}
