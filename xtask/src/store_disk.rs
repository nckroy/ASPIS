// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A look at the store's partition of a disk image, for the boot test's runs
//! of the storage server (C22). It opens the disk's lock with the test's
//! passphrase ([`unlock`]), as the boot stub does, and with the volume's key it
//! looks into the rest. It only reads, except for [`put_something_else`],
//! [`put`] and [`change`].

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

use aspis_crypto::{argon2, hash::sha3_256};
use aspis_gpt::{Guid, SECTOR_SIZE};
use aspis_object_id::Uuid;
use aspis_seal::{UnlockKey, lock::Lock};
use aspis_store::format::log::{Item, LogRef};
use aspis_store::format::node::{Content, NodeRef, scan};
use aspis_store::format::record::Value;
use aspis_store::format::root::{ROOT_LEN, Root, SEED_LEN, SLOTS};
use aspis_store::format::{DATA_START, Volume as Of};
use aspis_store::seal::Seal;
use aspis_store::{BLOCK_SIZE, KEY_LEN, Work, mount};

use crate::erase_node::Part;
use crate::image;
use crate::phrase::Secrets;

/// What a passphrase opens on a disk.
pub struct Unlocked {
    /// The volume's key.
    pub key: [u8; KEY_LEN],
    /// The key of the genesis slot, which the same passphrase and lock give.
    /// The boot stub makes it only for an image with the key service.
    pub slot_key: [u8; KEY_LEN],
    /// What Argon2id makes of the passphrase, and the key that the lock is
    /// wrapped under. Neither may be in any memory once the stub is done.
    derived: [[u8; KEY_LEN]; 2],
    /// Whether the lock has the weak cost of tests.
    pub is_weak: bool,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the keys of a disk")
    }
}

impl Unlocked {
    /// Every key, and what it is. None may be in a log.
    pub fn each(&self) -> [(&'static str, &[u8; KEY_LEN]); 4] {
        let [unlock, wrapping] = &self.derived;
        [
            ("the volume's key", &self.key),
            ("the slot's key", &self.slot_key),
            ("the unlock key", unlock),
            ("the lock's wrapping key", wrapping),
        ]
    }

    /// Has `secrets` look for the keys that were derived.
    pub fn derived(&self, secrets: &mut Secrets) {
        let names = ["the unlock key", "the lock's wrapping key"];
        for (what, key) in names.into_iter().zip(&self.derived) {
            secrets.octets(what, key);
        }
    }
}

/// Opens the lock of the volume on `disk` with `phrase`. It takes the weak
/// cost too, which the disks of the tests have.
pub fn unlock(disk: &Path, phrase: &str) -> Result<Unlocked, String> {
    let of = |e: &dyn std::fmt::Debug| format!("the lock of {}: {e:?}", disk.display());
    let mut part = Part::open(disk)?;
    let shown = mount::records(&mut part, &mut Box::new(Work::NEW)).map_err(|e| of(&e))?;
    let [Some(shown), _] = shown else {
        return Err(of(&"no root record is whole"));
    };
    let lock = Lock::judge_allowing_the_weak_cost_for_tests(&shown.lock);
    let (lock, cost) = lock.map_err(|e| of(&e))?;
    let mut memory = cost.reserve().map_err(|e| of(&e))?;
    let unlock = UnlockKey::derive(phrase.as_bytes(), lock.salt(), cost, &mut memory);
    let unlock = unlock.map_err(|e| of(&e))?;
    let wrapping = unlock.disk_wrapping_key(lock.step());
    let mut key = [0; KEY_LEN];
    lock.unwrap(wrapping.key(), shown.uuid.as_octets(), &mut key)
        .map_err(|e| of(&e))?;
    if !shown.is_of(&key) {
        return Err(of(&"it has the key of another volume"));
    }
    let mut slot_key = [0; KEY_LEN];
    unlock.slot_key(lock.step()).key().copy_to(&mut slot_key);
    // The same once more: `UnlockKey` doesn't give its octets.
    let cost = argon2::Cost::new(cost.memory_kib(), cost.passes()).ok_or("the cost")?;
    let salt = lock.salt().as_bytes();
    let raw = argon2::derive(phrase.as_bytes(), salt, cost, &mut memory).map_err(|e| of(&e))?;
    Ok(Unlocked {
        key,
        slot_key,
        derived: [*raw.as_bytes(), *wrapping.key().octets()],
        is_weak: Lock::judge(&shown.lock).is_err(),
    })
}

/// Which block each number sealed, and the tag that came of it: what a disk
/// says of itself to somebody with its key. A number is drawn for one block
/// alone. If it seals two, both can be read without the key.
#[derive(Default)]
pub struct Numbers(BTreeMap<[u8; 16], (u64, [u8; 16])>);

impl Numbers {
    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Takes down one use. The same one may be seen many times: in a block,
    /// and in each pointer to it.
    fn add(&mut self, seal: &Seal, address: u64) -> Result<(), String> {
        // Nothing is sealed yet, or a hole.
        if *seal == Seal::NONE {
            return Ok(());
        }
        let is = (address, seal.tag);
        match self.0.insert(seal.number, is) {
            Some(was) if was != is => Err(format!(
                "one number sealed two blocks, at {} and at {address}",
                was.0
            )),
            _ => Ok(()),
        }
    }

    /// Adds every number on `disk`: those of both root records, of their logs,
    /// of every tree node, also of old ones that nothing leads to any more,
    /// and of every page that one of these names.
    pub fn add_disk(&mut self, disk: &Path, key: &[u8; KEY_LEN]) -> Result<(), String> {
        let octets = partition(disk)?;
        self.add_partition(&octets, key)
    }

    fn add_partition(&mut self, octets: &[u8], key: &[u8; KEY_LEN]) -> Result<(), String> {
        let (blocks, _) = octets.as_chunks::<BLOCK_SIZE>();
        let block = |at: u64| blocks.get(at as usize).copied();
        let mut volume = None;
        for slot in [0, 1] {
            let root = root(octets, slot, key)?;
            let at = ROOT_LEN - 32 - Seal::LEN;
            let seal = root.octets()[at..at + Seal::LEN].try_into().unwrap();
            self.add(&Seal::unmasked(key, SLOTS[slot], &seal), SLOTS[slot])?;
            let of = *volume.insert(root.fields().volume);
            self.add_log(&root, key, &of, block)?;
        }
        let of = volume.ok_or("no volume")?;
        for (at, sealed) in blocks.iter().enumerate().skip(DATA_START as usize) {
            let (at, mut open) = (at as u64, *sealed);
            if sealed.iter().all(|o| *o == 0) {
                continue;
            }
            let Ok(seal) = scan(&mut open, key, &of.uuid, at) else {
                continue;
            };
            self.add(&seal, at)?;
            for (_, content) in NodeRef::new(&open).entries() {
                if let Content::Child(p) | Content::Record(Value::Page(p)) = content {
                    self.add(&p.seal, p.address)?;
                }
            }
        }
        Ok(())
    }

    /// The log that a root record begins, as far as it goes.
    fn add_log(
        &mut self,
        root: &Root,
        key: &[u8; KEY_LEN],
        of: &Of,
        block: impl Fn(u64) -> Option<[u8; BLOCK_SIZE]>,
    ) -> Result<(), String> {
        let mut at = root.log();
        while let Some(mut open) = block(at.address) {
            let seal = open[BLOCK_SIZE - Seal::LEN..].try_into().unwrap();
            let seal = Seal::unmasked(key, at.address, &seal);
            let Ok(log) = LogRef::open(&mut open, key, of, &at) else {
                break;
            };
            self.add(&seal, at.address)?;
            for item in log.items() {
                if let Item::Record(_, Value::Page(p)) = item {
                    self.add(&p.seal, p.address)?;
                }
            }
            at = log.next();
        }
        Ok(())
    }
}

/// Reads the root record in `slot` of a partition's octets, and opens it.
fn root(octets: &[u8], slot: usize, key: &[u8; KEY_LEN]) -> Result<Box<Root>, String> {
    let at = SLOTS[slot] as usize * BLOCK_SIZE;
    let mut root = Box::new(Root::ZERO);
    let record = octets.get(at..at + ROOT_LEN);
    root.octets_mut()
        .copy_from_slice(record.ok_or("the partition is too small for a volume")?);
    let bad = |e| format!("root record {slot}: {e:?}");
    root.check(slot).map_err(bad)?;
    root.open(key).map_err(bad)?;
    Ok(root)
}

/// What a disk has that this build can't start with ([`change`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The algorithm of the builds before volumes were encrypted.
    Old,
    /// A lock of a later format.
    NewerLock,
    /// Both root records damaged.
    Damaged,
}

/// Changes both root records of the volume on `disk`. All but
/// [`Change::Damaged`] leave them whole, as another version of ASPIS would
/// have written them.
pub fn change(disk: &Path, to: Change) -> Result<(), String> {
    // Octets of the record: `aspis_store::format::root`'s table.
    const ALGORITHM: usize = 13;
    const LOCK: usize = 10_040;
    const CHECKSUM: usize = ROOT_LEN - 32;
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    let mut octets = partition(disk)?;
    let file = File::options().write(true).open(disk);
    let file = file.map_err(|e| format!("{}: {e}", disk.display()))?;
    for slot in SLOTS {
        let at = slot as usize * BLOCK_SIZE;
        let record = &mut octets[at..at + ROOT_LEN];
        match to {
            Change::Old => record[ALGORITHM] = 1,
            Change::NewerLock => record[LOCK..LOCK + 2].copy_from_slice(&2u16.to_be_bytes()),
            Change::Damaged => record[LOCK] ^= 1,
        }
        if to != Change::Damaged {
            let sum = sha3_256(&record[..CHECKSUM]);
            record[CHECKSUM..].copy_from_slice(&sum);
        }
        file.write_all_at(record, p.first * SECTOR_SIZE as u64 + at as u64)
            .map_err(|e| format!("{}: {e}", disk.display()))?;
    }
    Ok(())
}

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
        let root = root(&octets, slot, key)?;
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

/// Puts `octets`, the store's partition of a disk of the same size, in the one
/// on `disk`.
pub fn put(disk: &Path, octets: &[u8]) -> Result<(), String> {
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    if octets.len() != p.sectors() as usize * SECTOR_SIZE {
        return Err("a partition of another size".into());
    }
    let file = File::options().write(true).open(disk);
    file.and_then(|f| f.write_all_at(octets, p.first * SECTOR_SIZE as u64))
        .map_err(|e| format!("{}: {e}", disk.display()))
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

    /// A changed volume is what each row takes it for: whole and of another
    /// version, or no volume. The rest of the disk stays.
    #[test]
    fn a_changed_volume_is_no_longer_ours() {
        use crate::erase_node::{Holds, look, tests::Disk};
        let say = |disk: &Disk| {
            let mut part = Part::open(&disk.0).unwrap();
            mount::records(&mut part, &mut Box::new(Work::NEW))
        };
        for to in [Change::Old, Change::NewerLock, Change::Damaged] {
            let disk = Disk::encrypted(&format!("change-{to:?}"));
            let before = say(&disk).unwrap();
            assert!(matches!(look(&disk.0), Ok(Holds::Encrypted(_))));
            let octets = std::fs::read(&disk.0).unwrap();
            change(&disk.0, to).unwrap();
            let now = std::fs::read(&disk.0).unwrap();
            let differ = octets.iter().zip(&now).filter(|(a, b)| a != b).count();
            assert!((2..=2 * 34).contains(&differ), "{differ}");
            match to {
                Change::Old => assert_eq!(look(&disk.0), Ok(Holds::OtherVersion)),
                Change::Damaged => assert_eq!(look(&disk.0), Ok(Holds::Foreign)),
                Change::NewerLock => {
                    let [Some(a), Some(b)] = say(&disk).unwrap() else {
                        panic!("a record is gone");
                    };
                    assert_eq!([&a.lock[..2], &b.lock[..2]], [[0, 2]; 2]);
                    assert_ne!(before[0].unwrap().lock, a.lock);
                    let read = Lock::judge_allowing_the_weak_cost_for_tests(&a.lock);
                    assert_eq!(read.unwrap_err(), aspis_seal::Error::Format);
                }
            }
        }
    }

    /// The numbers of a volume are found with its key. One of them in another
    /// block, or in the same one with other data, is an error, and the same
    /// disk twice is none.
    #[test]
    fn a_number_seals_one_block() {
        use crate::erase_node::tests::{Disk, KEY};
        let disk = Disk::encrypted("numbers");
        let mut numbers = Numbers::default();
        numbers.add_disk(&disk.0, &KEY).unwrap();
        // The root records, and what an empty tree has.
        let n = numbers.len();
        assert!(n >= 3, "{n}");
        numbers.add_disk(&disk.0, &KEY).unwrap();
        assert_eq!(numbers.len(), n);
        assert!(Numbers::default().add_disk(&disk.0, &[7; 32]).is_err());

        let (number, (address, tag)) = numbers.0.iter().next().unwrap();
        let (number, address, tag) = (*number, *address, *tag);
        let again = |tag| Seal { number, tag };
        assert_eq!(numbers.add(&again(tag), address), Ok(()));
        let mut other = tag;
        other[0] ^= 1;
        for (tag, at) in [(tag, address + 1), (other, address)] {
            let mut numbers = Numbers(numbers.0.clone());
            let e = numbers.add(&again(tag), at).unwrap_err();
            assert!(e.contains("one number sealed two blocks"), "{e}");
        }
    }
}
