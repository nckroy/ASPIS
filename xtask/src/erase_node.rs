// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Erases what a node has on its disk, for somebody who forgot the
//! passphrase or gives the disk away (C22; ADR 0097, rule 10).
//!
//! ```text
//! cargo xtask erase-node <disk> [--whole]
//! ```
//!
//! **Everything that the node stored is lost.** Nobody can undo it, and
//! nobody can reset a passphrase. So the command shows what it found, and
//! asks for the word `erase` first.
//!
//! | In the store's partition | Written over with zeros |
//! |---|---|
//! | An encrypted volume | Blocks 0 to 127, where the key's locks are. Without them the rest can't be opened |
//! | An encrypted volume, with `--whole` | The whole partition |
//! | Anything else: an earlier build's open volume, something of another system's, or nothing at its start | The whole partition, since what is there may be readable |
//!
//! **Eschatology goes too, all of it,** if the disk has it: the partition that
//! is set aside for encrypted copies of crashed servers' memory (ADR 0098, rule
//! 7). A copy of the storage server has the disk's key in it, so with an old one
//! somebody could open what is left of the volume. The partition's own head
//! goes with the copies.
//!
//! It reads back what it wrote. The rest of the disk stays as it is. **It
//! can't reach a copy:** an older image of the disk, or a block that a flash
//! drive has replaced and still holds. It says so.
//!
//! **The disk is an image file.** Anything else is refused: a device tells
//! its size in another way, and one of this computer's own is a mistake that
//! nobody can repair.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use aspis_gpt::{Guid, Partition, SECTOR_SIZE};
use aspis_object_id::Uuid;
use aspis_store::format::DATA_START;
use aspis_store::mount::{self, Probe};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, Error, IoError, Work};

use crate::{fail, image};

const USAGE: &str = "usage: cargo xtask erase-node <disk image> [--whole]";
/// What somebody types to have it done.
const WORD: &str = "erase";
/// How much is written, and read back, at a time.
const PIECE: usize = 1 << 20;

/// `cargo xtask erase-node`.
pub fn run(args: &[String]) {
    let (disk, whole) = parse(args).unwrap_or_else(|e| fail(e));
    let done = erase_node(&disk, whole, &mut io::stdin().lock(), &mut io::stdout());
    done.unwrap_or_else(|e| fail(e));
}

fn parse(args: &[String]) -> Result<(PathBuf, bool), String> {
    let (mut disk, mut whole) = (None, false);
    for a in args {
        match a.as_str() {
            "--whole" => whole = true,
            a if a.starts_with('-') => return Err(format!("unknown option {a}; {USAGE}")),
            a if disk.is_none() => disk = Some(PathBuf::from(a)),
            _ => return Err(format!("one disk at a time; {USAGE}")),
        }
    }
    Ok((disk.ok_or(USAGE)?, whole))
}

/// What the store's partition holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Holds {
    /// An encrypted volume of this version of the format.
    Encrypted(Uuid),
    /// A volume of another version, which may be open.
    OtherVersion,
    /// Nothing where a volume starts. There may be something further on.
    Empty,
    /// Something else, or a damaged volume.
    Foreign,
}

/// Shows what is on `disk`, asks, and erases it. An error says what is wrong,
/// and whether anything was written.
pub fn erase_node(
    disk: &Path,
    whole: bool,
    answer: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let of = |e: &dyn std::fmt::Display| format!("{}: {e}", disk.display());
    if !std::fs::metadata(disk).map_err(|e| of(&e))?.is_file() {
        return Err(of(&"this isn't an image file, and nothing was written"));
    }
    let p = image::partition(disk, Guid::ASPIS_STORE)?;
    let eschatology = image::any_partition(disk, Guid::ASPIS_ESCHATOLOGY)?;
    let open = || OpenOptions::new().read(true).write(true).open(disk);
    let mut part = Part::new(open().map_err(|e| of(&e))?, p);
    let eschatology = match eschatology {
        Some(p) => Some(Part::new(open().map_err(|e| of(&e))?, p)),
        None => None,
    };
    let holds = holds(&mut part).map_err(|e| of(&e))?;
    let (what, all) = match holds {
        Holds::Encrypted(uuid) => (format!("an encrypted ASPIS volume, {uuid}"), whole),
        Holds::OtherVersion => ("a volume of another version of ASPIS".into(), true),
        Holds::Empty => ("no volume, and maybe older data further on".into(), true),
        Holds::Foreign => ("something else, or a damaged volume".into(), true),
    };
    let len = if all {
        part.len
    } else {
        DATA_START * BLOCK_SIZE as u64
    };
    let mut say = |text: std::fmt::Arguments<'_>| writeln!(out, "{text}").map_err(|e| of(&e));
    say(format_args!(
        "{}: the store's partition has {} octets ({} MiB)\nIt holds {what}.",
        disk.display(),
        part.len,
        part.len >> 20
    ))?;
    if let Some(part) = &eschatology {
        say(format_args!(
            "Eschatology, the partition that is set aside for copies of crashed servers' memory, \
             has {} octets ({} MiB). All of it goes too.",
            part.len,
            part.len >> 20
        ))?;
    }
    say(format_args!(
        "Everything on it will be lost: the node's identity, its keys, its records and its files.\n\
         {} will be written over with zeros. Nobody can undo that.\n\
         Type \"{WORD}\" to do it:",
        if all {
            "The whole store's partition"
        } else {
            "The part of the store's partition that holds the locks of its key"
        }
    ))?;
    let mut typed = String::new();
    answer.read_line(&mut typed).map_err(|e| of(&e))?;
    if typed.trim_end_matches(['\r', '\n']) != WORD {
        return Err(of(&"not erased, and nothing was written"));
    }
    let mut shown = 0;
    let mut progress = |done: u64| {
        let tenth = done * 10 / (2 * len);
        if all && tenth > shown {
            shown = tenth;
            // Nothing depends on it.
            let _ = say(format_args!("{}0%", shown));
        }
    };
    // Eschatology first. If this is cut short, the store still says what it is,
    // and the next run does all of it.
    let erased = match &eschatology {
        Some(part) => part.erase(part.len, &mut |_| {}),
        None => Ok(()),
    };
    erased
        .and_then(|()| part.erase(len, &mut progress))
        .map_err(|e| of(&format!("only a part may be erased: {e}. Run it again")))?;
    say(format_args!("Erased, and read back."))?;
    if !all {
        say(format_args!(
            "What is left of the volume can't be opened without the part that was erased.\n\
             Data from before the volume was made may be left too, and may be readable."
        ))?;
    }
    say(format_args!(
        "An older image of this disk still has everything, and whoever has it and the \
         passphrase can read it.\n\
         A flash drive or an SD card may keep old copies of what was written over."
    ))?;
    say(format_args!(
        "Before you give the disk away, {}use the drive's own erase function.",
        if all {
            ""
        } else {
            "run this with --whole, and "
        }
    ))
}

/// Says what is in the store's partition of `disk`, and reads only.
pub fn look(disk: &Path) -> Result<Holds, String> {
    holds(&mut Part::open(disk)?)
}

/// Says what is in the partition, and reads only.
fn holds(part: &mut Part) -> Result<Holds, String> {
    let mut work = Box::new(Work::NEW);
    let probe = match mount::probe(part, &mut work) {
        Ok(p) => p,
        // Too small for a volume.
        Err(Error::Invalid) => return Ok(Holds::Foreign),
        Err(e) => return Err(format!("the partition can't be read: {e:?}")),
    };
    match probe {
        Probe::Empty => return Ok(Holds::Empty),
        Probe::Foreign => return Ok(Holds::Foreign),
        Probe::Formatted => {}
    }
    match mount::records(part, &mut work) {
        // Each is of the version that encrypts, or damaged.
        Ok([a, b]) => Ok(match a.or(b) {
            Some(shown) => Holds::Encrypted(shown.uuid),
            None => Holds::Foreign,
        }),
        Err(Error::Unsupported) => Ok(Holds::OtherVersion),
        Err(e) => Err(format!("the partition can't be read: {e:?}")),
    }
}

/// A partition in an image file: the store's, or eschatology.
pub struct Part {
    file: File,
    /// Where it starts in the file, and its length, both in octets.
    first: u64,
    len: u64,
}

impl Part {
    /// The one on `disk`, to read.
    pub fn open(disk: &Path) -> Result<Self, String> {
        let p = image::partition(disk, Guid::ASPIS_STORE)?;
        let file = File::open(disk).map_err(|e| format!("{}: {e}", disk.display()))?;
        Ok(Self::new(file, p))
    }

    fn new(file: File, p: Partition) -> Self {
        Self {
            file,
            first: p.first * SECTOR_SIZE as u64,
            len: p.sectors() * SECTOR_SIZE as u64,
        }
    }

    /// Writes zeros over the first `len` octets, and reads them back.
    /// `progress` gets how many octets were written or read, of twice `len`.
    fn erase(&self, len: u64, progress: &mut dyn FnMut(u64)) -> Result<(), String> {
        let len = len.min(self.len);
        let zeros = vec![0; PIECE];
        let mut piece = vec![0; PIECE];
        for reads in [false, true] {
            for at in (0..len).step_by(PIECE) {
                let n = (len - at).min(PIECE as u64) as usize;
                let done = if reads {
                    self.file.read_exact_at(&mut piece[..n], self.first + at)
                } else {
                    self.file.write_all_at(&zeros[..n], self.first + at)
                };
                done.map_err(|e| e.to_string())?;
                if piece[..n] != zeros[..n] {
                    return Err(format!("octets {at} to {} aren't zeros", at + n as u64 - 1));
                }
                progress(if reads { len } else { 0 } + at + n as u64);
            }
            self.file.sync_all().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// For the store's look at what is there. It is never written to this way.
impl BlockDevice for Part {
    fn blocks(&self) -> u64 {
        self.len / BLOCK_SIZE as u64
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        let at = self.first + block * BLOCK_SIZE as u64;
        self.file
            .read_exact_at(&mut into.0, at)
            .map_err(|_| IoError::Device)
    }

    fn write(&mut self, _: u64, _: &Block) -> Result<(), IoError> {
        Err(IoError::Device)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        Err(IoError::Device)
    }
}

#[cfg(test)]
pub mod tests {
    use std::fs;
    use std::ops::Range;
    use std::sync::atomic::{AtomicU32, Ordering};

    use aspis_gpt::{BACK_SECTORS, FRONT_SECTORS, NewPartition};
    use aspis_store::format::root::SLOTS;
    use aspis_store::numbers::{Answer, Numbers, PREFIX_LEN, Source};
    use aspis_store::{KEY_LEN, LOCK_LEN};

    use super::*;
    use crate::store_disk;

    /// What the node stored, as far as a search of the disk can tell.
    const STORED: &[u8] = b"a record that the node stored";
    /// Where it is in the partition: behind the part with the locks.
    const STORED_AT: usize = 300 * BLOCK_SIZE + 77;
    pub const KEY: [u8; KEY_LEN] = [0x5b; KEY_LEN];
    const LOCK: [u8; LOCK_LEN] = [0xc4; LOCK_LEN];
    const LOCKS: Range<usize> = 0..DATA_START as usize * BLOCK_SIZE;

    /// An image file of this test's own, which goes when it ends.
    pub struct Disk(pub PathBuf);

    impl Disk {
        /// One with a store partition of 8 MiB, and `STORED` in it. All that
        /// isn't in that partition is as an installed disk has it.
        fn new(name: &str) -> Self {
            let dir = format!("aspis-erase-{}-{name}", std::process::id());
            let dir = std::env::temp_dir().join(dir);
            fs::create_dir_all(&dir).unwrap();
            let disk = Self(dir.join("disk.img"));
            image::for_test(&disk.0, b"what the boot partition holds", 8);
            disk.put(STORED_AT, STORED);
            disk
        }

        /// One with an encrypted volume.
        pub fn encrypted(name: &str) -> Self {
            /// One prefix for each volume, and no other volume's, since all
            /// have one key.
            struct Prefix;
            impl Source for Prefix {
                fn ask(&mut self, sealed: Option<u32>) -> Answer {
                    static NEXT: AtomicU32 = AtomicU32::new(1);
                    if sealed.is_some() {
                        return Answer::Keep;
                    }
                    let mut prefix = [0; PREFIX_LEN];
                    let next = NEXT.fetch_add(1, Ordering::Relaxed);
                    prefix[..4].copy_from_slice(&next.to_be_bytes());
                    Answer::New(prefix)
                }
            }
            /// The partition, with writes.
            struct Writes(Part);
            impl BlockDevice for Writes {
                fn blocks(&self) -> u64 {
                    self.0.blocks()
                }
                fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
                    self.0.read(block, into)
                }
                fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
                    let at = self.0.first + block * BLOCK_SIZE as u64;
                    self.0
                        .file
                        .write_all_at(&from.0, at)
                        .map_err(|_| IoError::Device)
                }
                fn flush(&mut self) -> Result<(), IoError> {
                    Ok(())
                }
            }
            let disk = Self::new(name);
            let mut numbers = Numbers::new(Prefix).unwrap();
            let mut work = Box::new(Work::NEW);
            let mut part = Writes(disk.part());
            mount::format(&mut part, &mut work, uuid(), &KEY, &LOCK, &mut numbers).unwrap();
            disk
        }

        /// Gives it so many partitions of 2 MiB for copies of crashed
        /// servers, behind the others. No place fits in them, and that is
        /// nothing to this command.
        fn add_eschatology(&self, partitions: u64) {
            const TWO_MIB: u64 = (2 << 20) / SECTOR_SIZE as u64;
            let part = |kind, unique, first, last| NewPartition {
                kind,
                unique: Guid::new(unique),
                first,
                last,
                attributes: 0,
                name: "",
            };
            let mut parts = Vec::new();
            for (unique, kind) in [(1, Guid::EFI_SYSTEM), (2, Guid::ASPIS_STORE)] {
                let p = image::partition(&self.0, kind).unwrap();
                parts.push(part(kind, unique, p.first, p.last));
            }
            let mut first = parts[1].last + 1;
            for n in 0..partitions {
                let last = first + TWO_MIB - 1;
                parts.push(part(
                    Guid::ASPIS_ESCHATOLOGY,
                    3 + u128::from(n),
                    first,
                    last,
                ));
                first = last + 1;
            }
            let sectors = first + TWO_MIB;
            let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
            let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
            aspis_gpt::write(sectors, Guid::new(7), &parts, &mut front, &mut back).unwrap();
            let file = OpenOptions::new().write(true).open(&self.0).unwrap();
            file.set_len(sectors * SECTOR_SIZE as u64).unwrap();
            file.write_all_at(&front, 0).unwrap();
            let end = (sectors - BACK_SECTORS as u64) * SECTOR_SIZE as u64;
            file.write_all_at(&back, end).unwrap();
        }

        fn part(&self) -> Part {
            let p = image::partition(&self.0, Guid::ASPIS_STORE).unwrap();
            let file = OpenOptions::new().read(true).write(true).open(&self.0);
            Part::new(file.unwrap(), p)
        }

        /// Puts octets in the store's partition.
        fn put(&self, at: usize, octets: &[u8]) {
            let part = self.part();
            part.file
                .write_all_at(octets, part.first + at as u64)
                .unwrap();
        }

        /// Flips bits of an octet of the partition.
        fn flip(&self, at: usize, bits: u8) {
            let octet = store_disk::partition(&self.0).unwrap()[at];
            self.put(at, &[octet ^ bits]);
        }

        fn read(&self) -> Vec<u8> {
            fs::read(&self.0).unwrap()
        }

        fn erase(&self, whole: bool, typed: &str) -> (Result<(), String>, String) {
            let mut out = Vec::new();
            let done = erase_node(&self.0, whole, &mut typed.as_bytes(), &mut out);
            (done, String::from_utf8(out).unwrap())
        }

        /// Erases it, and checks that `zeros` of the partition are zeros now,
        /// and that every other octet of the disk is as it was.
        fn erases(&self, whole: bool, zeros: Range<usize>) -> String {
            let first = self.part().first as usize;
            let mut want = self.read();
            want[first..][zeros].fill(0);
            let (done, out) = self.erase(whole, "erase\n");
            assert_eq!(done, Ok(()), "{out}");
            assert!(self.read() == want, "{out}");
            assert!(out.contains("Erased, and read back."), "{out}");
            assert!(out.contains("An older image of this disk"), "{out}");
            assert!(out.contains("the drive's own erase function"), "{out}");
            assert_eq!(out.contains("with --whole"), !self.is_clear(), "{out}");
            out
        }

        fn is_clear(&self) -> bool {
            let octets = store_disk::partition(&self.0).unwrap();
            octets.iter().all(|&o| o == 0)
        }

        fn has(&self, octets: &[u8]) -> bool {
            let all = self.read();
            all.windows(octets.len()).any(|w| w == octets)
        }
    }

    impl Drop for Disk {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn uuid() -> Uuid {
        let mut octets = [0x11; 16];
        (octets[6], octets[8]) = (0x41, 0x91);
        Uuid::from_octets(octets)
    }

    const WHOLE: Range<usize> = 0..8 << 20;

    /// The locks go, wherever a copy of them was, and what they opened stays
    /// unless somebody asks for more.
    #[test]
    fn an_encrypted_volume_loses_its_locks() {
        let disk = Disk::encrypted("locks");
        assert!(disk.has(&LOCK) && disk.has(STORED));
        assert_eq!(holds(&mut disk.part()), Ok(Holds::Encrypted(uuid())));
        let out = disk.erases(false, LOCKS);
        assert!(!disk.has(&LOCK) && disk.has(STORED));
        assert!(out.contains(&format!("an encrypted ASPIS volume, {}", uuid())));
        assert!(out.contains("8388608 octets (8 MiB)"), "{out}");
        assert!(
            out.contains("Data from before the volume was made"),
            "{out}"
        );
        // The next start would find a new disk. Another run of this command
        // can't tell what is behind the zeros, so it erases it all.
        assert_eq!(holds(&mut disk.part()), Ok(Holds::Empty));
        let out = disk.erases(false, WHOLE);
        assert!(out.contains("maybe older data further on"), "{out}");
        assert!(!disk.has(STORED));
    }

    #[test]
    fn an_encrypted_volume_goes_as_a_whole_if_asked_to() {
        let disk = Disk::encrypted("whole");
        let out = disk.erases(true, WHOLE);
        assert!(!disk.has(&LOCK) && !disk.has(STORED) && disk.is_clear());
        assert!(out.contains("50%") && out.contains("100%"), "{out}");
    }

    /// One root record is damaged: the other says that it is encrypted.
    #[test]
    fn a_volume_with_one_record_is_still_one() {
        for (n, slot) in SLOTS.into_iter().enumerate() {
            let disk = Disk::encrypted(&format!("one-{n}"));
            disk.flip(slot as usize * BLOCK_SIZE + 100, 1);
            assert_eq!(holds(&mut disk.part()), Ok(Holds::Encrypted(uuid())));
            disk.erases(false, LOCKS);
            assert!(!disk.has(&LOCK));
        }
    }

    /// Whatever may be readable is erased as a whole, without `--whole`.
    #[test]
    fn anything_else_goes_as_a_whole() {
        // An earlier build's volume: the same but for its algorithm, 1, which
        // was open. In one of the records, that is enough.
        for slots in [&SLOTS[..], &SLOTS[..1], &SLOTS[1..]] {
            let disk = Disk::encrypted("open");
            for &slot in slots {
                disk.flip(slot as usize * BLOCK_SIZE + 13, 3);
                disk.flip(slot as usize * BLOCK_SIZE + 100, 1);
            }
            assert_eq!(holds(&mut disk.part()), Ok(Holds::OtherVersion));
            disk.erases(false, WHOLE);
        }
        // A volume with both records damaged.
        let disk = Disk::encrypted("damaged");
        for slot in SLOTS {
            disk.flip(slot as usize * BLOCK_SIZE + 100, 1);
        }
        assert_eq!(holds(&mut disk.part()), Ok(Holds::Foreign));
        disk.erases(false, WHOLE);
        // Another system's, and an empty start with data behind it.
        let disk = Disk::new("foreign");
        store_disk::put_something_else(&disk.0).unwrap();
        assert_eq!(holds(&mut disk.part()), Ok(Holds::Foreign));
        disk.erases(false, WHOLE);
        let disk = Disk::new("empty");
        assert_eq!(holds(&mut disk.part()), Ok(Holds::Empty));
        disk.erases(false, WHOLE);
        assert!(!disk.has(STORED));
    }

    /// Eschatology goes as a whole, with its head, whatever becomes of the
    /// store. More than one such partition is somebody's mistake, and then
    /// nothing is written.
    #[test]
    fn eschatology_goes_too() {
        const COPY: &[u8] = b"what a copy of the storage server holds";
        for whole in [false, true] {
            let disk = Disk::encrypted(&format!("copies-{whole}"));
            disk.add_eschatology(1);
            let p = image::partition(&disk.0, Guid::ASPIS_ESCHATOLOGY).unwrap();
            let copies = p.first as usize * SECTOR_SIZE..(p.last as usize + 1) * SECTOR_SIZE;
            let file = OpenOptions::new().write(true).open(&disk.0).unwrap();
            // Its head's two pages, and the end.
            for at in [
                copies.start,
                copies.start + (512 << 10),
                copies.end - COPY.len(),
            ] {
                file.write_all_at(COPY, at as u64).unwrap();
            }
            let before = disk.read();
            let (done, out) = disk.erase(whole, "no\n");
            assert!(done.is_err() && disk.read() == before);
            let says = "Eschatology, the partition that is set aside for copies of crashed \
                        servers' memory, has 2097152 octets (2 MiB). All of it goes too.";
            assert!(out.contains(says), "{out}");
            let mut want = before;
            want[copies].fill(0);
            let store = disk.part().first as usize;
            want[store..][if whole { WHOLE } else { LOCKS }].fill(0);
            assert_eq!(disk.erase(whole, "erase\n").0, Ok(()));
            assert!(disk.read() == want && !disk.has(COPY) && !disk.has(&LOCK));
        }
        let disk = Disk::encrypted("copies-twice");
        disk.add_eschatology(2);
        let before = disk.read();
        let e = disk.erase(true, "erase\n").0.unwrap_err();
        assert!(e.contains("ambiguous"), "{e}");
        assert!(disk.read() == before);
    }

    /// Only the word does it.
    #[test]
    fn nothing_is_written_without_the_word() {
        let disk = Disk::encrypted("word");
        let before = disk.read();
        for typed in [
            "",
            "\n",
            "y\n",
            "yes\n",
            "Erase\n",
            " erase\n",
            "erase it\n",
        ] {
            let (done, out) = disk.erase(true, typed);
            let e = done.unwrap_err();
            assert!(e.contains("nothing was written"), "{e}");
            assert!(out.contains("Everything on it will be lost"), "{out}");
            assert!(disk.read() == before);
        }
        // A terminal of another system's ends its lines in another way.
        assert_eq!(disk.erase(false, "erase\r\n").0, Ok(()));
    }

    /// What has no such partition, or is no file, is left alone.
    #[test]
    fn other_disks_are_refused() {
        let disk = Disk::new("others");
        let other = disk.0.with_file_name("other.img");
        fs::write(&other, vec![7; 1 << 20]).unwrap();
        let mut asks = &b"erase\n"[..];
        let mut out = Vec::new();
        for path in [&other, disk.0.parent().unwrap(), &other.join("none")] {
            assert!(erase_node(path, true, &mut asks, &mut out).is_err());
        }
        let e = erase_node(Path::new("/dev/null"), true, &mut asks, &mut out).unwrap_err();
        assert!(e.contains("isn't an image file"), "{e}");
        assert!(out.is_empty());
        assert!(fs::read(&other).unwrap() == vec![7; 1 << 20]);
    }

    #[test]
    fn options() {
        let parse = |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert_eq!(parse("d.img"), Ok(("d.img".into(), false)));
        assert_eq!(parse("--whole d.img"), Ok(("d.img".into(), true)));
        for bad in ["", "--whole", "a b", "a --yes"] {
            assert!(parse(bad).unwrap_err().contains(USAGE), "{bad}");
        }
    }
}
