// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk image: a GUID Partition Table (GPT), the EFI system partition
//! (ESP) and an empty store partition (ADR 0077, rule 9; ADR 0035, rule 6).
//!
//! ```text
//! cargo xtask image [options]    build, and write build/<flavor>/aspis.img
//!
//! --test-build                   of a test build
//! --direct                       aspis.efi boots from the firmware
//! --args "<args>"                kernel arguments, through GRUB
//! --resolution <w>x<h>           GRUB sets this video mode
//! --store-size <MiB>             the store partition's size (default 64)
//! ```
//!
//! The image depends on nothing but the images in it and these options (ADR
//! 0038, rule 1): its GUIDs, the FAT volume's serial number and every
//! file's time are fixed. The GUIDs name this image, not a disk: every copy
//! has the same. The storage server gives each volume a UUID of its own
//! when it formats the partition (ADR 0077, rule 9).
//!
//! **A production image with a store partition asks for the disk's passphrase at
//! every start,** on the screen and the serial line. Nobody can reset a
//! forgotten one, and everything on that disk is lost then
//! (`docs/design/a-forgotten-passphrase.md`).
//!
//! `cargo xtask run --gpt` boots such an image, a new one for each run, and
//! `run --disk` one that is there already ([`rewrite_esp`]). `cargo xtask
//! test` boots the ESP alone, without a partition table, but for the runs of
//! the storage server (`boot_test`).

use crate::{Flavor, build, esp, fail, source_date_epoch};
use aspis_gpt::{
    BACK_SECTORS, FRONT_SECTORS, Guid, NewPartition, Partition, ReadError, SECTOR_SIZE, Scratch,
    Sector, SectorReader,
};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::FileExt,
    path::Path,
};

/// The GUIDs of ASPIS's image and its partitions, random once and fixed
/// since (ADR 0038, rule 1).
const DISK: Guid = Guid::new(0xd1c7dde5_402b_43d3_b1fe_bd562bbfd9ee);
const ESP: Guid = Guid::new(0x3c643cf3_ed33_4914_adc4_d2f2c452c4b3);
const STORE: Guid = Guid::new(0xde1dae05_f126_4323_9127_2d8f6fab5bc8);

const MIB: u64 = 1 << 20;
/// Partitions start at whole MiB, so the store's 4 KiB blocks, and the
/// erase blocks of an SD (Secure Digital) card, are whole.
const ALIGN: u64 = MIB / SECTOR_SIZE as u64;

/// The sizes of the store partition, in MiB: the least is a volume's least
/// (2,048 blocks of 4 KiB), and the most is 1 TiB.
const STORE_MIB: std::ops::RangeInclusive<u64> = 8..=1 << 20;
pub const DEFAULT_STORE_MIB: u64 = 64;

/// Reads `--store-size`'s value.
pub fn store_size(value: &str) -> Result<u64, String> {
    let mib = value.parse().ok().filter(|m| STORE_MIB.contains(m));
    mib.ok_or(format!(
        "bad --store-size {value}; use {} to {} MiB",
        STORE_MIB.start(),
        STORE_MIB.end()
    ))
}

/// `cargo xtask image`.
pub fn run(args: &[String]) {
    let (flavor, boot, store) = parse(args).unwrap_or_else(|e| fail(e));
    let images = build(flavor);
    let out = images.join("aspis.img");
    write(&out, &images, &boot, store);
    let len = fs::metadata(&out).unwrap().len();
    eprintln!("xtask: wrote {} ({} MiB)", out.display(), len / MIB);
}

fn parse(args: &[String]) -> Result<(Flavor, esp::Boot, u64), String> {
    let mut flavor = Flavor::Production;
    let mut boot = esp::Boot::default();
    let mut store = DEFAULT_STORE_MIB;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--test-build" => flavor = Flavor::Test,
            "--direct" => boot.direct = true,
            "--args" => boot.args = value()?.clone(),
            "--resolution" => boot.resolution = Some(esp::resolution(value()?)?),
            "--store-size" => store = store_size(value()?)?,
            other => return Err(format!("unknown option {other}")),
        }
    }
    boot.check()?;
    Ok((flavor, boot, store))
}

/// Writes the disk image that boots `images`, with a store partition of
/// `store` MiB. The ESP's own image, which it is made of, stays beside it.
pub fn write(out: &Path, images: &Path, boot: &esp::Boot, store: u64) {
    let esp = out.with_extension("esp.img");
    let fixed = esp::Fixed {
        epoch: source_date_epoch(),
        first: ALIGN,
    };
    esp::write(&esp, images, boot, Some(&fixed));
    assemble(out, &esp, store).unwrap_or_else(|e| fail(format!("{}: {e}", out.display())));
}

/// Has the disk image `disk` boot what is in its ESP with `boot`'s arguments
/// from now on. They are in GRUB's menu there. Nothing outside the ESP is
/// written, so a volume on the disk stays as it is.
pub fn rewrite_esp(disk: &Path, boot: &esp::Boot) -> Result<(), String> {
    if boot.direct {
        return Err("a disk that exists boots through GRUB, so it can't take --direct".into());
    }
    let esp = partition(disk, Guid::EFI_SYSTEM)?;
    esp::rewrite_menu(disk, esp.first * SECTOR_SIZE as u64, boot);
    Ok(())
}

/// The file `name` of what the disk image `disk` boots: `aspis.efi` or
/// `initfs.img`.
pub fn read(disk: &Path, name: &str) -> Result<Vec<u8>, String> {
    let esp = partition(disk, Guid::EFI_SYSTEM)?;
    esp::read(disk, esp.first * SECTOR_SIZE as u64, name)
}

/// The one partition of type `kind` on the disk image `disk`.
pub fn partition(disk: &Path, kind: Guid) -> Result<Partition, String> {
    let of = |e: &dyn std::fmt::Display| format!("{}: {e}", disk.display());
    any_partition(disk, kind)?.ok_or_else(|| of(&aspis_gpt::Error::NotFound))
}

/// The one of type `kind`, if the disk image `disk` has one. More than one is
/// an error.
pub fn any_partition(disk: &Path, kind: Guid) -> Result<Option<Partition>, String> {
    let of = |e: &dyn std::fmt::Display| format!("{}: {e}", disk.display());
    let file = File::open(disk).map_err(|e| of(&e))?;
    let sectors = file.metadata().map_err(|e| of(&e))?.len() / SECTOR_SIZE as u64;
    let mut reader = OnFile { file, sectors };
    match aspis_gpt::find(&mut reader, &mut Scratch::new(), kind) {
        Ok(found) => Ok(Some(found.partition)),
        Err(aspis_gpt::Error::NotFound) => Ok(None),
        Err(e) => Err(of(&e)),
    }
}

/// A disk image, read a sector at a time.
struct OnFile {
    file: File,
    sectors: u64,
}

impl SectorReader for OnFile {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        let at = lba * SECTOR_SIZE as u64;
        self.file.read_exact_at(into, at).map_err(|_| ReadError)
    }
}

/// Puts the table, the ESP and the empty store partition together. What is
/// zero is left a hole.
fn assemble(out: &Path, esp: &Path, store: u64) -> io::Result<()> {
    let mut from = File::open(esp)?;
    let esp_sectors = from.metadata()?.len().div_ceil(SECTOR_SIZE as u64);
    let esp_end = ALIGN + esp_sectors;
    let store_first = esp_end.next_multiple_of(ALIGN);
    let store_end = store_first + store * ALIGN;
    // The backup table has the last MiB, of which it takes 33 sectors.
    let sectors = store_end + ALIGN;
    let partitions = [
        NewPartition {
            kind: Guid::EFI_SYSTEM,
            unique: ESP,
            first: ALIGN,
            last: esp_end - 1,
            attributes: 0,
            name: "ESP",
        },
        NewPartition {
            kind: Guid::ASPIS_STORE,
            unique: STORE,
            first: store_first,
            last: store_end - 1,
            attributes: 0,
            name: "ASPIS store",
        },
    ];
    let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
    let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
    aspis_gpt::write(sectors, DISK, &partitions, &mut front, &mut back)
        .map_err(|e| io::Error::other(e.to_string()))?;

    // A new file, so nothing of an older image is left in the holes.
    match fs::remove_file(out) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let to = File::create_new(out)?;
    to.set_len(sectors * SECTOR_SIZE as u64)?;
    to.write_all_at(&front, 0)?;
    to.write_all_at(&back, (sectors - BACK_SECTORS as u64) * SECTOR_SIZE as u64)?;
    let mut at = ALIGN * SECTOR_SIZE as u64;
    let mut piece = vec![0; 64 << 10];
    loop {
        let n = from.read(&mut piece)?;
        if n == 0 {
            return Ok(());
        }
        if piece[..n].iter().any(|o| *o != 0) {
            to.write_all_at(&piece[..n], at)?;
        }
        at += n as u64;
    }
}

/// Writes a disk image whose ESP holds only `esp`, for a test. It boots
/// nothing.
#[cfg(test)]
pub fn for_test(out: &Path, esp: &[u8], store: u64) {
    let from = out.with_extension("esp.img");
    fs::write(&from, esp).unwrap();
    assemble(out, &from, store).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk(Vec<u8>);

    impl SectorReader for Disk {
        fn sectors(&self) -> u64 {
            (self.0.len() / SECTOR_SIZE) as u64
        }

        fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
            let at = lba as usize * SECTOR_SIZE;
            into.copy_from_slice(&self.0[at..at + SECTOR_SIZE]);
            Ok(())
        }
    }

    /// The image holds the ESP and an empty store where its table says, and
    /// a second one is the same, whatever file was there.
    #[test]
    fn an_image_holds_its_partitions() {
        let dir = std::env::temp_dir().join(format!("aspis-image-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (esp, out) = (dir.join("esp.img"), dir.join("aspis.img"));
        // An odd length, with a hole in it.
        let mut octets = vec![0; 3 * MIB as usize + 5 * SECTOR_SIZE];
        octets[..9].copy_from_slice(b"the start");
        let end = octets.len();
        octets[end - 7..].copy_from_slice(b"the end");
        fs::write(&esp, &octets).unwrap();
        assemble(&out, &esp, 8).unwrap();
        let first = fs::read(&out).unwrap();
        fs::write(&out, vec![0xa5; 40 * MIB as usize]).unwrap();
        assemble(&out, &esp, 8).unwrap();
        assert!(fs::read(&out).unwrap() == first);
        fs::remove_dir_all(&dir).unwrap();

        let mut disk = Disk(first);
        let mut part = |kind| {
            let found = aspis_gpt::find(&mut disk, &mut Scratch::new(), kind).unwrap();
            assert_eq!((found.disk, found.fell_back), (DISK, None));
            let p = found.partition;
            assert_eq!(p.first % ALIGN, 0);
            let at = p.first as usize * SECTOR_SIZE;
            let len = p.sectors() as usize * SECTOR_SIZE;
            disk.0[at..at + len].to_vec()
        };
        assert!(part(Guid::EFI_SYSTEM) == octets);
        let store = part(Guid::ASPIS_STORE);
        assert_eq!(store.len() as u64, 8 * MIB);
        assert!(store.iter().all(|o| *o == 0));
    }

    /// Other arguments change the ESP and nothing else, whatever the store's
    /// partition holds.
    #[test]
    fn other_arguments_change_the_esp_alone() {
        let dir = std::env::temp_dir().join(format!("aspis-rewrite-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (esp, disk) = (dir.join("esp.img"), dir.join("aspis.img"));
        let with = |args: &str| esp::Boot {
            args: args.into(),
            ..esp::Boot::default()
        };
        let fixed = esp::Fixed {
            epoch: "0".into(),
            first: ALIGN,
        };
        esp::only_menu(&esp, &with("one=1"), &fixed);
        assemble(&disk, &esp, 8).unwrap();
        let at = |kind| {
            let p = partition(&disk, kind).unwrap();
            let octets = |sector: u64| sector as usize * SECTOR_SIZE;
            octets(p.first)..octets(p.last + 1)
        };
        let (boots, store) = (at(Guid::EFI_SYSTEM), at(Guid::ASPIS_STORE));
        let mut before = fs::read(&disk).unwrap();
        before[store].fill(0xa5);
        fs::write(&disk, &before).unwrap();
        let menu = || esp::read_menu(&disk, boots.start as u64);
        assert!(menu().contains("/aspis/a/aspis.efi one=1\n"));

        rewrite_esp(&disk, &with("two=2 three=3")).unwrap();
        assert!(menu().contains("/aspis/a/aspis.efi two=2 three=3\n"));
        assert!(!menu().contains("one"));
        let after = fs::read(&disk).unwrap();
        assert_eq!(after.len(), before.len());
        assert!(after[boots.clone()] != before[boots.clone()]);
        assert!(after[..boots.start] == before[..boots.start]);
        assert!(after[boots.end..] == before[boots.end..]);

        // An ESP alone has no table that says where it is.
        assert!(rewrite_esp(&esp, &with("x")).is_err());
        let direct = esp::Boot {
            direct: true,
            ..esp::Boot::default()
        };
        assert!(rewrite_esp(&disk, &direct).is_err());
        assert!(fs::read(&disk).unwrap() == after);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options() {
        let parse = |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let (flavor, boot, store) = parse("--test-build --direct --store-size 8").unwrap();
        assert_eq!((flavor, boot.direct, store), (Flavor::Test, true, 8));
        for (args, why) in [
            ("--store-size 7", "bad --store-size 7"),
            ("--store-size 1048577", "bad --store-size"),
            ("--store-size x", "bad --store-size x"),
            ("--store-size", "needs a value"),
            ("--resolution 7", "bad --resolution"),
            ("--direct --args x", "can't pass --args"),
            ("--smp 4", "unknown option --smp"),
        ] {
            let e = parse(args).err().unwrap();
            assert!(e.contains(why), "{args}: {e}");
        }
    }
}
