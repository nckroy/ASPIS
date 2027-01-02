// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk image: a GUID Partition Table (GPT), the EFI system partition
//! (ESP) and an empty store partition (ADR 0077, rule 9; ADR 0035, rule 6).
//! A large one has eschatology behind the store, the partition that is set
//! aside for encrypted copies of crashed servers' memory (ADR 0098, rule 7;
//! `aspis-crash-copy`).
//!
//! ```text
//! cargo xtask image [options]    build, and write build/<flavor>/aspis.img
//!
//! --test-build                   of a test build
//! --direct                       aspis.efi boots from the firmware
//! --args "<args>"                kernel arguments, through GRUB
//! --resolution <w>x<h>           GRUB sets this video mode
//! --store-size <MiB>             the store partition's size (default 64)
//! --eschatology <places>         room for 0, 16 or 64 copies of crashed
//!                                servers, whatever the image's size
//! ```
//!
//! **How many places eschatology gets** goes by the size of the whole image,
//! with the partition itself. Its room is fixed once a disk is set up.
//!
//! | The image | Places | Eschatology |
//! |---|---|---|
//! | 15,000,000,000 octets or more, as a disk has that is sold as 16 GB | 64 | 513 MiB |
//! | 1 GiB or more | 16 | 129 MiB |
//! | Smaller, as the default one | None | There is none |
//!
//! It is empty, and has no head yet: for how many days copies are kept, a node
//! puts down there.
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
    path::{Path, PathBuf},
};

/// The GUIDs of ASPIS's image and its partitions, random once and fixed
/// since (ADR 0038, rule 1).
const DISK: Guid = Guid::new(0xd1c7dde5_402b_43d3_b1fe_bd562bbfd9ee);
const ESP: Guid = Guid::new(0x3c643cf3_ed33_4914_adc4_d2f2c452c4b3);
const STORE: Guid = Guid::new(0xde1dae05_f126_4323_9127_2d8f6fab5bc8);
const ESCHATOLOGY: Guid = Guid::new(0xf64e82f8_f020_4f27_8c49_274bca054ec3);

const MIB: u64 = 1 << 20;
/// Partitions start at whole MiB, so the store's 4 KiB blocks, and the
/// erase blocks of an SD (Secure Digital) card, are whole.
const ALIGN: u64 = MIB / SECTOR_SIZE as u64;

/// The sizes of the store partition, in MiB: the least is a volume's least
/// (2,048 blocks of 4 KiB), and the most is 1 TiB.
const STORE_MIB: std::ops::RangeInclusive<u64> = 8..=1 << 20;
pub const DEFAULT_STORE_MIB: u64 = 64;

/// The sizes of an image in octets, with eschatology in it, from which on that
/// has so many places. A disk that is sold as 16 GB has fewer octets than 16
/// GiB, often a little under 16,000,000,000.
const PLACES_FROM: [(u64, u64); 2] = [(64, 15_000_000_000), (16, 1 << 30)];
/// The places that `--eschatology` may ask for.
const PLACES: [u64; 3] = [0, 16, 64];

/// The MiB of eschatology with so many places: 1 for its own head, and 8 for
/// each place. A test compares them with `aspis-crash-copy`'s. None at all
/// without a place.
const fn eschatology_mib(places: u64) -> u64 {
    if places == 0 { 0 } else { 1 + 8 * places }
}

/// Reads `--eschatology`'s value.
fn eschatology(value: &str) -> Result<u64, String> {
    let places = value.parse().ok().filter(|n| PLACES.contains(n));
    places.ok_or(format!("bad --eschatology {value}; use 0, 16 or 64 places"))
}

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
    let Asked {
        flavor,
        boot,
        store,
        places,
    } = parse(args).unwrap_or_else(|e| fail(e));
    let images = build(flavor);
    let out = images.join("aspis.img");
    write_with(&out, &esp_of(&out), &images, &boot, store, places);
    let len = fs::metadata(&out).unwrap().len();
    eprintln!("xtask: wrote {} ({} MiB)", out.display(), len / MIB);
}

/// What somebody asks `cargo xtask image` for.
struct Asked {
    flavor: Flavor,
    boot: esp::Boot,
    /// The store partition's MiB.
    store: u64,
    /// Eschatology's places, or None for what the image's size gives.
    places: Option<u64>,
}

fn parse(args: &[String]) -> Result<Asked, String> {
    let mut places = None;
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
            "--eschatology" => places = Some(eschatology(value()?)?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    boot.check()?;
    Ok(Asked {
        flavor,
        boot,
        store,
        places,
    })
}

/// Writes the disk image that boots `images`, with a store partition of
/// `store` MiB, and eschatology as its size asks for. The ESP's own image,
/// which it is made of, stays beside it.
pub fn write(out: &Path, images: &Path, boot: &esp::Boot, store: u64) {
    write_from(out, &esp_of(out), images, boot, store);
}

/// Where the ESP's own image lies beside a disk image.
fn esp_of(out: &Path) -> PathBuf {
    out.with_extension("esp.img")
}

/// The same with the ESP's own image in the file `esp`.
pub fn write_from(out: &Path, esp: &Path, images: &Path, boot: &esp::Boot, store: u64) {
    write_with(out, esp, images, boot, store, None);
}

/// The same with so many places in eschatology, if `places` says it.
fn write_with(
    out: &Path,
    esp: &Path,
    images: &Path,
    boot: &esp::Boot,
    store: u64,
    places: Option<u64>,
) {
    new_esp(esp, images, boot);
    assemble(out, esp, store, places).unwrap_or_else(|e| fail(format!("{}: {e}", out.display())));
}

fn new_esp(esp: &Path, images: &Path, boot: &esp::Boot) {
    let fixed = esp::Fixed {
        epoch: source_date_epoch(),
        first: ALIGN,
    };
    esp::write(esp, images, boot, Some(&fixed));
}

/// Has the disk image `disk` boot `images` from now on. **All of its ESP is
/// written over,** with zeros too, so nothing is left there of what it booted
/// before. The rest of the disk stays as it is. The new ESP's own image is
/// left in the file `esp`.
pub fn replace_esp(disk: &Path, esp: &Path, images: &Path, boot: &esp::Boot) -> Result<(), String> {
    new_esp(esp, images, boot);
    put_esp(disk, esp)
}

/// Writes the file `esp` over the ESP of `disk`, and reads it back.
fn put_esp(disk: &Path, esp: &Path) -> Result<(), String> {
    let place = partition(disk, Guid::EFI_SYSTEM)?;
    let of = |e: io::Error| format!("the first partition of {}: {e}", disk.display());
    let from = File::open(esp).map_err(of)?;
    let len = from.metadata().map_err(of)?.len();
    let room = place.sectors() * SECTOR_SIZE as u64;
    if len != room {
        return Err(format!(
            "{}: its first partition has {room} octets, and the new one {len}",
            disk.display()
        ));
    }
    let to = File::options().read(true).write(true).open(disk);
    let to = to.map_err(of)?;
    let start = place.first * SECTOR_SIZE as u64;
    let mut piece = vec![0; MIB as usize];
    let mut back = piece.clone();
    let mut each = |go: &mut dyn FnMut(&mut [u8], u64) -> io::Result<()>| {
        (0..len).step_by(piece.len()).try_for_each(|at| {
            let n = piece.len().min((len - at) as usize);
            from.read_exact_at(&mut piece[..n], at)?;
            go(&mut piece[..n], start + at)
        })
    };
    each(&mut |octets, at| to.write_all_at(octets, at)).map_err(of)?;
    to.sync_all().map_err(of)?;
    each(&mut |octets, at| {
        let back = &mut back[..octets.len()];
        to.read_exact_at(back, at)?;
        match back == octets {
            true => Ok(()),
            false => Err(io::Error::other("it isn't what was written")),
        }
    })
    .map_err(of)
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

/// The sectors of an image whose store ends before `store_end`, with so many
/// places in eschatology. The backup table has the last MiB, of which it takes
/// 33 sectors.
fn sectors_with(store_end: u64, places: u64) -> u64 {
    store_end + (eschatology_mib(places) + 1) * ALIGN
}

/// How many places eschatology gets behind such a store, by the whole image's
/// size.
fn places_for(store_end: u64) -> u64 {
    let size = |places| sectors_with(store_end, places) * SECTOR_SIZE as u64;
    let fits = PLACES_FROM
        .iter()
        .find(|(places, from)| size(*places) >= *from);
    fits.map_or(0, |(places, _)| *places)
}

/// Puts the table, the ESP, the empty store partition and, if it has any
/// places, an empty eschatology together. What is zero is left a hole.
fn assemble(out: &Path, esp: &Path, store: u64, places: Option<u64>) -> io::Result<()> {
    let mut from = File::open(esp)?;
    let esp_sectors = from.metadata()?.len().div_ceil(SECTOR_SIZE as u64);
    let esp_end = ALIGN + esp_sectors;
    let store_first = esp_end.next_multiple_of(ALIGN);
    let store_end = store_first + store * ALIGN;
    let places = places.unwrap_or_else(|| places_for(store_end));
    let sectors = sectors_with(store_end, places);
    let mut partitions = vec![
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
    if places != 0 {
        partitions.push(NewPartition {
            kind: Guid::ASPIS_ESCHATOLOGY,
            unique: ESCHATOLOGY,
            first: store_end,
            last: store_end + eschatology_mib(places) * ALIGN - 1,
            attributes: 0,
            name: "eschatology",
        });
    }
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
    assemble(out, &from, store, None).unwrap();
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
        assemble(&out, &esp, 8, None).unwrap();
        let first = fs::read(&out).unwrap();
        fs::write(&out, vec![0xa5; 40 * MIB as usize]).unwrap();
        assemble(&out, &esp, 8, None).unwrap();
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

    /// An image of the default size is octet for octet what it was before there
    /// was a partition for copies: this digest is from then.
    #[test]
    fn the_default_image_is_what_it_was() {
        use sha2::Digest;
        let dir = std::env::temp_dir().join(format!("aspis-default-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("aspis.img");
        for_test(&out, &[0x5a; 3 << 20], DEFAULT_STORE_MIB);
        let octets = fs::read(&out).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let digest: Vec<u8> = sha2::Sha256::digest(&octets).to_vec();
        let digest: String = digest.iter().map(|o| format!("{o:02x}")).collect();
        assert_eq!(
            (octets.len() as u64, &digest[..]),
            (
                69 * MIB,
                "a0ea84455e57175315df8ee990ac6b5d09f9a8a6272148a771dd2b2d913b304d"
            )
        );
    }

    /// How large eschatology is goes by the image's size: no octet less than the
    /// thresholds, and by hand whatever somebody asks for. The files are sparse.
    #[test]
    fn eschatology_goes_by_the_images_size() {
        use aspis_crash_copy::{Eschatology, Failed, Medium, eschatology::partition_len};
        struct Nothing;
        impl Medium for Nothing {
            fn read(&mut self, _: u64, _: &mut [u8]) -> Result<(), Failed> {
                Err(Failed)
            }
            fn write(&mut self, _: u64, _: &[u8]) -> Result<(), Failed> {
                Err(Failed)
            }
            fn flush(&mut self) -> Result<(), Failed> {
                Err(Failed)
            }
        }
        for places in &PLACES[1..] {
            assert_eq!(eschatology_mib(*places) * MIB, partition_len(*places));
        }

        let dir = std::env::temp_dir().join(format!("aspis-eschatology-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (esp, out) = (dir.join("esp.img"), dir.join("aspis.img"));
        fs::write(&esp, [0x5a; 1 << 20]).unwrap();
        // The image's size, its places, and how many sectors lie between the
        // store and the backup table's MiB.
        let image = |store, by_hand| {
            assemble(&out, &esp, store, by_hand).unwrap();
            let size = fs::metadata(&out).unwrap().len();
            let store = partition(&out, Guid::ASPIS_STORE).unwrap();
            let found = any_partition(&out, Guid::ASPIS_ESCHATOLOGY).unwrap();
            let places = found.map_or(0, |p| {
                assert_eq!((p.first, p.first % ALIGN), (store.last + 1, 0));
                let length = p.sectors() * SECTOR_SIZE as u64;
                let places = Eschatology::new(&mut Nothing, length).unwrap().places() as u64;
                assert_eq!(length, partition_len(places));
                // It is empty.
                let mut head = vec![1; MIB as usize];
                let file = File::open(&out).unwrap();
                file.read_exact_at(&mut head, p.first * SECTOR_SIZE as u64)
                    .unwrap();
                assert!(head.iter().all(|o| *o == 0));
                places
            });
            let end = size / SECTOR_SIZE as u64 - ALIGN;
            assert_eq!(end - store.last - 1, eschatology_mib(places) * ALIGN);
            (size, places)
        };
        // Beside the store there are 3 MiB, and the partition.
        let least_16 = 1024 - 3 - eschatology_mib(16);
        assert_eq!(image(least_16, None), (1 << 30, 16));
        assert_eq!(
            image(least_16 - 1, None),
            ((1023 - eschatology_mib(16)) * MIB, 0)
        );
        // 15,000,000,000 octets are 14,305.1 MiB.
        let least_64 = 14_306 - 3 - eschatology_mib(64);
        assert_eq!(image(least_64, None), (14_306 * MIB, 64));
        assert_eq!(
            image(least_64 - 1, None),
            (
                (14_305 - eschatology_mib(64) + eschatology_mib(16)) * MIB,
                16
            )
        );
        assert_eq!(image(DEFAULT_STORE_MIB, None), (67 * MIB, 0));
        // By hand.
        for places in PLACES {
            for store in [8, least_64] {
                let size = (store + 3 + eschatology_mib(places)) * MIB;
                assert_eq!(image(store, Some(places)), (size, places));
            }
        }
        fs::remove_dir_all(&dir).unwrap();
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
        assemble(&disk, &esp, 8, None).unwrap();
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

    /// Another ESP takes the place of the whole old one, zeros too, and
    /// nothing else changes.
    #[test]
    fn another_esp_leaves_nothing_of_the_old_one() {
        let dir = std::env::temp_dir().join(format!("aspis-replace-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (esp, disk) = (dir.join("esp.img"), dir.join("aspis.img"));
        let len = 3 * MIB as usize + 5 * SECTOR_SIZE;
        for_test(&disk, &vec![0xa5; len], 8);
        let mut before = fs::read(&disk).unwrap();
        let place = partition(&disk, Guid::ASPIS_STORE).unwrap();
        let store = place.first as usize * SECTOR_SIZE;
        before[store..store + 9].copy_from_slice(b"the store");
        fs::write(&disk, &before).unwrap();

        // Another size, a sector more or less, is refused first.
        for other in [len - SECTOR_SIZE, len + SECTOR_SIZE] {
            fs::write(&esp, vec![1; other]).unwrap();
            assert!(put_esp(&disk, &esp).is_err());
            assert!(fs::read(&disk).unwrap() == before);
        }
        let mut new = vec![0; len];
        new[7] = 7;
        new[len - 1] = 9;
        fs::write(&esp, &new).unwrap();
        put_esp(&disk, &esp).unwrap();
        let place = partition(&disk, Guid::EFI_SYSTEM).unwrap();
        let start = place.first as usize * SECTOR_SIZE;
        before[start..start + len].copy_from_slice(&new);
        assert!(fs::read(&disk).unwrap() == before);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options() {
        let parse = |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        let asked = parse("--test-build --direct --store-size 8").unwrap();
        assert_eq!(
            (asked.flavor, asked.boot.direct, asked.store),
            (Flavor::Test, true, 8)
        );
        assert_eq!(asked.places, None);
        for places in PLACES {
            let asked = parse(&format!("--eschatology {places}")).unwrap();
            assert_eq!((asked.store, asked.places), (64, Some(places)));
        }
        for (args, why) in [
            ("--store-size 7", "bad --store-size 7"),
            ("--store-size 1048577", "bad --store-size"),
            ("--store-size x", "bad --store-size x"),
            ("--store-size", "needs a value"),
            ("--eschatology 17", "bad --eschatology 17; use 0, 16 or 64"),
            ("--eschatology -1", "bad --eschatology"),
            ("--eschatology", "needs a value"),
            ("--resolution 7", "bad --resolution"),
            ("--direct --args x", "can't pass --args"),
            ("--smp 4", "unknown option --smp"),
        ] {
            let e = parse(args).err().unwrap();
            assert!(e.contains(why), "{args}: {e}");
        }
    }
}
