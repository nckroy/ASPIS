// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the stub does with each disk, over model disks, which have no way to
//! be written to, and a scripted console.
//!
//! The volumes are real ones, and so is each derivation, at the least cost
//! that a product accepts: 64 MiB and one pass.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aspis_crypto::argon2::Memory;
use aspis_gpt::{BACK_SECTORS, FRONT_SECTORS, Guid, NewPartition, ReadError, SECTOR_SIZE, write};
use aspis_seal::disk::DiskPage;
use aspis_seal::lock::{LEN as LOCK, Lock, VolumeKey};
use aspis_seal::prompt::{ConsoleError, Key, Stop};
use aspis_seal::slot::{self, SlotKey, SlotPage};
use aspis_seal::{Error, Nonce, Salt, SealCost, Step, UnlockKey, page};
use aspis_store::format::root::{MAX_GENESIS, ROOT_LEN, Root, SLOTS};
use aspis_store::format::{DATA_START, MIN_BLOCKS};
use aspis_store::testing::plant::{forge, raw};
use aspis_store::testing::{Image, KEY, SimDisk, numbers, samples::UUID};
use aspis_store::{BLOCK_SIZE, Work, mount};
use aspis_unlock::{
    Console, Costs, Disks, Halt, MOST_DISKS, Machine, Note, Random, Ready, RealCosts, TRIES, stay,
    unlock,
};

const RIGHT: &str = "the right words are these";
const OTHER: &str = "some other words: 1, 2, 3";
/// The store's partition begins here.
const FIRST: u64 = 2048;
/// Where a root record has its lock.
const AT_LOCK: usize = 10_040;
const SECOND_LOCK: usize = AT_LOCK + LOCK;

/// A disk: its partition table, and what is in the store's partition.
#[derive(Clone)]
struct Model {
    sectors: u64,
    front: Vec<u8>,
    back: Vec<u8>,
    image: Image,
    first: u64,
    /// The sectors whose reads fail, and how often.
    bad: BTreeMap<u64, usize>,
    /// Whether the storage server doesn't get it.
    elsewhere: bool,
    reads: usize,
}

impl Model {
    fn with(image: Image, partitions: &[(Guid, u64, u64)], sectors: u64) -> Self {
        let mut front = Box::new([0; FRONT_SECTORS * SECTOR_SIZE]);
        let mut back = Box::new([0; BACK_SECTORS * SECTOR_SIZE]);
        let guid = |n: usize| Guid::new(0x4000_8000_0000_0000_0000 + n as u128);
        let parts: Vec<_> = partitions
            .iter()
            .enumerate()
            .map(|(n, (kind, first, last))| NewPartition {
                kind: *kind,
                unique: guid(n + 1),
                first: *first,
                last: *last,
                attributes: 0,
                name: "",
            })
            .collect();
        write(sectors, guid(77), &parts, &mut front, &mut back).unwrap();
        Self {
            sectors,
            front: front.to_vec(),
            back: back.to_vec(),
            image,
            first: FIRST,
            bad: BTreeMap::new(),
            elsewhere: false,
            reads: 0,
        }
    }

    /// One with a store partition that holds `image`.
    fn new(image: Image) -> Self {
        let last = FIRST + image.blocks() * 8 - 1;
        Self::with(image, &[(Guid::ASPIS_STORE, FIRST, last)], last + 2049)
    }

    /// One with a partition table and nothing for the store.
    fn other() -> Self {
        let kind = Guid::new(0xc12a_7328_f81f_11d2_ba4b_00a0_c93e_c93b);
        Self::with(Image::new(MIN_BLOCKS), &[(kind, FIRST, 4095)], 8192)
    }

    /// One without a partition table.
    fn bare() -> Self {
        let mut disk = Self::other();
        disk.front.fill(0);
        disk.back.fill(0);
        disk
    }

    fn sector(&self, at: u64) -> [u8; SECTOR_SIZE] {
        let of = |octets: &[u8], n: u64| {
            let n = n as usize * SECTOR_SIZE;
            octets[n..n + SECTOR_SIZE].try_into().unwrap()
        };
        let back = self.sectors - BACK_SECTORS as u64;
        if at < FRONT_SECTORS as u64 {
            of(&self.front, at)
        } else if at >= back {
            of(&self.back, at - back)
        } else if (self.first..self.first + self.image.blocks() * 8).contains(&at) {
            let at = at - self.first;
            of(self.image.block(at / 8), at % 8)
        } else {
            [0; SECTOR_SIZE]
        }
    }
}

struct Computer(Vec<Model>);

impl Disks for Computer {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn sectors(&self, disk: usize) -> u64 {
        self.0[disk].sectors
    }

    fn is_for_storage(&self, disk: usize) -> bool {
        !self.0[disk].elsewhere
    }

    fn read(&mut self, disk: usize, sector: u64, into: &mut [u8]) -> Result<(), ReadError> {
        let disk = &mut self.0[disk];
        disk.reads += 1;
        for (n, part) in into.chunks_mut(SECTOR_SIZE).enumerate() {
            let at = sector + n as u64;
            assert!(at < disk.sectors);
            if let Some(left) = disk.bad.get_mut(&at).filter(|left| **left > 0) {
                *left -= 1;
                return Err(ReadError);
            }
            part.copy_from_slice(&disk.sector(at));
        }
        Ok(())
    }
}

struct Typed {
    keys: VecDeque<char>,
    shown: String,
    there: bool,
}

impl Console for Typed {
    fn can_type(&self) -> bool {
        self.there
    }

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        Ok(())
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        assert!(self.there, "nobody can type");
        self.keys.pop_front().map(Key::Char).ok_or(ConsoleError)
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        self.shown.push_str(text);
        Ok(())
    }
}

struct Drawn(Vec<[u8; 16]>);

impl Random for Drawn {
    fn random(&mut self) -> Option<[u8; 16]> {
        self.0.pop()
    }
}

/// A product's costs, but for the memory of a new passphrase. It counts the
/// locks that it judges.
struct Least;

impl Costs for Least {
    fn judge(&self, lock: &[u8; LOCK]) -> Result<(Lock, SealCost), Error> {
        RealCosts.judge(lock)
    }

    fn for_new(&self) -> Result<(SealCost, Memory), Error> {
        Ok((least(), least().reserve()?))
    }
}

fn least() -> SealCost {
    SealCost::check(64 << 10, 1).unwrap()
}

/// The machine with these disks, on which somebody types.
fn machine(disks: Vec<Model>, typed: &str) -> Machine<Computer, Typed, Drawn, Least> {
    Machine {
        disks: Computer(disks),
        console: Typed {
            keys: typed.chars().collect(),
            shown: String::new(),
            there: true,
        },
        random: Drawn(vec![[2; 16], [1; 16]]),
        costs: Least,
    }
}

type SlotOctets = [u8; slot::PAGE_LEN];

/// Runs it without a key service, and gives how it ended, the page and all
/// that was shown. **Each run is one with a key service too:** that changes
/// nothing of the three, and its page is there exactly when the disk's is.
fn run(disks: Vec<Model>, typed: &str) -> (Result<Ready, Halt>, [u8; page::LEN], String) {
    let with = run_with(disks.clone(), typed, true);
    let alone = run_with(disks, typed, false);
    assert_eq!(
        (with.0, with.1, with.3),
        (alone.0, alone.1, alone.3.clone())
    );
    let is_there = SlotPage::read(&with.2).is_ok_and(|p| p.present.is_some());
    assert_eq!(is_there, with.0 == Ok(Ready::Page));
    (alone.0, alone.1, alone.3)
}

/// The same with the key service's page, or without one.
fn run_with(
    disks: Vec<Model>,
    typed: &str,
    keys: bool,
) -> (Result<Ready, Halt>, [u8; page::LEN], SlotOctets, String) {
    let mut on = machine(disks, typed);
    let (mut page, mut slot) = ([0; page::LEN], [0; slot::PAGE_LEN]);
    let done = unlock(&mut on, &mut page, keys.then_some(&mut slot));
    for disk in &on.disks.0 {
        assert!(disk.reads <= 67 + 132 + 8 + 8 + TRIES, "{}", disk.reads);
    }
    for phrase in [RIGHT, OTHER] {
        assert!(!on.console.shown.contains(phrase));
    }
    if done != Ok(Ready::Page) {
        assert_eq!(page, [0; page::LEN]);
    }
    if done != Ok(Ready::Page) || !keys {
        assert_eq!(slot, [0; slot::PAGE_LEN]);
    }
    (done, page, slot, on.console.shown)
}

/// The lock of the test's volume, under `phrase`.
fn lock(phrase: &str, salt: u8, step: u8) -> [u8; LOCK] {
    let salt = Salt::new([salt; 16]).unwrap();
    let mut memory = least().reserve().unwrap();
    let key = UnlockKey::derive(phrase.as_bytes(), &salt, least(), &mut memory).unwrap();
    let wrapping = key.disk_wrapping_key(&Step::new([step; 16]).unwrap());
    let next = wrapping.next(least(), salt);
    let volume = VolumeKey::new(&KEY).unwrap();
    let lock = next.wrap(volume, UUID.as_octets(), Nonce::new([5; 12]).unwrap());
    lock.unwrap().octets()
}

fn formatted(lock: &[u8; LOCK]) -> Image {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut work = Box::new(Work::NEW);
    mount::format(&mut disk, &mut work, UUID, &KEY, lock, &mut numbers()).unwrap();
    disk.image().clone()
}

/// A volume under the passphrase [`RIGHT`].
fn volume() -> Image {
    formatted(&lock(RIGHT, 7, 8))
}

fn has_the_key(page: &mut [u8; page::LEN]) {
    let page = DiskPage::open(page).unwrap();
    assert_eq!(page.key().unwrap().unwrap().octets(), &KEY);
    assert!(!page.has_next());
}

const ASK: &str = "Type this node's passphrase to start it.\r\n";
const NEW: &str = "This disk is new.";

#[test]
fn an_empty_partition_gets_a_passphrase_and_no_key() {
    let empty = Model::new(Image::new(MIN_BLOCKS));
    let typed = format!("{RIGHT}\r{RIGHT}\r");
    let (done, mut page, shown) = run(vec![Model::bare(), empty, Model::other()], &typed);
    assert_eq!(done, Ok(Ready::Page));
    assert!(shown.starts_with(NEW), "{shown}");
    let view = DiskPage::open(&mut page).unwrap();
    assert!(!view.has_key());
    // What storage makes of it opens with the passphrase at the next start.
    let next = view.next().unwrap().unwrap();
    let key = VolumeKey::new(&KEY).unwrap();
    let nonce = Nonce::new([5; 12]).unwrap();
    let lock = next.wrap(key, UUID.as_octets(), nonce).unwrap().octets();
    let disk = Model::new(formatted(&lock));
    let (done, mut page, shown) = run(vec![disk], &format!("{OTHER}\r{RIGHT}\n"));
    assert_eq!(done, Ok(Ready::Page));
    has_the_key(&mut page);
    assert!(
        shown.starts_with(ASK) && shown.contains("(try 1)"),
        "{shown}"
    );
}

/// Of an empty partition every octet in front of the volume's data is zero,
/// as the storage server sees it, but for a torn first record. One that isn't
/// zero is somebody's.
#[test]
fn one_octet_anywhere_makes_it_foreign() {
    let torn = SLOTS[1]..SLOTS[1] + 4;
    for block in 0..DATA_START {
        let mut image = Image::new(MIN_BLOCKS);
        image.flip(block, (block as usize * 1013) % BLOCK_SIZE, 1);
        let mut work = Box::new(Work::NEW);
        let storage = mount::probe(&mut SimDisk::from_image(image.clone()), &mut work).unwrap();
        let (done, _, shown) = run(vec![Model::new(image)], "");
        if torn.contains(&block) {
            assert_eq!(storage, mount::Probe::Empty, "block {block}");
            assert_eq!(done, Err(Halt::Prompt(Stop::Console)));
            assert!(shown.starts_with(NEW));
        } else {
            assert_eq!(storage, mount::Probe::Foreign, "block {block}");
            assert_eq!(done, Ok(Ready::Nothing(Note::Foreign)));
            assert_eq!(shown, Note::Foreign.text());
        }
    }
}

/// None of these asks for anything, and each has its text.
#[test]
fn disks_that_nobody_is_asked_about() {
    let base = volume();
    let both = |change: &dyn Fn(&mut [u8; 16_384])| {
        let mut image = base.clone();
        forge(&mut image, 0, change);
        forge(&mut image, 1, change);
        image
    };
    let one = |slot: usize, change: &dyn Fn(&mut [u8; 16_384])| {
        let mut image = base.clone();
        forge(&mut image, slot, change);
        image
    };
    let mut damaged = base.clone();
    damaged.flip(SLOTS[0], 60, 1);
    damaged.flip(SLOTS[1], 60, 1);
    let version = Ok(Ready::Nothing(Note::OtherVersion));
    for (what, image, expected) in [
        ("damaged", damaged, Ok(Ready::Nothing(Note::Foreign))),
        ("no encryption", both(&|o| o[13] = 1), version),
        ("another major", both(&|o| o[9] = 2), version),
        ("a newer record", one(0, &|o| o[9] = 2), version),
        ("a feature", one(1, &|o| o[23] = 1), version),
        (
            "a second lock",
            both(&|o| o[SECOND_LOCK] = 1),
            Err(Halt::SecondLock),
        ),
        (
            "one second lock",
            one(1, &|o| o[SECOND_LOCK + 127] = 1),
            Err(Halt::SecondLock),
        ),
        (
            "a lock's format",
            both(&|o| o[AT_LOCK + 1] = 2),
            Err(Halt::Lock),
        ),
        (
            "a lock's method",
            both(&|o| o[AT_LOCK + 2] = 2),
            Err(Halt::Lock),
        ),
        (
            "a newer lock",
            one(0, &|o| o[AT_LOCK + 2] = 2),
            Err(Halt::Lock),
        ),
        (
            "an older lock",
            one(1, &|o| o[AT_LOCK + 2] = 2),
            Err(Halt::Lock),
        ),
        (
            "a lock's rest",
            both(&|o| o[AT_LOCK + 127] = 1),
            Err(Halt::Lock),
        ),
        (
            "no salt",
            both(&|o| o[AT_LOCK + 12..][..16].fill(0)),
            Err(Halt::Lock),
        ),
        // 1 GiB and one KiB, and the weak cost that tests have.
        (
            "much memory",
            both(&|o| o[AT_LOCK + 4..][..4].copy_from_slice(&[0, 16, 0, 1])),
            Err(Halt::Cost),
        ),
        (
            "the weak cost",
            both(&|o| o[AT_LOCK + 4..][..4].copy_from_slice(&[0, 0, 1, 0])),
            Err(Halt::Cost),
        ),
        (
            "many passes",
            one(0, &|o| o[AT_LOCK + 11] = 11),
            Err(Halt::Cost),
        ),
    ] {
        let (done, _, shown) = run(vec![Model::new(image)], "");
        assert_eq!(done, expected, "{what}");
        let text = match expected {
            Ok(Ready::Nothing(note)) => note.text(),
            Err(halt) => halt.text(),
            Ok(Ready::Page) => unreachable!(),
        };
        assert_eq!(shown, text, "{what}");
    }
}

#[test]
fn machines_without_a_partition_for_the_store() {
    let nothing = Ok(Ready::Nothing(Note::NoPartition));
    for disks in [
        vec![],
        vec![Model::bare()],
        vec![Model::other(), Model::bare()],
    ] {
        let (done, _, shown) = run(disks, "");
        assert_eq!((done, &*shown), (nothing, Note::NoPartition.text()));
    }
    // Both tables damaged: that is said.
    let mut disk = Model::new(volume());
    disk.front[SECTOR_SIZE + 20] ^= 1;
    let (done, ..) = run(vec![disk.clone()], &format!("{RIGHT}\r"));
    assert_eq!(done, Ok(Ready::Page), "the backup counts");
    let end = disk.back.len() - SECTOR_SIZE + 20;
    disk.back[end] ^= 1;
    let (done, _, shown) = run(vec![Model::bare(), disk], "");
    assert_eq!(done, nothing);
    assert!(
        shown.starts_with("The partition table of disk 2 of "),
        "{shown}"
    );

    // A partition that no volume fits in, or that isn't aligned.
    let store = Guid::ASPIS_STORE;
    for (first, last) in [(2048, 2048 + 16_383 - 8), (2049, 2049 + 16_383)] {
        let disk = Model::with(Image::new(MIN_BLOCKS), &[(store, first, last)], 40_960);
        let (done, _, shown) = run(vec![disk], "");
        assert_eq!(done, Ok(Ready::Nothing(Note::Unfit)));
        assert_eq!(shown, Note::Unfit.text());
    }
}

/// Sector 0 is lost, or another system wrote it: the disk isn't one without a
/// table, and is named.
#[test]
fn a_store_behind_a_lost_mbr_is_named() {
    let mut hybrid = Model::new(volume());
    hybrid.front[446 + 16 + 4] = 0x0c;
    let mut lost = Model::new(volume());
    lost.front[..SECTOR_SIZE].fill(0);
    for disk in [hybrid, lost] {
        let (done, _, shown) = run(vec![disk], "");
        assert_eq!(done, Ok(Ready::Nothing(Note::NoPartition)));
        let line = "The partition table of disk 1 of 10 MiB is damaged (unprotected). \
                    It isn't used.\r\n";
        assert_eq!(shown, format!("{line}{}", Note::NoPartition.text()));
    }
}

/// The store is on a disk that the storage server doesn't get. Nobody types
/// anything for that one, whatever it holds.
#[test]
fn a_store_on_a_disk_that_storage_does_not_get() {
    let empty = || Model::new(Image::new(MIN_BLOCKS));
    let elsewhere = |mut disk: Model| {
        disk.elsewhere = true;
        disk
    };
    let typed = format!("{RIGHT}\r{RIGHT}\r");
    let there = |disk| {
        format!(
            "The store's partition is on disk {disk} of 10 MiB, which this version can't use.\r\n"
        )
    };
    for store in [empty(), Model::new(volume())] {
        for disks in [
            vec![Model::other(), elsewhere(store.clone())],
            vec![Model::bare(), elsewhere(store.clone())],
        ] {
            let (done, _, shown) = run(disks, &typed);
            assert_eq!(done, Ok(Ready::Nothing(Note::Elsewhere)));
            assert_eq!(shown, format!("{}{}", there(2), Note::Elsewhere.text()));
        }
    }
    // Two are two, wherever they are, and none is none.
    let (done, ..) = run(vec![empty(), elsewhere(empty())], &typed);
    assert_eq!(done, Err(Halt::Two));
    let (done, ..) = run(vec![elsewhere(Model::other())], &typed);
    assert_eq!(done, Ok(Ready::Nothing(Note::NoPartition)));
    // The one that it does get can't be read.
    let mut dead = Model::other();
    dead.bad.insert(0, usize::MAX);
    let (done, _, shown) = run(vec![dead, elsewhere(empty())], &typed);
    assert_eq!(done, Err(Halt::Unreadable));
    assert!(
        shown.ends_with(&(there(2) + Halt::Unreadable.text())),
        "{shown}"
    );
    assert!(!shown.contains("It isn't used."), "{shown}");
}

/// Each is named with what it holds: the partitions' own IDs are the same on
/// every disk that `cargo xtask image` writes.
#[test]
fn two_partitions_for_the_store_are_both_named() {
    let empty = || Model::new(Image::new(MIN_BLOCKS));
    let (done, _, shown) = run(vec![empty(), Model::other(), Model::new(volume())], "");
    assert_eq!(done, Err(Halt::Two));
    let named = format!("disk 1 of 10 MiB: empty.\r\ndisk 3 of 10 MiB: the volume {UUID}.\r\n");
    assert_eq!(shown, format!("{named}{}", Halt::Two.text()));

    let changed = |at: usize, to: u8| {
        let mut image = volume();
        for slot in [0, 1] {
            forge(&mut image, slot, |o| o[at] = to);
        }
        Model::new(image)
    };
    let mut foreign = Image::new(MIN_BLOCKS);
    foreign.flip(3, 3, 1);
    let mut dead = empty();
    dead.bad.insert(FIRST, usize::MAX);
    let small = [(Guid::ASPIS_STORE, 2048, 2055)];
    let small = Model::with(Image::new(MIN_BLOCKS), &small, 40_960);
    let version = "a volume of another version";
    for (disk, what) in [
        (changed(9, 2), version),
        (changed(SECOND_LOCK, 1), version),
        (Model::new(foreign), "something else, or damaged"),
        (dead, "it can't be read"),
        (small, "too small or not at a 4 KiB boundary"),
    ] {
        let (done, _, shown) = run(vec![empty(), disk], "");
        assert_eq!(done, Err(Halt::Two));
        assert!(shown.contains(&format!(" MiB: {what}.\r\n")), "{shown}");
    }

    let store = Guid::ASPIS_STORE;
    let parts = [(store, 2048, 20_479), (store, 20_480, 40_959)];
    let disk = Model::with(Image::new(MIN_BLOCKS), &parts, 45_056);
    let named = "disk 1 of 22 MiB: more than one partition.\r\n";
    // Of one disk nobody can take all but one out.
    let (done, _, shown) = run(vec![disk.clone(), Model::other()], "");
    assert_eq!(done, Err(Halt::TwoOnOne));
    assert_eq!(shown, format!("{named}{}", Halt::TwoOnOne.text()));
    let (done, _, shown) = run(vec![disk, empty()], "");
    assert_eq!(done, Err(Halt::Two));
    let named = format!("disk 2 of 10 MiB: empty.\r\n{named}");
    assert_eq!(shown, format!("{named}{}", Halt::Two.text()));
}

/// A disk whose table can't be read is named. It keeps the node from starting
/// only if no other disk has the store's partition, which may be on it.
#[test]
fn a_dead_disk_beside_the_store() {
    let mut dead = Model::other();
    for sector in 0..dead.sectors {
        dead.bad.insert(sector, usize::MAX);
    }
    let line = |disk| format!("Sector 0 of disk {disk} of 4 MiB can't be read, after 3 tries.");
    let unused = |disk| format!("{} It isn't used.\r\n", line(disk));
    let typed = format!("{RIGHT}\r{RIGHT}\r");
    let disks = vec![dead.clone(), Model::new(volume()), dead.clone()];
    let (done, mut page, shown) = run(disks, &typed);
    assert_eq!(done, Ok(Ready::Page));
    has_the_key(&mut page);
    let start = format!("{}{}{ASK}", unused(1), unused(3));
    assert!(shown.starts_with(&start), "{shown}");
    let empty = || Model::new(Image::new(MIN_BLOCKS));
    let (done, _, shown) = run(vec![empty(), dead.clone()], &typed);
    assert_eq!(done, Ok(Ready::Page));
    assert!(shown.starts_with(&(unused(2) + NEW)), "{shown}");

    let (done, _, shown) = run(vec![Model::other(), dead.clone()], &typed);
    assert_eq!(done, Err(Halt::Unreadable));
    assert_eq!(shown, format!("{}\r\n{}", line(2), Halt::Unreadable.text()));
    let (done, _, shown) = run(vec![empty(), dead, empty()], &typed);
    assert_eq!(done, Err(Halt::Two));
    assert!(shown.starts_with(&(line(2) + "\r\n")), "{shown}");
}

/// The text of a halt stays until somebody presses Enter, whatever else is
/// pressed, and for good if nobody can.
#[test]
fn a_halt_waits_for_enter() {
    let console = |typed: &str, there| Typed {
        keys: typed.chars().collect(),
        shown: String::new(),
        there,
    };
    for end in ["\r", "\n"] {
        let mut on = console(&format!("x 1\u{8}{end}y"), true);
        assert_eq!(stay(&mut on), Ok(()));
        assert_eq!(on.keys, ['y']);
        assert_eq!(on.shown, "Press Enter to go back to the boot menu.\r\n");
    }
    assert_eq!(stay(&mut console("x", true)), Err(ConsoleError));
    let mut nobody = console("\r", false);
    assert_eq!(stay(&mut nobody), Err(ConsoleError));
    assert_eq!(nobody.shown, "");
}

#[test]
fn only_so_many_disks_are_looked_at() {
    let mut disks = vec![Model::bare(); MOST_DISKS];
    disks.push(Model::new(Image::new(MIN_BLOCKS)));
    let (done, _, shown) = run(disks.clone(), "");
    assert_eq!(done, Ok(Ready::Nothing(Note::NoPartition)));
    assert!(shown.starts_with("This machine has 17 disks. Only the first 16 are looked at.\r\n"));
    disks.remove(0);
    let (done, _, shown) = run(disks, "");
    assert_eq!(done, Err(Halt::Prompt(Stop::Console)));
    assert!(shown.starts_with(NEW));
}

/// A place is read three times. The table, each root record and an empty
/// partition's blocks: a place that fails for good is named, and nobody
/// types anything.
#[test]
fn a_place_that_cannot_be_read() {
    let typed = format!("{RIGHT}\r{RIGHT}\r");
    let places = [
        (0, true),
        (FIRST, true),
        (FIRST + SLOTS[1] * 8 + 9, true),
        (FIRST + 100 * 8, false),
    ];
    for (sector, volumes_too) in places {
        for image in [volume(), Image::new(MIN_BLOCKS)] {
            let formatted = image.written().next().is_some();
            if formatted && !volumes_too {
                continue;
            }
            let mut disk = Model::new(image);
            disk.bad.insert(sector, TRIES - 1);
            let (done, ..) = run(vec![disk.clone()], &typed);
            assert_eq!(done, Ok(Ready::Page), "sector {sector}");
            disk.bad.insert(sector, usize::MAX);
            let (done, _, shown) = run(vec![Model::bare(), disk], &typed);
            assert_eq!(done, Err(Halt::Unreadable), "sector {sector}");
            // A block is read as a whole.
            let said = if sector < 40 { sector } else { sector / 8 * 8 };
            let named = format!("Sector {said} of disk 2 of 10 MiB can't be read, after 3 tries.");
            assert_eq!(shown, format!("{named}\r\n{}", Halt::Unreadable.text()));
        }
    }
}

/// Both root records are whole and have different locks: either passphrase
/// opens the disk, and one derivation is enough for both if it can be.
#[test]
fn two_root_records_with_different_locks() {
    let newer = lock(RIGHT, 7, 8);
    for older in [lock(OTHER, 9, 8), lock(OTHER, 7, 9)] {
        // Format's newer record is in slot 0.
        let mut image = formatted(&newer);
        forge(&mut image, 1, |o| {
            o[AT_LOCK..][..LOCK].copy_from_slice(&older);
        });
        for phrase in [RIGHT, OTHER] {
            let typed = format!("neither of these two\r{phrase}\r");
            let (done, mut page, _) = run(vec![Model::new(image.clone())], &typed);
            assert_eq!(done, Ok(Ready::Page));
            has_the_key(&mut page);
        }
    }
    // One whose lock opens and has another volume's key: it isn't believed.
    let mut image = formatted(&newer);
    for slot in [0, 1] {
        forge(&mut image, slot, |o| o[80] ^= 1);
    }
    let (done, _, shown) = run(vec![Model::new(image)], &format!("{RIGHT}\r"));
    assert_eq!(done, Err(Halt::Prompt(Stop::Console)));
    assert!(shown.contains("(try 1)"));
}

#[test]
fn nobody_can_type_or_there_are_no_random_numbers() {
    let disk = |image| Computer(vec![Model::new(image)]);
    let on = |disks, there, random| Machine {
        disks,
        console: Typed {
            keys: format!("{RIGHT}\r").chars().collect(),
            shown: String::new(),
            there,
        },
        random: Drawn(random),
        costs: Least,
    };
    for image in [volume(), Image::new(MIN_BLOCKS)] {
        let mut on = on(disk(image), false, vec![[2; 16], [1; 16]]);
        let mut page = [0; page::LEN];
        assert_eq!(unlock(&mut on, &mut page, None), Err(Halt::NoKeyboard));
        assert_eq!(on.console.shown, Halt::NoKeyboard.text());
        assert_eq!(page, [0; page::LEN]);
    }
    // Only a first start needs them.
    let mut later = on(disk(volume()), true, vec![]);
    assert_eq!(
        unlock(&mut later, &mut [0; page::LEN], None),
        Ok(Ready::Page)
    );
    let mut first = on(disk(Image::new(MIN_BLOCKS)), true, vec![]);
    let done = unlock(&mut first, &mut [0; page::LEN], None);
    assert_eq!(done, Err(Halt::Prompt(Stop::NoRandom)));
    assert!(first.console.shown.contains("no random numbers"));
    // Nor is a disk that nobody is asked about a reason to want a keyboard.
    let mut none = on(Computer(vec![]), false, vec![]);
    let done = unlock(&mut none, &mut [0; page::LEN], None);
    assert_eq!(done, Ok(Ready::Nothing(Note::NoPartition)));
}

/// Every text is a different one, fits a screen of 80 columns or a little
/// more, ends its line, and says what comes next.
#[test]
fn each_text_says_what_to_do() {
    let notes = Note::ALL.map(Note::text);
    let halts = Halt::ALL.map(Halt::text);
    let next = ["Storage will", "Make it again", "Start it with", "It stays"];
    for text in notes {
        assert_eq!(text.matches("\r\n").count(), 1, "{text}");
        assert!(next.iter().any(|n| text.contains(n)), "{text}");
    }
    for text in halts {
        assert!(text.to_lowercase().contains("start"), "{text}");
    }
    let all: BTreeSet<_> = notes.into_iter().chain(halts).collect();
    assert_eq!(all.len(), notes.len() + halts.len());
    for text in all {
        assert!(text.is_ascii() && text.ends_with("\r\n"));
        assert!(text.lines().all(|l| l.len() <= 86), "{text}");
    }
}

/// The unlock key of `phrase` and this salt, at the cost of these tests.
fn unlock_key(phrase: &str, salt: u8) -> UnlockKey {
    let salt = Salt::new([salt; 16]).unwrap();
    let mut memory = least().reserve().unwrap();
    UnlockKey::derive(phrase.as_bytes(), &salt, least(), &mut memory).unwrap()
}

/// The page that the key service gets has this key, and no next one.
fn has_the_slots_key(page: &SlotOctets, key: &UnlockKey, step: u8) {
    let step = Step::new([step; 16]).unwrap();
    let read = SlotPage::read(page).unwrap();
    assert!(read.present == Some(key.slot_key(&step).key()));
    assert!(read.next.is_none());
}

/// Nothing that the storage server gets is the slot's key.
fn is_not_in(page: &SlotOctets, of_storage: &[u8; page::LEN]) {
    let mut octets = [0; 32];
    let read = SlotPage::read(page).unwrap();
    read.present.unwrap().copy_to(&mut octets);
    assert!(octets != [0; 32] && octets != KEY);
    assert!(!of_storage.windows(32).any(|w| w == octets));
}

/// At a first start the slot's key is that of the lock to come, and at every
/// later one that of the lock that opened: the same.
#[test]
fn the_key_services_page_has_the_key_of_the_lock() {
    // The salt is drawn first, and then the step.
    let key = unlock_key(RIGHT, 1);
    let typed = format!("{RIGHT}\r{RIGHT}\r");
    let empty = Model::new(Image::new(MIN_BLOCKS));
    let (done, mut page, slot, _) = run_with(vec![empty], &typed, true);
    assert_eq!(done, Ok(Ready::Page));
    has_the_slots_key(&slot, &key, 2);
    // The storage server's page has the key that the disk's own is to be
    // wrapped under.
    is_not_in(&slot, &page);

    let view = DiskPage::open(&mut page).unwrap();
    let next = view.next().unwrap().unwrap();
    let nonce = Nonce::new([5; 12]).unwrap();
    let lock = next.wrap(VolumeKey::new(&KEY).unwrap(), UUID.as_octets(), nonce);
    let disk = Model::new(formatted(&lock.unwrap().octets()));
    let (done, mut page, again, _) = run_with(vec![disk], &format!("{OTHER}\r{RIGHT}\r"), true);
    assert_eq!(done, Ok(Ready::Page));
    has_the_key(&mut page);
    assert_eq!(slot, again);

    // Here it has the disk's key.
    let disk = Model::new(volume());
    let (_, page, slot, _) = run_with(vec![disk], &format!("{RIGHT}\r"), true);
    has_the_slots_key(&slot, &unlock_key(RIGHT, 7), 8);
    is_not_in(&slot, &page);
}

/// The slot's key is made for the lock that the passphrase opened, whichever
/// of the two root records has it, and with one derivation for both or two.
#[test]
fn the_slots_key_is_that_of_the_lock_that_opened() {
    let newer = lock(RIGHT, 7, 8);
    for (salt, step) in [(9, 8), (7, 9)] {
        let mut image = formatted(&newer);
        let older = lock(OTHER, salt, step);
        forge(&mut image, 1, |o| {
            o[AT_LOCK..][..LOCK].copy_from_slice(&older);
        });
        for (phrase, salt, step) in [(RIGHT, 7, 8), (OTHER, salt, step)] {
            let disk = Model::new(image.clone());
            let (done, _, slot, _) = run_with(vec![disk], &format!("{phrase}\r"), true);
            assert_eq!(done, Ok(Ready::Page));
            has_the_slots_key(&slot, &unlock_key(phrase, salt), step);
        }
    }
}

/// Nobody looks at what is in the slot: disks that differ only there give the
/// same pages and the same texts.
#[test]
fn what_is_in_the_slot_changes_nothing() {
    let typed = format!("{OTHER}\r{RIGHT}\r");
    let mut seen = Vec::new();
    for len in [0, 1, MAX_GENESIS] {
        // Octets that are no record of anybody's.
        let noise: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8 | 1).collect();
        let mut image = volume();
        for slot in [0, 1] {
            forge(&mut image, slot, |octets: &mut [u8; ROOT_LEN]| {
                let mut root = Box::new(Root::ZERO);
                *root.octets_mut() = *octets;
                root.set_genesis(&noise).unwrap();
                *octets = *root.octets();
            });
            let root = raw(&image, slot);
            root.check(slot).expect("a right checksum");
            assert_eq!(root.genesis(), noise);
        }
        seen.push((len, run_with(vec![Model::new(image)], &typed, true)));
    }
    let (_, first) = &seen[0];
    assert_eq!(first.0, Ok(Ready::Page));
    for (len, this) in &seen[1..] {
        assert!(this == first, "{len} octets in the slot");
    }
}

/// Whatever was in the pages, an error leaves neither of them with anything.
#[test]
fn an_error_clears_both_pages() {
    let empty = || Model::new(Image::new(MIN_BLOCKS));
    let locked = || Model::new(volume());
    let mut second = volume();
    forge(&mut second, 0, |o| o[SECOND_LOCK] = 1);
    let cases = [
        (vec![empty(), locked()], "", Halt::Two),
        (vec![Model::new(second)], "", Halt::SecondLock),
        // The console fails before the right passphrase is typed.
        (vec![empty()], RIGHT, Halt::Prompt(Stop::Console)),
        (
            vec![locked()],
            "a wrong passphrase\r",
            Halt::Prompt(Stop::Console),
        ),
    ];
    for (disks, typed, halt) in cases {
        let mut on = machine(disks, typed);
        let mut page = [0xaa; page::LEN];
        let mut slot = [0; slot::PAGE_LEN];
        SlotPage::write(&mut slot, SlotKey::new(&KEY).unwrap(), None);
        assert_eq!(unlock(&mut on, &mut page, Some(&mut slot)), Err(halt));
        assert_eq!(page, [0; page::LEN], "{halt:?}");
        assert_eq!(slot, [0; slot::PAGE_LEN], "{halt:?}");
    }
}
