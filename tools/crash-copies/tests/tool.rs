// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tool as a person runs it, on images that these tests make: a disk with
//! a partition table and several copies, and a region's file with one.
//!
//! The copies are made with the crate that a node is to make them with, of
//! `aspis-core-dump`'s golden processes. The passphrase costs 64 MiB and one
//! pass, the least that a copy may ask for.

#[path = "../../../crates/core-dump/tests/common/mod.rs"]
mod cores;

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{LazyLock, Mutex};

use aspis_crash_copy::eschatology::{HEAD_AT, HEAD_LEN, partition_len};
use aspis_crash_copy::types::{Date, EndKind};
use aspis_crash_copy::{
    About, Eschatology, Failed, Medium, Name, PAGE, PLACE_LEN, Place, Recipients, Room, Spare, copy,
};
use aspis_crypto::xwing::XWingPublicKey;
use aspis_gpt::{BACK_SECTORS, FRONT_SECTORS, Guid, NewPartition, SECTOR_SIZE};
use aspis_keys::{EmergencySecret, RecoveryKey, RootFile, RootSecrets};
use aspis_seal::{Salt, SealCost, UnlockKey, crash};
use cores::Fixture;

const PHRASE: &str = "correct horse battery";
const SALT: [u8; 16] = [0x5a; 16];
const COST: (u32, u32) = (64 << 10, 1);
const MIB: u64 = 1 << 20;
/// 3 January 2027, 08:09:10 UTC.
const MADE: i64 = 1_798_963_750;

/// The administrator's public key, worked out once.
static ADMINISTRATOR: LazyLock<XWingPublicKey> = LazyLock::new(|| {
    let cost = SealCost::check(COST.0, COST.1).unwrap();
    let salt = Salt::new(SALT).unwrap();
    let mut memory = cost.reserve().unwrap();
    let unlock = UnlockKey::derive(PHRASE.as_bytes(), &salt, cost, &mut memory).unwrap();
    crash::public_key(&unlock).unwrap()
});

/// The recovery key of [`root_file`], as a person may type it.
const RECOVERY: &str =
    "c0c1 c2c3 c4c5 c6c7 c8c9 cacb cccd cecf d0d1 d2d3 d4d5 d6d7 d8d9 dadb dcdd dedf";

/// `aspis-keys`' golden root key's file. A second encoder made it, which shares
/// no code with the crate.
fn root_file() -> Vec<u8> {
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/keys");
    let golden = fs::read_to_string(keys.join("tests/data/golden.txt")).unwrap();
    let line = golden.lines().find_map(|l| l.strip_prefix("root-file "));
    octets(line.unwrap().trim())
}

fn recovery() -> RecoveryKey {
    let digits: String = RECOVERY.split(' ').collect();
    RecoveryKey::new(&octets(&digits).try_into().unwrap()).unwrap()
}

/// The secrets in it.
fn root_secrets() -> RootSecrets {
    let file = RootFile::read(&root_file()).unwrap();
    file.open(&recovery()).unwrap()
}

/// The emergency public key whose secret is in it.
static EMERGENCY: LazyLock<XWingPublicKey> =
    LazyLock::new(|| root_secrets().emergency.secret_key().unwrap().public_key());

fn octets(hex: &str) -> Vec<u8> {
    let octet = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(octet).collect()
}

/// A directory of a test's own, which goes away with it.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aspis-copies-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The files in it.
    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A file beside a test's directory, which goes away with it.
struct Removed(PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A part of a file, as what a copy is made on.
struct Part<'a>(&'a File, u64);

impl Medium for Part<'_> {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        self.0.read_exact_at(to, self.1 + at).map_err(|_| Failed)
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        self.0.write_all_at(from, self.1 + at).map_err(|_| Failed)
    }

    fn flush(&mut self) -> Result<(), Failed> {
        Ok(())
    }
}

/// Who can open a copy, at what cost, and when it was made.
#[derive(Clone, Copy)]
struct Made {
    administrator: bool,
    emergency: bool,
    memory_kib: u32,
    time: Option<i64>,
}

const USUAL: Made = Made {
    administrator: true,
    emergency: false,
    memory_kib: COST.0,
    time: Some(MADE),
};

/// Puts a copy of `server` at `at` in a file.
fn put(file: &File, at: u64, name: &str, server: &mut Fixture, made: Made) {
    let recipients = Recipients {
        salt: SALT,
        memory_kib: made.memory_kib,
        passes: COST.1,
        administrator: made.administrator.then(|| ADMINISTRATOR.clone()),
        emergency: made.emergency.then(|| EMERGENCY.clone()),
    };
    let about = About {
        server: Name::new(name).unwrap(),
        run: 2,
        ended: EndKind::Fault,
        time: made.time.map(|seconds| Date { seconds, nanos: 0 }),
        threads_left_out: 0,
        image: [0x1a; 32],
        program: [0x2b; 32],
    };
    // Other random octets for each place.
    let mut spare = Spare::empty();
    spare.fill(&mut [1 + (at >> 20) as u8; 32], 1).unwrap();
    copy(
        server,
        &mut Place::first(&mut Part(file, at)),
        &about,
        &recipients,
        (1 + (at >> 20), 5),
        &mut spare,
        &mut Box::new(Room::new()),
    )
    .unwrap();
}

/// Where eschatology begins, in octets, and how much it has behind its places.
const COPIES: u64 = 4 * MIB;
const REST: u64 = 2 * MIB;

/// Where eschatology ends on a disk with this many places. The disk has 1 MiB
/// more.
fn end(places: u64) -> u64 {
    COPIES + partition_len(places) + REST
}

/// A sparse disk image with a boot partition, a store and `copies` partitions
/// for copies, the first of which has as many places, and 2 MiB more than they
/// take. A second one takes the store's room.
fn image(path: &Path, copies: usize, places: u64) -> File {
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    file.set_len(end(places) + MIB).unwrap();
    write_table(&file, copies, end(places));
    file
}

/// Writes its partition table, with the last partition's end at `end`.
fn write_table(file: &File, copies: usize, end: u64) {
    let sector = |octets: u64| octets / SECTOR_SIZE as u64;
    let part = |kind, unique, first: u64, end: u64, name| NewPartition {
        kind,
        unique: Guid::new(unique),
        first: sector(first),
        last: sector(end) - 1,
        attributes: 0,
        name,
    };
    let second = match copies {
        2 => Guid::ASPIS_ESCHATOLOGY,
        _ => Guid::ASPIS_STORE,
    };
    let mut parts = vec![
        part(Guid::EFI_SYSTEM, 1, MIB, 2 * MIB, "ESP"),
        part(second, 2, 2 * MIB, COPIES, "ASPIS store"),
    ];
    if copies != 0 {
        let kind = Guid::ASPIS_ESCHATOLOGY;
        parts.push(part(kind, 3, COPIES, end, "eschatology"));
    }
    let disk = file.metadata().unwrap().len();
    let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
    let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
    aspis_gpt::write(sector(disk), Guid::new(7), &parts, &mut front, &mut back).unwrap();
    file.write_all_at(&front, 0).unwrap();
    file.write_all_at(&back, disk - back.len() as u64).unwrap();
}

fn place(number: u64) -> u64 {
    COPIES + HEAD_LEN + (number - 1) * PLACE_LEN
}

/// Puts down in eschatology for how many days copies are kept, as a node does.
fn keep_for(file: &File, places: u64, days: u32) {
    let mut part = Part(file, COPIES);
    let mut disk = Eschatology::new(&mut part, partition_len(places)).unwrap();
    assert_eq!(disk.keep_for(days, &mut Box::new(Room::new())), Ok(true));
}

/// Two files of a disk have the same octets but for `zeros`, which are zeros in
/// the first. Both are mostly holes, and large.
fn same_but_for(now: &Path, before: &Path, zeros: std::ops::Range<u64>) {
    let (now, before) = (File::open(now).unwrap(), File::open(before).unwrap());
    let len = before.metadata().unwrap().len();
    assert_eq!(now.metadata().unwrap().len(), len);
    let (mut a, mut b) = (vec![0; MIB as usize], vec![0; MIB as usize]);
    for at in (0..len).step_by(MIB as usize) {
        let n = (len - at).min(MIB) as usize;
        now.read_exact_at(&mut a[..n], at).unwrap();
        before.read_exact_at(&mut b[..n], at).unwrap();
        let [start, end] = [zeros.start, zeros.end].map(|o| o.clamp(at, at + n as u64) - at);
        b[start as usize..end as usize].fill(0);
        assert!(a[..n] == b[..n], "a difference from octet {at} on");
    }
}

/// Runs the tool. `typed` is what comes on its standard input. One runs at a
/// time, since each may take 64 MiB.
fn tool(args: &[&str], typed: &str) -> Output {
    static ONE: Mutex<()> = Mutex::new(());
    let _held = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut child = Command::new(env!("CARGO_BIN_EXE_crash-copies"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end before it reads this.
    let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
    child.wait_with_output().unwrap()
}

/// What it says when it works.
fn works(args: &[&str], typed: &str) -> String {
    let done = tool(args, typed);
    let (out, err) = (text(&done.stdout), text(&done.stderr));
    assert!(done.status.success(), "{args:?}: {err}");
    assert!(!out.contains(PHRASE) && !err.contains(PHRASE));
    out + &err
}

/// What it says when it doesn't.
fn fails(args: &[&str], typed: &str) -> String {
    let done = tool(args, typed);
    assert!(!done.status.success(), "{args:?}: {}", text(&done.stdout));
    text(&done.stderr)
}

fn text(octets: &[u8]) -> String {
    String::from_utf8(octets.to_vec()).unwrap()
}

fn golden(name: &str) -> Vec<u8> {
    fs::read(cores::data_dir().join(name)).unwrap()
}

#[test]
fn a_disks_copies_are_listed_opened_and_erased() {
    listed_opened_and_erased(16);
}

/// The same in the larger partition, whose last places the smaller has not.
#[test]
fn the_copies_of_a_disk_with_64_places() {
    listed_opened_and_erased(64);
}

fn listed_opened_and_erased(places: u64) {
    let dir = Dir::new(&format!("disk-{places}"));
    let disk = dir.path("aspis.img");
    let file = image(&disk, 1, places);
    let last = places.to_string();
    let both = Made {
        emergency: true,
        ..USUAL
    };
    put(
        &file,
        place(1),
        "storage-server",
        &mut cores::two_threads(),
        both,
    );
    put(&file, place(2), "key-service", &mut cores::minimal(), USUAL);
    let undated = Made {
        time: None,
        ..USUAL
    };
    put(
        &file,
        place(places),
        "bad \u{1b}[2Jname",
        &mut cores::minimal(),
        undated,
    );
    // What isn't a copy: a head of a later format, and one that is damaged.
    let mut later = [0; PAGE];
    file.read_exact_at(&mut later, place(2)).unwrap();
    file.write_all_at(&later, place(5)).unwrap();
    file.write_all_at(b"x", place(5) + 9).unwrap();
    // The partition's end, behind the last place.
    let end = end(places);
    file.write_all_at(b"some", place(places + 1) + MIB).unwrap();
    file.write_all_at(b"thing", end - 5).unwrap();
    // As the disk is before anything is erased.
    let before = dir.0.with_extension("before");
    let _removed = Removed(before.clone());
    fs::copy(&disk, &before).unwrap();
    let path = disk.clone();
    let disk = disk.to_str().unwrap();
    let typed = format!("{PHRASE}\n");

    let list = works(&["list", disk], "");
    let line = |number: &str| {
        let line = list.lines().find(|l| l.trim_start().starts_with(number));
        line.unwrap_or_else(|| panic!("no {number} in {list}"))
    };
    for part in [
        "storage-server",
        "2027-01-03 08:09:10",
        "fault",
        "the passphrase or the emergency key",
    ] {
        assert!(line("1 ").contains(part), "{list}");
    }
    assert!(line("2 ").contains("key-service") && line("2 ").ends_with("the passphrase"));
    assert!(line("5 ").contains("damaged"), "{list}");
    // The disk's writer can't send the terminal anything.
    let of_last = line(&format!("{last} "));
    assert!(of_last.contains("bad \\u{1b}[2Jname") && of_last.contains("not known"));
    assert!(!list.contains('\u{1b}'));
    // The heading, four places, and two lines about the partition.
    assert_eq!(list.lines().count(), 7);
    let says = format!(
        "Eschatology, the partition that is set aside for these copies, has room for {places} \
         copies."
    );
    assert!(list.contains(&says), "{list}");
    assert!(
        list.contains("For how many days they are kept isn't known"),
        "{list}"
    );

    // Each opens into the core file that went in, for its owner alone.
    for (number, name) in [("1", "two-threads.core"), ("2", "minimal.core")] {
        let out = dir.path(name);
        let says = works(&["open", disk, number, out.to_str().unwrap()], &typed);
        assert!(fs::read(&out).unwrap() == golden(name), "{name}");
        let mode = fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        for part in [
            "in force on 3 January 2027",
            &"2b".repeat(32),
            &"1a".repeat(32),
            "proves nothing about who made it",
            "Delete the file",
        ] {
            assert!(says.contains(part), "{part}: {says}");
        }
        assert_eq!(says.contains("With --root-key"), number == "1", "{says}");
    }
    let undated = dir.path("undated.core");
    let says = works(&["open", disk, &last, undated.to_str().unwrap()], PHRASE);
    assert!(says.contains("didn't know the date"), "{says}");
    // Nothing else was made, and the disk is as it was.
    let made = [
        "aspis.img",
        "minimal.core",
        "two-threads.core",
        "undated.core",
    ];
    assert_eq!(dir.names(), made);
    same_but_for(&path, &before, 0..0);
    // The places end where the partition's do.
    for number in [places + 1, 65] {
        let e = fails(&["erase", disk, &number.to_string()], "erase\n");
        let most = if number == 65 { 64 } else { places };
        assert!(e.contains(&format!("from 1 to {most}, not")), "{e}");
    }

    // Erasing asks first.
    for typed in ["", "yes\n", "Erase\n", "erase it\n"] {
        assert!(fails(&["erase", disk, "2"], typed).contains("nothing was erased"));
        assert!(fails(&["erase", disk, "--all"], typed).contains("nothing was erased"));
    }
    same_but_for(&path, &before, 0..0);
    let says = works(&["erase", disk, "2"], "erase\n");
    assert!(
        says.contains("key-service") && says.contains("Erased."),
        "{says}"
    );
    // One place, and no other octet.
    same_but_for(&path, &before, place(2)..place(3));
    let gone = dir.path("gone.core");
    let says = fails(&["open", disk, "2", gone.to_str().unwrap()], &typed);
    assert!(says.contains("no copy with the number 2"), "{says}");

    // For how many days copies are kept is on the disk, and stays there.
    for (days, says) in [
        (
            365,
            "kept for 365 days, and those of the storage server for 30.",
        ),
        (30, "They are kept for 30 days."),
    ] {
        keep_for(&file, places, days);
        let list = works(&["list", disk], "");
        assert!(list.contains(says), "{list}");
    }
    let mut heads = [[0; PAGE]; 2];
    for (head, at) in heads.iter_mut().zip(HEAD_AT) {
        file.read_exact_at(head, COPIES + at).unwrap();
        assert!(*head != [0; PAGE]);
    }
    works(&["erase", disk, "--all"], "erase\n");
    let list = works(&["list", disk], "");
    assert!(list.contains("There are no copies."), "{list}");
    assert!(list.contains("They are kept for 30 days."), "{list}");
    // The whole partition behind its head, and no more.
    for (head, at) in heads.iter().zip(HEAD_AT) {
        let mut there = [0; PAGE];
        file.read_exact_at(&mut there, COPIES + at).unwrap();
        assert!(there == *head);
        file.write_all_at(&[0; PAGE], COPIES + at).unwrap();
    }
    same_but_for(&path, &before, place(1)..end);
}

#[test]
fn a_region_is_one_place_by_itself() {
    let dir = Dir::new("region");
    let region = dir.path("region.bin");
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&region)
        .unwrap();
    // The region, and the file's own end, which isn't of it.
    file.set_len(PLACE_LEN).unwrap();
    file.write_all_at(b"behind it", PLACE_LEN).unwrap();
    put(&file, 0, "storage-server", &mut cores::two_threads(), USUAL);
    let region = region.to_str().unwrap();
    let out = dir.path("core");
    let out = out.to_str().unwrap();

    assert!(works(&["list", "--region", region], "").contains("storage-server"));
    works(&["open", "--region", region, "1", out], PHRASE);
    assert!(fs::read(out).unwrap() == golden("two-threads.core"));
    assert!(fails(&["open", "--region", region, "2", out], PHRASE).contains("from 1 to 1"));
    // Without the option it is taken for a disk, which it isn't.
    assert!(fails(&["list", region], "").contains("partition table"));

    works(&["erase", "--region", region, "1"], "erase\n");
    let after = fs::read(region).unwrap();
    assert!(after[..PLACE_LEN as usize].iter().all(|o| *o == 0));
    assert_eq!(&after[PLACE_LEN as usize..], b"behind it");
    assert!(works(&["list", "--region", region], "").contains("no copies"));

    file.set_len(PLACE_LEN - 1).unwrap();
    assert!(fails(&["list", "--region", region], "").contains("a copy's place has 8388608"));
}

/// The emergency way: the disk, the root key's file and its recovery key, and
/// nothing else. The store's partition is zeros, so there is neither a slot nor
/// a store, and nobody knows a passphrase.
#[test]
fn a_root_keys_file_opens_a_copy_without_a_store() {
    let dir = Dir::new("emergency");
    let disk = dir.path("aspis.img");
    let file = image(&disk, 1, 16);
    let both = Made {
        emergency: true,
        ..USUAL
    };
    let alone = Made {
        administrator: false,
        ..both
    };
    put(&file, place(1), "key-service", &mut cores::minimal(), both);
    let two = &mut cores::two_threads();
    put(&file, place(2), "storage-server", two, alone);
    put(&file, place(3), "no-emergency", two, USUAL);
    let before = fs::read(&disk).unwrap();
    let store = &before[2 * MIB as usize..COPIES as usize];
    assert!(store.iter().all(|octet| *octet == 0), "there is a store");
    let root_key = dir.path("root-key");
    fs::write(&root_key, root_file()).unwrap();
    let (disk, key) = (disk.to_str().unwrap(), root_key.to_str().unwrap());
    let digits = RECOVERY.replace(' ', "");
    for (number, name, typed) in [
        ("1", "minimal.core", format!("{RECOVERY}\n")),
        ("2", "two-threads.core", digits.to_uppercase()),
    ] {
        let out = dir.path(name);
        let args = ["open", disk, number, out.to_str().unwrap(), "--root-key"];
        let says = works(&[&args[..], &[key]].concat(), &typed);
        assert!(fs::read(&out).unwrap() == golden(name), "{name}");
        assert!(says.contains("The recovery key of the root key's file"));
        for hidden in [&digits[..], RECOVERY, "passphrase"] {
            assert!(!says.to_lowercase().contains(hidden), "{says}");
        }
    }

    // One copy by itself.
    let region = dir.path("region.bin");
    let octets = &before[place(2) as usize..place(3) as usize];
    fs::write(&region, octets).unwrap();
    let (region, out) = (region.to_str().unwrap(), dir.path("core"));
    let args = ["open", "--region", region, "1", out.to_str().unwrap()];
    works(&[&args[..], &["--root-key", key]].concat(), RECOVERY);
    assert!(fs::read(&out).unwrap() == golden("two-threads.core"));
    fs::remove_file(&out).unwrap();

    // Another root key's file, with the same recovery key.
    let was = RootFile::read(&root_file()).unwrap();
    let other = RootSecrets {
        emergency: EmergencySecret::new(&[9; 32]).unwrap(),
        ..root_secrets()
    };
    let other = RootFile::seal(
        *was.about(),
        &other,
        was.public_key(),
        &recovery(),
        &[7; 12],
    );
    let other = other.unwrap().octets().unwrap();
    fs::write(dir.path("other"), other.octets()).unwrap();
    // What a later version may have written, one that is cut off, one octet
    // changed in what is encrypted, and what is no such file.
    let whole = root_file();
    let changed = |at: usize| {
        let mut octets = whole.clone();
        octets[at] ^= 1;
        octets
    };
    fs::write(dir.path("later"), changed(1)).unwrap();
    fs::write(dir.path("cut"), &whole[..whole.len() - 1]).unwrap();
    fs::write(dir.path("changed"), changed(whole.len() - 40)).unwrap();
    fs::write(dir.path("long"), [&whole[..], &[0; 1 << 20]].concat()).unwrap();
    fs::write(dir.path("empty"), "").unwrap();
    // Not a root key's file at all, though the last has its octets as text.
    fs::write(dir.path("a.pdf"), "%PDF-1.7\n").unwrap();
    fs::write(dir.path("a.txt"), "hello\n").unwrap();
    let text: String = whole.iter().map(|octet| format!("{octet:02x}")).collect();
    fs::write(dir.path("hex"), text).unwrap();
    let names = dir.names();
    let damaged = "the recovery key isn't this file's, or the root key's file is damaged\n";
    let not_whole = " isn't a whole root key's file: it is damaged or cut off\n";
    let not_one = " isn't a root key's file, or a later version of ASPIS wrote it\n";
    let wrong = format!("{}0", &digits[..63]);
    let form = "a recovery key has 64 hexadecimal digits";
    for (number, name, typed, says) in [
        ("1", "root-key", &wrong[..], damaged),
        ("1", "changed", RECOVERY, damaged),
        // These are told before anybody types a secret.
        ("1", "cut", "", not_whole),
        ("1", "long", "", not_whole),
        ("1", "empty", "", not_whole),
        ("1", "later", "", not_one),
        ("1", "a.pdf", "", not_one),
        ("1", "a.txt", "", not_one),
        ("1", "hex", "", not_one),
        ("1", "missing", "", "No such file"),
        ("3", "root-key", "", "this copy has no emergency key"),
        ("1", "root-key", "", form),
        ("1", "root-key", &digits[..63], form),
        ("1", "root-key", &digits.replacen(|_| true, "g", 1), form),
        (
            "1",
            "root-key",
            &digits.replacen(|_| true, "\u{e9}", 1),
            form,
        ),
        ("1", "root-key", PHRASE, form),
        ("1", "other", RECOVERY, "another root key's file"),
    ] {
        let key = dir.path(name);
        let args = ["open", disk, number, out.to_str().unwrap(), "--root-key"];
        let e = fails(&[&args[..], &[key.to_str().unwrap()]].concat(), typed);
        assert!(e.contains(says), "{name}: {e}");
        // Nobody is told to doubt a recovery key that wasn't asked for.
        let asked = e.contains("64 hexadecimal digits. Spaces");
        assert_eq!(e.contains("recovery key"), asked, "{name}: {e}");
        assert!(!e.contains(&digits[8..24]), "{e}");
        assert_eq!(dir.names(), names, "{name}");
    }
    assert!(
        fs::read(disk).unwrap() == before,
        "nothing is written to it"
    );
}

/// Whatever stops it, no file is left: not the one that was asked for, and no
/// part of it under another name.
#[test]
fn what_fails_leaves_nothing() {
    let dir = Dir::new("fails");
    let disk = dir.path("aspis.img");
    let file = image(&disk, 1, 16);
    let one = &mut cores::minimal();
    put(&file, place(1), "key-service", one, USUAL);
    let emergency = Made {
        administrator: false,
        emergency: true,
        ..USUAL
    };
    put(&file, place(2), "only-emergency", one, emergency);
    // A cost that no node has: 1 TiB of memory, and too little of it.
    for (number, memory_kib) in [(3, 1 << 30), (4, 8)] {
        let made = Made {
            memory_kib,
            ..USUAL
        };
        put(&file, place(number), "greedy", one, made);
    }
    // One octet changed: in the body, and in the head.
    for (number, at) in [(5, PAGE as u64 + 100), (6, 40)] {
        put(&file, place(number), "damaged", one, USUAL);
        let mut octet = [0];
        file.read_exact_at(&mut octet, place(number) + at).unwrap();
        file.write_all_at(&[octet[0] ^ 1], place(number) + at)
            .unwrap();
    }
    let disk = disk.to_str().unwrap();
    let out = dir.path("core");
    let out = out.to_str().unwrap();
    for (number, typed, says) in [
        ("1", "correct horse batterz\n", "the passphrase is wrong"),
        ("1", "correct horse\n", "15 to 128 characters"),
        ("1", "", "15 to 128 characters"),
        ("1", &"x".repeat(129), "15 to 128 characters"),
        ("1", "corréct horse battery\n", "ASCII"),
        ("2", PHRASE, "only its emergency key"),
        ("3", PHRASE, "1073741824 KiB of memory"),
        ("4", PHRASE, "8 KiB of memory"),
        ("5", PHRASE, "the copy is damaged"),
        ("6", PHRASE, "head is damaged"),
        ("7", PHRASE, "no copy with the number 7"),
        ("17", PHRASE, "from 1 to 16"),
    ] {
        let e = fails(&["open", disk, number, out], typed);
        assert!(e.contains(says), "{number}: {e}");
        assert_eq!(dir.names(), ["aspis.img"], "{number}");
    }

    // A file that is there stays as it is, also a link that leads nowhere, and
    // nobody has to type the passphrase first.
    fs::write(out, "mine").unwrap();
    std::os::unix::fs::symlink("nowhere", dir.path("link")).unwrap();
    for name in [out, dir.path("link").to_str().unwrap()] {
        let e = fails(&["open", disk, "1", name], "");
        assert!(e.contains("is there already"), "{e}");
    }
    assert_eq!(fs::read(out).unwrap(), b"mine");
    assert_eq!(dir.names(), ["aspis.img", "core", "link"]);
    // A directory that isn't there.
    let nowhere = dir.path("no/core");
    let e = fails(&["open", disk, "1", nowhere.to_str().unwrap()], PHRASE);
    assert!(e.contains("No such file"), "{e}");
}

/// A region's file with one copy, for its passphrase.
fn region(dir: &Dir) -> PathBuf {
    let region = dir.path("region.bin");
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&region)
        .unwrap();
    file.set_len(PLACE_LEN).unwrap();
    put(&file, 0, "key-service", &mut cores::minimal(), USUAL);
    region
}

/// Runs `open --region` on a terminal, types all of `typed` with the first
/// word that is shown, and gives what the terminal showed. Nothing is left in
/// it for the shell to read.
fn on_a_terminal(args: &[&Path], typed: &str, ends: i32) -> String {
    let hex: String = typed.bytes().map(|o| format!("{o:02x}")).collect();
    let python = std::env::var("ASPIS_PYTHON").unwrap_or_else(|_| "python3".into());
    let done = Command::new(python)
        .arg("-I")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/terminal.py"))
        .args([&hex, env!("CARGO_BIN_EXE_crash-copies"), "open"])
        .arg("--region")
        .args(args)
        .output()
        .expect("python3, for a terminal");
    assert!(done.status.success(), "{}", text(&done.stderr));
    let lines = text(&done.stdout);
    let lines: Vec<&str> = lines.lines().collect();
    let [ended, shown, left, before, after] = lines[..] else {
        panic!("{lines:?}");
    };
    let shown = String::from_utf8_lossy(&octets(shown)).into_owned();
    assert_eq!(ended, ends.to_string(), "{typed:?}: {shown}");
    assert_eq!(text(&octets(left)), "", "{typed:?}: left in the terminal");
    assert_eq!(before, after, "{typed:?}: the terminal's settings");
    shown
}

/// On a terminal, with a passphrase that comes all at once with the first word
/// that is shown: no part of it is shown, and none is left for the shell to
/// read, whatever ends the line.
#[test]
fn nothing_of_a_passphrase_is_shown_or_left() {
    let dir = Dir::new("terminal");
    let region = region(&dir);
    let ascii = "ASCII";
    for (n, (typed, ends, says)) in [
        ("correct horse battery\r", 0, "To read it"),
        // Two lines are pasted, and the second isn't for the shell either.
        ("correct horse battery\r\nhorse again\r", 0, "To read it"),
        ("corr\x1b[Dect horse battery\r", 1, ascii),
        ("corréct horse battery\r", 1, ascii),
        ("correct\thorse battery\r", 1, ascii),
        ("correct\x03 horse battery\r", 1, "canceled"),
        ("correct\x04 horse battery", 1, "canceled"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = dir.path(&format!("{n}.core"));
        let shown = on_a_terminal(&[&region, Path::new("1"), &out], typed, ends);
        assert!(shown.contains(says), "{typed:?}: {shown}");
        for part in ["corr", "horse", "battery"] {
            assert!(!shown.contains(part), "{typed:?}: {shown}");
        }
        assert_eq!(out.exists(), ends == 0);
    }
}

/// The same for a recovery key.
#[test]
fn nothing_of_a_recovery_key_is_shown_or_left() {
    let dir = Dir::new("terminal-recovery");
    let region = dir.path("region.bin");
    let file = File::create_new(&region).unwrap();
    file.set_len(PLACE_LEN).unwrap();
    let alone = Made {
        administrator: false,
        emergency: true,
        ..USUAL
    };
    put(&file, 0, "key-service", &mut cores::minimal(), alone);
    let root_key = dir.path("root-key");
    fs::write(&root_key, root_file()).unwrap();
    let form = "a recovery key has 64 hexadecimal digits";
    let (first, second) = RECOVERY.split_at(30);
    for (n, (typed, ends, says)) in [
        (format!("{RECOVERY}\r"), 0, "To read it"),
        (format!("{first}xy\x7f\x7f{second}\n"), 0, "To read it"),
        (format!("{RECOVERY}\r\n{RECOVERY}\r"), 0, "To read it"),
        (format!("{first}\x1b[D{second}\r"), 1, form),
        // More than a line can hold.
        (format!("{RECOVERY}{RECOVERY}\r"), 1, form),
        (format!("{first}\x03{second}\r"), 1, "canceled"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = dir.path(&format!("{n}.core"));
        let option = Path::new("--root-key");
        let args = [&region, Path::new("1"), &out, option, &root_key];
        let shown = on_a_terminal(&args, &typed, ends);
        assert!(shown.contains(says), "{typed:?}: {shown}");
        for part in RECOVERY.split(' ') {
            assert!(!shown.contains(part), "{typed:?}: {shown}");
        }
        assert_eq!(out.exists(), ends == 0);
    }
}

/// On a Mac, a folder can give each new file in it to everybody, whatever the
/// file's mode says. The core file isn't given to anybody.
#[cfg(target_os = "macos")]
#[test]
fn a_folder_that_gives_its_files_to_everybody() {
    let dir = Dir::new("shared");
    let region = region(&dir);
    let gives = "everyone allow read,readattr,readextattr,readsecurity,\
                 file_inherit,directory_inherit";
    let list = |path: &Path| {
        let done = Command::new("/bin/ls").arg("-led").arg(path).output();
        text(&done.unwrap().stdout)
    };
    let mut chmod = Command::new("/bin/chmod");
    let done = chmod.args(["+a", gives]).arg(&dir.0).status();
    assert!(done.unwrap().success());
    // The control: another new file is everybody's.
    let other = dir.path("other");
    fs::write(&other, "").unwrap();
    assert!(list(&other).contains("everyone"), "{}", list(&other));

    let out = dir.path("core");
    let args = ["open", "--region", region.to_str().unwrap(), "1"];
    works(&[&args[..], &[out.to_str().unwrap()]].concat(), PHRASE);
    assert!(fs::read(&out).unwrap() == golden("minimal.core"));
    assert!(!list(&out).contains("everyone"), "{}", list(&out));
    assert_eq!(dir.names(), ["core", "other", "region.bin"]);
}

#[test]
fn a_disk_that_has_no_copies_to_show() {
    let dir = Dir::new("disks");
    let list = |name: &str| fails(&["list", dir.path(name).to_str().unwrap()], "");
    image(&dir.path("none.img"), 0, 16);
    let e = list("none.img");
    assert!(
        e.contains("no eschatology, the partition that is set aside for crash copies"),
        "{e}"
    );
    image(&dir.path("two.img"), 2, 16);
    assert!(list("two.img").contains("more than one partition eschatology"));
    // One sector too small for a place, and just large enough.
    let disk = dir.path("small.img");
    let small = image(&disk, 1, 16);
    write_table(&small, 1, COPIES + partition_len(1) - SECTOR_SIZE as u64);
    let e = list("small.img");
    assert!(e.contains("its head and one place take 9437184"), "{e}");
    write_table(&small, 1, COPIES + partition_len(1));
    let one = works(&["list", disk.to_str().unwrap()], "");
    assert!(one.contains("has room for 1 copy."), "{one}");
    // An image that was cut off, in the partition or in its backup table.
    for (name, length) in [
        ("cut.img", COPIES + MIB),
        ("cut-late.img", end(16) + MIB - 512),
    ] {
        let file = image(&dir.path(name), 1, 16);
        file.set_len(length).unwrap();
        assert!(
            list(name).contains("partition table can't be read"),
            "{name}"
        );
    }
    File::create(dir.path("empty.img")).unwrap();
    assert!(list("empty.img").contains("partition table can't be read"));
    assert!(list("missing.img").contains("No such file"));
    assert!(fails(&["list", dir.0.to_str().unwrap()], "").contains("is a directory"));
    // A device that doesn't say how large it is.
    let e = fails(&["list", "/dev/null"], "");
    assert!(e.contains("copy it to a file first"), "{e}");
    assert!(fails(&["burn"], "").contains("usage: cargo xtask crash-copies"));
}
