// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start: what it does with each partition and each page, that it
//! writes nothing where it must not, a crash at every write of a first
//! start, no entropy and entropy that ends, and the seed's exchange.

use aspis_gpt::{
    BACK_SECTORS, Error as Table, FRONT_SECTORS, Guid, NewPartition, SECTOR_SIZE, Scratch, write,
};
use aspis_object_id::Uuid;
use aspis_storage::{
    disk::{Disk, Line, Unfit},
    start::{
        End, FirstPrefix, PATIENCE_MS, Secret, Seed, TRIES, Unanswered, Waits, begin,
        exchange_seed, partition, rewrite_seed,
    },
    testing::{Asked, Driver, Hit, Outside, Page, Session, outside::REASONS},
    volume::{MAX_BLOCKS, Room},
};
use aspis_store::{
    Block, BlockDevice, Error, KEY_LEN, Memory, Work,
    cache::Tag,
    format::{MIN_BLOCKS, root::SLOTS},
    mount::{self, Probe, probe},
    testing::{
        Image, KEY, Loss, Rng, SimDisk, format as store_format, numbers, restart, runs, samples,
    },
};

/// Memory for one volume.
struct Rooms {
    frames: Vec<Block>,
    tags: Vec<Tag>,
    bitmaps: Vec<u64>,
    work: Box<Work>,
    witness: [u8; 184],
}

impl Rooms {
    fn new(blocks: u64) -> Self {
        Self {
            frames: (0..64).map(|_| Block::ZERO).collect(),
            tags: vec![Tag::FREE; 64],
            bitmaps: vec![0; Memory::bitmap_words(blocks)],
            work: Box::new(Work::NEW),
            witness: [0; 184],
        }
    }

    fn room(&mut self) -> Room<'_> {
        Room {
            frames: &mut self.frames,
            tags: &mut self.tags,
            bitmaps: &mut self.bitmaps,
            work: &mut self.work,
        }
    }
}

/// What a start that mounted came to.
#[derive(Clone, PartialEq, Debug)]
struct Up {
    uuid: Uuid,
    generation: u64,
    formatted: bool,
    seed: Result<Seed, Error>,
    kept: Option<[u8; 64]>,
}

/// One start, with the seed's exchange after it.
fn start(device: impl BlockDevice, page: &mut Page, out: &Outside) -> Result<Up, End> {
    let mut rooms = Rooms::new(device.blocks());
    let (mut random, mut process) = (out.clone(), out.clone());
    let begun = begin(device, rooms.room(), page, &mut random, &mut process)?;
    let mut store = begun.store;
    let seed = exchange_seed(&mut store, &mut out.clone(), &mut random, &mut process);
    Ok(Up {
        uuid: store.info().uuid,
        generation: begun.report.generation,
        formatted: begun.formatted,
        seed,
        kept: store.seed().copied(),
    })
}

fn found(image: &Image) -> Probe {
    let mut disk = SimDisk::from_image(image.clone());
    probe(&mut disk, &mut Box::new(Work::NEW)).unwrap()
}

/// The seed in each root record: that of a volume whose other one is gone.
/// It mounts copies, with the store's own test numbers.
fn seeds(image: &Image, key: &[u8; KEY_LEN]) -> [Option<[u8; 64]>; 2] {
    [0, 1].map(|slot: usize| {
        let mut image = image.clone();
        for b in 0..4 {
            image.set_block(SLOTS[1 - slot] + b, &Block::ZERO.0);
        }
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let memory = Memory {
            frames: &mut rooms.frames,
            tags: &mut rooms.tags,
            bitmaps: &mut rooms.bitmaps,
            work: &mut rooms.work,
            witness: &mut rooms.witness,
        };
        let disk = SimDisk::from_image(image);
        let (store, _) = mount::mount(disk, memory, key, numbers()).unwrap();
        store.seed().copied()
    })
}

fn same(a: &Image, b: &Image) -> bool {
    (0..a.blocks().max(b.blocks())).all(|n| a.block(n) == b.block(n))
}

/// A volume that one start made, with its page as the next start of the
/// computer finds it. Its entropy service is no other's in the test, so the
/// store's guard sees every number of the volume and its copies.
fn made() -> (Image, Page, Up) {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let up = start(&mut disk, &mut page, &Outside::new(77)).unwrap();
    page.reboot(Probe::Formatted);
    (disk.image().clone(), page, up)
}

fn one_line(out: &Outside, what: &str) {
    let lines = out.lines();
    assert!(
        lines.len() == 1 && lines[0] == what,
        "{lines:?}, not {what}"
    );
}

#[test]
fn a_first_start_makes_the_volume_and_the_next_mounts_it() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let out = Outside::new(1);
    let one = start(&mut disk, &mut page, &out).unwrap();
    assert_eq!((one.formatted, one.seed), (true, Ok(Seed::New)));
    assert_eq!(one.uuid.version(), 4);
    assert!(one.uuid.is_rfc9562_variant());
    let asked = out.asked();
    // The key by itself, from physical noise. The UUID, the nonce and the
    // prefix. No seed to submit, and a new one.
    let [
        Asked::Key(key),
        Asked::Draw(uuid),
        Asked::Draw(nonce),
        Asked::Draw(prefix),
        Asked::Draw(seed),
    ] = &asked[..]
    else {
        panic!("{asked:?}");
    };
    let lengths = [key, uuid, nonce, prefix, seed].map(Vec::len);
    assert_eq!(lengths, [32, 16, 12, 12, 64]);
    assert_eq!(page.key().unwrap()[..], key[..]);
    assert_eq!(page.wrapped(), page.key());
    let lines = out.lines();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("formatted a new volume of 2048 blocks"));
    assert_eq!(seeds(disk.image(), &page.key().unwrap()), [one.kept; 2]);
    assert_eq!(one.kept.unwrap()[..], seed[..]);

    // The same boot, a restart of the server: the page has the key now.
    // And then a start of the computer.
    let mut last = one;
    for reboot in [false, true] {
        if reboot {
            page.reboot(found(disk.image()));
        }
        let up = start(&mut disk, &mut page, &out).unwrap();
        assert_eq!((up.formatted, up.seed), (false, Ok(Seed::New)));
        assert_eq!(up.uuid, last.uuid);
        assert!(up.generation > last.generation);
        let asked = out.asked();
        let [Asked::Draw(prefix), Asked::Submit(old), Asked::Draw(new)] = &asked[..] else {
            panic!("{asked:?}");
        };
        assert_eq!(prefix.len(), 12);
        assert_eq!(old[..], last.kept.unwrap()[..]);
        assert_eq!(new[..], up.kept.unwrap()[..]);
        assert_eq!(seeds(disk.image(), &page.key().unwrap()), [up.kept; 2]);
        let lines = out.lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("mounted the volume of 2048 blocks"));
        last = up;
    }
}

/// Every page with every partition. Only two of them get anywhere, and the
/// others leave the partition as it was, octet for octet, and ask for no
/// random number.
#[test]
fn each_page_with_each_partition() {
    let (volume, page, _) = made();
    let key = page.key().unwrap();
    let mut foreign = Image::new(MIN_BLOCKS);
    foreign.set_block(9, &[7; 4096]);
    // Both root records of a volume, damaged.
    let mut damaged = volume.clone();
    damaged.flip(SLOTS[0], 100, 1);
    damaged.flip(SLOTS[1], 100, 1);
    // Another major version, in both, whose checksum isn't one of ours. If
    // the version alone were changed, that would be damage.
    let mut later = volume.clone();
    for slot in SLOTS {
        later.flip(slot, 9, 3);
        later.flip(slot, 100, 1);
    }
    let partitions = [
        ("empty", Image::new(MIN_BLOCKS)),
        ("a volume", volume),
        ("foreign", foreign),
        ("damaged", damaged),
        ("a later version", later),
    ];
    let mut cases = 0;
    for (name, image) in partitions {
        for has_key in [false, true] {
            for has_next in [false, true] {
                cases += 1;
                let case = format!("{name}, key: {has_key}, next: {has_next}");
                let mut page = Page::new(has_key.then_some(key), has_next);
                let out = Outside::new(200 + cases);
                let mut disk = SimDisk::from_image(image.clone());
                let r = start(&mut disk, &mut page, &out);
                let want = match (name, has_key, has_next) {
                    ("empty", false, true) | ("a volume", true, _) => {
                        assert_eq!(r.unwrap().seed, Ok(Seed::New), "{case}");
                        continue;
                    }
                    ("empty", true, _) => End::WrongKey,
                    ("a later version", true, _) => End::Unsupported,
                    ("foreign" | "damaged", ..) => End::Foreign,
                    _ => End::NoKey,
                };
                assert_eq!(r, Err(want), "{case}");
                assert!(same(disk.image(), &image), "{case}: it was changed");
                assert_eq!(disk.events(), 0, "{case}: it was written");
                assert_eq!(page.key(), has_key.then_some(key), "{case}");
                one_line(&out, &want.to_string());
                // The version shows only when the volume is mounted.
                let draws = usize::from(want == End::Unsupported);
                assert_eq!(out.asked().len(), draws, "{case}");
            }
        }
    }
    assert_eq!(cases, 20);
}

/// Power is lost after any write or flush of a first start, with any loss
/// of what wasn't flushed. The next start makes a volume or mounts the one
/// that is there, and never takes it for something else.
#[test]
fn a_crash_at_every_write_of_a_first_start() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut first = Page::new(None, true);
    let up = start(&mut disk, &mut first, &Outside::new(3)).unwrap();
    let key = first.key().unwrap();
    let (mut empty, mut volume) = (0, 0);
    let mut crashes = 0;
    for point in 0..=disk.events() {
        let losses = [Loss::All, Loss::None, Loss::AllButLast];
        for loss in losses.into_iter().chain((0..6).map(Loss::Random)) {
            let case = format!("{loss:?} after {point}");
            let image = disk.crash(point, loss);
            let mut page = Page::new(Some(key), false);
            let there = found(&image);
            page.reboot(there);
            let mut next = SimDisk::from_image(image);
            // Each has numbers of its own, and the first start's are still
            // the volume's.
            crashes += 1;
            let out = Outside::new(1_000 + crashes);
            let again = start(&mut next, &mut page, &out).expect(&case);
            assert_eq!(again.seed, Ok(Seed::New), "{case}");
            let now = page.key().unwrap();
            assert_eq!(seeds(next.image(), &now), [again.kept; 2], "{case}");
            if again.formatted {
                empty += 1;
                assert_eq!(there, Probe::Empty, "{case}");
                assert!(again.uuid != up.uuid && now != key, "{case}: used again");
            } else {
                volume += 1;
                assert_eq!((again.uuid, now), (up.uuid, key), "{case}");
                // What the crash left of the seed is whole, or none.
                let submitted = out.asked().into_iter().find_map(|a| match a {
                    Asked::Submit(s) => Some(s),
                    _ => None,
                });
                let mine = up.kept.unwrap().to_vec();
                assert!(submitted.is_none_or(|s| s == mine), "{case}");
            }
        }
    }
    assert!(empty > 20 && volume > 20, "{empty} and {volume}");
}

/// The server ends at any write of a first start, and is started again in
/// the same boot, with the page as it left it.
#[test]
fn a_restart_at_every_write_of_a_first_start() {
    let whole = {
        let mut disk = SimDisk::new(MIN_BLOCKS);
        start(&mut disk, &mut Page::new(None, true), &Outside::new(4)).unwrap();
        disk.calls()
    };
    let mut ends = [0; 3];
    for flush in [false, true] {
        for at in 0..if flush { whole.2 } else { whole.1 } {
            let case = format!("{at}, flush: {flush}");
            // Another disk each time, whose numbers begin again. Both starts
            // below are of one, so nothing comes between them.
            restart(0);
            let mut disk = SimDisk::new(MIN_BLOCKS);
            if flush {
                disk.fail_flush(at, true);
            } else {
                disk.fail_write(at, true);
            }
            let mut page = Page::new(None, true);
            let out = Outside::new(4);
            let r = start(&mut disk, &mut page, &out);
            let lines = out.lines();
            match &r {
                Err(e) => {
                    assert!(matches!(e, End::Format(_) | End::AfterFormat(_)), "{case}");
                    assert_eq!(lines, [e.to_string()], "{case}");
                }
                // The seed's write is the last. It stops the volume.
                Ok(up) => {
                    assert_eq!(up.seed, Err(Error::Media), "{case}");
                    assert_eq!(lines.len(), 2, "{case}");
                }
            }
            disk.mend();
            let left = disk.image().clone();
            let has_key = page.key().is_some();
            let again = start(&mut disk, &mut page, &out);
            if found(&left) == Probe::Formatted && !has_key {
                // The key is in the volume's lock, which nothing reads yet.
                // The next start of the computer goes on.
                assert_eq!(again, Err(End::NoKey), "{case}");
                assert!(same(disk.image(), &left), "{case}");
                page.reboot(Probe::Formatted);
                start(&mut disk, &mut page, &out).expect(&case);
                ends[0] += 1;
            } else {
                let again = again.expect(&case);
                assert_eq!(again.formatted, !has_key, "{case}");
                ends[1 + usize::from(has_key)] += 1;
            }
        }
    }
    assert!(ends.iter().all(|n| *n > 1), "{ends:?}");
}

/// Without random numbers nothing is mounted, made or written, whatever the
/// reason, and the start ends after 30 seconds.
#[test]
fn no_entropy_changes_nothing() {
    let (volume, page, _) = made();
    let key = page.key();
    let empty = Image::new(MIN_BLOCKS);
    for (image, key, next) in [(&volume, key, false), (&empty, None, true)] {
        for why in REASONS {
            for takes in [0, 1, 700, 9_999, 10_000, 1 << 40] {
                let mut page = Page::new(key, next);
                let out = Outside::new(5);
                out.fail(0, usize::MAX, why);
                out.takes(takes);
                let from = out.now();
                let mut disk = SimDisk::from_image(image.clone());
                let r = start(&mut disk, &mut page, &out);
                // One that doesn't answer in time says nothing.
                let why = if takes < 10_000 {
                    why
                } else {
                    Unanswered::Gone
                };
                assert!(matches!(r, Err(End::NoEntropy(_))));
                if takes < 5_000 {
                    assert_eq!(r, Err(End::NoEntropy(why)));
                }
                let took = out.now() - from;
                assert!(took <= PATIENCE_MS, "{takes}: {took} ms");
                assert!(took >= PATIENCE_MS - 1_000, "{takes}: only {took} ms");
                let tries = out.asked().len();
                assert!(tries <= TRIES as usize);
                assert!(takes > 1 || tries == TRIES as usize, "{tries}");
                assert_eq!(out.lines().len(), 1);
                assert_eq!(disk.events(), 0);
                assert!(same(disk.image(), image));
                assert_eq!((page.key(), page.wrapped()), (key, key));
            }
        }
    }
    // Zeros are no numbers, in none of the draws.
    let out = Outside::new(5);
    out.gives_zeros(true);
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let r = start(&mut disk, &mut Page::new(None, true), &out);
    assert_eq!(r, Err(End::NoEntropy(Unanswered::Gone)));
    assert_eq!(disk.events(), 0);
}

/// Entropy that comes late is waited for, a second at a time, and all the
/// draws share the patience.
#[test]
fn entropy_that_comes_late() {
    let (volume, page, _) = made();
    let key = page.key();
    let empty = Image::new(MIN_BLOCKS);
    let mut cases = 0;
    for (image, key, next, draws) in [(&volume, key, false, 1), (&empty, None, true, 4)] {
        for good in 0..draws {
            for bad in [1, 2, 28, 29, 30, 31] {
                cases += 1;
                let out = Outside::new(600 + cases);
                out.fail(good, bad, Unanswered::NotYet(Waits::Gate));
                let from = out.now();
                let mut disk = SimDisk::from_image(image.clone());
                let r = start(&mut disk, &mut Page::new(key, next), &out);
                if bad < TRIES as usize {
                    assert_eq!(r.unwrap().seed, Ok(Seed::New));
                    assert_eq!(out.now() - from, bad as u64 * 1_000);
                } else {
                    let why = Unanswered::NotYet(Waits::Gate);
                    assert_eq!(r, Err(End::NoEntropy(why)));
                    assert_eq!(disk.events(), 0);
                }
            }
        }
    }
}

/// The entropy service ends at each call of a start and stays away. Before
/// the prefix that is as if it had never been there. After it, the volume
/// goes on with the seed that it had, and the log says so.
#[test]
fn an_entropy_service_that_ends_at_each_call() {
    let (volume, page, before) = made();
    let key = page.key();
    let empty = Image::new(MIN_BLOCKS);
    let mut cases = 0;
    for (image, key, next, calls) in [(&volume, key, false, 1), (&empty, None, true, 4)] {
        for n in 0..=calls + 2 {
            for why in REASONS {
                cases += 1;
                let out = Outside::new(700 + cases);
                out.fail(n, usize::MAX, why);
                let mut page = Page::new(key, next);
                let mut disk = SimDisk::from_image(image.clone());
                let r = start(&mut disk, &mut page, &out);
                let lines = out.lines();
                let case = format!("{n} calls, then {why:?}, new: {next}");
                // A first start has no seed to submit.
                let exchange = calls + if next { 1 } else { 2 };
                if n < calls {
                    assert_eq!(r, Err(End::NoEntropy(why)), "{case}");
                    assert_eq!(disk.events(), 0, "{case}");
                    assert!(same(disk.image(), image), "{case}");
                    continue;
                }
                let up = r.expect(&case);
                let had = if next { None } else { before.kept };
                let both = seeds(disk.image(), &page.key().unwrap());
                assert_eq!(both, [up.kept; 2], "{case}");
                if n < exchange {
                    assert_eq!(up.seed, Ok(Seed::Kept(why)), "{case}");
                    assert_eq!(up.kept, had, "{case}");
                    let last = lines.last().unwrap();
                    assert!(last.starts_with("the seed wasn't exchanged"), "{case}");
                } else {
                    assert_eq!(up.seed, Ok(Seed::New), "{case}");
                    assert!(up.kept.is_some() && up.kept != had, "{case}");
                    assert_eq!(lines.len(), 1, "{case}");
                }
            }
        }
    }
}

/// A disk that fails at any write of the seed's exchange stops the volume,
/// and the next start finds the old seed or the new one, whole.
#[test]
fn a_seed_that_cant_be_written_stops_the_volume() {
    let (volume, page, before) = made();
    let key = page.key().unwrap();
    let writes = {
        let mut disk = SimDisk::from_image(volume.clone());
        start(
            &mut disk,
            &mut Page::new(Some(key), false),
            &Outside::new(8),
        )
        .unwrap();
        disk.calls().1
    };
    let mut stopped = 0;
    for at in 0..writes {
        let mut disk = SimDisk::from_image(volume.clone());
        disk.fail_write(at, true);
        let out = Outside::new(800 + 2 * at);
        let r = start(&mut disk, &mut Page::new(Some(key), false), &out);
        let lines = out.lines();
        match r {
            Err(e) => assert_eq!(e, End::Mount(Error::Media), "{at}"),
            Ok(up) => {
                stopped += 1;
                assert_eq!(up.seed, Err(Error::Media), "{at}");
                assert!(lines[1].starts_with("the new seed couldn't be written"));
            }
        }
        disk.mend();
        let new = out.asked().into_iter().rev().find_map(|a| match a {
            Asked::Draw(o) if o.len() == 64 => Some(o),
            _ => None,
        });
        let next = Outside::new(801 + 2 * at);
        start(&mut disk, &mut Page::new(Some(key), false), &next).unwrap();
        let Some(Asked::Submit(seed)) = next.asked().into_iter().nth(1) else {
            panic!("no seed");
        };
        let old = before.kept.unwrap();
        assert!(seed == old || Some(seed) == new, "{at}: a seed of two");
    }
    assert!(stopped > 1, "{stopped}");
}

/// What a shutdown does: the seed again, without a submit.
#[test]
fn a_seed_is_written_once_more() {
    let (volume, mut page, before) = made();
    let out = Outside::new(10);
    let (mut random, mut process) = (out.clone(), out.clone());
    let mut rooms = Rooms::new(MIN_BLOCKS);
    let disk = SimDisk::from_image(volume);
    let begun = begin(disk, rooms.room(), &mut page, &mut random, &mut process);
    let mut store = begun.unwrap().store;
    out.asked();
    assert_eq!(store.seed().copied(), before.kept);
    let r = rewrite_seed(&mut store, &mut random, &mut process);
    assert_eq!(r, Ok(Seed::New));
    let asked = out.asked();
    let [Asked::Draw(seed)] = &asked[..] else {
        panic!("{asked:?}");
    };
    assert_eq!(store.seed().unwrap()[..], seed[..]);
    out.gives_zeros(true);
    let r = rewrite_seed(&mut store, &mut random, &mut process);
    assert_eq!(r, Ok(Seed::Kept(Unanswered::Gone)));
    assert_eq!(store.seed().unwrap()[..], seed[..], "zeros are no seed");
}

/// What is too large for the server's memory isn't made, and isn't mounted.
#[test]
fn a_volume_that_doesnt_fit() {
    let (volume, page, _) = made();
    for (image, key, next) in [
        (volume, page.key(), false),
        (Image::new(MIN_BLOCKS), None, true),
    ] {
        let mut rooms = Rooms::new(MIN_BLOCKS / 2);
        let mut page = Page::new(key, next);
        let out = Outside::new(11);
        let mut disk = SimDisk::from_image(image.clone());
        let r = begin(
            &mut disk,
            rooms.room(),
            &mut page,
            &mut out.clone(),
            &mut out.clone(),
        );
        assert_eq!(r.map(drop).unwrap_err(), End::TooLarge);
        assert_eq!(disk.events(), 0);
        assert!(same(disk.image(), &image));
    }
    // Nor what is larger than 16 GiB, whatever memory there is.
    for blocks in [MAX_BLOCKS, MAX_BLOCKS + 1] {
        let mut disk = SimDisk::new(blocks);
        let mut page = Page::new(None, true);
        let r = start(&mut disk, &mut page, &Outside::new(11));
        assert_eq!(r.is_ok(), blocks == MAX_BLOCKS, "{r:?}");
        if r.is_ok() {
            continue;
        }
        assert_eq!((r, disk.events()), (Err(End::TooLarge), 0));
        // One that somebody else made.
        let (mut frames, mut work) = (Rooms::new(1), Box::new(Work::NEW));
        store_format(&mut disk, &mut work, Uuid::from_octets([0x41; 16])).unwrap();
        let events = disk.events();
        frames.bitmaps = vec![0; Memory::bitmap_words(blocks)];
        let mut page = Page::new(Some(KEY), false);
        let mut out = Outside::new(11);
        let r = begin(
            &mut disk,
            frames.room(),
            &mut page,
            &mut out.clone(),
            &mut out,
        );
        assert_eq!(r.map(drop).unwrap_err(), End::TooLarge);
        assert_eq!(disk.events(), events);
    }
    // A key that can't be wrapped makes no volume either.
    let mut page = Page::new(None, true);
    page.refuses = true;
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let r = start(&mut disk, &mut page, &Outside::new(11));
    assert_eq!(r, Err(End::NotWrapped));
    assert_eq!((disk.events(), page.key()), (0, None));
    // Nor does a partition that can't be read.
    disk.break_block(70);
    let r = start(&mut disk, &mut Page::new(None, true), &Outside::new(11));
    assert_eq!(r, Err(End::Probe(Error::Media)));
}

/// What the store's other answers mean, and what the log says of each.
#[test]
fn what_a_failed_mount_means() {
    for (e, end, line) in [
        (Error::WrongKey, End::WrongKey, "the disk's key doesn't fit"),
        (
            Error::Older,
            End::Older,
            "the disk went back to an older state",
        ),
        (
            Error::Unsupported,
            End::Unsupported,
            "the disk was written by another version",
        ),
        (
            Error::Corrupt,
            End::Mount(Error::Corrupt),
            "the volume couldn't be mounted: corrupt",
        ),
    ] {
        assert_eq!(End::of_mount(e), end);
        assert_eq!(end.to_string(), line);
    }
}

/// Whether the octets are in the text, as they are or in hexadecimal or
/// decimal, any four of them in a row.
fn shows(text: &str, octets: &[u8]) -> bool {
    let low = text.to_lowercase();
    octets.windows(4).any(|w| {
        let hex: String = w.iter().map(|o| format!("{o:02x}")).collect();
        let list = format!("{w:?}");
        low.contains(&hex) || low.contains(list.trim_matches(['[', ']']))
    })
}

/// No key, seed, prefix or nonce is in a log line, nor in what anything
/// prints for debugging.
#[test]
fn nothing_secret_is_shown() {
    assert!(shows("key: 01020304", &[1, 2, 3, 4]) && shows("[9, 1, 2, 3, 4]", &[1, 2, 3, 4]));
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let out = Outside::new(12);
    let mut text = String::new();
    for _ in 0..3 {
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let (mut random, mut process) = (out.clone(), out.clone());
        let begun = begin(
            &mut disk,
            rooms.room(),
            &mut page,
            &mut random,
            &mut process,
        )
        .unwrap();
        let mut store = begun.store;
        text += &format!("{:?} {:?}", begun.report, store.info());
        let r = exchange_seed(&mut store, &mut out.clone(), &mut random, &mut process);
        text += &format!("{r:?}");
    }
    text += &out.lines().concat();
    let mut secret = Secret::<32>::zeros();
    *secret.octets_mut() = page.key().unwrap();
    text += &format!("{secret:?}");
    for asked in out.asked() {
        match asked {
            // The UUID is no secret, and is shown.
            Asked::Draw(o) if o.len() == 16 => {}
            Asked::Key(o) | Asked::Draw(o) | Asked::Submit(o) => assert!(!shows(&text, &o)),
            Asked::Vain => {}
        }
    }
    assert!(!shows(&text, &page.key().unwrap()));
    fn debug<T: std::fmt::Debug>() {}
    debug::<FirstPrefix>();
}

mod on_a_disk {
    //! The whole way, from the partition table on, over a session with the
    //! disk's driver.

    use super::*;

    const FIRST: u64 = 2_048;
    const LENGTH: u64 = MIN_BLOCKS * 8;
    const DISK: u64 = FIRST + 2 * LENGTH + 2_048;

    fn store(first: u64, sectors: u64, unique: u128) -> NewPartition<'static> {
        NewPartition {
            kind: Guid::ASPIS_STORE,
            unique: Guid::new(unique),
            first,
            last: first + sectors - 1,
            attributes: 0,
            name: "store",
        }
    }

    fn disk(partitions: &[NewPartition<'_>], seed: u64) -> Session {
        let mut d = Driver::new(DISK, seed);
        let mut front = [0; FRONT_SECTORS * SECTOR_SIZE];
        let mut back = [0; BACK_SECTORS * SECTOR_SIZE];
        write(DISK, Guid::new(1), partitions, &mut front, &mut back).unwrap();
        d.put(0, &front);
        d.put(DISK - BACK_SECTORS as u64, &back);
        // Somebody else's, before and after the partition.
        d.put(FIRST - 8, &[0xEE; 4_096]);
        d.put(FIRST + LENGTH, &[0xEE; 4_096]);
        Session::new(d)
    }

    fn around(s: &Session) -> Vec<Vec<u8>> {
        let d = s.driver();
        vec![d.shows(0, FIRST as u32), d.shows(FIRST + LENGTH, 4_096)]
    }

    fn boot(s: &Session, page: &mut Page, out: &Outside) -> Result<Up, End> {
        let line = Line::new();
        // A disk that can't be opened ends the start like one that can't be
        // read.
        let Ok(disk) = Disk::open(s.clone(), &line) else {
            return Err(End::Partition(Table::Read));
        };
        let volume = partition(disk, &mut Scratch::new(), &mut out.clone())?;
        start(volume, page, out)
    }

    #[test]
    fn two_boots() {
        let s = disk(&[store(FIRST, LENGTH, 7)], 1);
        let outside = around(&s);
        let mut page = Page::new(None, true);
        let out = Outside::new(20);
        let one = boot(&s, &mut page, &out).unwrap();
        let lines = out.lines();
        assert_eq!(
            lines[0],
            "the store's partition is 00000000-0000-0000-0000-000000000007, sectors 2048 to 18431"
        );
        assert!(lines[1].starts_with("formatted"));
        // The power goes. What was made is durable.
        s.world().driver.reset();
        page.reboot(Probe::Formatted);
        // The table's first copy is damaged, and it still starts.
        s.world().driver.put(1, &[0; SECTOR_SIZE]);
        let two = boot(&s, &mut page, &out).unwrap();
        let lines = out.lines();
        assert!(lines[0].starts_with("the partition table is damaged (signature)"));
        assert_eq!((one.formatted, two.formatted), (true, false));
        assert_eq!(one.uuid, two.uuid);
        assert_ne!(one.kept, two.kept);
        s.world().driver.put(1, &outside[0][512..1024]);
        assert!(around(&s) == outside, "it wrote outside the partition");
    }

    /// No partition, two of them, and one that can't have a volume.
    #[test]
    fn partitions_that_wont_do() {
        for (partitions, end) in [
            (vec![], End::Partition(Table::NotFound)),
            (
                vec![store(FIRST, LENGTH, 7), store(FIRST + LENGTH, LENGTH, 8)],
                End::Partition(Table::Ambiguous),
            ),
            (
                vec![store(FIRST + 1, LENGTH, 7)],
                End::Unfit(Unfit::Unaligned),
            ),
            (
                vec![store(FIRST, LENGTH - 8, 7)],
                End::Unfit(Unfit::TooSmall),
            ),
        ] {
            let s = disk(&partitions, 1);
            let before = s.driver().shows(0, DISK as u32);
            let out = Outside::new(21);
            let r = boot(&s, &mut Page::new(None, true), &out);
            assert_eq!(r, Err(end));
            one_line(&out, &end.to_string());
            assert!(s.driver().shows(0, DISK as u32) == before);
            assert!(s.world().asked.iter().all(|a| *a != "write"));
        }
    }

    /// The driver ends, is taken over or falls silent anywhere in a start.
    /// The start ends too or goes on, and the next one always finds an
    /// empty partition or the volume.
    #[test]
    fn a_driver_that_ends_anywhere() {
        let (mut ended, mut went_on) = (0, 0);
        for seed in 0..runs(150) {
            let mut rng = Rng::new(seed);
            let s = disk(&[store(FIRST, LENGTH, 7)], seed);
            let outside = around(&s);
            let mut page = Page::new(None, true);
            let out = Outside::new(seed);
            for n in 0..4 {
                let case = format!("seed {seed}, start {n}");
                let hits = (0..400).map(|_| {
                    rng.one_in(150).then(|| match rng.below(4) {
                        0 => Hit::EndsBefore,
                        1 => Hit::EndsAfter,
                        2 => Hit::TakenOver,
                        _ => Hit::Silent {
                            does: rng.one_in(2),
                        },
                    })
                });
                s.world().hits = hits.collect();
                match boot(&s, &mut page, &out) {
                    Ok(_) => went_on += 1,
                    Err(e) => {
                        assert!(
                            !matches!(e, End::Foreign | End::WrongKey | End::NoKey),
                            "{case}: {e:?}"
                        );
                        ended += 1;
                    }
                }
                // The computer starts again.
                s.world().hits.clear();
                s.world().restart();
                s.world().driver.reset();
                let line = Line::new();
                let disk = Disk::open(s.clone(), &line).unwrap();
                let v = partition(disk, &mut Scratch::new(), &mut out.clone());
                let there = probe(&mut v.unwrap(), &mut Box::new(Work::NEW)).unwrap();
                assert_ne!(there, Probe::Foreign, "{case}");
                page.reboot(there);
            }
            let up = boot(&s, &mut page, &out).expect("a good driver");
            assert_eq!(up.seed, Ok(Seed::New));
            assert!(around(&s) == outside, "seed {seed}: outside the partition");
        }
        assert!(ended > 100 && went_on > 100, "{ended} and {went_on}");
    }
}

/// The objects of a volume are there after the next start.
#[test]
fn what_was_committed_is_there() {
    let (volume, mut page, _) = made();
    let mut disk = SimDisk::from_image(volume);
    let out = Outside::new(30);
    let id = samples::a();
    for n in 0..2 {
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let begun = begin(
            &mut disk,
            rooms.room(),
            &mut page,
            &mut out.clone(),
            &mut out.clone(),
        );
        let mut store = begun.unwrap().store;
        if n == 0 {
            store.create(id, 9, 4_096).unwrap();
            store.write_page(id, 0, &Block([5; 4_096])).unwrap();
            store.commit(&[id]).unwrap();
        }
        let mut b = Block::ZERO;
        store.read_page(id, 0, &mut b).unwrap();
        assert!(b.0 == [5; 4_096]);
    }
}
