// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start: what it does with each partition and each page, that it
//! writes nothing where it must not, a crash at every write of a first
//! start, no entropy and entropy that ends, and the seed's exchange.

use aspis_gpt::{
    BACK_SECTORS, Error as Table, FRONT_SECTORS, Guid, NewPartition, SECTOR_SIZE, Scratch, write,
};
use aspis_object_id::Uuid;
use aspis_seal::{
    Nonce,
    lock::{NextLock, VolumeKey},
};
use aspis_storage::{
    disk::{Disk, Line, Unfit},
    handed::Locks,
    start::{
        End, PATIENCE_MS, Secret, Seed, TRIES, Unanswered, Waits, begin, exchange_seed, partition,
        rewrite_seed,
    },
    testing::{
        Asked, Driver, Hit, Outside, Page, Rooms, Session,
        outside::{REASONS, opens},
    },
    volume::MAX_BLOCKS,
};
use aspis_store::{
    Block, BlockDevice, Error, KEY_LEN, LOCK_LEN, Memory, Work,
    format::{MIN_BLOCKS, root::SLOTS},
    mount::{self, Probe, probe},
    testing::{
        Image, KEY, Loss, Rng, SimDisk, format as store_format, numbers, restart, runs, samples,
    },
};

/// What a start says that handed the last one's seed in.
const MIXED: &str = "the seed of the last run was mixed in";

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
    let line = Line::new();
    let page = page.handed();
    let begun = begin(device, rooms.room(), page, out.clone(), &line, &mut process)?;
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
        let disk = SimDisk::from_image(image);
        let (store, _) = mount::mount(disk, rooms.memory(), key, numbers()).unwrap();
        store.seed().copied()
    })
}

/// The keys that were made.
fn keys(asked: &[Asked]) -> Vec<Vec<u8>> {
    let key = |a: &Asked| match a {
        Asked::Key(key) => Some(key.clone()),
        _ => None,
    };
    asked.iter().filter_map(key).collect()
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
    page.reboot(&mut disk);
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
    assert_eq!(opens(&mut disk), page.key());
    assert!(!page.has_next());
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
            page.reboot(&mut disk);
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
        assert!(lines[0].starts_with("mounted the volume of 2048 blocks"));
        // The page has the last run's witness, unless the boot is new.
        let resumed = "the volume is no older than the last run of the server left it";
        assert_eq!(lines[1..lines.len() - 1], [resumed][..usize::from(!reboot)]);
        assert_eq!(lines.last().unwrap(), MIXED);
        last = up;
    }
}

/// Every page with every partition. A few of them get somewhere, and the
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
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Fields {
        No,
        /// Those that the volume's lock was made with.
        Own,
        /// Those of another lock.
        Others,
    }
    use Fields::{No, Others, Own};
    let mut cases = 0;
    for (name, image) in partitions {
        for has_key in [false, true] {
            for fields in [No, Own, Others] {
                cases += 1;
                let case = format!("{name}, key: {has_key}, next: {fields:?}");
                let mut page = Page::new(has_key.then_some(key), fields != No);
                if fields == Others {
                    page.renew();
                }
                let before = *page.octets();
                let out = Outside::new(200 + cases);
                let mut disk = SimDisk::from_image(image.clone());
                let r = start(&mut disk, &mut page, &out);
                let want = match (name, has_key, fields) {
                    ("empty", false, Own | Others)
                    | ("a volume", true, _)
                    | ("a volume", false, Own) => {
                        let up = r.unwrap();
                        assert_eq!(up.seed, Ok(Seed::New), "{case}");
                        assert_eq!(up.formatted, name == "empty", "{case}");
                        assert_eq!(page.key() == Some(key), !up.formatted, "{case}");
                        // The fields wait for the key service's slot, or
                        // the volume has that lock.
                        let waits = has_key && fields == Others;
                        assert_eq!(page.has_next(), waits, "{case}");
                        continue;
                    }
                    ("empty", true, _) => End::WrongKey,
                    ("a later version", ..) => End::Unsupported,
                    ("foreign" | "damaged", ..) => End::Foreign,
                    _ => End::NoKey,
                };
                assert_eq!(r, Err(want), "{case}");
                assert!(same(disk.image(), &image), "{case}: it was changed");
                assert_eq!(disk.events(), 0, "{case}: it was written");
                assert!(*page.octets() == before, "{case}: the page changed");
                one_line(&out, &want.to_string());
                // With a key, the version shows only when the volume is
                // mounted, and a new lock needs a nonce.
                let draws = match (want, has_key) {
                    (End::Unsupported, true) => 1 + usize::from(fields != No),
                    _ => 0,
                };
                assert_eq!(out.asked().len(), draws, "{case}");
            }
        }
    }
    assert_eq!(cases, 30);
}

/// A page that is none, or that says what isn't so, counts as one without a
/// key, and isn't written: zeros, the key service's page, one that was cut
/// off, and one with a key of zeros.
#[test]
fn a_page_that_is_none() {
    let (volume, page, _) = made();
    let key = page.key().unwrap();
    let empty = Image::new(MIN_BLOCKS);
    let good = Page::new(Some(key), true);
    let mut pages = vec![Page::new(None, false); 7];
    pages[0].octets().fill(0);
    pages[1].octets().fill(0xff);
    for (page, (from, to, octet)) in pages[2..].iter_mut().zip([
        // `ASPISKEY`: the other server's.
        (4, 8, None),
        // Another version, and a flag that isn't known.
        (8, 9, Some(2)),
        (10, 11, Some(7)),
        // The key, and the next wrapping key.
        (16, 48, Some(0)),
        (88, 120, Some(0)),
    ]) {
        *page = good.clone();
        match octet {
            Some(octet) => page.octets()[from..to].fill(octet),
            None => page.octets()[from..to].copy_from_slice(b"SKEY"),
        }
    }
    for (n, page) in pages.iter_mut().enumerate() {
        for (image, name) in [(&volume, "a volume"), (&empty, "empty")] {
            let before = *page.octets();
            let out = Outside::new(12);
            let mut disk = SimDisk::from_image(image.clone());
            let r = start(&mut disk, page, &out);
            assert_eq!(r, Err(End::NoKey), "page {n}, {name}");
            assert_eq!((disk.events(), out.asked().len()), (0, 0));
            assert!(*page.octets() == before, "page {n} was written");
        }
    }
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
            let mut page = first.clone();
            let there = found(&image);
            let mut next = SimDisk::from_image(image);
            page.reboot(&mut next);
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
            assert!(has_key || page.field() == [0; 32], "{case}");
            let asked = out.asked();
            let again = start(&mut disk, &mut page, &out);
            let there = found(&left) == Probe::Formatted;
            let again = again.expect(&case);
            assert_eq!(again.formatted, !there, "{case}");
            assert_eq!(opens(&mut disk), page.key(), "{case}");
            assert!(!page.has_next(), "{case}");
            if there && !has_key {
                // The key comes out of the volume's own lock.
                assert_eq!(page.key().unwrap()[..], keys(&asked)[0][..], "{case}");
                ends[0] += 1;
            } else {
                assert_eq!(there, has_key, "{case}");
                ends[1 + usize::from(has_key)] += 1;
            }
            // No key was made while the disk had one.
            let made = keys(&asked).len() + keys(&out.asked()).len();
            assert_eq!(made, 1 + usize::from(!there), "{case}");
        }
    }
    assert!(ends.iter().all(|n| *n > 1), "{ends:?}");
}

/// A run of the server ends between any two writes of the page, which come
/// in the order that `aspis_seal` has them. What it left is taken for what
/// it is, and in the end the page has the key alone.
#[test]
fn a_run_that_ends_between_two_writes_of_the_page() {
    let (volume, page, up) = made();
    let key = page.key().unwrap();
    let empty = Image::new(MIN_BLOCKS);
    // What the first run got, and what it would have left.
    let given = Page::new(None, true);
    let with = |change: &dyn Fn(&mut [u8; 312])| {
        let mut page = given.clone();
        change(page.octets());
        page
    };
    let both = |octets: &mut [u8; 312]| {
        octets[16..48].copy_from_slice(&key);
        octets[10] = 3;
    };
    let mut cases: Vec<(&Image, Page, bool)> = Vec::new();
    // A key that was drawn in part or whole, before there was a volume.
    for len in [0, 1, 17, 32] {
        let drawn = with(&|octets| octets[16..16 + len].copy_from_slice(&key[..len]));
        cases.push((&empty, drawn, true));
    }
    // The volume is there. The key is in its field, and nothing says so.
    let drawn = with(&|octets| octets[16..48].copy_from_slice(&key));
    cases.push((&volume, drawn, false));
    // The key counts, and what its lock was made with is still there, or
    // gone in part.
    cases.push((&volume, with(&both), false));
    for len in [0, 1, 40, 71, 72] {
        let cleared = with(&|octets| {
            both(octets);
            octets[10] = 1;
            octets[48..48 + len].fill(0);
        });
        cases.push((&volume, cleared, false));
    }
    for (n, (image, mut page, formats)) in cases.into_iter().enumerate() {
        let out = Outside::new(900 + n as u64);
        let mut disk = SimDisk::from_image(image.clone());
        let again = start(&mut disk, &mut page, &out).unwrap();
        assert_eq!(again.formatted, formats, "case {n}");
        assert_eq!(keys(&out.asked()).len(), usize::from(formats), "case {n}");
        assert!(!page.has_next(), "case {n}");
        assert_eq!(opens(&mut disk), page.key(), "case {n}");
        if !formats {
            assert_eq!((page.key(), again.uuid), (Some(key), up.uuid), "case {n}");
        }
    }
}

/// The volume's key is in the page, once, and nowhere in the memory that the
/// volume has: after a first start, after a later one, after one that took
/// the key out of the lock, and after a new passphrase. Neither is the key
/// that wraps it.
#[test]
fn the_key_is_in_the_page_alone() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let first = page.clone();
    let out = Outside::new(13);
    for n in 0..4 {
        match n {
            2 => page = first.clone(),
            3 => page.change(&mut disk),
            _ => {}
        }
        let wrapping: [u8; 32] = page.octets()[88..120].try_into().unwrap();
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let line = Line::new();
        let (handed, mut process) = (page.handed(), out.clone());
        let room = rooms.room();
        let begun = begin(&mut disk, room, handed, out.clone(), &line, &mut process);
        let mut begun = begun.unwrap();
        let kept = begun.relock.keep(&mut begun.store, b"slot", true);
        assert_eq!(kept, Ok(()));
        drop(begun);
        let key = page.key().unwrap();
        assert!(!rooms.has(&key[..16]) && !rooms.has(&key[16..]), "run {n}");
        assert!(!page.has_next());
        let octets = page.octets();
        let found = octets.windows(16).filter(|w| *w == &key[..16]).count();
        assert_eq!(found, 1, "run {n}");
        if wrapping != [0; 32] {
            assert!(!rooms.has(&wrapping[16..]), "run {n}");
            assert!(!octets.windows(16).any(|w| w == &wrapping[16..]));
        }
    }
}

/// Without random numbers nothing is mounted, made or written, whatever the
/// reason, and the start ends after 30 seconds.
#[test]
fn no_entropy_changes_nothing() {
    let (volume, page, _) = made();
    let key = page.key();
    let empty = Image::new(MIN_BLOCKS);
    // The last one takes the key out of the volume's own lock before it asks
    // for anything. The page keeps that key, and what its lock was made with
    // is gone.
    for (image, key, next, left) in [
        (&volume, key, false, (key, false)),
        (&empty, None, true, (None, true)),
        (&volume, None, true, (key, false)),
    ] {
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
                assert_eq!((page.key(), page.has_next()), left);
                assert_eq!(page.field(), left.0.unwrap_or([0; 32]));
            }
        }
    }
    // The next run finds that key, and mounts.
    let mut page = Page::new(None, true);
    let out = Outside::new(6);
    out.fail(0, TRIES as usize, Unanswered::Gone);
    let mut disk = SimDisk::from_image(volume.clone());
    let r = start(&mut disk, &mut page, &out);
    assert_eq!(r, Err(End::NoEntropy(Unanswered::Gone)));
    let up = start(&mut disk, &mut page, &out).unwrap();
    assert_eq!((up.formatted, page.key()), (false, key));
    // Zeros are no numbers, in none of the draws.
    let out = Outside::new(5);
    out.gives_zeros(true);
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let r = start(&mut disk, &mut Page::new(None, true), &out);
    assert_eq!(r, Err(End::NoEntropy(Unanswered::Gone)));
    assert_eq!(disk.events(), 0);
}

/// The computer is restored while the volume's key is on its way: another
/// one may get the same key, so this one is thrown away, and there is a new
/// one after the reseed. With a restore each time, or with no count of them,
/// there is no volume.
#[test]
fn a_restore_while_the_key_is_drawn() {
    let out = Outside::new(8);
    // The count is read before each key and after it.
    out.restore_at([1, 3]);
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    assert!(start(&mut disk, &mut page, &out).unwrap().formatted);
    let drawn = keys(&out.asked());
    assert_eq!(drawn.len(), 3);
    assert_eq!(page.key().unwrap()[..], drawn[2][..]);
    assert_eq!(opens(&mut disk), page.key());

    for hidden in [false, true] {
        let out = Outside::new(9);
        out.restore_at((0..u64::from(TRIES)).map(|n| 2 * n + 1));
        if hidden {
            out.hides_restores();
        }
        let mut disk = SimDisk::new(MIN_BLOCKS);
        let mut page = Page::new(None, true);
        let r = start(&mut disk, &mut page, &out);
        let why = Unanswered::NotYet(Waits::Reseed);
        assert_eq!(r, Err(End::NoEntropy(why)), "{hidden}");
        assert_eq!(disk.events(), 0);
        assert_eq!((page.key(), page.field()), (None, [0; 32]));
        let most = if hidden { 0 } else { TRIES as usize };
        assert_eq!(keys(&out.asked()).len(), most);
    }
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
                    let mixed = lines.iter().filter(|l| **l == MIXED).count();
                    assert_eq!(mixed, usize::from(!next), "{case}");
                    assert_eq!(lines.len(), 1 + mixed, "{case}");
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
                assert_eq!(lines[1], MIXED);
                assert!(lines[2].starts_with("the new seed couldn't be written"));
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
    let line = Line::new();
    let page = page.handed();
    let begun = begin(disk, rooms.room(), page, out.clone(), &line, &mut process);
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

/// Locks that can't be made.
struct Refuses;

impl Locks for Refuses {
    fn wrap(_: &NextLock<'_>, _: VolumeKey<'_>, _: &Uuid, _: Nonce) -> Option<[u8; LOCK_LEN]> {
        None
    }
}

/// What is too large for the server's memory isn't made, and isn't mounted.
#[test]
fn a_volume_that_doesnt_fit() {
    let line = Line::new();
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
            page.handed(),
            out.clone(),
            &line,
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
            page.handed(),
            out.clone(),
            &line,
            &mut out,
        );
        assert_eq!(r.map(drop).unwrap_err(), End::TooLarge);
        assert_eq!(disk.events(), events);
    }
    // A key that can't be wrapped makes no volume either.
    let mut page = Page::new(None, true);
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut out = Outside::new(11);
    let mut rooms = Rooms::new(MIN_BLOCKS);
    let r = begin(
        &mut disk,
        rooms.room(),
        page.handed_with::<Refuses>(),
        out.clone(),
        &line,
        &mut out,
    );
    assert_eq!(r.map(drop).unwrap_err(), End::NotWrapped);
    assert_eq!((disk.events(), page.key()), (0, None));
    assert_eq!(page.field(), [0; 32], "a key of no volume stays");
    // Nor does a partition that can't be read.
    disk.break_block(70);
    let r = start(&mut disk, &mut Page::new(None, true), &Outside::new(11));
    assert_eq!(r, Err(End::Probe(Error::Media)));
}

/// A witness that is none stops a start, with a reason of its own, whatever
/// else the page has. Neither the disk nor the page is written, and no random
/// number is asked for. A new start of the computer makes a new one.
#[test]
fn a_damaged_witness() {
    const STATE: usize = 128;
    let (volume, page, _) = made();
    let key = page.key();
    let empty = Image::new(MIN_BLOCKS);
    // No two starts of one volume have the same numbers.
    let mut seed = 1_400;
    let mut another = || {
        seed += 1;
        Outside::new(seed)
    };
    for (image, key, next) in [
        (&volume, key, false),
        (&volume, key, true),
        (&volume, None, true),
        (&empty, None, true),
    ] {
        let mut disk = SimDisk::from_image(image.clone());
        let mut page = Page::new(key, next);
        if key.is_some() {
            // A run of this boot has left a witness.
            start(&mut disk, &mut page, &another()).unwrap();
            assert_ne!(page.octets()[STATE], 0);
        }
        let there = disk.image().clone();
        for state in [3, 4, 7, 0x11, 0xff] {
            let case = format!("state {state}, key: {}, next: {next}", key.is_some());
            let mut page = page.clone();
            page.octets()[STATE] = state;
            let before = *page.octets();
            let out = another();
            let mut disk = SimDisk::from_image(there.clone());
            let r = start(&mut disk, &mut page, &out);
            assert_eq!(r, Err(End::Witness), "{case}");
            one_line(
                &out,
                "what the last run of the server left in memory is damaged",
            );
            assert_eq!((disk.events(), out.asked().len()), (0, 0), "{case}");
            assert!(*page.octets() == before, "{case}: the page changed");
            page.reboot(&mut disk);
            start(&mut disk, &mut page, &another()).expect(&case);
        }
    }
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
        let line = Line::new();
        let begun = begin(
            &mut disk,
            rooms.room(),
            page.handed(),
            out.clone(),
            &line,
            &mut process,
        )
        .unwrap();
        let mut store = begun.store;
        text += &format!("{:?} {:?} {:?}", begun.report, store.info(), begun.relock);
        let r = exchange_seed(&mut store, &mut out.clone(), &mut random, &mut process);
        text += &format!("{r:?}");
    }
    text += &format!("{:?}", page.handed());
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
        let line = Line::new();
        let d = Disk::open(s.clone(), &line).unwrap();
        page.reboot(&mut partition(d, &mut Scratch::new(), &mut out.clone()).unwrap());
        out.lines();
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

    /// The three ends that say that there is no place for a store. Every other
    /// one may be about a store that is there.
    #[test]
    fn few_ends_say_that_there_is_no_place() {
        // `Unprotected` isn't among them: a store may be there.
        let none = [Table::ProtectiveMbr, Table::TooSmall, Table::NotFound];
        for e in Table::ALL {
            assert_eq!(End::Partition(e).is_no_place(), none.contains(&e), "{e}");
        }
        for end in [
            End::Unfit(Unfit::TooSmall),
            End::Foreign,
            End::NoKey,
            End::Unsupported,
            End::Probe(Error::Media),
            End::Mount(Error::Checksum),
        ] {
            assert!(!end.is_no_place(), "{end}");
        }
        // A disk that was never written, and one with a file system alone.
        let mut boot_sector = [0; 512];
        boot_sector[510..].copy_from_slice(&[0x55, 0xaa]);
        for sector in [[0; 512], boot_sector] {
            let mut d = Driver::new(DISK, 1);
            d.put(0, &sector);
            let r = boot(
                &Session::new(d),
                &mut Page::new(None, false),
                &Outside::new(3),
            );
            assert_eq!(r, Err(End::Partition(Table::ProtectiveMbr)));
        }
    }

    /// Sector 0 is lost, or another system's, and the table and the volume are
    /// whole. That is no disk without a place for a store: a node that went on
    /// quietly would hide that all it stored is out of reach.
    #[test]
    fn a_volume_behind_a_lost_sector_0() {
        let s = disk(&[store(FIRST, LENGTH, 7)], 1);
        let mut page = Page::new(None, true);
        boot(&s, &mut page, &Outside::new(20)).unwrap();
        let right = s.driver().shows(0, SECTOR_SIZE as u32 / 512);
        let mut hybrid = right.clone();
        hybrid[446 + 16 + 4] = 0x0c;
        for sector in [hybrid, vec![0; SECTOR_SIZE]] {
            s.world().driver.put(0, &sector);
            let before = s.driver().shows(0, DISK as u32);
            let out = Outside::new(21);
            // The boot stub found nothing either, so there is no page.
            let end = boot(&s, &mut Page::new(None, false), &out).unwrap_err();
            assert_eq!(end, End::Partition(Table::Unprotected));
            assert!(!end.is_no_place());
            one_line(&out, "no partition for the store: unprotected");
            assert!(s.driver().shows(0, DISK as u32) == before);
        }
        // With sector 0 as it was, the volume is there.
        s.world().driver.put(0, &right);
        let line = Line::new();
        let d = Disk::open(s.clone(), &line).unwrap();
        page.reboot(&mut partition(d, &mut Scratch::new(), &mut Outside::new(22)).unwrap());
        assert!(!boot(&s, &mut page, &Outside::new(23)).unwrap().formatted);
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
            assert_eq!(end.is_no_place(), end == End::Partition(Table::NotFound));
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
                let mut v = v.unwrap();
                let there = probe(&mut v, &mut Box::new(Work::NEW)).unwrap();
                assert_ne!(there, Probe::Foreign, "{case}");
                page.reboot(&mut v);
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
    let line = Line::new();
    for n in 0..2 {
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let begun = begin(
            &mut disk,
            rooms.room(),
            page.handed(),
            out.clone(),
            &line,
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
