// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start of a test build: a known key, and random numbers that follow
//! from a value, so that no two runs of the server share one.

use std::{cell::Cell, collections::BTreeSet};

use aspis_seal::{Error as Seal, lock::Lock};
use aspis_storage::{
    disk::Line,
    handed::PAGE_LEN,
    start::{End, Random, begin, exchange_seed},
    test_start::{AUTHORITY, AUTHORITY_MARKER, MARKER, NoLock, Stream, Values, page},
    testing::{Outside, Rooms},
};
use aspis_store::{
    BLOCK_SIZE, Block, KEY_LEN, Work,
    format::MIN_BLOCKS,
    mount::{Probe, probe, records},
    testing::{SimDisk, ledger, samples},
};

const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191A1B1C1D1E1F";
const RANDOM: &str = "7777777777777777777777777777777777777777777777777777777777777777";

fn values() -> Values {
    Values::read(Some(KEY), Some(RANDOM)).unwrap()
}

/// 64 hexadecimal digits each, and nothing else.
#[test]
fn values_are_read_strictly() {
    let zeros = "0".repeat(64);
    let bad = [
        None,
        Some(""),
        Some(&KEY[1..]),
        Some(&KEY[2..]),
        Some(zeros.as_str()),
        Some("0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some("+1010203040506070809+a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some("g00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some(" 00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        // 64 octets that aren't 64 digits.
        Some("\u{e9}\u{e9}0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"),
    ];
    for text in bad {
        assert!(Values::read(text, Some(RANDOM)).is_none(), "{text:?}");
        assert!(Values::read(Some(KEY), text).is_none(), "{text:?}");
    }
    let long = format!("{KEY}00");
    assert!(Values::read(Some(&long), Some(RANDOM)).is_none());
    let printed = format!(
        "{:?} {:?}",
        values(),
        Stream::new(&values(), 1, &Cell::new(0))
    );
    assert!(
        !printed.contains("77") && !printed.contains("0, 1"),
        "{printed}"
    );
}

/// The octets of a run follow from the value and its number, and no 32 of
/// them come twice, in one run or in two.
#[test]
fn a_stream_never_repeats() {
    let draws = |random: &str, run| {
        let values = Values::read(Some(KEY), Some(random)).unwrap();
        let count = Cell::new(0);
        let stream = Stream::new(&values, run, &count);
        let mut all = Vec::new();
        for len in [12, 16, 32, 64, 12, 512] {
            let mut out = vec![0; len];
            // Whoever has it draws from one counter.
            stream.clone().generate(&mut out, 1).unwrap();
            all.push(out);
        }
        all
    };
    let first = draws(RANDOM, 1);
    assert_eq!(first, draws(RANDOM, 1), "it can be done again");
    let other = RANDOM.replace("77", "78");
    let mut seen = BTreeSet::new();
    for (random, run) in [(RANDOM, 1), (RANDOM, 2), (RANDOM, u64::MAX), (&other, 1)] {
        for draw in draws(random, run) {
            for part in draw.chunks(32) {
                assert!(seen.insert(part[..12].to_vec()), "run {run}");
            }
        }
    }
    assert_eq!(seen.len(), 4 * (5 + 1 + 16));
    // The key is the value itself, and nothing but a key is asked for so.
    let values = values();
    let count = Cell::new(0);
    let mut stream = Stream::new(&values, 1, &count);
    let mut key = [0; KEY_LEN];
    stream.generate_pr(&mut key, 1).unwrap();
    assert_eq!(key, std::array::from_fn(|i| i as u8));
    assert!(stream.generate_pr(&mut [0; 16], 1).is_err());
}

fn found(disk: &mut SimDisk) -> Probe {
    probe(disk, &mut Box::new(Work::NEW)).unwrap()
}

/// The page of a boot, as the boot stub hands it over.
const HANDED: [u8; PAGE_LEN] = [0; PAGE_LEN];

/// The first run of the server in a boot, as a test build starts it.
fn run(disk: &mut SimDisk, values: Option<&Values>, number: u64) -> Result<bool, End> {
    run_with(&mut HANDED.clone(), disk, values, number).map(|r| r.0)
}

/// A run with the page that the last one left. It says whether it made the
/// volume, and whether it found a witness.
fn run_with(
    octets: &mut [u8; PAGE_LEN],
    disk: &mut SimDisk,
    values: Option<&Values>,
    number: u64,
) -> Result<(bool, bool), End> {
    let none = Values::read(Some(KEY), Some(KEY)).unwrap();
    let count = Cell::new(0);
    let mut stream = Stream::new(values.unwrap_or(&none), number, &count);
    let page = page(octets, found(disk), values);
    let (mut rooms, line) = (Rooms::new(MIN_BLOCKS), Line::new());
    let mut process = Outside::new(1);
    let begun = begin(
        disk,
        rooms.room(),
        page,
        stream.clone(),
        &line,
        &mut process,
    )?;
    let mut store = begun.store;
    exchange_seed(&mut store, &mut stream.clone(), &mut stream, &mut process).unwrap();
    if begun.formatted {
        store.create(samples::a(), 9, BLOCK_SIZE as u64).unwrap();
    }
    let page = Block([number as u8; BLOCK_SIZE]);
    store.write_page(samples::a(), 0, &page).unwrap();
    store.commit(&[samples::a()]).unwrap();
    Ok((begun.formatted, begun.resumed))
}

/// Several runs with one value, as after `restart storage`: each has numbers
/// of its own. The store's ledger ends the test if one is given twice.
#[test]
fn two_runs_with_one_value() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    ledger::record();
    let values = values();
    for number in 1..=4 {
        let formatted = run(&mut disk, Some(&values), number).unwrap();
        assert_eq!(formatted, number == 1);
    }
    let sealed = ledger::take();
    let prefixes: BTreeSet<_> = sealed.iter().map(|e| e.number[..12].to_vec()).collect();
    assert_eq!(prefixes.len(), 4);

    // The disk is one of the test key, and its lock is none.
    for shown in records(&mut disk, &mut Box::new(Work::NEW)).unwrap() {
        let shown = shown.unwrap();
        assert!(shown.is_of(&std::array::from_fn(|i| i as u8)));
        assert_eq!(Lock::read(&shown.lock), Err(Seal::Format));
        assert_eq!(shown.lock[..2], [0xff; 2]);
    }
}

/// The page outlives a run: the next one finds the key and the witness there.
/// A disk that is older than the last run left it is then refused, which a
/// page of zeros can't tell. So a new boot starts with zeros again.
#[test]
fn a_restart_finds_the_page_as_the_last_run_left_it() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let values = values();
    let mut octets = HANDED;
    let mut left = Vec::new();
    for number in 1..=4 {
        let (formatted, resumed) = run_with(&mut octets, &mut disk, Some(&values), number).unwrap();
        assert_eq!((formatted, resumed), (number == 1, number > 1));
        // Whose the key is, and where the volume is: never the same twice.
        let key: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8);
        assert!(octets.windows(KEY_LEN).any(|part| *part == key));
        assert!(!left.contains(&octets));
        left.push(octets);
    }
    // Other values change nothing: the page is taken as it is.
    let other = Values::read(Some(RANDOM), Some(RANDOM));
    let again = run_with(&mut octets, &mut disk, other.as_ref(), 5);
    assert_eq!(again, Ok((false, true)));
    // One whose witness is of a newer state than the disk's.
    let mut old = SimDisk::new(MIN_BLOCKS);
    run(&mut old, Some(&values), 6).unwrap();
    let refused = run_with(&mut octets, &mut old, Some(&values), 7);
    assert!(refused.is_err(), "{refused:?}");
    // The next boot's page is new.
    let (formatted, resumed) = run_with(&mut HANDED.clone(), &mut disk, Some(&values), 8).unwrap();
    assert_eq!((formatted, resumed), (false, false));
}

/// Without both values nothing is formatted or mounted.
#[test]
fn without_values_nothing_is_written() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    assert_eq!(run(&mut disk, None, 1), Err(End::NoKey));
    assert_eq!(disk.events(), 0);
    run(&mut disk, Some(&values()), 1).unwrap();
    let events = disk.events();
    assert_eq!(run(&mut disk, None, 2), Err(End::NoKey));
    // Another key is another disk's.
    let other = Values::read(Some(RANDOM), Some(RANDOM));
    assert_eq!(run(&mut disk, other.as_ref(), 2), Err(End::WrongKey));
    assert_eq!(disk.events(), events);
    let mut octets = [0; PAGE_LEN];
    let page = page(&mut octets, Probe::Foreign, Some(&values()));
    assert!(!page.has_key() && !page.has_next());
    let _: aspis_storage::handed::Page<'_, NoLock> = page;
}

/// What `check-production` looks for.
#[test]
fn the_marker_is_the_one_that_is_looked_for() {
    assert_eq!(MARKER, b"ASPIS-TEST-DISKKEY");
    assert_eq!(AUTHORITY_MARKER, b"ASPIS-TEST-AUTHORITY");
}

/// The boot test's clients mint under the authority that the server has a row
/// for. Nothing in the store asks for that so far, so only this says when one
/// of the two is changed.
#[test]
fn the_clients_have_the_servers_authority() {
    let clients = include_str!("../../../programs/test-entry/src/stored/mod.rs");
    let server = include_str!("../src/test_start.rs");
    let octets = "Uuid::from_octets(*b\"aspis-\\x80t\\x80est-aut\")";
    assert!(clients.contains(octets) && server.contains(octets));
    assert_eq!(AUTHORITY.octets(), *b"aspis-\x80t\x80est-aut");
    assert!(AUTHORITY.is_v8());
}
