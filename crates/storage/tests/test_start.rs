// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The random numbers of a test build, which follow from a value, so that no
//! two runs of the server share one.

use std::{cell::Cell, collections::BTreeSet};

use aspis_storage::{
    disk::Line,
    prefixes::Watch,
    start::{End, Random, SeedSink, begin, exchange_seed},
    test_start::{AUTHORITY, AUTHORITY_MARKER, Drawn, MARKER, Stream, Value},
    testing::{Outside, Page, Rooms},
};
use aspis_store::{
    BLOCK_SIZE, Block, KEY_LEN,
    format::MIN_BLOCKS,
    testing::{SimDisk, ledger, samples},
};

const RANDOM: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191A1B1C1D1E1F";

fn value() -> Value {
    Value::read(Some(RANDOM)).unwrap()
}

/// 64 hexadecimal digits, and nothing else.
#[test]
fn a_value_is_read_strictly() {
    let zeros = "0".repeat(64);
    let bad = [
        None,
        Some(""),
        Some(&RANDOM[1..]),
        Some(&RANDOM[2..]),
        Some(zeros.as_str()),
        Some("0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some("+1010203040506070809+a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some("g00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        Some(" 00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        // 64 octets that aren't 64 digits.
        Some("\u{e9}\u{e9}0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"),
    ];
    for text in bad {
        assert!(Value::read(text).is_none(), "{text:?}");
    }
    let long = format!("{RANDOM}00");
    assert!(Value::read(Some(&long)).is_none());
    let count = Cell::new(0);
    let printed = format!("{:?} {:?}", value(), Stream::new(&value(), 1, &count));
    assert_eq!(printed, "Value(Secret(..)) Stream(run 1)");
}

/// The octets of a run follow from the value and its number, and no 32 of
/// them come twice, in one run or in two.
#[test]
fn a_stream_never_repeats() {
    let draws = |random: &str, run| {
        let value = Value::read(Some(random)).unwrap();
        let count = Cell::new(0);
        let stream = Stream::new(&value, run, &count);
        let mut all = Vec::new();
        for len in [12, 16, 32, 64, 12, 512] {
            let mut out = vec![0; len];
            // Whoever has it draws from one counter.
            { stream }.generate(&mut out, 1).unwrap();
            all.push(out);
        }
        all
    };
    let first = draws(RANDOM, 1);
    assert_eq!(first, draws(RANDOM, 1), "it can be done again");
    let other = RANDOM.replace("07", "08");
    let mut seen = BTreeSet::new();
    for (random, run) in [(RANDOM, 1), (RANDOM, 2), (RANDOM, u64::MAX), (&other, 1)] {
        for draw in draws(random, run) {
            for part in draw.chunks(32) {
                assert!(seen.insert(part[..12].to_vec()), "run {run}");
            }
        }
    }
    assert_eq!(seen.len(), 4 * (5 + 1 + 16));
    // The volume's key is a draw like any other, and only a key is asked for
    // so.
    let (value, count) = (value(), Cell::new(0));
    let mut stream = Stream::new(&value, 1, &count);
    let (mut key, mut next) = ([0; KEY_LEN], [0; KEY_LEN]);
    stream.generate_pr(&mut key, 1).unwrap();
    stream.generate(&mut next, 1).unwrap();
    assert!(key != [0; KEY_LEN] && key != next && count.get() == 2);
    assert!(stream.generate_pr(&mut [0; 16], 1).is_err());
}

/// A run of the server, with the page that the boot stub or the last run left
/// it. It says whether it made the volume, and whether it found a witness.
fn run(page: &mut Page, disk: &mut SimDisk, number: u64) -> Result<(bool, bool), End> {
    let (value, count) = (value(), Cell::new(0));
    let mut stream = Stream::new(&value, number, &count);
    let (mut rooms, line) = (Rooms::new(MIN_BLOCKS), Line::new());
    let mut process = Outside::new(1);
    let begun = begin(
        disk,
        rooms.room(),
        page.handed(),
        stream,
        &line,
        &mut process,
    )?;
    let mut store = begun.store;
    exchange_seed(&mut store, &mut { stream }, &mut stream, &mut process).unwrap();
    if begun.formatted {
        store.create(samples::a(), 9, BLOCK_SIZE as u64).unwrap();
    }
    let page = Block([number as u8; BLOCK_SIZE]);
    store.write_page(samples::a(), 0, &page).unwrap();
    store.commit(&[samples::a()]).unwrap();
    Ok((begun.formatted, begun.resumed))
}

/// Several runs with one value, as after `restart storage`: each has numbers
/// of its own. The store's ledger ends the test if one is given twice. Each
/// run finds the page as the last one left it.
#[test]
fn the_runs_of_a_boot_share_a_value_and_a_page() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    ledger::record();
    let mut page = Page::new(None, true);
    let mut left = Vec::new();
    for number in 1..=4 {
        let done = run(&mut page, &mut disk, number);
        assert_eq!(done, Ok((number == 1, number > 1)));
        // Where the volume is, is never the same twice.
        assert!(page.key().is_some() && !page.has_next());
        assert!(!left.contains(page.octets()));
        left.push(*page.octets());
    }
    let sealed = ledger::take();
    let prefixes: BTreeSet<_> = sealed.iter().map(|e| e.number[..12].to_vec()).collect();
    assert_eq!(prefixes.len(), 4);
    // The next boot's page has the key out of the lock, and no witness.
    let key = page.key();
    page.reboot(&mut disk);
    assert_eq!(page.key(), key);
    assert_eq!(run(&mut page, &mut disk, 5), Ok((false, false)));
}

/// A test build that is given no value has the entropy service, in every call.
#[test]
fn without_a_value_it_is_the_entropy_service() {
    let count = Cell::new(0);
    let value = value();
    let mut stream = Drawn::<Outside>::Stream(Stream::new(&value, 1, &count));
    let mut drawn = Drawn::Service(Outside::new(1));
    let mut alone = Outside::new(1);
    let (mut key, mut other) = ([0; KEY_LEN], [0; KEY_LEN]);
    drawn.generate_pr(&mut key, 1).unwrap();
    alone.generate_pr(&mut other, 1).unwrap();
    assert_eq!(key, other);
    drawn.generate(&mut key, 1).unwrap();
    alone.generate(&mut other, 1).unwrap();
    assert_eq!(key, other);
    assert_eq!(drawn.restores(), alone.restores());
    assert_eq!(drawn.generation(), alone.generation());
    assert_eq!(drawn.reseeds(), alone.reseeds());
    assert_eq!(count.get(), 0);
    // And with one it is the stream.
    stream.generate(&mut key, 1).unwrap();
    stream.submit(&[1; 64], 1).unwrap();
    assert_eq!((count.get(), stream.restores()), (1, Some(0)));
}

/// What `check-production` looks for.
#[test]
fn the_marker_is_the_one_that_is_looked_for() {
    assert_eq!(MARKER, b"ASPIS-TEST-DISKKEY");
    assert_eq!(AUTHORITY_MARKER, b"ASPIS-TEST-AUTHORITY");
}

/// The boot test's clients mint under the authority that the server has a row
/// for, and so does the time service of a test build. Nothing in the store
/// asks for that so far, so only this says when one of them is changed.
#[test]
fn the_clients_have_the_servers_authority() {
    let clients = include_str!("../../../programs/test-entry/src/stored/mod.rs");
    let time = include_str!("../../../programs/time-service/src/identity.rs");
    let server = include_str!("../src/test_start.rs");
    let octets = "Uuid::from_octets(*b\"aspis-\\x80t\\x80est-aut\")";
    assert!(clients.contains(octets) && server.contains(octets));
    assert!(time.contains(octets));
    assert_eq!(AUTHORITY.octets(), *b"aspis-\x80t\x80est-aut");
    assert!(AUTHORITY.is_v8());
}
