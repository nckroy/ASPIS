// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page of a server's counters.

mod common;

use std::sync::atomic::Ordering::Relaxed;

use aspis_log::counters::{COUNTER_WORDS, COUNTERS, Counters, FIRST, Place, is_name, read};
use aspis_log::{Kind, Level, info};
use common::{Stand, log, memory, pages, setup, value};

#[test]
fn a_server_has_sixteen() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    info!(log, "x");
    let counters = log.counters();
    let served = counters.name(3, "served", Kind::Sum).unwrap();
    let longest = "a2_.".repeat(8)[..31].to_owned();
    let open = counters.name(15, &longest, Kind::Level).unwrap();
    counters.add(served, 2);
    counters.add(served, 40);
    counters.put(open, 9);
    counters.put(open, 7);
    assert_eq!(value(&pages.1, 0), ("lines".to_owned(), 1));
    assert_eq!(value(&pages.1, 1), ("refused".to_owned(), 0));
    assert_eq!(value(&pages.1, 2), ("calls".to_owned(), 0));
    assert_eq!(value(&pages.1, 3), ("served".to_owned(), 42));
    assert_eq!(value(&pages.1, 15), (longest, 7));
    for place in (4..15).chain([16, usize::MAX]) {
        assert_eq!(read(&pages.1[..], place), Place::Empty);
    }
    // The rest of the page stays empty.
    let rest = &pages.1[COUNTERS * COUNTER_WORDS..];
    assert!(rest.iter().all(|w| w.load(Relaxed) == 0));
    assert_eq!(read(&memory(0)[..], 0), Place::Empty);
}

#[test]
fn a_place_and_a_name_are_checked() {
    let page = memory(512);
    let counters = Counters::new(&page[..]);
    for place in [0, FIRST - 1, COUNTERS, usize::MAX] {
        assert_eq!(counters.name(place, "x", Kind::Sum), None, "{place}");
    }
    for name in [
        "",
        "Upper",
        "with space",
        "ü",
        "a=b",
        "a\n",
        &"x".repeat(32),
    ] {
        assert_eq!(counters.name(3, name, Kind::Sum), None, "{name:?}");
        assert!(!is_name(name.as_bytes()));
    }
    assert!(page.iter().all(|w| w.load(Relaxed) == 0));
}

#[test]
fn a_counter_outlives_a_run() {
    let page = memory(512);
    let run = |name, kind| {
        let counters = Counters::new(&page[..]);
        let c = counters.name(5, name, kind).unwrap();
        counters.add(c, 3);
        value(&page, 5).1
    };
    assert_eq!(run("opened", Kind::Sum), 3);
    assert_eq!(run("opened", Kind::Sum), 6);
    // Another name or another kind begins at 0.
    assert_eq!(run("closed", Kind::Sum), 3);
    assert_eq!(run("closed", Kind::Level), 3);
}

/// Whatever the server writes: a counter with a name, or nothing.
#[test]
fn a_page_of_nonsense_gives_no_text() {
    let page = memory(512);
    let word = |octets: &[u8; 8]| u64::from_le_bytes(*octets);
    let set = |name: [u64; 4]| {
        for (i, w) in name.into_iter().enumerate() {
            page[i].store(w, Relaxed);
        }
        read(&page[..], 0)
    };
    let sum = word(b"\0\0\0\0\0\0\0\x01");
    assert!(matches!(
        set([word(b"fine\0\0\0\0"), 0, 0, sum]),
        Place::Counter(_)
    ));
    for bad in [
        // No name, a bad character, something after the end, a bad kind.
        [0, 0, 0, sum],
        [word(b"a\nb\0\0\0\0\0"), 0, 0, sum],
        [word(b"a b\0\0\0\0\0"), 0, 0, sum],
        [word(b"\xff\0\0\0\0\0\0\0"), 0, 0, sum],
        [word(b"a\0b\0\0\0\0\0"), 0, 0, sum],
        [word(b"a\0\0\0\0\0\0\0"), 0, 1, sum],
        [word(b"a\0\0\0\0\0\0\0"), 0, 0, word(b"\0\0\0\0\0\0\0\x03")],
    ] {
        assert_eq!(set(bad), Place::Damaged, "{bad:x?}");
    }
    assert_eq!(set([word(b"a\0\0\0\0\0\0\0"), 0, 0, 0]), Place::Empty);
}
