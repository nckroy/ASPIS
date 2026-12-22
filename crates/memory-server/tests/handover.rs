// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The hand-over page: what one side writes the other reads, and a page that
//! breaks a rule is refused, by the rule that it breaks.

mod common;

use common::Rng;

use aspis_memory::handover::{Bad, Handover, Kept, NotWritten, PAGE, VERSION, write};
use aspis_memory::pieces::ORIGINALS;
use aspis_memory::settings::{BadSetting, DEFAULTS, MIN_LOW_WATERMARK_PAGES, Wanted};

const WORDS: usize = (PAGE / 8) as usize;
type Page = [u64; WORDS];

/// A page of which nothing is what it should be.
const OLD: Page = [u64::MAX; WORDS];

fn put(page: &mut Page) -> impl FnMut(u64, u64) -> bool + '_ {
    |at, word| {
        assert_eq!(at % 8, 0);
        page[(at / 8) as usize] = word;
        true
    }
}

fn read(page: &Page) -> Result<Handover, Bad> {
    Handover::read(|at| page.get((at / 8) as usize).copied())
}

fn kept(base: u64, bits: u8, used: bool) -> Kept {
    Kept { base, bits, used }
}

fn page(originals: &[Kept]) -> Page {
    let mut p = OLD;
    let n = write(&DEFAULTS, 3, originals.iter().copied(), put(&mut p));
    assert_eq!(n, Ok(originals.len()));
    p
}

/// Three originals of different sizes, the last of them used.
fn three() -> [Kept; 3] {
    [
        kept(0x4000_0000, 26, false),
        kept(0x4400_0000, 12, false),
        kept(0x5000_0000, 20, true),
    ]
}

#[test]
fn what_is_written_is_read() {
    for some in [&[][..], &three()] {
        let h = read(&page(some)).unwrap();
        assert_eq!(h.originals(), some);
        assert_eq!(h.core, 3);
        assert_eq!(h.settings.low_watermark(), 4_096);
        assert_eq!(h.settings.reclaim_within_ms(), DEFAULTS.reclaim_within_ms);
        assert_eq!(h.settings.pressure_wait_ms(), DEFAULTS.pressure_wait_ms);
        assert_eq!(h.settings.pager_within_ms(), DEFAULTS.pager_within_ms);
        assert_eq!(h.settings.batch(), DEFAULTS.lending_batch_pages.into());
    }
    let mut rng = Rng::new(83);
    for _ in 0..common::runs(200) {
        let mut end = 0u64;
        let n = rng.below(ORIGINALS as u64 + 1);
        let all: Vec<Kept> = (0..n)
            .map(|_| {
                let bits = 12 + rng.below(15) as u8;
                let base = (end + (rng.below(3) << 26)).next_multiple_of(1 << bits);
                end = base + (1 << bits);
                kept(base, bits, rng.percent(50))
            })
            .collect();
        assert_eq!(read(&page(&all)).unwrap().originals(), all);
    }
}

/// Each word, one at a time, set to something else: the page is read as one
/// that says so, or refused, and never as anything else.
#[test]
fn each_word_counts() {
    let good = page(&three());
    let with = |n: usize, word: u64| {
        let mut p = good;
        p[n] = word;
        read(&p).map(|h| h.originals().len())
    };
    assert_eq!(with(0, 0), Err(Bad::Version(0)));
    assert_eq!(with(0, VERSION + 1), Err(Bad::Version(VERSION + 1)));
    let least = u64::from(MIN_LOW_WATERMARK_PAGES);
    let setting = |n, word, which| assert_eq!(with(n, word), Err(Bad::Setting(which)));
    setting(1, least - 1, BadSetting::LowWatermark);
    assert_eq!(with(1, least), Ok(3));
    setting(2, 9, BadSetting::ReclaimWithin);
    setting(3, 0, BadSetting::PressureWait);
    setting(3, 1_001, BadSetting::PressureWait);
    setting(4, 9, BadSetting::PagerWithin);
    setting(5, 0, BadSetting::LendingBatch);
    setting(5, 1_025, BadSetting::LendingBatch);
    for (n, &word) in good.iter().enumerate().take(6).skip(1) {
        // Not cut off to a good one.
        let word = word | 1 << 32;
        assert_eq!(with(n, word), Err(Bad::Word(n as u64)));
    }
    // The core.
    assert_eq!(with(7, 0xffff), Ok(3));
    assert_eq!(with(7, 0x1_0000), Err(Bad::Word(7)));
    // The count.
    assert_eq!(with(6, 0), Ok(0));
    assert_eq!(with(6, 2), Ok(2));
    let more = ORIGINALS as u64 + 1;
    assert_eq!(with(6, more), Err(Bad::Count(more)));
    assert_eq!(with(6, u64::MAX), Err(Bad::Count(u64::MAX)));
    // One more than was written: what is there is no original.
    assert_eq!(with(6, 4), Err(Bad::Original(3)));
    // And what isn't read may be anything.
    assert_eq!(with(11, 7), Ok(3));
    assert_eq!(with(WORDS - 1, 7), Ok(3));
}

#[test]
fn a_bad_original_is_refused() {
    let good = page(&three());
    let with = |n: usize, word: u64| {
        let mut p = good;
        p[8 + n] = word;
        read(&p).map(|_| ())
    };
    let bad = |n, word| assert_eq!(with(n, word), Err(Bad::Original(n)), "{word:#x}");
    // The sizes past both ends, and none.
    bad(0, 0x4000_0000);
    bad(0, 0x4000_0000 | 11);
    bad(0, 0x4000_0000 | 27);
    bad(0, 0x4000_0000 | 63);
    // Not at a multiple of its size.
    bad(0, 0x4100_0000 | 26);
    // Bits that nothing has.
    for bit in 7..12 {
        bad(0, 0x4000_0000 | 1 << bit | 26);
    }
    // Past the last address, and so far past that it would wrap.
    bad(2, 1 << 48 | 12);
    bad(2, 0xffff_ffff_fc00_0000 | 26);
    assert_eq!(with(2, ((1 << 48) - (1 << 26)) | 26), Ok(()));
    // In the one before it, in part or whole, the same again, and below.
    let order = |n, word| assert_eq!(with(n, word), Err(Bad::Order(n)), "{word:#x}");
    order(1, 0x4000_0000 | 26);
    order(1, 0x43ff_f000 | 12);
    order(2, 0x4400_0000 | 12);
    order(2, 0x3000_0000 | 12);
}

/// No page of random words does anything but get refused, or read.
#[test]
fn random_words() {
    let mut rng = Rng::new(1);
    let good = page(&three());
    for _ in 0..common::runs(20_000) {
        let mut p = good;
        for _ in 0..1 + rng.below(3) {
            let word = rng.next() >> rng.below(64);
            p[rng.below(12) as usize] ^= word;
        }
        let Ok(h) = read(&p) else { continue };
        let mut end = 0;
        for k in h.originals() {
            assert!(k.base >= end && k.base.is_multiple_of(1 << k.bits));
            end = k.base + (1 << k.bits);
        }
    }
}

/// What the writer can't write leaves no page behind.
#[test]
fn what_isnt_written_isnt_read() {
    let mut p = page(&three());
    let bad = |p: &mut Page, all: &[Kept], n| {
        let r = write(&DEFAULTS, 3, all.iter().copied(), put(p));
        assert_eq!(r, Err(NotWritten::Original(n)));
        assert_eq!(read(p).err(), Some(Bad::Version(0)));
    };
    bad(&mut p, &[kept(0x4000_0000, 27, false)], 0);
    bad(&mut p, &[kept(0x4000_1000, 26, false)], 0);
    bad(&mut p, &[kept(0x4000_0800, 12, false)], 0);
    let [a, b, c] = three();
    bad(&mut p, &[a, c, b], 2);
    bad(&mut p, &[a, a], 1);
    let many = (0..=ORIGINALS as u64).map(|n| kept(n << 12, 12, false));
    let r = write(&DEFAULTS, 3, many, put(&mut p));
    assert_eq!(r, Err(NotWritten::TooMany));
    assert_eq!(read(&p).err(), Some(Bad::Version(0)));
    // A write that fails, wherever.
    for fails in 0..12 {
        let (mut p, mut n) = (page(&three()), 0);
        let mut to = put(&mut p);
        let r = write(&DEFAULTS, 3, three(), |at, word| {
            n += 1;
            n - 1 != fails && to(at, word)
        });
        drop(to);
        assert_eq!(r, Err(NotWritten::Refused), "{fails}");
        // Only the first leaves the page as it was.
        assert_eq!(read(&p).is_ok(), fails == 0);
    }
    // Settings out of range are the reader's to refuse.
    let low = Wanted {
        low_watermark_pages: 1_024,
        ..DEFAULTS
    };
    assert_eq!(write(&low, 3, three(), put(&mut p)), Ok(3));
    let e = Bad::Setting(BadSetting::LowWatermark);
    assert_eq!(read(&p).err(), Some(e));
    // A page that ends early.
    let p = page(&three());
    for len in 0..11 {
        let short = |at: u64| p.get(..len)?.get((at / 8) as usize).copied();
        assert_eq!(Handover::read(short).err(), Some(Bad::Unread));
    }
}
