// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a holder of the log ring's write right may write (C19a; ADR 0042,
//! rules 2 and 3): the tag the kernel gives its records, the text it may
//! put in them, and how much of it.

use klog::limit::{BUCKETS, BURST, Busy, RATE, bucket, take};
use klog::{MAX_TAG, MAX_USER_TEXT, USER_BADGE_BITS, record_octets, user_tag, user_text};

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A token bucket kept the plain way: its octets, times the clock's
/// frequency so that they are whole numbers, and when they were counted.
struct Plain {
    tokens: u128,
    at: u64,
    frequency: u64,
}

impl Plain {
    fn full(frequency: u64) -> u128 {
        u128::from(BURST) * u128::from(frequency)
    }

    /// Refills up to `now`, at [`RATE`] octets a second.
    fn refill(&mut self, now: u64) {
        let more = u128::from(now - self.at) * u128::from(RATE);
        self.tokens = (self.tokens + more).min(Plain::full(self.frequency));
        self.at = now;
    }

    /// What `octets` cost.
    fn cost(&self, octets: u64) -> u128 {
        u128::from(octets) * u128::from(self.frequency)
    }
}

#[test]
fn the_limit_is_a_token_buckets() {
    let (mut granted, mut refused, mut emptied) = (0u64, 0u64, 0u64);
    for seed in 0..400 {
        let mut r = Rng(0xc19a_4000 + seed);
        // QEMU's clock, the Raspberry Pi 4's, one that counts nanoseconds,
        // and ones no machine has.
        let frequency = [
            62_500_000,
            54_000_000,
            1_000_000_000,
            24_000_000,
            1_000,
            7,
            1 << 44,
        ][seed as usize % 7];
        // Some runs start when the machine does, and some half way to the
        // clock's end, which none reaches: a time past it is kept as the
        // end (`no_input_overflows`), and forgets what it can't hold.
        let mut now = match r.below(3) {
            0 => 0,
            1 => r.next() >> 20,
            _ => u64::MAX / 2,
        };
        let mut full_at = 0;
        let mut plain = Plain {
            tokens: Plain::full(frequency),
            at: now,
            frequency,
        };
        // The records since the bucket was last full, each of which the
        // limit may have rounded up by less than a count.
        let mut rounded = 0u128;
        for _ in 0..400 {
            let second = frequency;
            // Mostly less than a record's octets take to come back, so the
            // bucket runs dry; then long enough to fill it, or for ever.
            let step = match r.below(100) {
                0..=49 => r.below(4),
                50..=94 => r.below(second / 4 + 2),
                95..=96 => r.below(second * 4),
                97..=98 => second * (BURST / RATE),
                _ => r.next() >> 24,
            };
            now += step;
            plain.refill(now);
            if now >= full_at {
                rounded = 0;
            }
            let octets = record_octets(6 + r.below(11) as usize, 1 + r.below(512) as usize);
            let cost = plain.cost(octets);
            match take(full_at, now, frequency, octets) {
                Ok(t) => {
                    // Never more than the plain bucket holds.
                    assert!(
                        cost <= plain.tokens,
                        "seed {seed}: {octets} octets over the limit"
                    );
                    assert!(t >= now && t >= full_at, "seed {seed}: time went back");
                    plain.tokens -= cost;
                    full_at = t;
                    rounded += 1;
                    granted += 1;
                }
                Err(Busy) => {
                    // And no less, but for the rounding.
                    let slack = rounded + 1;
                    assert!(
                        plain.tokens < cost + slack * u128::from(RATE),
                        "seed {seed}: {octets} octets refused with {} left",
                        plain.tokens / u128::from(frequency)
                    );
                    refused += 1;
                    emptied += u64::from(plain.tokens < plain.cost(64));
                }
            }
        }
    }
    eprintln!("limit: {granted} granted, {refused} refused, {emptied} of them nearly empty");
    assert!(granted > 10_000 && refused > 10_000 && emptied > 100);
}

#[test]
fn a_burst_then_the_rate() {
    // At QEMU's clock: a full bucket's octets at once, then none; and a
    // second later, a second's.
    let f = 62_500_000;
    for start in [0, 1, f * 3_600, u64::MAX / 2] {
        let mut full_at = 0;
        for _ in 0..BURST / 512 {
            full_at = take(full_at, start, f, 512).expect("within the burst");
        }
        assert_eq!(take(full_at, start, f, 8), Err(Busy));
        assert_eq!(take(full_at, start + f - 1, f, RATE), Err(Busy));
        full_at = take(full_at, start + f, f, RATE).expect("a second's octets");
        assert_eq!(take(full_at, start + f, f, 8), Err(Busy));
        // Idle for as long as the bucket takes to fill, it is full again,
        // and never more than full.
        let later = start + f * (2 + BURST / RATE) * 10;
        assert!(take(full_at, later, f, BURST).is_ok());
        assert_eq!(take(full_at, later, f, BURST + 1), Err(Busy));
    }
}

#[test]
fn no_input_overflows() {
    let odd = [0, 1, 2, 1 << 32, 1 << 63, u64::MAX - 1, u64::MAX];
    for full_at in odd {
        for now in odd {
            for frequency in odd {
                for octets in odd {
                    let r = take(full_at, now, frequency, octets);
                    if let Ok(t) = r {
                        assert!(t >= now && t >= full_at);
                    }
                    // A clock of no frequency isn't a way round the limit,
                    // and nothing larger than the bucket ever fits.
                    if octets > BURST {
                        assert_eq!(r, Err(Busy), "{octets} octets, {frequency} Hz");
                    }
                }
            }
        }
    }
    // A bucket whose time is far ahead, as if the clock had gone back,
    // refuses until then.
    assert_eq!(take(1 << 40, 0, 1_000, 8), Err(Busy));
    assert!(take(1 << 40, 1 << 40, 1_000, 8).is_ok());
}

#[test]
fn every_badge_has_a_bucket() {
    for badge in [0, 1, 127, 128, 129, (1 << USER_BADGE_BITS) - 1, u64::MAX] {
        assert!(bucket(badge) < BUCKETS);
    }
    // The first badges, which the root server numbers its writers with,
    // share with none, nor with the unbadged copy.
    let mut first: Vec<usize> = (0..BUCKETS as u64).map(bucket).collect();
    first.sort_unstable();
    first.dedup();
    assert_eq!(first.len(), BUCKETS);
    // The longest user record fits in a full bucket many times over.
    assert!(8 * record_octets(MAX_TAG, MAX_USER_TEXT) < BURST);
}

#[test]
fn a_tag_is_user_and_the_badge() {
    for (badge, tag) in [
        (0, "user:0"),
        (1, "user:1"),
        (0xf, "user:f"),
        (0x10, "user:10"),
        (0x2a, "user:2a"),
        (0x0fed_cba9_8765, "user:fedcba98765"),
        ((1 << USER_BADGE_BITS) - 1, "user:fffffffffff"),
    ] {
        assert_eq!(user_tag(badge).as_str(), tag);
        assert!(tag.len() <= MAX_TAG);
    }
    assert_eq!(USER_BADGE_BITS, 44);
    let mut r = Rng(0xc19a_7a90);
    for _ in 0..2_000 {
        let badge = r.next() >> (20 + r.below(44));
        assert_eq!(user_tag(badge).as_str(), format!("user:{badge:x}"));
    }
}

#[test]
fn a_users_text_is_one_line_of_plain_utf8() {
    let long = "x".repeat(MAX_USER_TEXT);
    let mixed = "€".repeat(MAX_USER_TEXT / 3);
    for good in [
        "a",
        " ",
        "a line, with: marks",
        "é € 𝄞 日本語",
        &long,
        &mixed,
    ] {
        assert_eq!(user_text(good.as_bytes()), Some(good));
    }
    // Nothing, too much, and what isn't UTF-8: a stray octet, a character
    // cut short, an overlong one and a surrogate.
    assert_eq!(user_text(b""), None);
    assert_eq!(user_text("x".repeat(MAX_USER_TEXT + 1).as_bytes()), None);
    for bad in [
        &b"\xff"[..],
        b"ok \x80",
        b"\xe2\x82",
        b"\xc0\xaf",
        b"\xed\xa0\x80",
    ] {
        assert_eq!(user_text(bad), None, "{bad:x?}");
    }
    // Every control character, wherever it stands: C0, DEL and C1.
    for c in (0..0x20).chain(0x7f..0xa0).filter_map(char::from_u32) {
        for text in [
            format!("{c}"),
            format!("{c}a"),
            format!("a{c}b"),
            format!("a{c}"),
        ] {
            assert_eq!(user_text(text.as_bytes()), None, "{text:?}");
        }
    }
    assert!(user_text("\u{a0}".as_bytes()).is_some());
}

#[test]
fn a_records_octets_are_what_the_ring_takes() {
    let ring: klog::Ring<1024> = klog::Ring::new();
    for (tag, text) in [(6, 1), (6, 2), (16, 512), (16, 511), (7, 1), (0, 0)] {
        let (_, before) = ring.bounds();
        let (tag_, text_) = ("t".repeat(tag), "x".repeat(text));
        let w = ring.push(klog::Level::Info, 0, &tag_, &text_, || 0);
        assert_eq!(w.position, before);
        let (_, after) = ring.bounds();
        // 8 KiB of storage, which these records don't reach the end of.
        assert_eq!(after - before, record_octets(tag, text));
    }
}
