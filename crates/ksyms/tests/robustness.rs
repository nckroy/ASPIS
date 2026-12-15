// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader on tables it can't trust: random tables, valid ones with
//! octets changed, and every truncation. It never panics, and what it
//! accepts it can look up in without panicking. The kernel checks the
//! table the boot stub carries with this reader, and its panic path looks
//! frames up with it (ADR 0042, rule 7).
//!
//! 300 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

use std::time::{Duration, Instant};

use aspis_ksyms::{
    BUILD_ID_LEN, ENTRY_SIZE, HEADER_SIZE, MAGIC, MAX_NAME, MAX_SIZE, Symbol, Table, write,
};

/// A deterministic pseudo-random sequence (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..n`; `n` must be nonzero.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The number of seeded runs: 300 per change, times `KSCHED_RUNS_SCALE`
/// if it is set.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    300 * scale.max(1)
}

/// A valid table of up to 64 symbols with random sizes and names.
fn random_table(rng: &mut Rng) -> (Vec<u8>, u32) {
    let count = rng.below(64);
    let mut offset = 0u32;
    let mut symbols = Vec::new();
    for i in 0..count {
        offset += 1 + rng.below(64) as u32;
        let size = if rng.below(4) == 0 {
            0
        } else {
            1 + rng.below(32) as u32
        };
        let len = 1 + rng.below(300) as usize;
        let name: String = (0..len)
            .map(|j| char::from(b'!' + ((i as usize * 7 + j) % 90) as u8))
            .collect();
        symbols.push(Symbol { offset, size, name });
    }
    // Sizes may overlap the next symbol: the format allows it.
    let end = offset + 64;
    (write(&symbols, end, &[0x5a; BUILD_ID_LEN]).unwrap(), end)
}

/// Looks up every offset of interest in a table the reader accepted.
fn exercise(t: &Table<'_>, end: u32) {
    for e in t.iter() {
        let _ = t.lookup(e.offset);
        let _ = t.lookup(e.offset.wrapping_add(e.size));
        let _ = t.lookup(e.offset.wrapping_sub(1));
    }
    for offset in [0, 1, end.wrapping_sub(1), end, u32::MAX] {
        let _ = t.lookup(offset);
    }
    let _ = t.get(t.len());
}

#[test]
fn valid_tables_with_octets_changed() {
    let mut rng = Rng(0x6b73_796d_0000_0001);
    for _ in 0..runs() {
        let (mut bytes, end) = random_table(&mut rng);
        let t = Table::parse(&bytes).expect("a written table parses");
        exercise(&t, end);
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(bytes.len() as u64) as usize;
            bytes[at] = rng.next() as u8;
        }
        if let Ok(t) = Table::parse(&bytes) {
            exercise(&t, end);
        }
    }
}

#[test]
fn every_truncation_is_refused() {
    let mut rng = Rng(0x6b73_796d_0000_0002);
    for _ in 0..runs() / 10 {
        let (bytes, _) = random_table(&mut rng);
        for n in 0..bytes.len() {
            assert!(Table::parse(&bytes[..n]).is_err(), "{n} of {}", bytes.len());
        }
    }
}

#[test]
fn random_octets_after_a_valid_magic() {
    let mut rng = Rng(0x6b73_796d_0000_0003);
    for _ in 0..runs() * 10 {
        let len = rng.below(512) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len >= HEADER_SIZE {
            bytes[..8].copy_from_slice(&MAGIC);
            // Often a plausible header, so the checks past it run.
            if rng.below(2) == 0 {
                bytes[8..16].copy_from_slice(&[1, 0, 72, 0, 12, 0, 0, 0]);
                bytes[36..40].copy_from_slice(&[1, 0, 32, 0]);
            }
        }
        if let Ok(t) = Table::parse(&bytes) {
            exercise(&t, t.header().text_end);
        }
    }
}

/// A table of `count` entries that all name one 255-octet name, the most
/// work an entry can ask for.
fn same_name_table(count: u32) -> Vec<u8> {
    let name = "n".repeat(MAX_NAME);
    let mut bytes = write(
        &[Symbol {
            offset: 0,
            size: 1,
            name,
        }],
        count + 1,
        &[0; BUILD_ID_LEN],
    )
    .unwrap();
    // Grow it by hand: every new entry names the first name.
    let names = bytes.split_off(HEADER_SIZE + ENTRY_SIZE);
    for i in 1..count {
        bytes.extend_from_slice(&i.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    bytes[16..20].copy_from_slice(&count.to_le_bytes());
    let names_at = bytes.len() as u32;
    bytes[24..28].copy_from_slice(&names_at.to_le_bytes());
    bytes.extend_from_slice(&names);
    bytes
}

/// The quickest of five parses of `bytes`, which must parse.
fn parse_time(bytes: &[u8], count: u32) -> Duration {
    (0..5)
        .map(|_| {
            let start = Instant::now();
            let t = Table::parse(bytes).expect("parse");
            let took = start.elapsed();
            assert_eq!(t.len(), count as usize);
            assert_eq!(t.lookup(count - 1).unwrap().entry.name.len(), MAX_NAME);
            took
        })
        .min()
        .unwrap()
}

/// The check is linear, at the format's largest size, where the kernel
/// parses it at boot: the most entries 1 MiB holds, each naming one
/// 255-octet name, parse in about four times the time of a quarter as
/// many. Quadratic work would take 16 times, and seconds at that size, so
/// the test fails only if parsing is both 10 times slower and slower than
/// 50 ms, which timing noise on a slow runner doesn't reach.
#[test]
fn parsing_stays_linear() {
    let names = same_name_table(1).len() - HEADER_SIZE - ENTRY_SIZE;
    let most = ((MAX_SIZE - HEADER_SIZE - names) / ENTRY_SIZE) as u32;
    let big = same_name_table(most);
    assert!(big.len() <= MAX_SIZE && big.len() + ENTRY_SIZE > MAX_SIZE);
    let small = same_name_table(most / 4);
    let (t_small, t_big) = (parse_time(&small, most / 4), parse_time(&big, most));
    let ratio = t_big.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
    assert!(
        ratio < 10.0 || t_big < Duration::from_millis(50),
        "{most} entries took {t_big:?}, {} took {t_small:?}",
        most / 4
    );
}
