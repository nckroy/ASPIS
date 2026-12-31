// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The page between a second console and the boot monitor: line by line, with a
//! reader that comes too late, with both at once, and with a writer that lies.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

use aspis_boot::command::{Got, MAX_LINE};
use aspis_boot::typed::{Page, Reader, SLOTS, put};

/// Words, as two processes share them.
struct Shared([AtomicU64; 512]);

impl Shared {
    fn new() -> Shared {
        Shared([const { AtomicU64::new(0) }; 512])
    }

    fn at(&self, at: u64) -> &AtomicU64 {
        assert!(at.is_multiple_of(8), "{at}");
        &self.0[at as usize / 8]
    }
}

impl Page for Shared {
    fn read(&self, at: u64, out: &mut [u8]) {
        for (n, to) in out.chunks_mut(8).enumerate() {
            let word = self.at(at + 8 * n as u64).load(Ordering::Relaxed);
            to.copy_from_slice(&word.to_le_bytes()[..to.len()]);
        }
    }

    fn write(&self, at: u64, octets: &[u8]) {
        for (n, from) in octets.chunks(8).enumerate() {
            let to = self.at(at + 8 * n as u64);
            let mut word = to.load(Ordering::Relaxed).to_le_bytes();
            word[..from.len()].copy_from_slice(from);
            to.store(u64::from_le_bytes(word), Ordering::Relaxed);
        }
    }

    fn word(&self, at: u64) -> u64 {
        self.at(at).load(Ordering::Relaxed)
    }

    fn publish(&self, at: u64, value: u64) {
        self.at(at).store(value, Ordering::Release);
    }

    fn order(&self) {
        fence(Ordering::SeqCst);
    }
}

/// The next line as text, or `None` for one that is lost.
fn next(reader: &mut Reader, page: &Shared) -> Option<Option<String>> {
    let mut into = [0; MAX_LINE];
    reader.next(page, &mut into).map(|got| match got {
        Got::Line(line) => Some(String::from_utf8(line.to_vec()).unwrap()),
        Got::Dropped => None,
    })
}

#[test]
fn lines_come_once_and_in_order() {
    let (page, mut reader) = (Shared::new(), Reader::new());
    assert_eq!(next(&mut reader, &page), None);
    let longest = "x".repeat(MAX_LINE);
    for round in 0..3 * SLOTS {
        let lines = [format!("restart {round}"), String::new(), longest.clone()];
        for line in &lines {
            assert!(put(&page, line.as_bytes()));
        }
        for line in lines {
            assert_eq!(next(&mut reader, &page), Some(Some(line)));
        }
        assert_eq!(next(&mut reader, &page), None);
    }
    assert!(!put(&page, &[b'x'; MAX_LINE + 1]));
    assert_eq!(next(&mut reader, &page), None);
}

#[test]
fn a_reader_that_comes_late_is_told_so() {
    let (page, mut reader) = (Shared::new(), Reader::new());
    for n in 0..SLOTS - 1 {
        put(&page, n.to_string().as_bytes());
    }
    assert_eq!(next(&mut reader, &page), Some(Some("0".into())));
    for n in SLOTS - 1..100 {
        put(&page, n.to_string().as_bytes());
    }
    assert_eq!(next(&mut reader, &page), Some(None));
    for n in 100 - (SLOTS - 1)..100 {
        assert_eq!(next(&mut reader, &page), Some(Some(n.to_string())));
    }
    assert_eq!(next(&mut reader, &page), None);
}

/// A line is whole or lost, never one that was being written.
#[test]
fn both_at_once() {
    const LINES: u64 = 300_000;
    let (page, done) = (Shared::new(), AtomicBool::new(false));
    std::thread::scope(|s| {
        s.spawn(|| {
            for n in 0..LINES {
                put(&page, format!("{n:08}").repeat(10).as_bytes());
            }
            done.store(true, Ordering::Release);
        });
        let (mut reader, mut newest) = (Reader::new(), None);
        loop {
            let ended = done.load(Ordering::Acquire);
            match next(&mut reader, &page) {
                Some(Some(line)) => {
                    assert_eq!(line, line[..8].repeat(10));
                    let n: u64 = line[..8].parse().unwrap();
                    assert!(newest.is_none_or(|m| n > m), "{n} after {newest:?}");
                    newest = Some(n);
                }
                Some(None) => {}
                None if ended => break,
                None => std::hint::spin_loop(),
            }
        }
        assert_eq!(newest, Some(LINES - 1));
    });
}

/// Whatever is in the page, a look ends, and the reader finds its way back.
#[test]
fn a_page_that_lies() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (page, mut reader) = (Shared::new(), Reader::new());
    for round in 0..20_000 {
        for _ in 0..chance() % 4 {
            page.0[(chance() % 512) as usize].store(chance(), Ordering::Relaxed);
        }
        let count = match chance() % 4 {
            0 => chance(),
            1 => u64::MAX - chance() % 3,
            2 => chance() % 3,
            _ => page.word(0),
        };
        page.publish(0, count);
        let mut into = [0; MAX_LINE];
        let mut looks = 0;
        while reader.next(&page, &mut into).is_some() {
            looks += 1;
            assert!(looks <= SLOTS + 1, "round {round}");
        }
        assert!(put(&page, b"help"));
        assert_eq!(next(&mut reader, &page), Some(Some("help".into())));
    }
}
