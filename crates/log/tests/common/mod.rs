// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A stand-in for the kernel, and a log over plain memory.

use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
};

use aspis_log::{Kernel, Level, Log, Reader, Setup, counters, ring};

/// The kernel's log ring: it keeps what it takes, or refuses.
#[derive(Default)]
pub struct Stand {
    pub now: AtomicU64,
    pub full: AtomicBool,
    pub offers: AtomicUsize,
    pub lines: Mutex<Vec<(Level, String)>>,
}

impl Kernel for &Stand {
    fn now(&self) -> u64 {
        self.now.load(SeqCst)
    }

    fn offer(&self, level: Level, line: &str) -> bool {
        self.offers.fetch_add(1, SeqCst);
        // What the kernel takes (`klog::user_text`).
        assert!(!line.is_empty() && line.len() <= 512, "{line:?}");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        if self.full.load(SeqCst) {
            return false;
        }
        self.lines.lock().unwrap().push((level, line.to_owned()));
        true
    }
}

impl Stand {
    /// The lines since the last call.
    pub fn taken(&self) -> Vec<String> {
        let lines = std::mem::take(&mut *self.lines.lock().unwrap());
        lines.into_iter().map(|(_, l)| l).collect()
    }
}

pub type Memory = Vec<AtomicU64>;

pub fn memory(words: usize) -> Memory {
    (0..words).map(|_| AtomicU64::new(0)).collect()
}

/// A server's 9 pages: its ring, and the page of its counters.
pub fn pages() -> (Memory, Memory) {
    (memory(ring::WORDS), memory(512))
}

pub type Logs<'a> = Log<&'a [AtomicU64], &'a [AtomicU64], &'a Stand>;

pub fn log<'a>(pages: &'a (Memory, Memory), kernel: &'a Stand) -> Logs<'a> {
    Log::new(&pages.0[..], &pages.1[..], kernel)
}

/// The usual setup, with this serial level.
#[allow(dead_code)]
pub fn setup(serial: Level) -> Setup<'static> {
    Setup {
        name: "names",
        run: 3,
        serial,
        frequency: 1_000,
    }
}

/// All that a new reader finds, printed.
#[allow(dead_code)]
pub fn texts(ring: &[AtomicU64]) -> Vec<String> {
    let mut texts = Vec::new();
    Reader::default().round(ring, 64, |r| texts.push(r.written.text.to_string()));
    texts
}

/// The value of a counter.
#[allow(dead_code)]
pub fn value(page: &[AtomicU64], place: usize) -> (String, u64) {
    match counters::read(page, place) {
        counters::Place::Counter(c) => (c.name().to_owned(), c.value),
        other => panic!("{other:?}"),
    }
}
