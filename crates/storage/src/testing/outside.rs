// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Models of what a start meets besides the disk: the page with the volume's
//! key, the entropy service, and the process's clock and log.
//!
//! The page's lock isn't a real one: it has a format that no lock has. The
//! model remembers what it wrapped, as the boot stub gets a key back out of
//! a lock at the next start of the computer.

use std::{
    cell::{Cell, RefCell},
    fmt, format,
    rc::Rc,
    string::String,
    vec::Vec,
};

use aspis_object_id::Uuid;
use aspis_store::{
    KEY_LEN, LOCK_LEN, WITNESS_LEN, format::root::SEED_LEN, mount::Probe, testing::LOCK,
    testing::Rng,
};

use crate::start::{Handed, NONCE_LEN, Process, Random, SeedSink, Unanswered, Waits};

/// The page (module docs).
pub struct Page {
    key: Option<[u8; KEY_LEN]>,
    next: bool,
    witness: [u8; WITNESS_LEN],
    /// The key that was wrapped last.
    wrapped: Option<[u8; KEY_LEN]>,
    /// Whether the next wrap fails.
    pub refuses: bool,
}

impl Page {
    /// A page with this key, or with the next lock's fields, or with both or
    /// neither.
    pub fn new(key: Option<[u8; KEY_LEN]>, next: bool) -> Self {
        Self {
            key,
            next,
            witness: [0; WITNESS_LEN],
            wrapped: key,
            refuses: false,
        }
    }

    /// The page that the boot stub makes at the next start of the computer,
    /// from what it finds on the partition: the key out of the lock, or the
    /// fields of a new one.
    pub fn reboot(&mut self, found: Probe) {
        let key = self.wrapped;
        *self = match found {
            Probe::Formatted => Self::new(Some(key.expect("a lock")), false),
            Probe::Empty => Self::new(None, true),
            Probe::Foreign => Self::new(None, false),
        };
    }

    /// The key that the page has.
    pub fn key(&self) -> Option<[u8; KEY_LEN]> {
        self.key
    }

    /// The key that was wrapped last.
    pub fn wrapped(&self) -> Option<[u8; KEY_LEN]> {
        self.wrapped
    }
}

impl Handed for Page {
    fn has_key(&self) -> bool {
        self.key.is_some()
    }

    fn has_next(&self) -> bool {
        self.next
    }

    fn wrap(
        &mut self,
        key: &[u8; KEY_LEN],
        uuid: &Uuid,
        nonce: &[u8; NONCE_LEN],
    ) -> Option<[u8; LOCK_LEN]> {
        assert!(self.next, "a wrap without the next lock's fields");
        assert_eq!(uuid.version(), 4);
        if self.refuses {
            return None;
        }
        self.wrapped = Some(*key);
        let mut lock = LOCK;
        lock[48..60].copy_from_slice(nonce);
        Some(lock)
    }

    fn put_key(&mut self, key: &[u8; KEY_LEN]) {
        assert!(self.next, "the next fields go after the key has come");
        self.key = Some(*key);
    }

    fn clear_next(&mut self) {
        assert!(self.key.is_some(), "the page would have nothing");
        self.next = false;
    }

    fn open(&mut self) -> Option<(&[u8; KEY_LEN], &mut [u8; WITNESS_LEN])> {
        self.key.as_ref().map(|key| (key, &mut self.witness))
    }
}

/// A call to the entropy service.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Asked {
    /// `generate_pr`, and what it gave.
    Key(Vec<u8>),
    /// `generate`, and what it gave.
    Draw(Vec<u8>),
    /// `submit`, with this seed.
    Submit(Vec<u8>),
    /// A call that got nothing.
    Vain,
}

/// The process and the entropy service that it calls. Clones are the same.
#[derive(Clone)]
pub struct Outside(Rc<Inside>);

struct Inside {
    now: Cell<u64>,
    lines: RefCell<Vec<String>>,
    rng: RefCell<Rng>,
    asked: RefCell<Vec<Asked>>,
    /// The calls that go well before those that don't.
    good: Cell<usize>,
    /// The calls that fail then, and how.
    bad: Cell<(usize, Unanswered)>,
    /// How long each call takes. One that takes longer than it may ends
    /// then, with nothing.
    takes: Cell<u64>,
    zeros: Cell<bool>,
}

impl Outside {
    /// One whose octets follow from this seed. They aren't those of the
    /// store's own test numbers with that seed, which a test may use beside
    /// it.
    pub fn new(seed: u64) -> Self {
        Self(Rc::new(Inside {
            now: Cell::new(1_000),
            lines: RefCell::default(),
            rng: RefCell::new(Rng::new(seed ^ 0x656E_7472_6F70_7921)),
            asked: RefCell::default(),
            good: Cell::new(usize::MAX),
            bad: Cell::new((0, Unanswered::Gone)),
            takes: Cell::new(0),
            zeros: Cell::new(false),
        }))
    }

    /// After `good` more calls, `bad` calls fail like this.
    pub fn fail(&self, good: usize, bad: usize, why: Unanswered) {
        self.0.good.set(good);
        self.0.bad.set((bad, why));
    }

    /// How long each call takes from now on.
    pub fn takes(&self, ms: u64) {
        self.0.takes.set(ms);
    }

    /// It gives zeros from now on, or no longer.
    pub fn gives_zeros(&self, zeros: bool) {
        self.0.zeros.set(zeros);
    }

    /// The time in milliseconds.
    pub fn now(&self) -> u64 {
        self.0.now.get()
    }

    /// The lines that were logged since the last time.
    pub fn lines(&self) -> Vec<String> {
        self.0.lines.take()
    }

    /// The calls that were made since the last time.
    pub fn asked(&self) -> Vec<Asked> {
        self.0.asked.take()
    }

    fn call(&self, within_ms: u64) -> Result<(), Unanswered> {
        let i = &self.0;
        assert!(within_ms > 0, "a call with no time");
        assert!(i.asked.borrow().len() < 1_000, "too many calls: a loop?");
        i.now.set(i.now.get() + i.takes.get().min(within_ms));
        let fails = if i.takes.get() >= within_ms {
            Some(Unanswered::Gone)
        } else if let Some(left) = i.good.get().checked_sub(1) {
            i.good.set(left);
            None
        } else {
            let (left, why) = i.bad.get();
            i.bad.set((left.saturating_sub(1), why));
            (left > 0).then_some(why)
        };
        match fails {
            Some(why) => {
                i.asked.borrow_mut().push(Asked::Vain);
                Err(why)
            }
            None => Ok(()),
        }
    }

    fn fill(&self, out: &mut [u8]) {
        assert!(out.len() <= 512, "more than one answer has");
        if self.0.zeros.get() {
            out.fill(0);
        } else {
            self.0.rng.borrow_mut().fill(out);
        }
    }
}

impl Random for Outside {
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        self.call(within_ms)?;
        self.fill(out);
        self.0.asked.borrow_mut().push(Asked::Key(out.to_vec()));
        Ok(())
    }

    fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        self.call(within_ms)?;
        self.fill(out);
        self.0.asked.borrow_mut().push(Asked::Draw(out.to_vec()));
        Ok(())
    }
}

impl SeedSink for Outside {
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<(), Unanswered> {
        self.call(within_ms)?;
        self.0.asked.borrow_mut().push(Asked::Submit(seed.to_vec()));
        Ok(())
    }
}

impl Process for Outside {
    fn now_ms(&mut self) -> u64 {
        self.now()
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.0.now.set(self.now() + ms);
    }

    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.0.lines.borrow_mut().push(format!("{line}"));
    }
}

/// Every reason that the service gives.
pub const REASONS: [Unanswered; 4] = [
    Unanswered::NotYet(Waits::Gate),
    Unanswered::NotYet(Waits::Physical),
    Unanswered::NotYet(Waits::Reseed),
    Unanswered::Gone,
];
