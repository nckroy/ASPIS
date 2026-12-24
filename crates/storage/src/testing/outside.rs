// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Models of what a start meets besides the disk: who fills the page with
//! the volume's key, the entropy service with its signs, and the process's
//! clock and log.
//!
//! The page itself is the real one, and so are the locks. Only the key that
//! wraps isn't derived from a passphrase, since that takes 64 MiB each time:
//! it follows from the lock's step, and [`Page::reboot`] opens a lock with
//! it as the boot stub does.

use std::{
    boxed::Box,
    cell::{Cell, RefCell},
    collections::VecDeque,
    fmt, format,
    rc::Rc,
    string::String,
    vec,
    vec::Vec,
};

use aspis_random::Heard;
use aspis_seal::{
    Salt, Step,
    disk::DiskPage,
    lock::{Lock, LockKey, NextLock},
    page,
};
use aspis_store::{
    Block, BlockDevice, KEY_LEN, Memory, WITNESS_LEN, Work,
    cache::Tag,
    format::root::SEED_LEN,
    mount::{Probe, probe, records},
    testing::Rng,
};

use crate::{
    handed::{self, Locks, PAGE_LEN, Passphrase},
    prefixes::Watch,
    start::{Process, Random, SeedSink, Unanswered, Waits},
    volume::Room,
};

/// The page, and the boot stub that fills it (module docs).
#[derive(Clone)]
pub struct Page {
    octets: [u8; PAGE_LEN],
    /// The step of the last lock that the page was filled for.
    step: u8,
}

/// The key that wraps in the lock with this step. The stub would derive it
/// from the passphrase.
fn wrapping(step: &Step) -> [u8; 32] {
    let mut key = [0x33; 32];
    key[..16].copy_from_slice(step.as_bytes());
    key
}

const COST: [u32; 2] = [64 << 10, 1];

impl Page {
    /// A page with this key, or with the next lock's fields, or with both or
    /// neither.
    pub fn new(key: Option<[u8; KEY_LEN]>, next: bool) -> Self {
        let mut page = Self {
            octets: [0; PAGE_LEN],
            step: 0,
        };
        page.fill(key, next);
        page
    }

    fn fill(&mut self, key: Option<[u8; KEY_LEN]>, next: bool) {
        self.octets = [0; PAGE_LEN];
        let mut disk = DiskPage::make(self.octets.first_chunk_mut().unwrap());
        if let Some(key) = key {
            disk.place().copy_from_slice(&key);
            disk.keep_key().unwrap();
        }
        if next {
            self.step += 1;
            let step = Step::new([self.step; 16]).unwrap();
            let key = wrapping(&step);
            let key = LockKey::new(&key).unwrap();
            let salt = Salt::new([self.step; 16]).unwrap();
            disk.put_next(&NextLock::new(COST, salt, step, key));
        }
    }

    /// Fills the page anew, as the boot stub does at a start of the
    /// computer, from what is on the partition: with the key out of the
    /// lock, or with the fields of a new one.
    pub fn reboot(&mut self, device: &mut impl BlockDevice) {
        match probe(device, &mut Box::new(Work::NEW)).unwrap() {
            Probe::Formatted => {
                let key = opens(device).expect("a lock that opens");
                self.fill(Some(key), false);
            }
            Probe::Empty => self.fill(None, true),
            Probe::Foreign => self.fill(None, false),
        }
    }

    /// Fills the page as the boot stub does after a new passphrase: with the
    /// key out of the lock, and with the fields of a new one.
    pub fn change(&mut self, device: &mut impl BlockDevice) {
        self.fill(Some(opens(device).expect("a lock that opens")), true);
    }

    /// Gives it the fields of another next lock, and keeps its key.
    pub fn renew(&mut self) {
        self.fill(self.key(), true);
    }

    /// The page as the server gets it.
    pub fn handed(&mut self) -> handed::Page<'_> {
        self.handed_with::<Passphrase>()
    }

    /// The same, with locks of another kind.
    pub fn handed_with<L: Locks>(&mut self) -> handed::Page<'_, L> {
        handed::Page::open(&mut self.octets)
    }

    /// The key that the page has.
    pub fn key(&self) -> Option<[u8; KEY_LEN]> {
        let mut octets = self.octets;
        let disk = DiskPage::open(octets.first_chunk_mut()?).ok()?;
        disk.key().unwrap().map(|key| *key.octets())
    }

    /// Whether the page has what the next lock is made with.
    pub fn has_next(&self) -> bool {
        let mut octets = self.octets;
        let disk = DiskPage::open(octets.first_chunk_mut().unwrap());
        disk.is_ok_and(|disk| disk.has_next())
    }

    /// The key's field, whatever the flags say.
    pub fn field(&self) -> [u8; KEY_LEN] {
        self.octets[16..48].try_into().unwrap()
    }

    /// The store's witness.
    pub fn witness(&mut self) -> &mut [u8; WITNESS_LEN] {
        self.octets.last_chunk_mut().unwrap()
    }

    /// All of it, to look at and to change.
    pub fn octets(&mut self) -> &mut [u8; PAGE_LEN] {
        &mut self.octets
    }

    /// The `aspis_seal` part.
    pub fn disk(&mut self) -> &mut [u8; page::LEN] {
        self.octets.first_chunk_mut().unwrap()
    }
}

/// The key out of the newest lock on the disk that opens, if it is the
/// volume's.
pub fn opens(device: &mut impl BlockDevice) -> Option<[u8; KEY_LEN]> {
    let records = records(device, &mut Box::new(Work::NEW)).unwrap();
    records.iter().flatten().find_map(|shown| {
        let lock = Lock::read(&shown.lock).ok()?;
        let with = wrapping(lock.step());
        let mut key = [0; KEY_LEN];
        let with = LockKey::new(&with).ok()?;
        lock.unwrap(with, shown.uuid.as_octets(), &mut key).ok()?;
        shown.is_of(&key).then_some(key)
    })
}

/// Memory for one volume, without the witness, which is in the [`Page`].
pub struct Rooms {
    /// For the space map.
    pub bitmaps: Vec<u64>,
    frames: Vec<Block>,
    tags: Vec<Tag>,
    work: Box<Work>,
    witness: [u8; WITNESS_LEN],
}

impl Rooms {
    /// For a volume of so many blocks.
    pub fn new(blocks: u64) -> Self {
        Self {
            bitmaps: vec![0; Memory::bitmap_words(blocks)],
            frames: (0..64).map(|_| Block::ZERO).collect(),
            tags: vec![Tag::FREE; 64],
            work: Box::new(Work::NEW),
            witness: [0; WITNESS_LEN],
        }
    }

    /// Whether these octets are anywhere in the memory.
    pub fn has(&self, octets: &[u8]) -> bool {
        let has = |part: &[u8]| part.windows(octets.len()).any(|w| w == octets);
        self.frames.iter().any(|frame| has(&frame.0)) || self.work.has(octets)
    }

    /// The memory as the server has it.
    pub fn room(&mut self) -> Room<'_> {
        Room {
            frames: &mut self.frames,
            tags: &mut self.tags,
            bitmaps: &mut self.bitmaps,
            work: &mut self.work,
        }
    }

    /// The memory for a mount by the store's own function, with a witness of
    /// its own that nobody left anything in.
    pub fn memory(&mut self) -> Memory<'_> {
        self.witness.fill(0);
        Memory {
            frames: &mut self.frames,
            tags: &mut self.tags,
            bitmaps: &mut self.bitmaps,
            work: &mut self.work,
            witness: &mut self.witness,
        }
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
    signs: RefCell<Signs>,
}

/// The service's signs, and what will come of them.
#[derive(Default)]
struct Signs {
    generation: u64,
    restores: u64,
    /// How often the restore count was read.
    reads: u64,
    /// The computer is restored right before each of these reads of the
    /// count.
    at: VecDeque<u64>,
    /// How long after a restore the service reseeds. `None`: never.
    reseeds_after: Option<u64>,
    /// When the restore was that the service hasn't reseeded after.
    since: Option<u64>,
    reseeds: u64,
    /// The count can't be read any more.
    unreadable: bool,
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
            signs: RefCell::new(Signs {
                reseeds_after: Some(500),
                ..Signs::default()
            }),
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

    /// The computer is restored from a saved state now.
    pub fn restore(&self) {
        let now = self.now();
        let mut signs = self.0.signs.borrow_mut();
        signs.restores += 1;
        signs.since = Some(now);
    }

    /// The computer is restored, and the service knows it before the restore
    /// count says so.
    pub fn restore_unseen(&self) {
        self.0.signs.borrow_mut().since = Some(self.now());
    }

    /// The computer is restored right before the restore count is read for
    /// the `n`th time from now, for each of these, which go up.
    pub fn restore_at(&self, reads: impl IntoIterator<Item = u64>) {
        let mut signs = self.0.signs.borrow_mut();
        let from = signs.reads;
        signs.at = reads.into_iter().map(|n| from + n).collect();
    }

    /// How often the restore count was read.
    pub fn count_reads(&self) -> u64 {
        self.0.signs.borrow().reads
    }

    /// How long after a restore the service reseeds, or that it never does.
    pub fn reseeds_after(&self, ms: Option<u64>) {
        self.0.signs.borrow_mut().reseeds_after = ms;
    }

    /// The generation page's word changes.
    pub fn new_generation(&self) {
        self.0.signs.borrow_mut().generation += 1;
    }

    /// The restore count can't be read from now on.
    pub fn hides_restores(&self) {
        self.0.signs.borrow_mut().unreadable = true;
    }

    /// Time goes by.
    pub fn pass(&self, ms: u64) {
        self.0.now.set(self.now() + ms);
    }

    /// Whether the service still has to reseed after a restore. If the time
    /// for it has come, it has.
    fn must_reseed(&self) -> bool {
        let now = self.now();
        let mut signs = self.0.signs.borrow_mut();
        let Some(since) = signs.since else {
            return false;
        };
        if signs.reseeds_after.is_some_and(|ms| now >= since + ms) {
            signs.since = None;
            signs.reseeds += 1;
        }
        signs.since.is_some()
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
        } else if self.must_reseed() {
            Some(Unanswered::NotYet(Waits::Reseed))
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

impl Watch for Outside {
    fn generation(&mut self) -> u64 {
        self.0.signs.borrow().generation
    }

    fn restores(&mut self) -> Option<u64> {
        let restored = {
            let mut signs = self.0.signs.borrow_mut();
            let read = signs.reads;
            signs.reads += 1;
            let restored = signs.at.front() == Some(&read);
            if restored {
                signs.at.pop_front();
            }
            restored
        };
        if restored {
            self.restore();
        }
        let signs = self.0.signs.borrow();
        (!signs.unreadable).then_some(signs.restores)
    }

    fn reseeds(&mut self) -> u64 {
        self.must_reseed();
        self.0.signs.borrow().reseeds
    }

    fn await_reseed(&mut self, past: u64, within_ms: u64) {
        let now = self.now();
        let mut wakes = now + within_ms;
        if self.reseeds() > past {
            return;
        }
        let signs = self.0.signs.borrow();
        if let (Some(since), Some(ms)) = (signs.since, signs.reseeds_after) {
            wakes = wakes.min(since + ms);
        }
        self.0.now.set(wakes.max(now));
    }
}

impl SeedSink for Outside {
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered> {
        self.call(within_ms)?;
        self.0.asked.borrow_mut().push(Asked::Submit(seed.to_vec()));
        Ok(Heard::Mixed)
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
