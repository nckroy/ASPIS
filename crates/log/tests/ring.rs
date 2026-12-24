// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ring and its reader, one access after another: what is read, what is
//! missed, two threads in one slot, a new run, and rings that make no sense.

use std::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use aspis_log::ring::{
    HIGHEST, JUMP, NO_RECORD, RECORD, ROOT_SLOTS, SLOT_WORDS, SLOTS, resume, write,
};
use aspis_log::{Level, Reader, Ring, Words, Written, record};

fn memory(slots: usize) -> Vec<AtomicU64> {
    (0..slots * SLOT_WORDS).map(|_| AtomicU64::new(0)).collect()
}

/// A record whose text is its number.
fn line(number: u64) -> Vec<u8> {
    let text = number.to_string();
    let written = Written {
        at: number,
        level: Level::INFO,
        run: 1,
        text: text.as_str().into(),
        event: None,
        date: None,
        call: None,
        unknown_: Default::default(),
    };
    let mut to = [0; RECORD];
    let n = record::encode(&written, &mut to).unwrap();
    to[..n].to_vec()
}

/// Puts a finished record into the ring, whatever is there.
fn put(memory: &[AtomicU64], number: u64) {
    let at = (number % (memory.len() / SLOT_WORDS) as u64) as usize * SLOT_WORDS;
    memory[at].store(0, Relaxed);
    assert!(write(memory, number, &line(number)));
}

/// One round: the numbers, with what was lost before each.
fn round(reader: &mut Reader, memory: &[AtomicU64], most: usize) -> Vec<(u64, u32)> {
    let mut got = Vec::new();
    let r = reader.round(memory, most, |r| {
        assert_eq!(r.written.at, r.number);
        assert_eq!(&*r.written.text, r.number.to_string());
        got.push((r.number, r.lost));
    });
    assert_eq!(r.taken, got.len());
    assert!(got.len() <= most);
    got
}

#[test]
fn lines_are_read_once_and_in_order() {
    for slots in [SLOTS, ROOT_SLOTS] {
        let memory = memory(slots);
        let ring = Ring::new(&memory[..]);
        assert_eq!(ring.push(&line(1)), None, "it isn't started");
        assert!(ring.start());
        assert!(!ring.start(), "once");
        let mut reader = Reader::default();
        assert_eq!(round(&mut reader, &memory, 32), []);
        let mut n = 0;
        for lines in [1, 5, 32, 7] {
            for _ in 0..lines {
                n += 1;
                assert_eq!(ring.push(&line(n)), Some(n));
            }
            let want: Vec<_> = (n - lines + 1..=n).map(|n| (n, 0)).collect();
            assert_eq!(round(&mut reader, &memory, 32), want);
            assert_eq!(round(&mut reader, &memory, 32), []);
        }
        // A whole round and 10 more: the reader comes 10 too late.
        for _ in 0..slots + 10 {
            n += 1;
            ring.push(&line(n));
        }
        let first = n - slots as u64 + 1;
        let got = round(&mut reader, &memory, usize::MAX - 1);
        assert_eq!(got.len(), slots);
        assert_eq!(got[0], (first, 10));
        assert!(got[1..].iter().all(|g| g.1 == 0));
        assert_eq!(reader.counts().missed, 10);
        assert_eq!(reader.counts().read, n - 10);
        // A round has a bound, and says that there is more.
        for _ in 0..40 {
            n += 1;
            ring.push(&line(n));
        }
        let r = reader.round(&memory[..], 32, |_| {});
        assert!(r.taken == 32 && r.more);
        let r = reader.round(&memory[..], 32, |_| {});
        assert!(r.taken == 8 && !r.more);
        assert_eq!(ring.dropped(), 0);
    }
}

#[test]
fn a_reader_begins_anywhere() {
    let memory = memory(SLOTS);
    (1..=200).for_each(|n| put(&memory, n));
    // After a restart it goes on from the last that it stored.
    let mut reader = Reader::after(150);
    assert_eq!(round(&mut reader, &memory, 100)[0], (151, 0));
    // One that has nothing says how many it missed.
    let mut reader = Reader::default();
    assert_eq!(round(&mut reader, &memory, 100)[0], (137, 136));
}

#[test]
fn a_gap_is_waited_for_once() {
    let memory = memory(SLOTS);
    let mut reader = Reader::default();
    put(&memory, 1);
    // Line 2 is being written, and 3 is there.
    memory[2 * SLOT_WORDS].store(2 << 1 | 1, Relaxed);
    put(&memory, 3);
    assert_eq!(round(&mut reader, &memory, 32), [(1, 0)]);
    // It comes.
    put(&memory, 2);
    assert_eq!(round(&mut reader, &memory, 32), [(2, 0), (3, 0)]);
    // 4 and 5 don't: their threads dropped them, or stand still.
    memory[4 * SLOT_WORDS].store(4 << 1 | 1, Relaxed);
    put(&memory, 6);
    assert_eq!(round(&mut reader, &memory, 32), []);
    assert_eq!(round(&mut reader, &memory, 32), [(6, 2)]);
    // A line that is late then isn't read out of its order.
    put(&memory, 4);
    assert_eq!(round(&mut reader, &memory, 32), []);
    assert_eq!(reader.counts().missed, 2);
}

/// Words on which something happens in the middle of a line.
struct Meanwhile<'a> {
    memory: &'a [AtomicU64],
    before_claim: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
    after_claim: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
    claims: Cell<u32>,
}

impl Words for Meanwhile<'_> {
    fn count(&self) -> usize {
        self.memory.count()
    }
    fn load(&self, at: usize) -> u64 {
        self.memory.load(at)
    }
    fn load_acquire(&self, at: usize) -> u64 {
        self.memory.load_acquire(at)
    }
    fn store(&self, at: usize, to: u64) {
        self.memory.store(at, to);
    }
    fn store_release(&self, at: usize, to: u64) {
        self.memory.store_release(at, to);
    }
    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        self.claims.set(self.claims.get() + 1);
        if let Some(f) = self.before_claim.take() {
            f();
        }
        let claimed = self.memory.claim(at, from, to);
        if let Some(f) = self.after_claim.take() {
            f();
        }
        claimed
    }
    fn add(&self, at: usize, n: u64) {
        self.memory.add(at, n);
    }
}

fn meanwhile<'a>(
    memory: &'a [AtomicU64],
    before: Option<Box<dyn FnOnce() + 'a>>,
    after: Option<Box<dyn FnOnce() + 'a>>,
) -> Meanwhile<'a> {
    Meanwhile {
        memory,
        before_claim: RefCell::new(before),
        after_claim: RefCell::new(after),
        claims: Cell::new(0),
    }
}

#[test]
fn two_threads_meet_in_one_slot() {
    let slots = SLOTS as u64;
    // A thread has claimed the slot and stands still. The one that comes a
    // round later drops its line, and waits for nobody.
    let ring = memory(SLOTS);
    let words = meanwhile(
        &ring,
        None,
        Some(Box::new(|| {
            assert!(!write(&ring[..], 5 + slots, &line(5 + slots)));
        })),
    );
    assert!(write(&words, 5, &line(5)));
    assert_eq!(words.claims.get(), 1);
    assert_eq!(round(&mut Reader::after(4), &ring, 32), [(5, 0)]);

    // A thread has looked at the slot, and the others go a round further
    // before it claims it. Its line is dropped, and theirs stays.
    let ring = memory(SLOTS);
    let words = meanwhile(
        &ring,
        Some(Box::new(|| {
            assert!(write(&ring[..], 5 + slots, &line(5 + slots)));
        })),
        None,
    );
    assert!(!write(&words, 5, &line(5)));
    assert_eq!(words.claims.get(), 1, "one try, and no second");
    // The same if it comes even later.
    assert!(!write(&ring[..], 5, &line(5)));
    let mut reader = Reader::after(4);
    // Lines 6 to 68 could still come, so it takes a second round.
    assert_eq!(round(&mut reader, &ring, 32), []);
    let got = round(&mut reader, &ring, 32);
    assert_eq!(got, [(5 + slots, slots as u32)]);

    // The process counts both kinds.
    let ring = memory(SLOTS);
    ring[SLOT_WORDS].store(0, Relaxed);
    let log = Ring::new(&ring[..]);
    log.start();
    ring[SLOT_WORDS].store((1 + slots) << 1 | 1, Relaxed);
    assert_eq!(log.push(&line(1)), None);
    assert_eq!(log.push(&line(2)), Some(2));
    assert_eq!(log.dropped(), 1);
}

#[test]
fn a_new_run_goes_on() {
    // An empty ring, and none at all.
    assert_eq!(resume(&memory(SLOTS)[..]), Some(1));
    assert_eq!(resume(&memory(SLOTS)[..SLOT_WORDS - 1]), None);
    assert!(!Ring::new(&[][..]).start());

    // The records stay, a claimed slot is freed, and its number isn't used
    // again.
    let ring = memory(SLOTS);
    (1..=100).for_each(|n| put(&ring, n));
    let claimed = 101 % SLOTS * SLOT_WORDS;
    ring[claimed].store(101 << 1 | 1, Relaxed);
    assert_eq!(resume(&ring[..]), Some(102));
    assert_eq!(ring[claimed].load(Relaxed), 101 << 1);
    assert_eq!(ring[claimed + 1].load(Relaxed), NO_RECORD);
    put(&ring, 102);
    let got = round(&mut Reader::after(99), &ring, 32);
    assert_eq!(got, [(100, 0), (102, 1)]);
    // The line a round later goes into the freed slot.
    assert!(write(&ring[..], 101 + 64, &line(165)));

    // Even if nothing but claims is left.
    let ring = memory(1);
    ring[0].store(7 << 1 | 1, Relaxed);
    assert_eq!(resume(&ring[..]), Some(8));
    assert_eq!(resume(&ring[..]), Some(8));
}

#[test]
fn a_new_run_ignores_wild_numbers() {
    let ring = memory(SLOTS);
    (1..=100).for_each(|n| put(&ring, n));
    let wild = |slot: usize, number: u64, claimed: u64| {
        ring[slot * SLOT_WORDS].store(number << 1 | claimed, Relaxed);
    };
    wild(3, (HIGHEST - 64) / 64 * 64 + 3, 0);
    wild(4, 7 * JUMP / 64 * 64 + 4, 1);
    // Numbers that aren't this slot's, and one above all.
    wild(5, 1_000, 0);
    ring[6 * SLOT_WORDS].store(u64::MAX, Relaxed);
    // A state without a number.
    ring[7 * SLOT_WORDS].store(1, Relaxed);
    assert_eq!(resume(&ring[..]), Some(101));
    for slot in 3..8 {
        assert_eq!(ring[slot * SLOT_WORDS].load(Relaxed), 0, "{slot}");
    }
    // The next round of lines goes into every slot.
    for n in 101..=164 {
        assert!(write(&ring[..], n, &line(n)), "{n}");
    }

    // A ring whose numbers are high goes on there.
    let high = 9 * JUMP;
    let ring = memory(SLOTS);
    (high..high + 64).for_each(|n| put(&ring, n));
    assert_eq!(resume(&ring[..]), Some(high + 64));
}

#[test]
fn a_ring_that_jumps_is_read_anew() {
    let memory = memory(SLOTS);
    let mut reader = Reader::default();
    (1..=80).for_each(|n| put(&memory, n));
    assert_eq!(round(&mut reader, &memory, 100).len(), 64);

    // One wild number among right ones changes nothing.
    let wild = 70 % SLOTS as u64 + 5 * JUMP;
    put(&memory, wild);
    assert_eq!(round(&mut reader, &memory, 100), []);
    put(&memory, 81);
    assert_eq!(round(&mut reader, &memory, 100), [(81, 0)]);
    assert_eq!(reader.counts().anew, 0);

    // All of them far ahead: from the lowest on, once.
    let far = 81 + 3 * JUMP / 64 * 64;
    (far..far + 64).for_each(|n| put(&memory, n));
    let got = round(&mut reader, &memory, 100);
    assert_eq!((got[0].0, got.len()), (far, 64));
    assert_eq!(reader.counts().anew, 1);
    assert_eq!(round(&mut reader, &memory, 100), []);

    // And back.
    (64..128).for_each(|n| put(&memory, n));
    let got = round(&mut reader, &memory, 100);
    assert_eq!((got[0].0, got.len()), (64, 64));
    assert_eq!(reader.counts().anew, 2);

    // Emptied: it begins at 1 again, and says it once.
    memory.iter().for_each(|w| w.store(0, Relaxed));
    for _ in 0..5 {
        assert_eq!(round(&mut reader, &memory, 100), []);
    }
    assert_eq!((reader.counts().anew, reader.next()), (3, 1));

    // A jump that is just allowed is a gap, and one further isn't.
    let mut reader = Reader::after(10 * 64);
    put(&memory, 10 * 64);
    put(&memory, 10 * 64 + 1 + JUMP);
    let got = [
        round(&mut reader, &memory, 9),
        round(&mut reader, &memory, 9),
    ]
    .concat();
    assert_eq!(got, [(641 + JUMP, u32::MAX)]);
    assert_eq!(reader.counts().missed, JUMP);
    let mut reader = Reader::after(10 * 64);
    memory[SLOT_WORDS].store(0, Relaxed);
    put(&memory, 10 * 64 + 65 + JUMP);
    for _ in 0..3 {
        assert_eq!(round(&mut reader, &memory, 9), []);
    }
}

#[test]
fn damaged_slots_are_counted_and_passed() {
    let memory = memory(SLOTS);
    (1..=6).for_each(|n| put(&memory, n));
    let slot = |n: usize| n * SLOT_WORDS;
    // A length that no slot has, one that is too short, and octets that are
    // no record.
    memory[slot(2) + 1].store(RECORD as u64 + 1, Relaxed);
    memory[slot(3) + 1].store(3, Relaxed);
    memory[slot(4) + 3].store(u64::MAX, Relaxed);
    let mut reader = Reader::default();
    assert_eq!(round(&mut reader, &memory, 32), [(1, 0), (5, 3), (6, 0)]);
    assert_eq!((reader.counts().damaged, reader.counts().missed), (3, 0));

    // A ring of nothing else ends all the same.
    (1..=64).for_each(|n| put(&memory, n));
    (0..SLOTS).for_each(|n| memory[slot(n) + 1].store(9, Relaxed));
    let mut reader = Reader::default();
    let r = reader.round(&memory[..], 4, |_| panic!());
    assert!(r.taken == 0 && r.more);
    assert_eq!(reader.counts().damaged, 10);
}

/// A ring whose every read gives something else.
struct Hostile {
    seed: Cell<u64>,
    reads: Cell<u64>,
    slots: usize,
}

impl Words for Hostile {
    fn count(&self) -> usize {
        self.slots * SLOT_WORDS
    }
    fn load(&self, at: usize) -> u64 {
        self.reads.set(self.reads.get() + 1);
        let mut x = self.seed.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.seed.set(x);
        let slot = (at / SLOT_WORDS) as u64;
        // Mostly numbers that fit the slot, near and far.
        match (at % SLOT_WORDS, x % 8) {
            (_, 0) => x,
            (0, 1) => (slot + (x >> 40 << 20) * self.slots as u64) << 1,
            (0, _) => (slot + (x >> 60) * self.slots as u64) << 1 | u64::from(x % 16 == 7),
            (1, _) => x >> 55,
            _ => x,
        }
    }
    fn load_acquire(&self, at: usize) -> u64 {
        self.load(at)
    }
    fn store(&self, _: usize, _: u64) {
        panic!("a reader writes nothing");
    }
    fn store_release(&self, _: usize, _: u64) {
        panic!("a reader writes nothing");
    }
    fn claim(&self, _: usize, _: u64, _: u64) -> bool {
        panic!("a reader claims nothing");
    }
    fn add(&self, _: usize, _: u64) {
        panic!("a reader adds nothing");
    }
}

#[test]
fn a_ring_that_changes_all_the_time_ends_a_round() {
    for (seed, slots) in (1..=2_000).flat_map(|s| [(s, 1), (s, 3), (s, SLOTS)]) {
        let ring = Hostile {
            seed: Cell::new(seed * 0x9e37_79b9),
            reads: Cell::new(0),
            slots,
        };
        let mut reader = Reader::default();
        for _ in 0..3 {
            ring.reads.set(0);
            let r = reader.round(&ring, 4, |_| {});
            assert!(r.taken <= 4);
            let most = (2 * 4 + 2) * (3 + SLOT_WORDS as u64 + slots as u64);
            assert!(ring.reads.get() <= most, "{} reads", ring.reads.get());
        }
    }
}
