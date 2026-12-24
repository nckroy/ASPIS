// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ring under every interleaving that a seed finds, on a model of
//! memory in which an order that the code doesn't ask for isn't there.
//!
//! **The memory** keeps every value that a word ever had. A plain read may
//! give any that the thread hasn't seen a newer one of. What a thread has
//! seen moves with acquire and release, and with the two fences, as Rust's
//! memory model has it. So a missing fence shows here on every machine, and
//! not only on one whose processor makes use of it.
//!
//! **The code is the ring's own,** stopped between any two accesses: a step
//! runs an operation again from its beginning, gives it the results that it
//! had already, and lets it make some more accesses. So a writer can die at
//! any of its stores, and a reader can be as slow as the seed wants.
//!
//! Every loop is over a number of steps that is fixed beforehand.

use std::{cell::Cell, cell::RefCell, collections::BTreeMap, rc::Rc};

use aspis_log::ring::{NO_RECORD, SLOT_WORDS, State, resume, write};
use aspis_log::{Level, Reader, Words, Written, record};

/// The seeds of a change. The nightly takes 20 times as many
/// (`KSCHED_RUNS_SCALE`).
const SEEDS: u64 = 2_000;
const STEPS: usize = 300;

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

/// For each word, the newest of its values that is seen, by its place.
type View = Vec<u32>;

fn join(to: &mut View, from: &View) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = (*to).max(*from);
    }
}

/// A value that a word had, and what is seen by whoever reads it in order.
struct Value {
    word: u64,
    view: Rc<View>,
}

struct Memory(Vec<Vec<Value>>);

impl Memory {
    fn new(words: usize) -> Memory {
        let none = Rc::new(vec![0; words]);
        let cell = || {
            vec![Value {
                word: 0,
                view: none.clone(),
            }]
        };
        Memory((0..words).map(|_| cell()).collect())
    }

    /// All that was ever written.
    fn newest(&self) -> View {
        self.0.iter().map(|c| c.len() as u32 - 1).collect()
    }

    fn last(&self, at: usize) -> u64 {
        self.0[at].last().unwrap().word
    }
}

/// What a thread has seen, what it will have after a fence with acquire, and
/// what it had at its last fence with release.
struct Thread {
    now: View,
    acquired: View,
    released: Rc<View>,
}

impl Thread {
    /// A thread that sees everything up to now: the kernel made it after the
    /// others ended.
    fn after_all(memory: &Memory) -> Thread {
        let now = memory.newest();
        Thread {
            acquired: now.clone(),
            released: Rc::new(now.clone()),
            now,
        }
    }

    fn read(&mut self, memory: &Memory, at: usize, rng: &mut Rng) -> u32 {
        let (seen, newest) = (self.now[at], memory.0[at].len() as u32 - 1);
        let i = match rng.below(4) {
            0 => seen + rng.below(u64::from(newest - seen) + 1) as u32,
            _ => newest,
        };
        self.now[at] = i;
        join(&mut self.acquired, &memory.0[at][i as usize].view);
        i
    }

    fn write(&mut self, memory: &mut Memory, at: usize, word: u64, view: Rc<View>) {
        memory.0[at].push(Value { word, view });
        self.now[at] = memory.0[at].len() as u32 - 1;
        self.acquired[at] = self.now[at];
    }
}

/// An operation under way: the results of the accesses that it made.
#[derive(Default)]
struct Under {
    results: RefCell<Vec<u64>>,
}

/// The shared words, for one step of one operation.
struct Step<'a> {
    memory: &'a RefCell<Memory>,
    thread: &'a RefCell<Thread>,
    rng: &'a RefCell<Rng>,
    under: &'a Under,
    /// How many accesses the operation has made in this step's run.
    at: Cell<usize>,
    /// How many new ones it may still make.
    left: Cell<usize>,
    /// It wanted more than that, so what it returns means nothing.
    stopped: Cell<bool>,
}

impl<'a> Step<'a> {
    fn access(&self, new: impl FnOnce(&mut Memory, &mut Thread, &mut Rng) -> u64) -> u64 {
        let at = self.at.get();
        let mut results = self.under.results.borrow_mut();
        if let Some(had) = results.get(at) {
            self.at.set(at + 1);
            return *had;
        }
        if self.left.get() == 0 {
            self.stopped.set(true);
            return 0;
        }
        self.left.set(self.left.get() - 1);
        self.at.set(at + 1);
        let r = new(
            &mut self.memory.borrow_mut(),
            &mut self.thread.borrow_mut(),
            &mut self.rng.borrow_mut(),
        );
        results.push(r);
        r
    }
}

impl Words for Step<'_> {
    fn count(&self) -> usize {
        self.memory.borrow().0.len()
    }

    fn load(&self, at: usize) -> u64 {
        self.access(|m, t, rng| {
            let i = t.read(m, at, rng);
            m.0[at][i as usize].word
        })
    }

    fn load_acquire(&self, at: usize) -> u64 {
        self.access(|m, t, rng| {
            let i = t.read(m, at, rng);
            join(&mut t.now, &m.0[at][i as usize].view);
            m.0[at][i as usize].word
        })
    }

    fn store(&self, at: usize, to: u64) {
        self.access(|m, t, _| {
            // A store that isn't ordered after the word's last one could
            // come before it, and then the old value would stay.
            assert_eq!(
                t.now[at] as usize + 1,
                m.0[at].len(),
                "word {at} is written without the last write to it being seen"
            );
            let view = t.released.clone();
            t.write(m, at, to, view);
            0
        });
    }

    fn store_release(&self, at: usize, to: u64) {
        self.access(|m, t, _| {
            let view = Rc::new(t.now.clone());
            t.write(m, at, to, view);
            0
        });
    }

    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        self.access(|m, t, _| {
            let last = m.0[at].last().unwrap();
            t.now[at] = m.0[at].len() as u32 - 1;
            if last.word != from {
                return 0;
            }
            let view = last.view.clone();
            join(&mut t.now, &view);
            join(&mut t.acquired, &view);
            // Whoever reads it in order also sees what the value before gave.
            let mut both = (*view).clone();
            join(&mut both, &t.released);
            t.write(m, at, to, Rc::new(both));
            1
        }) == 1
    }

    fn add(&self, _: usize, _: u64) {
        unreachable!("the ring adds to no word");
    }

    fn fence_acquire(&self) {
        self.access(|_, t, _| {
            let acquired = t.acquired.clone();
            join(&mut t.now, &acquired);
            0
        });
    }

    fn fence_release(&self) {
        self.access(|_, t, _| {
            t.released = Rc::new(t.now.clone());
            0
        });
    }
}

/// The record of a number: its own number, and a text of its own.
fn line(number: u64, length: usize) -> Vec<u8> {
    let letter = char::from(b'a' + (number % 26) as u8);
    let text: String = (0..length).map(|_| letter).collect();
    let mut to = [0; aspis_log::ring::RECORD];
    let n = record::encode(&written(number, &text), &mut to).unwrap();
    to[..n].to_vec()
}

fn written(number: u64, text: &str) -> Written<'_> {
    Written {
        at: number,
        level: Level::INFO,
        run: 1,
        text: text.into(),
        event: None,
        date: None,
        call: None,
        unknown_: Default::default(),
    }
}

/// What a seed's life came to, for the count of what was reached.
#[derive(Default, Debug)]
struct Reached {
    read: u64,
    missed: u64,
    dropped: u64,
    /// Lines whose writer died over them.
    died: u64,
    /// Runs that found a claimed slot.
    claims: u64,
    /// Rounds of the reader's in the middle of which somebody wrote.
    overtaken: u64,
}

struct Life {
    memory: RefCell<Memory>,
    rng: RefCell<Rng>,
    slots: usize,
    next: u64,
    /// Every line that a number was taken for.
    lines: BTreeMap<u64, Vec<u8>>,
    reader: Reader,
    got: Vec<u64>,
    /// The number that each slot had last.
    newest: Vec<u64>,
    reached: Reached,
}

impl Life {
    /// Runs `f` over the shared words for at most `accesses` more, and gives
    /// its result if it came to its end.
    fn step<R>(
        &self,
        thread: &RefCell<Thread>,
        under: &Under,
        accesses: usize,
        f: impl FnOnce(&Step<'_>) -> R,
    ) -> Option<R> {
        let step = Step {
            memory: &self.memory,
            thread,
            rng: &self.rng,
            under,
            at: Cell::new(0),
            left: Cell::new(accesses),
            stopped: Cell::new(false),
        };
        let r = f(&step);
        (!step.stopped.get()).then_some(r)
    }

    fn burst(&self) -> usize {
        let mut rng = self.rng.borrow_mut();
        match rng.below(3) {
            0 => 1,
            1 => 1 + rng.below(6) as usize,
            _ => usize::MAX,
        }
    }

    fn thread(&self) -> RefCell<Thread> {
        RefCell::new(Thread::after_all(&self.memory.borrow()))
    }

    /// A part of a round of the reader's. True if the round ended.
    fn read(
        &mut self,
        thread: &RefCell<Thread>,
        under: &Under,
        most: usize,
        accesses: usize,
    ) -> bool {
        let mut reader = self.reader.clone();
        let mut got = Vec::new();
        let ended = self.step(thread, under, accesses, |words| {
            reader.round(words, most, |r| {
                got.push((r.number, r.lost, format!("{:?}", r.written)));
            })
        });
        if ended.is_none() {
            return false;
        }
        for (number, lost, had) in got {
            let last = self.got.last().copied().unwrap_or(0);
            assert!(number > last, "{number} came after {last}");
            assert_eq!(u64::from(lost), number - last - 1);
            let wrote = record::decode(&self.lines[&number]).unwrap();
            assert_eq!(had, format!("{wrote:?}"), "record {number} is a mix");
            self.got.push(number);
        }
        self.reader = reader;
        let counts = self.reader.counts();
        assert_eq!((counts.damaged, counts.anew), (0, 0));
        assert_eq!(counts.read, self.got.len() as u64);
        assert_eq!(counts.read + counts.missed, self.reader.next() - 1);
        true
    }

    /// Every finished slot holds one line, whole, and no slot goes back to
    /// an older one.
    fn look(&mut self) {
        let memory = self.memory.borrow();
        for slot in 0..self.slots {
            let at = slot * SLOT_WORDS;
            let word = memory.last(at);
            let Some(state) = State::of(word, slot, self.slots) else {
                assert_eq!(word, 0);
                continue;
            };
            assert!(state.number >= self.newest[slot], "slot {slot} goes back");
            self.newest[slot] = state.number;
            if state.claimed {
                continue;
            }
            if memory.last(at + 1) == NO_RECORD {
                continue;
            }
            let line = &self.lines[&state.number];
            assert_eq!(memory.last(at + 1), line.len() as u64);
            let words = (0..line.len().div_ceil(8)).map(|i| memory.last(at + 2 + i));
            let octets: Vec<u8> = words.flat_map(u64::to_le_bytes).collect();
            assert_eq!(&octets[..line.len()], line, "slot {slot} holds a mix");
        }
    }
}

/// A writer's line under way.
struct Writing {
    number: u64,
    under: Under,
}

fn life(seed: u64) -> Reached {
    let mut rng = Rng(seed);
    let slots = 1 + rng.below(4) as usize;
    let threads = 1 + rng.below(3) as usize;
    let mut life = Life {
        memory: RefCell::new(Memory::new(slots * SLOT_WORDS)),
        rng: RefCell::new(rng),
        slots,
        next: 1,
        lines: BTreeMap::new(),
        reader: Reader::after(0),
        got: Vec::new(),
        newest: vec![0; slots],
        reached: Reached::default(),
    };
    let reads = life.thread();
    let mut round: Option<(Under, usize, u64)> = None;
    let mut writers: Vec<(RefCell<Thread>, Option<Writing>)> =
        (0..threads).map(|_| (life.thread(), None)).collect();
    // The next run, while it looks at the ring.
    let mut starting: Option<(RefCell<Thread>, Under)> = None;
    for _ in 0..STEPS {
        let what = life.rng.borrow_mut().below(100);
        let accesses = life.burst();
        if what < 25 {
            let most = 1 + life.rng.borrow_mut().below(4) as usize;
            let began = life.next;
            let (under, most, began) = round.take().unwrap_or((Under::default(), most, began));
            if life.read(&reads, &under, most, accesses) {
                life.reached.overtaken += u64::from(life.next > began);
            } else {
                round = Some((under, most, began));
            }
        } else if what < 27 && starting.is_none() {
            // The process dies, with every line that it was writing.
            for (_, writing) in &mut writers {
                life.reached.died += u64::from(writing.take().is_some());
            }
            starting = Some((life.thread(), Under::default()));
        } else if let Some((thread, under)) = starting.take() {
            let claimed = {
                let m = life.memory.borrow();
                (0..slots).any(|s| m.last(s * SLOT_WORDS) & 1 == 1)
            };
            match life.step(&thread, &under, accesses, |words| resume(words)) {
                None => starting = Some((thread, under)),
                Some(next) => {
                    let next = next.unwrap();
                    // Numbers that nobody can have seen are taken again.
                    assert!(next <= life.next, "{next} after {}", life.next);
                    assert!(next > life.got.last().copied().unwrap_or(0));
                    life.lines.split_off(&next);
                    life.next = next;
                    life.reached.claims += u64::from(claimed);
                    writers = (0..threads).map(|_| (life.thread(), None)).collect();
                }
            }
        } else {
            let i = life.rng.borrow_mut().below(threads as u64) as usize;
            let (thread, writing) = &mut writers[i];
            let under = writing.take().unwrap_or_else(|| {
                let number = life.next;
                let length = life.rng.borrow_mut().below(40) as usize;
                life.next += 1;
                life.lines.insert(number, line(number, length));
                Writing {
                    number,
                    under: Under::default(),
                }
            });
            let octets = &life.lines[&under.number];
            let ended = life.step(thread, &under.under, accesses, |words| {
                write(words, under.number, octets)
            });
            match ended {
                None => *writing = Some(under),
                Some(accepted) => life.reached.dropped += u64::from(!accepted),
            }
        }
        life.look();
    }
    // The reader looks on alone, and gets what is there.
    if let Some((under, most, _)) = round {
        assert!(life.read(&reads, &under, most, usize::MAX));
    }
    let reads = life.thread();
    for _ in 0..3 * slots + 3 {
        assert!(life.read(&reads, &Under::default(), 4, usize::MAX));
    }
    let highest = {
        let m = life.memory.borrow();
        let states = (0..slots).filter_map(|s| State::of(m.last(s * SLOT_WORDS), s, slots));
        states.filter(|s| !s.claimed).map(|s| s.number).max()
    };
    assert!(life.reader.next() > highest.unwrap_or(0));
    let counts = life.reader.counts();
    life.reached.read = counts.read;
    life.reached.missed = counts.missed;
    life.reached
}

#[test]
fn writers_that_die_and_a_reader_that_lags() {
    let scale: u64 = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let mut all = Reached::default();
    for seed in 0..SEEDS * scale {
        let r = std::panic::catch_unwind(|| life(seed));
        let r = r.unwrap_or_else(|_| panic!("seed {seed} failed"));
        all.read += r.read;
        all.missed += r.missed;
        all.dropped += r.dropped;
        all.died += r.died;
        all.claims += r.claims;
        all.overtaken += r.overtaken;
    }
    eprintln!("{all:?}");
    let least = SEEDS * scale / 10;
    for (what, n) in [
        ("read", all.read),
        ("missed", all.missed),
        ("dropped", all.dropped),
        ("died", all.died),
        ("claims", all.claims),
        ("overtaken", all.overtaken),
    ] {
        assert!(n >= least, "only {n} {what}: the model doesn't get there");
    }
}

/// A line's writer dies before each of its accesses, over a ring that has
/// from no line to more than a round of them.
#[test]
fn a_writer_dies_at_every_store() {
    let mut cuts = 0;
    for (slots, before) in (1..=3).flat_map(|s| (0..=2 * s as u64 + 1).map(move |b| (s, b))) {
        for cut in 0..100 {
            let mut life = Life {
                memory: RefCell::new(Memory::new(slots * SLOT_WORDS)),
                rng: RefCell::new(Rng(cut as u64)),
                slots,
                next: 1,
                lines: BTreeMap::new(),
                reader: Reader::after(0),
                got: Vec::new(),
                newest: vec![0; slots],
                reached: Reached::default(),
            };
            let push = |life: &mut Life, accesses| {
                let number = life.next;
                life.next += 1;
                life.lines.insert(number, line(number, 30));
                let thread = life.thread();
                let r = life.step(&thread, &Under::default(), accesses, |w| {
                    write(w, number, &life.lines[&number])
                });
                life.look();
                r
            };
            for _ in 0..before {
                assert_eq!(push(&mut life, usize::MAX), Some(true));
            }
            let whole = push(&mut life, cut).is_some();
            // A claim is the second access: from there on, the number is
            // used up.
            let claimed = cut >= 2;
            let next = life.step(&life.thread(), &Under::default(), usize::MAX, |w| resume(w));
            assert_eq!(next, Some(Some(before + 1 + u64::from(claimed))));
            life.next = before + 1 + u64::from(claimed);
            life.look();
            assert_eq!(push(&mut life, usize::MAX), Some(true));
            let thread = life.thread();
            for _ in 0..3 {
                assert!(life.read(&thread, &Under::default(), 10, usize::MAX));
            }
            assert_eq!(life.got.last(), Some(&(life.next - 1)));
            let there = (life.next - 1).min(slots as u64);
            let lost = u64::from(claimed && !whole && slots > 1);
            assert_eq!(
                life.got.len() as u64,
                there - lost,
                "{slots} {before} {cut}"
            );
            cuts += 1;
            if whole {
                break;
            }
        }
    }
    assert!(cuts > 100, "{cuts}");
}
