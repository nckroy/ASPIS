// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of a server's log ring and its counters' page (C74a; ADR 0042,
//! rule 5; ADR 0068, rules 1, 4 and 5), `log-ring`, over `aspis-log`: what
//! the log service reads out of memory that a server may fill with anything,
//! at any moment.
//!
//! Octet 0 of an input, modulo 3, picks what the rest is:
//!
//! - **0, a ring by a script:** its size, and then steps ([`op`]) that write
//!   lines, put any word anywhere, begin a new run, and read. Nobody changes
//!   the ring during a round here, so each round, each new run and each line
//!   must come to exactly what [`crate::log_model`] says, which is a second
//!   reader, and the generated grammar of `aspis.log/1`, which says what a
//!   record is. Each record that is handed out is written again as the same
//!   octets.
//! - **1, a counters' page:** its octets, and a second reader again. Then a
//!   server names a counter in it.
//! - **2, a ring that changes under the reader:** words that are put
//!   somewhere while a round runs. No second reader can say what is right
//!   then. But the round ends within its bound, numbers go up, no more
//!   records come than were asked for, and each is one.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand it
//! a wrong result and show that it fails.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use abnf::{Context, Grammar, Kind, LoadOptions};
use aspis_log::{
    Counts, Kind as CounterKind, Reader, Words, Written,
    counters::{self, Counters, FIRST},
    record, ring,
};

use crate::{
    ORACLE_LIMITS, idl_repo,
    log_model::{self as model, Place, RECORD, SLOT},
    repo,
};

/// The longest input.
pub const LOG_MAX: usize = 2_048;

/// The sizes that a ring may have here, in words: none, less than a slot, a
/// few slots, one and a half, and a server's 64.
pub const SIZES: [usize; 8] = [
    0,
    SLOT - 1,
    SLOT,
    SLOT + SLOT / 2,
    2 * SLOT,
    3 * SLOT,
    8 * SLOT,
    64 * SLOT,
];

/// The steps of a script, each an octet, modulo [`op::COUNT`](self::op), and
/// what it takes.
pub mod op {
    /// The next number's line. Takes the length of the record, and the
    /// record's octets.
    pub const LINE: u8 = 0;
    /// The next number's line is one of the records that are right. Takes
    /// which.
    pub const RIGHT: u8 = 1;
    /// Leaves out numbers. Takes how many.
    pub const SKIP: u8 = 2;
    /// Sets the next number. Takes 8 octets.
    pub const NUMBER: u8 = 3;
    /// Puts a slot's state. Takes the slot and 8 octets.
    pub const STATE: u8 = 4;
    /// Puts a slot's length. Takes the slot, and 2 octets, of which all ones
    /// are for all ones in the slot.
    pub const LENGTH: u8 = 5;
    /// Changes an octet of the ring. Takes 2 octets for where, and it.
    pub const OCTET: u8 = 6;
    /// Reads. Takes how many records at most.
    pub const ROUND: u8 = 7;
    /// Begins a new run.
    pub const RUN: u8 = 8;
    /// A new reader. Takes 8 octets for the last number that it has.
    pub const READER: u8 = 9;
    /// How many there are.
    pub const COUNT: u8 = 10;
}

/// The most steps of a script.
const STEPS: usize = 512;

kinds! {
    /// What `log-ring` reaches.
    pub const LOG_KINDS = [
        "read", "missed", "damaged", "anew", "waits", "more", "nothing",
        "no-ring", "line", "line-dropped", "new-run", "changed",
    ];
    /// What a place of the counters' page is.
    pub fn place_kind(place: &Place) {
        Place::Empty => "place-empty",
        Place::Damaged => "place-damaged",
        Place::Counter(..) => "counter",
    }
}

/// The record's generated wire grammar.
static GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let interface = idl_repo::INTERFACES.iter().find(|i| i.name == "aspis.log");
    let w = &interface.expect("the log's interface").wire[0];
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    Grammar::load(w.abnf_path, w.abnf, &mut repo::resolve, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", w.abnf_path))
});

/// Whether the generated grammar takes `octets` as a record.
pub fn is_record(octets: &[u8]) -> bool {
    let g = &*GRAMMAR;
    let rule = g.rule("t-written").expect("the record's rule");
    g.matches_constrained(rule, octets, &Context::default())
        .unwrap_or_else(|e| panic!("the matcher ran out ({e:?}) on {}", octets.len()))
}

/// Records that are right: a line, one with everything, the longest, one of a
/// newer server, and one with a level that has no name.
pub static RIGHT: LazyLock<[Vec<u8>; 5]> = LazyLock::new(|| {
    let head = |level: u8, text: &str| {
        let text = [&(text.len() as u32).to_be_bytes()[..], text.as_bytes()].concat();
        [&7u64.to_be_bytes()[..], &[level, 0, 3], &text].concat()
    };
    let part = |tag: u8, octets: &[u8]| {
        [&[0, tag][..], &(octets.len() as u32).to_be_bytes(), octets].concat()
    };
    let tail =
        |parts: &[Vec<u8>]| [&(parts.len() as u32).to_be_bytes()[..], &parts.concat()].concat();
    let line = |level, text: &str, parts: &[Vec<u8>]| [head(level, text), tail(parts)].concat();
    let action = "aspis.store/1.open";
    let call = [
        &(action.len() as u32).to_be_bytes()[..],
        action.as_bytes(),
        &tail(&[
            part(2, &[0x22; 32]),
            part(3, &[3; 16]),
            part(4, &[0, 0, 0, 4]),
            part(5, &[5; 25]),
        ]),
    ]
    .concat();
    let date = [&9u64.to_be_bytes()[..], &1u32.to_be_bytes()].concat();
    let all = [part(5, &[0, 0, 0, 9]), part(6, &date), part(7, &call)];
    let longest = RECORD - line(9, "", &[]).len();
    [
        line(9, "started", &[]),
        line(17, "no such object", &all),
        line(13, &"x".repeat(longest), &[]),
        line(9, "newer", &[part(5, &[0, 0, 0, 1]), part(9, b"later")]),
        line(11, "€", &[]),
    ]
});

/// Memory that is as a server has it, and may change between two looks.
struct Memory {
    words: RefCell<Vec<u64>>,
    /// How often it was looked at.
    looks: Cell<usize>,
    /// After so many looks a change comes, and the changes, the last first.
    every: usize,
    changes: RefCell<Vec<(usize, u64)>>,
}

impl Memory {
    fn new(words: Vec<u64>) -> Self {
        Self {
            words: RefCell::new(words),
            looks: Cell::new(0),
            every: usize::MAX,
            changes: RefCell::new(Vec::new()),
        }
    }

    fn put(&self, at: usize, word: u64) {
        if let Some(to) = self.words.borrow_mut().get_mut(at) {
            *to = word;
        }
    }
}

impl Words for Memory {
    fn count(&self) -> usize {
        self.words.borrow().len()
    }

    fn load(&self, at: usize) -> u64 {
        let looks = self.looks.get() + 1;
        self.looks.set(looks);
        if looks.is_multiple_of(self.every)
            && let Some((at, word)) = self.changes.borrow_mut().pop()
        {
            self.put(at, word);
        }
        self.words.borrow().get(at).copied().unwrap_or(0)
    }

    fn load_acquire(&self, at: usize) -> u64 {
        self.load(at)
    }

    fn store(&self, at: usize, to: u64) {
        self.put(at, to);
    }

    fn store_release(&self, at: usize, to: u64) {
        self.put(at, to);
    }

    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        let is = self.load(at) == from;
        if is {
            self.put(at, to);
        }
        is
    }

    fn add(&self, at: usize, n: u64) {
        self.put(at, self.load(at).wrapping_add(n));
    }
}

/// The octets of an input, one after another. Past the end there are none.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn octet(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn some(&mut self, most: usize) -> &'a [u8] {
        let (now, later) = self.0.split_at(most.min(self.0.len()));
        self.0 = later;
        now
    }

    /// An integer of `len` octets, the most significant first.
    fn number(&mut self, len: usize) -> u64 {
        self.some(len).iter().fold(0, |n, b| n << 8 | u64::from(*b))
    }
}

/// What a round of the library's reader came to, in the model's words. It
/// checks what needs no model: that each record is written again as the
/// octets that were read, and says what its first octets say.
pub fn round(reader: &mut Reader, words: &(impl Words + ?Sized), most: usize) -> model::Round {
    let mut records = Vec::new();
    let round = reader.round(words, most, |r| {
        let octets = again(&r.written);
        let (at, level, run, text) = model::first_fields(&octets);
        let w = &r.written;
        assert_eq!((at, level, run), (w.at, w.level.0, w.run));
        assert_eq!(text, w.text.as_bytes());
        records.push((r.number, r.lost, octets));
    });
    assert_eq!(round.taken, records.len(), "a wrong count of records");
    let Counts {
        read,
        missed,
        damaged,
        anew,
    } = reader.counts();
    model::Round {
        records,
        more: round.more,
        counts: [read, missed, damaged, anew],
        next: reader.next(),
    }
}

/// A record's octets, written again.
fn again(written: &Written<'_>) -> Vec<u8> {
    let mut to = [0; RECORD];
    let length = record::encode(written, &mut to).expect("it came out of a slot");
    to[..length].to_vec()
}

/// Holds a round to the model's, and says what it was.
pub fn check_round(
    before: [u64; 4],
    want: &model::Round,
    got: &model::Round,
) -> BTreeSet<&'static str> {
    assert_eq!(got, want, "the readers don't agree");
    let mut kinds = BTreeSet::new();
    for (i, kind) in ["read", "missed", "damaged", "anew"]
        .into_iter()
        .enumerate()
    {
        if want.counts[i] > before[i] {
            kinds.insert(kind);
        }
    }
    if want.more {
        kinds.insert("more");
    } else if kinds.is_empty() {
        kinds.insert("nothing");
    }
    kinds
}

/// Holds what a line did, or a new run, to the model's.
pub fn check_ring<T: PartialEq + std::fmt::Debug>(want: (T, &[u64]), got: (T, &[u64]), what: &str) {
    assert_eq!(got.0, want.0, "{what}: another answer");
    let differs = got.1.iter().zip(want.1).position(|(a, b)| a != b);
    assert_eq!(differs, None, "{what}: another word");
}

/// The `log-ring` target's entry.
pub fn log_ring(data: &[u8]) {
    log_kinds(data);
}

/// The kinds an input reaches.
pub fn log_kinds(data: &[u8]) -> Vec<&'static str> {
    let mut input = Input(data);
    let kinds = match input.octet().map(|mode| mode % 3) {
        None => BTreeSet::new(),
        Some(0) => script(&mut input),
        Some(1) => page(input.0),
        Some(_) => changing(&mut input),
    };
    kinds.into_iter().collect()
}

/// A ring's words, by an octet of the input.
fn sized(input: &mut Input<'_>) -> Vec<u64> {
    vec![0; SIZES[usize::from(input.octet().unwrap_or(0)) % SIZES.len()]]
}

/// Mode 0: a ring that nobody changes during a round.
fn script(input: &mut Input<'_>) -> BTreeSet<&'static str> {
    let ring = Memory::new(sized(input));
    let count = ring.count();
    let slots = (count / SLOT).max(1);
    let mut kinds = BTreeSet::new();
    let mut number = 1u64;
    let mut readers = (Reader::default(), model::Reader::after(0));
    let mut before = [0; 4];
    // The grammar is asked once about the same octets.
    let mut known = BTreeMap::new();
    let mut asked = |octets: &[u8]| {
        if let Some(is) = known.get(octets) {
            return *is;
        }
        let is = is_record(octets);
        known.insert(octets.to_vec(), is);
        is
    };
    for _ in 0..STEPS {
        let Some(step) = input.octet() else { break };
        let step = step % op::COUNT;
        match step {
            op::LINE | op::RIGHT => {
                let which = input.octet().unwrap_or(0);
                let record = if step == op::RIGHT {
                    &RIGHT[usize::from(which) % RIGHT.len()][..]
                } else {
                    // Up to 510, and so also longer than a slot has room for.
                    input.some(usize::from(which) * 2)
                };
                let mut words = ring.words.borrow().clone();
                let want = model::line(&mut words, number, record);
                let got = ring::write(&ring, number, record);
                check_ring((want, &words), (got, &ring.words.borrow()), "a line");
                kinds.insert(if want { "line" } else { "line-dropped" });
                number = number.saturating_add(1);
            }
            op::SKIP => number = number.saturating_add(input.number(1)),
            op::NUMBER => number = input.number(8),
            op::STATE | op::LENGTH => {
                let slot = usize::from(input.octet().unwrap_or(0)) % slots * SLOT;
                if step == op::STATE {
                    ring.put(slot, input.number(8));
                } else {
                    let length = input.number(2);
                    let all = length == u64::from(u16::MAX);
                    ring.put(slot + 1, if all { u64::MAX } else { length });
                }
            }
            op::OCTET => {
                let at = input.number(2) as usize;
                let octet = input.number(1);
                if let Some(word) = ring.words.borrow_mut().get_mut(at / 8) {
                    let shift = at % 8 * 8;
                    *word = *word & !(0xff << shift) | octet << shift;
                }
            }
            op::ROUND => {
                let most = usize::from(input.octet().unwrap_or(0)) % 80;
                let words = ring.words.borrow().clone();
                let waited = readers.1.waited();
                let want = readers.1.round(&words, most, &mut asked);
                let got = round(&mut readers.0, &ring, most);
                assert_eq!(*ring.words.borrow(), words, "a reader wrote");
                let mut found = check_round(before, &want, &got);
                before = want.counts;
                if readers.1.waited().is_some_and(|gap| waited != Some(gap)) {
                    found.insert("waits");
                }
                if count < SLOT {
                    found.insert("no-ring");
                }
                kinds.extend(found);
            }
            op::RUN => {
                let mut words = ring.words.borrow().clone();
                let want = model::new_run(&mut words);
                let got = ring::resume(&ring);
                check_ring((want, &words), (got, &ring.words.borrow()), "a new run");
                if let Some(first) = want {
                    number = first;
                    kinds.insert("new-run");
                }
            }
            _ => {
                let last = input.number(8);
                readers = (Reader::after(last), model::Reader::after(last));
                before = [0; 4];
            }
        }
    }
    kinds
}

/// Holds a place of the counters' page to the model's, and says what it is.
pub fn check_place(want: &Place, got: counters::Place) -> &'static str {
    let got = match got {
        counters::Place::Empty => Place::Empty,
        counters::Place::Damaged => Place::Damaged,
        counters::Place::Counter(c) => {
            Place::Counter(c.name().to_owned(), c.kind == CounterKind::Sum, c.value)
        }
    };
    assert_eq!(got, *want, "the readers of a counter don't agree");
    place_kind(want)
}

/// Mode 1: a page of counters, and then its server.
fn page(octets: &[u8]) -> BTreeSet<&'static str> {
    let mut words = vec![0; 512];
    for (word, octets) in words.iter_mut().zip(octets.chunks(8)) {
        let mut whole = [0; 8];
        whole[..octets.len()].copy_from_slice(octets);
        *word = u64::from_le_bytes(whole);
    }
    let page = Memory::new(words.clone());
    let all = (0..=model::PLACES).map(|i| {
        let want = model::place(&words, i);
        check_place(&want, counters::read(&page, i))
    });
    let kinds = all.collect();
    // The value goes on only if the same counter was there.
    let name = "served";
    let old = match model::place(&words, FIRST) {
        Place::Counter(n, true, value) if n == name => value,
        _ => 0,
    };
    let server = Counters::new(&page);
    let counter = server.name(FIRST, name, CounterKind::Sum).expect("a name");
    server.add(counter, 5);
    let want = Place::Counter(name.to_owned(), true, old.wrapping_add(5));
    check_place(&want, counters::read(&page, FIRST));
    kinds
}

/// How often a reader may look at a ring of `slots` in a round: at each
/// number a slot of 64 words, its state again, and every slot's state.
pub fn most_looks(slots: usize, most: usize) -> usize {
    (2 * most + 2) * (SLOT + 1 + slots)
}

/// What holds of a round over a ring that changes meanwhile.
pub fn check_changing(
    slots: usize,
    most: usize,
    looks: usize,
    began_anew: bool,
    got: &model::Round,
) {
    assert!(got.records.len() <= most, "more than were asked for");
    assert!(looks <= most_looks(slots, most), "{looks} looks");
    let numbers: Vec<_> = got.records.iter().map(|r| r.0).collect();
    // They go back only when a ring that makes no sense is read anew.
    let up = numbers.is_sorted_by(|a, b| a < b);
    let on = numbers.last().is_none_or(|n| *n < got.next);
    assert!(began_anew || up && on, "{numbers:?}, then {}", got.next);
    for (_, _, octets) in &got.records {
        assert!(is_record(octets), "no record: {octets:x?}");
    }
}

/// Mode 2: a ring that changes during a round. It has a line in each slot at
/// first. An octet says how many looks lie between two changes, and one how
/// many records are asked for. Each change is a slot, a word of it, of which
/// most are its state, and 2 octets for what it becomes.
fn changing(input: &mut Input<'_>) -> BTreeSet<&'static str> {
    let mut ring = Memory::new(sized(input));
    let slots = ring.count() / SLOT;
    ring.every = usize::from(input.octet().unwrap_or(0)) + 1;
    let most = usize::from(input.octet().unwrap_or(0)) % 80;
    for n in 1..=slots {
        ring::write(&ring, n as u64, &RIGHT[n % RIGHT.len()]);
    }
    let mut changes = Vec::new();
    while !input.0.is_empty() {
        let slot = usize::from(input.octet().unwrap_or(0)) % slots.max(1);
        let word = usize::from(input.octet().unwrap_or(0));
        let word = word.saturating_sub(2 * SLOT);
        let to = match input.number(2) {
            // A length that no record has, and any word otherwise.
            0xffff => u64::MAX,
            // Near what a number of this slot is, finished or not.
            to if word == 0 => {
                let number = (to >> 1) * slots.max(1) as u64 + slot as u64;
                number << 1 | to & 1
            }
            to => to,
        };
        changes.push((slot * SLOT + word % SLOT, to));
    }
    changes.reverse();
    let all = changes.len();
    ring.changes = RefCell::new(changes);
    let mut kinds = BTreeSet::new();
    let mut reader = Reader::default();
    let mut read = 0;
    for _ in 0..4 {
        ring.looks.set(0);
        let anew = reader.counts().anew;
        let got = round(&mut reader, &ring, most);
        let began_anew = got.counts[3] > anew;
        check_changing(slots, most, ring.looks.get(), began_anew, &got);
        read += got.records.len() as u64;
        assert_eq!(got.counts[0], read, "a wrong count of what was read");
    }
    if ring.changes.borrow().len() < all {
        kinds.insert("changed");
    }
    if read > 0 {
        kinds.insert("read");
    }
    kinds
}

/// The generated seeds.
pub fn log_seeds() -> Vec<(String, Vec<u8>)> {
    /// A step, with a slot or a count, and an integer.
    fn put(step: u8, slot: u8, word: u64) -> Vec<u8> {
        [&[step, slot][..], &word.to_be_bytes()].concat()
    }
    let right = |which: u8| vec![op::RIGHT, which];
    let read = |most: u8| vec![op::ROUND, most];
    let skip = |n: u8| vec![op::SKIP, n];
    let run = || vec![op::RUN];
    let number = |n: u64| [&[op::NUMBER][..], &n.to_be_bytes()].concat();
    let reader = |n: u64| [&[op::READER][..], &n.to_be_bytes()].concat();
    let length = |slot: u8, n: u16| [&[op::LENGTH, slot][..], &n.to_be_bytes()].concat();
    let octet = |at: u16, to: u8| [&[op::OCTET][..], &at.to_be_bytes(), &[to]].concat();
    let ring = |size: u8, steps: &[Vec<u8>]| [&[0, size][..], &steps.concat()].concat();
    let lines = |n: usize| (0..n).flat_map(|i| right(i as u8)).collect::<Vec<u8>>();
    let slot = |name: &str, kind: u8, value: u64| {
        let mut octets = [0; 64];
        octets[..name.len()].copy_from_slice(name.as_bytes());
        octets[31] = kind;
        octets[32..40].copy_from_slice(&value.to_le_bytes());
        octets
    };
    let page = |places: &[[u8; 64]]| [&[1][..], &places.concat()].concat();
    let own = [
        slot("lines", 1, 9),
        slot("refused", 1, 0),
        slot("calls", 1, 2),
    ];
    let with = |more: &[[u8; 64]]| page(&[&own[..], more].concat());
    let changing =
        |head: [u8; 3], changes: &[[u8; 4]]| [&[2][..], &head, &changes.concat()].concat();
    let mut seeds = vec![
        ("empty", ring(7, &[read(64)])),
        ("one-line", ring(7, &[run(), right(0), read(64), read(64)])),
        ("each-record", ring(7, &[lines(5), read(64)])),
        ("in-parts", ring(7, &[lines(9), read(2), read(3), read(64)])),
        ("around", ring(4, &[lines(7), read(64), lines(1), read(64)])),
        (
            "around-a-reader",
            ring(6, &[lines(3), read(1), lines(20), read(64)]),
        ),
        (
            "gap",
            ring(
                7,
                &[lines(2), skip(3), lines(1), read(64), read(64), read(64)],
            ),
        ),
        (
            "claimed",
            ring(
                7,
                &[
                    lines(3),
                    put(op::STATE, 2, 5),
                    read(9),
                    read(9),
                    run(),
                    read(9),
                ],
            ),
        ),
        (
            "new-runs",
            ring(
                6,
                &[
                    run(),
                    lines(3),
                    run(),
                    lines(3),
                    put(op::STATE, 7, 15),
                    run(),
                    lines(1),
                    read(64),
                ],
            ),
        ),
        (
            "all-claimed",
            ring(
                4,
                &[
                    put(op::STATE, 0, 5),
                    put(op::STATE, 1, 3),
                    run(),
                    lines(1),
                    read(9),
                ],
            ),
        ),
        (
            "a-claimed-slot",
            ring(2, &[put(op::STATE, 0, 3), right(0), read(9)]),
        ),
        (
            "an-older-line",
            ring(
                4,
                &[number(9), right(0), number(5), right(1), read(9), read(9)],
            ),
        ),
        (
            "wild-number",
            ring(
                7,
                &[
                    lines(5),
                    put(op::STATE, 0, 1 << 60),
                    read(3),
                    run(),
                    lines(1),
                    read(9),
                ],
            ),
        ),
        (
            "only-wild",
            ring(
                7,
                &[put(op::STATE, 0, 1 << 60), read(9), read(9), run(), read(9)],
            ),
        ),
        (
            "highest",
            ring(
                2,
                &[
                    number(1 << 62),
                    right(0),
                    right(0),
                    read(9),
                    run(),
                    right(0),
                ],
            ),
        ),
        (
            "goes-back",
            ring(
                4,
                &[
                    lines(9),
                    read(9),
                    put(op::STATE, 0, 0),
                    put(op::STATE, 1, 2),
                    read(9),
                ],
            ),
        ),
        (
            "starts-over",
            ring(4, &[reader(1 << 40), lines(3), read(9), read(9)]),
        ),
        (
            "jump",
            ring(
                5,
                &[
                    lines(1),
                    read(9),
                    number(1 << 32),
                    right(0),
                    read(9),
                    read(9),
                    run(),
                ],
            ),
        ),
        (
            "too-far",
            ring(
                5,
                &[
                    lines(1),
                    read(9),
                    number((1 << 32) + 3),
                    right(0),
                    read(9),
                    run(),
                ],
            ),
        ),
        (
            "wrong-slot",
            ring(
                4,
                &[lines(1), put(op::STATE, 0, 6), read(9), read(9), run()],
            ),
        ),
        (
            "no-record",
            ring(4, &[lines(2), length(1, 0xffff), read(9)]),
        ),
        (
            "too-long",
            ring(4, &[lines(2), length(1, 497), read(9), read(9)]),
        ),
        (
            "cut-short",
            ring(4, &[lines(2), length(1, 20), read(9), read(9)]),
        ),
        (
            "longer",
            ring(4, &[lines(2), length(1, 496), read(9), read(9)]),
        ),
        (
            "no-text",
            ring(4, &[lines(1), octet(512 + 16 + 15, 0xff), read(9)]),
        ),
        (
            "any-octets",
            ring(
                4,
                &[[&[op::LINE, 6][..], b"hello, world"].concat(), read(9)],
            ),
        ),
        (
            "line-too-long",
            ring(4, &[[&[op::LINE, 249][..], &[7; 498]].concat(), read(9)]),
        ),
        ("longest", ring(2, &[right(2), read(1)])),
        ("no-ring", ring(0, &[run(), right(0), read(9)])),
        ("part-of-a-slot", ring(1, &[run(), right(0), read(9)])),
        ("one-slot-and-a-half", ring(3, &[run(), lines(3), read(9)])),
        ("whole-ring", ring(7, &[lines(150), read(79), read(79)])),
        ("page-own", with(&[])),
        (
            "page-more",
            with(&[slot("served", 1, 7), slot("open", 2, 3)]),
        ),
        ("page-goes-on", with(&[slot("served", 1, u64::MAX)])),
        ("page-longest", with(&[slot(&"a".repeat(31), 2, 1)])),
        (
            "page-damaged",
            with(&[
                slot("two words", 1, 1),
                slot("", 1, 1),
                slot("UP", 1, 1),
                slot("kind", 3, 1),
                slot("a\0b", 1, 1),
            ]),
        ),
        (
            "page-text",
            [&[1][..], &b"no page at all ".repeat(9)].concat(),
        ),
        (
            "changes-state",
            changing(
                [6, 9, 60],
                &[[1, 0, 0, 2], [2, 0, 0, 3], [3, 0, 0, 4], [4, 0, 0, 1]],
            ),
        ),
        (
            "changes-record",
            changing(
                [7, 40, 79],
                &[
                    [1, 130, 0, 9],
                    [2, 129, 0xff, 0xff],
                    [3, 129, 1, 0xf0],
                    [4, 132, 7, 7],
                ],
            ),
        ),
        (
            "changes-always",
            changing(
                [4, 0, 79],
                &[[0, 0, 0, 6], [1, 0, 0, 8], [0, 0, 0, 10], [1, 0, 0, 12]].repeat(9),
            ),
        ),
        (
            "changes-one-slot",
            changing([2, 4, 5], &[[0, 0, 0, 4], [0, 0, 0, 6], [0, 0, 0, 8]]),
        ),
    ];
    let mut max = ring(7, &[lines(300), read(79)]);
    max.extend([op::ROUND, 79].repeat((LOG_MAX - max.len()) / 2));
    max.resize(LOG_MAX, op::RUN);
    seeds.push(("max-len", max));
    let named = seeds
        .into_iter()
        .map(|(name, octets)| (name.to_owned(), octets));
    named.collect()
}
