// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `call-reader` target: what a client does next with a stream,
//! [`aspis_call::streams::Reader`], against a server that may answer
//! anything (ADR 0066, rules 6 to 8; ADR 0068, rules 1, 4 and 5; C18).
//!
//! ```text
//! input = start(u64) credit(u32) *event        ; at most 64 of them
//! event = kind length(u16) octets
//! ```
//!
//! The reader does nothing itself: it says what to do, and is told what came
//! of it. An event is what came ([`events`]). One that the reader didn't ask
//! for is skipped, so each thing that it asks for is answered as a caller
//! would: with a batch or an end, whose octets go through their decoders as
//! [`Pull`](aspis_call::client::Pull)'s do, with a count that was read or
//! couldn't be, or with a wait that ended. A caller may close the stream at
//! any time.
//!
//! [`History`] is the model. It keeps what happened, reads the positions
//! from the octets itself, and works out from that alone, after each event:
//!
//! 1. what comes next ([`History::wants`]): a pull after the last position
//!    that was accepted, for the credit, or for 1 when that was 0; the
//!    eventcount, once for each stream, after the first pull that came back
//!    empty; its count, after that and after each wait; and after an empty
//!    pull, a wait past the count that was read *before* it, for no more
//!    than half the time after which a server ends a quiet stream;
//! 2. whether the batch is refused: exactly when its first position isn't
//!    past the last, or else when it has more entries than the credit, and
//!    then the stream is closed;
//! 3. that the last position never falls, and is what reopening the stream
//!    names;
//! 4. that after the end nothing more is asked, whatever came before it.

use aspis_call::{
    limits::Timing,
    stream::{EndReason, StreamBatch, StreamEnd},
    streams::{Broken, Next, Reader},
    testing::net::T,
};

/// The longest input. A batch of a few entries reaches all that a long one
/// does.
pub const READER_MAX: usize = 4 << 10;
/// The most events of an input.
pub const EVENTS: usize = 64;

/// What an event is, by its first octet modulo their number.
pub mod events {
    /// A pull's answer: a batch, or an end.
    pub const BATCH: u8 = 0;
    pub const END: u8 = 1;
    /// The eventcount came.
    pub const READY: u8 = 2;
    /// The count, in the first 8 octets, or as many as there are.
    pub const COUNT: u8 = 3;
    /// It couldn't be read, which a caller takes for 0.
    pub const NO_COUNT: u8 = 4;
    /// The wait is over, however it ended.
    pub const WOKE: u8 = 5;
    /// The caller closed the stream, or couldn't.
    pub const CLOSED: u8 = 6;
    pub const NUMBER: u8 = 7;
}
use events::*;

/// The kinds of `call-reader`.
pub const READER_KINDS: &[&str] = &[
    "batch",
    "empty-batch",
    "position",
    "credit",
    "credit-0",
    "ready",
    "count",
    "no-count",
    "wait",
    "woke",
    "end",
    "unknown-reason",
    "end-error",
    "closed-broken",
    "closed-early",
    "undecodable",
    "not-asked",
];

/// What the target runs: a [`Reader`], or a wrong one in the tests of the
/// target's checks.
pub trait Reads {
    fn opened(start: u64, credit: u32, timing: &Timing) -> Self;
    fn next(&self) -> Next;
    fn after(&self) -> u64;
    fn on_batch(&mut self, b: &StreamBatch<'_>) -> Result<(), Broken>;
    fn on_ready(&mut self);
    fn on_count(&mut self, v: u64);
    fn woke(&mut self);
    fn on_end(&mut self, e: &StreamEnd<'_>);
    fn closed(&mut self);
}

impl Reads for Reader {
    fn opened(start: u64, credit: u32, timing: &Timing) -> Self {
        Reader::opened(start, credit, timing)
    }
    fn next(&self) -> Next {
        Reader::next(self)
    }
    fn after(&self) -> u64 {
        Reader::after(self)
    }
    fn on_batch(&mut self, b: &StreamBatch<'_>) -> Result<(), Broken> {
        Reader::on_batch(self, b)
    }
    fn on_ready(&mut self) {
        Reader::on_ready(self);
    }
    fn on_count(&mut self, v: u64) {
        Reader::on_count(self, v);
    }
    fn woke(&mut self) {
        Reader::woke(self);
    }
    fn on_end(&mut self, e: &StreamEnd<'_>) {
        Reader::on_end(self, e);
    }
    fn closed(&mut self) {
        Reader::closed(self);
    }
}

/// What happened to a stream.
#[derive(Debug, Clone, PartialEq)]
enum Did {
    /// A batch that was accepted, by its positions.
    Read(Vec<u64>),
    Broke,
    Ready,
    Count(u64),
    Woke,
    /// It is over, for this reason.
    Over(u8),
}

/// What a reader must say.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Wants {
    Pull,
    Ready,
    Count,
    /// A wait past this count.
    Wait(u64),
    Close,
    Done(u8),
}

/// All that happened to a stream, in order.
struct History {
    start: u64,
    /// The most entries that a pull asks for.
    most: u32,
    did: Vec<Did>,
}

impl History {
    /// The last position that was accepted.
    fn after(&self) -> u64 {
        let last = self.did.iter().rev().find_map(|d| match d {
            Did::Read(all) => all.last(),
            _ => None,
        });
        last.copied().unwrap_or(self.start)
    }

    /// Why a batch of these positions must be refused.
    fn refuses(&self, positions: &[u64]) -> Option<Broken> {
        let first = positions.first()?;
        if *first <= self.after() {
            Some(Broken::Position)
        } else {
            (positions.len() as u64 > u64::from(self.most)).then_some(Broken::Credit)
        }
    }

    fn wants(&self) -> Wants {
        match self.did.last() {
            None | Some(Did::Count(_)) => Wants::Pull,
            Some(Did::Read(all)) if !all.is_empty() => Wants::Pull,
            Some(Did::Read(_)) if !self.did.contains(&Did::Ready) => Wants::Ready,
            // The last thing was the pull, so any count here was read
            // before it.
            Some(Did::Read(_)) => {
                let count = self.did.iter().rev().find_map(|d| match d {
                    Did::Count(v) => Some(*v),
                    _ => None,
                });
                Wants::Wait(count.expect("it pulled again without a count"))
            }
            Some(Did::Ready | Did::Woke) => Wants::Count,
            Some(Did::Broke) => Wants::Close,
            Some(Did::Over(reason)) => Wants::Done(*reason),
        }
    }

    /// Holds a reader to all that happened.
    fn check(&self, r: &impl Reads) {
        let after = self.after();
        assert_eq!(r.after(), after, "the last position");
        let (next, wants) = (r.next(), self.wants());
        let right = match (next, wants) {
            (
                Next::Pull {
                    after: a,
                    max_items,
                },
                Wants::Pull,
            ) => (a, max_items) == (after, self.most),
            (Next::Ready, Wants::Ready)
            | (Next::Count, Wants::Count)
            | (Next::Close, Wants::Close) => true,
            (Next::WaitPast { count, at_most }, Wants::Wait(c)) => {
                count == c && (1..=T.stream_idle / 2).contains(&at_most)
            }
            (Next::Done(reason), Wants::Done(r)) => reason.0 == r,
            _ => false,
        };
        assert!(right, "{next:?}, and not {wants:?}, after {:?}", self.did);
    }
}

/// The positions of a batch that its decoder took, read here from the
/// octets.
fn positions(body: &[u8]) -> Vec<u64> {
    let number = |b: &[u8]| b.iter().fold(0, |n, o| n << 8 | u64::from(*o));
    let (count, mut rest) = body.split_at(4);
    let mut all = Vec::new();
    for _ in 0..number(count) {
        let more = match rest[0] {
            1 => 4 + number(&rest[9..13]) as usize,
            3 => 8,
            _ => 0,
        };
        all.push(number(&rest[1..9]));
        rest = &rest[9 + more..];
    }
    assert!(rest.is_empty(), "more than the entries");
    all
}

fn run_reader<R: Reads>(data: &[u8]) -> Vec<&'static str> {
    let Some((start, rest)) = data.split_first_chunk::<8>() else {
        return vec![];
    };
    let Some((credit, mut rest)) = rest.split_first_chunk::<4>() else {
        return vec![];
    };
    let (start, credit) = (u64::from_be_bytes(*start), u32::from_be_bytes(*credit));
    let mut kinds = Vec::new();
    if credit == 0 {
        kinds.push("credit-0");
    }
    let mut h = History {
        start,
        most: credit.max(1),
        did: Vec::new(),
    };
    let mut r = R::opened(start, credit, &T);
    h.check(&r);
    for _ in 0..EVENTS {
        let Some((&[kind, a, b], more)) = rest.split_first_chunk::<3>() else {
            break;
        };
        let n = usize::from(u16::from_be_bytes([a, b])).min(more.len());
        let (octets, more) = more.split_at(n);
        rest = more;
        let wants = h.wants();
        let did = match (kind % events::NUMBER, wants) {
            (BATCH, Wants::Pull) => {
                let Ok(b) = StreamBatch::decode(octets) else {
                    // The pull failed, and the reader isn't told of it.
                    kinds.push("undecodable");
                    continue;
                };
                let all = positions(octets);
                let refused = h.refuses(&all);
                assert_eq!(r.on_batch(&b), refused.map_or(Ok(()), Err), "{all:?}");
                kinds.push(match refused {
                    None if all.is_empty() => "empty-batch",
                    None => "batch",
                    Some(Broken::Position) => "position",
                    Some(Broken::Credit) => "credit",
                });
                match refused {
                    None => Did::Read(all),
                    Some(_) => Did::Broke,
                }
            }
            (END, Wants::Pull) => {
                let Ok(e) = StreamEnd::decode(octets) else {
                    kinds.push("undecodable");
                    continue;
                };
                r.on_end(&e);
                kinds.push(match octets[0] {
                    4 => "end-error",
                    0..=5 => "end",
                    _ => "unknown-reason",
                });
                // A reason that nobody knows reads as "closed".
                Did::Over(match octets[0] {
                    known @ 0..=5 => known,
                    _ => EndReason::CLOSED.0,
                })
            }
            (READY, Wants::Ready) => {
                r.on_ready();
                kinds.push("ready");
                Did::Ready
            }
            (k @ (COUNT | NO_COUNT), Wants::Count) => {
                let read = octets.iter().take(8);
                let v = read.fold(0, |n, o| n << 8 | u64::from(*o));
                let v = if k == COUNT { v } else { 0 };
                r.on_count(v);
                kinds.push(if k == COUNT { "count" } else { "no-count" });
                Did::Count(v)
            }
            (WOKE, Wants::Wait(_)) => {
                r.woke();
                kinds.push("woke");
                Did::Woke
            }
            (CLOSED, w) if !matches!(w, Wants::Done(_)) => {
                r.closed();
                kinds.push(match w {
                    Wants::Close => "closed-broken",
                    _ => "closed-early",
                });
                Did::Over(EndReason::CLOSED.0)
            }
            _ => {
                kinds.push("not-asked");
                continue;
            }
        };
        let last = h.after();
        h.did.push(did);
        assert!(h.after() >= last, "the positions rise");
        h.check(&r);
        if matches!(h.wants(), Wants::Wait(_)) {
            kinds.push("wait");
        }
    }
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// `call-reader`: a stream's events against its reader (module docs).
pub fn reader(data: &[u8]) {
    run_reader::<Reader>(data);
}

/// [`reader`], against a wrong reader (`tests/oracles.rs`).
pub fn reader_with<R: Reads>(data: &[u8]) {
    run_reader::<R>(data);
}

/// The kinds an input reaches in `call-reader`.
pub fn reader_kinds(data: &[u8]) -> Vec<&'static str> {
    run_reader::<Reader>(data)
}

/// An event.
pub fn event(kind: u8, octets: &[u8]) -> Vec<u8> {
    let n = u16::try_from(octets.len()).expect("a short event");
    [&[kind][..], &n.to_be_bytes(), octets].concat()
}

/// An input: the start, the credit and the events.
pub fn input(start: u64, credit: u32, all: &[Vec<u8>]) -> Vec<u8> {
    let head = [&start.to_be_bytes()[..], &credit.to_be_bytes()].concat();
    [head, all.concat()].concat()
}

/// A batch that says that nothing came up to each of these positions.
pub fn batch(positions: &[u64]) -> Vec<u8> {
    let mut b = (positions.len() as u32).to_be_bytes().to_vec();
    for p in positions {
        b.push(2);
        b.extend(p.to_be_bytes());
    }
    event(BATCH, &b)
}

/// `call-reader`'s generated seeds: streams that rest and go on, at each
/// place a count can be; batches that break each rule, and both, at the
/// edges; every reason to end; a close wherever there is something to do;
/// events that nobody asked for; every batch and end of
/// `grammars/call-header.vectors`; and the longest.
pub fn reader_seeds() -> Vec<(String, Vec<u8>)> {
    let count = |v: u64| event(COUNT, &v.to_be_bytes());
    let (none, ready) = (batch(&[]), event(READY, &[]));
    let (no_count, woke) = (event(NO_COUNT, &[]), event(WOKE, &[]));
    let (end, closed) = (event(END, &[0]), event(CLOSED, &[]));
    let items = {
        // An item of 3 octets, and 7 that were lost.
        let mut b = vec![0, 0, 0, 2, 1];
        b.extend(6u64.to_be_bytes());
        b.extend([0, 0, 0, 3, b'a', b'b', b'c', 3]);
        b.extend(14u64.to_be_bytes());
        b.extend(7u64.to_be_bytes());
        event(BATCH, &b)
    };
    let mut out = Vec::new();
    let mut add = |name: String, octets| out.push((name, octets));

    // It rests, wakes, finds two, rests again, and ends.
    let rests = [
        none.clone(),
        ready.clone(),
        count(3),
        none.clone(),
        woke.clone(),
        count(5),
        batch(&[6, 7]),
        none.clone(),
        woke.clone(),
        no_count,
        none.clone(),
        woke.clone(),
        count(5),
        none.clone(),
        woke.clone(),
        count(6),
        items.clone(),
        end.clone(),
        none.clone(),
        closed.clone(),
    ];
    add("rests".into(), input(5, 2, &rests));
    // Each event of it is left out in turn, and what follows it is skipped
    // until it is asked for. And the stream is closed before each.
    for i in 0..rests.len() {
        let mut less = rests.to_vec();
        less.remove(i);
        add(format!("rests-without-{i}"), input(5, 2, &less));
        let mut early = rests.to_vec();
        early.insert(i, closed.clone());
        add(format!("rests-closed-at-{i}"), input(5, 2, &early));
    }
    add("items".into(), input(5, 9, &[items, end.clone()]));

    // From 5, two at a time.
    for (name, all) in [
        ("same", &[5][..]),
        ("lower", &[0]),
        ("lower-then-higher", &[4, 9]),
        ("next", &[6]),
        ("too-many", &[6, 7, 8]),
        ("both", &[5, 6, 7]),
        ("highest", &[u64::MAX]),
    ] {
        for credit in [0, 2] {
            // What a stream that is over says is read no more.
            let e = [batch(all), batch(all), end.clone(), closed.clone()];
            add(format!("{name}-{credit}"), input(5, credit, &e));
        }
    }
    let twice = [batch(&[6]), batch(&[6]), closed.clone()];
    add("position-twice".into(), input(5, 2, &twice));
    // Nothing is past the highest position.
    let full = [batch(&[]), batch(&[u64::MAX])];
    add("start-at-the-highest".into(), input(u64::MAX, 1, &full));

    for reason in [0, 1, 2, 3, 5, 6, 255] {
        let e = [event(END, &[reason]), none.clone(), closed.clone()];
        add(format!("end-{reason}"), input(0, 1, &e));
    }
    let bad = [event(BATCH, &[0]), event(END, &[4]), none.clone()];
    add("undecodable".into(), input(0, 1, &bad));
    for (name, rule, _, octets) in crate::call_targets::vectors() {
        let first = match rule.as_str() {
            "stream-batch" => event(BATCH, &octets),
            "stream-end" => event(END, &octets),
            "error" => event(END, &[&[4][..], &octets].concat()),
            _ => continue,
        };
        // It is pulled again, and then closed.
        let e = [first, none.clone(), closed.clone()];
        add(name, input(0, 4, &e));
    }

    // More events than there may be, each of which is taken.
    let round = [woke, count(9), none.clone()].concat();
    let mut many = [none, ready, count(1), batch(&[])].concat();
    while many.len() < READER_MAX {
        many.extend(&round);
    }
    let mut max = input(0, u32::MAX, &[many]);
    max.truncate(READER_MAX);
    add("max-events".into(), max);
    let all: Vec<_> = (1..=((READER_MAX - 19) / 9) as u64).collect();
    let mut max = input(0, u32::MAX, &[batch(&all)]);
    max.resize(READER_MAX, 0);
    add("max-len".into(), max);
    out
}
