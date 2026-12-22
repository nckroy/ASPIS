// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `virtio-device` wraps [`run`] in libFuzzer inside `fuzz/`,
//! its own workspace; nothing here depends on a fuzz crate. The function is
//! plain and public, so this crate's tests run it too.
//!
//! **The input** is a device, and then a script: what its driver does, and
//! what the device does in the meantime. What the input lacks at its end
//! reads as 0, and an input of zeros is the honest device of
//! [`model`](crate::model).
//!
//! | Octets | What |
//! |---|---|
//! | 1 | What goes wrong from the start: [`flags`] |
//! | 1 | How many looks its reset takes: 255 is no end |
//! | 2 | XORed into the size of its queues |
//! | 8 | XORed into the features that it offers |
//! | 4 | XORed into the places of the two queues' notifications |
//! | 1 | How many words of its configuration space differ, modulo 8 |
//! | 5 each | Those: the word, and a value XORed into it |
//! | 4, and 8 for each change | Steps |
//!
//! A step is an operation ([`op`]) in its low three bits, with the queue in
//! bit 3; two arguments; and, modulo 16, how many [changes](Device::change)
//! come with it. All integers are little-endian.
//!
//! [`run`] looks for the device's registers, starts it, does the steps, and
//! at the end starts it once more as an honest device, which must work. It
//! checks with `assert!`, so a broken property is a panic:
//!
//! - all that the [`model`](crate::model) watches: every access is in its
//!   place, nothing is read back, and nothing is read twice;
//! - a request is completed at most once, with its own tag, only while it is
//!   out, and with no more octets than it can take;
//! - a queue breaks exactly when the device broke a rule, and gives nothing
//!   from then on, until it is started again;
//! - the device sees each request as the driver meant it, in descriptors
//!   that no other request has;
//! - a bad request is refused, and the device sees nothing of it;
//! - each operation makes a limited number of accesses;
//! - after a reset, an honest device answers all that it is asked.
//!
//! It allocates nothing.

// A broken property is a panic, which the fuzz target reports.
#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]

use core::cell::RefCell;

use crate::{
    Broken, Completion, Fault, Features, Queue, Refused, Regions, Segment, Shared, Transport,
    model::{
        ADDRESS, Bench, CHANGE, CONFIGURATION_LENGTH, DATA, Device, EMPTY, FEATURE, MEMORY, QUEUES,
        VECTORS, add, answer,
    },
    queue::{DEVICE, DRIVER, MAX_SIZE, RINGS},
    transport::RESET_LOOKS,
};

/// The octets before the words that differ.
pub const HEAD: usize = 17;
/// The octets of a step without its changes.
pub const STEP: usize = 4;
/// The octets of an input that are read.
pub const INPUT: usize = 8192;
/// How often a script starts the device, at most.
pub const STARTS: u32 = 16;

/// What goes wrong from the start.
pub mod flags {
    pub const DROPS_FEATURES_OK: u8 = 1;
    pub const GENERATION_MOVES: u8 = 2;
    pub const NO_VECTORS: u8 = 4;
    /// It serves requests as soon as it is told about them.
    pub const SERVES: u8 = 8;
    pub const NO_NOTIFY: u8 = 0x10;
    pub const CLOCK_STANDS: u8 = 0x20;
    /// Its configuration space can't be read.
    pub const NO_SPACE: u8 = 0x40;
}

/// What a step does with queue `q`, and with its arguments `a` and `b`.
pub mod op {
    /// Submits a request of 1 + `a` mod 5 segments. The first (`a` / 16) mod
    /// (their number + 1) are readable, and `b` makes their sizes.
    pub const SUBMIT: u8 = 0;
    /// Tells the device.
    pub const NOTIFY: u8 = 1;
    pub const POLL: u8 = 2;
    /// The device finishes the `a`th request that it holds, with at most `b`
    /// octets, or all where that is 255.
    pub const SERVE: u8 = 3;
    /// Reads the configuration's field at `a`, of 2^(`b` mod 4) octets.
    pub const CONFIGURATION: u8 = 4;
    /// Starts the device anew. The bits of `a` make the driver err:
    /// [`WRONG_PAGE`], [`NO_MASTER`] and [`NEEDS_MORE`].
    pub const START: u8 = 5;
    /// Submits a request that is wrong in the way that `a` says.
    pub const WRONG: u8 = 6;
    /// Nothing, but for the changes.
    pub const NOTHING: u8 = 7;
    /// The bit for the second queue.
    pub const SECOND: u8 = 8;

    /// The second queue's rings aren't in a page.
    pub const WRONG_PAGE: u8 = 1;
    /// Bus mastering stays off.
    pub const NO_MASTER: u8 = 2;
    /// The driver needs a feature that the honest device doesn't have.
    pub const NEEDS_MORE: u8 = 4;
}

/// What a run met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The device started.
    Started,
    /// It couldn't be used, or not go on, or the driver erred.
    Fault(Fault),
    /// A request wasn't taken.
    Refused(Refused),
    /// A queue broke.
    Broken(Broken),
    /// A request came back, with all the octets that it can take.
    Completed,
    /// A request came back with fewer.
    Short,
    /// The device hinted that it needs no notification.
    Quiet,
    /// Its configuration was read.
    Configured,
}

/// What one run met before its honest end, each once, for the gate's kinds.
#[derive(Clone, Copy, Debug)]
pub struct Outcome {
    events: [Option<Event>; 48],
}

impl Default for Outcome {
    fn default() -> Outcome {
        Outcome { events: [None; 48] }
    }
}

impl Outcome {
    pub fn events(&self) -> impl Iterator<Item = Event> {
        self.events.iter().copied().map_while(|e| e)
    }

    fn met(&mut self, event: Event) {
        // The values that a device chose don't count as others.
        let same = |e: Event| match (e, event) {
            (Event::Fault(a), Event::Fault(b)) => {
                core::mem::discriminant(&a) == core::mem::discriminant(&b)
            }
            _ => e == event,
        };
        for slot in &mut self.events {
            match *slot {
                Some(e) if same(e) => return,
                Some(_) => {}
                None => {
                    *slot = Some(event);
                    return;
                }
            }
        }
        panic!("more kinds of events than there are");
    }
}

/// The pages of data are cut into slots, one for each segment.
const SLOT: usize = 64;
const SLOTS: usize = (MEMORY - DATA) / SLOT;
/// Most segments of a request.
const SEGMENTS: usize = 5;

/// A request that is out, as the script knows it.
#[derive(Clone, Copy, Debug)]
struct Request {
    tag: u32,
    writable: u32,
    segments: [Option<Segment>; SEGMENTS],
    count: u16,
    /// Its descriptors, the head first, if the device changed nothing while
    /// it was submitted.
    descriptors: Option<[u16; SEGMENTS]>,
}

/// What the script knows of a queue.
#[derive(Clone, Copy, Debug)]
struct Known {
    attached: bool,
    broken: Option<Broken>,
    size: u16,
    out: [Option<Request>; MAX_SIZE as usize],
    given: u16,
    taken: u16,
}

const NONE: Known = Known {
    attached: false,
    broken: None,
    size: 0,
    out: [None; MAX_SIZE as usize],
    given: 0,
    taken: 0,
};

impl Known {
    fn requests(&self) -> impl Iterator<Item = &Request> {
        self.out.iter().flatten()
    }

    /// What a poll must give, written anew from the rules. `None` where the
    /// script doesn't know a head.
    fn expects(&self, d: &Device<'_>, q: usize) -> Option<Result<List, Broken>> {
        if let Some(b) = self.broken {
            return Some(Err(b));
        }
        let mut list = List::default();
        if !self.attached {
            return Some(Ok(list));
        }
        let mut out = self.out;
        let ring = q * RINGS + DEVICE;
        let word = |at: usize| u32::from(d.half(at)) | u32::from(d.half(at + 2)) << 16;
        let new = d.half(ring + 2).wrapping_sub(self.taken);
        if usize::from(new) > out.iter().flatten().count() {
            return Some(Err(Broken::Index));
        }
        if out.iter().flatten().any(|r| r.descriptors.is_none()) {
            return None;
        }
        for i in 0..new {
            let entry = ring + 4 + 8 * usize::from(self.taken.wrapping_add(i) % self.size);
            let (id, octets) = (word(entry), word(entry + 4));
            let is_it = |r: &Option<Request>| {
                r.and_then(|r| r.descriptors)
                    .is_some_and(|d| u32::from(d[0]) == id)
            };
            let Some(r) = out.iter_mut().find(|r| is_it(r)).and_then(Option::take) else {
                return Some(Err(Broken::Id));
            };
            if octets > r.writable {
                return Some(Err(Broken::Length));
            }
            list.push(Completion { tag: r.tag, octets });
        }
        Some(Ok(list))
    }
}

/// Completions, without an allocation.
#[derive(Clone, Copy, Debug)]
struct List([Completion; MAX_SIZE as usize], usize);

impl Default for List {
    fn default() -> List {
        List([Completion::default(); MAX_SIZE as usize], 0)
    }
}

impl List {
    fn push(&mut self, c: Completion) {
        self.0[self.1] = c;
        self.1 += 1;
    }

    fn as_slice(&self) -> &[Completion] {
        &self.0[..self.1]
    }
}

/// The input, from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The next octets, with zeros after the end.
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let n = N.min(self.0.len());
        let (now, rest) = self.0.split_at(n);
        self.0 = rest;
        let mut octets = [0; N];
        octets[..n].copy_from_slice(now);
        octets
    }

    fn changes(&mut self, n: usize) -> &'a [u8] {
        let (now, rest) = self.0.split_at((CHANGE * n).min(self.0.len()));
        self.0 = rest;
        now
    }
}

/// The driver of a script.
struct Script<'a, 'd> {
    bench: Bench<'a, 'd>,
    transport: Transport<Bench<'a, 'd>>,
    queues: [Queue; QUEUES],
    known: [Known; QUEUES],
    /// Whose each slot is: a queue's, or nobody's.
    slots: [Option<usize>; SLOTS],
    tags: u32,
    /// Whether the last start went well.
    runs: bool,
    out: Outcome,
}

/// Finds the device's registers, and holds the finding to the BARs.
fn find(bench: Bench<'_, '_>, no_space: bool) -> Result<Regions, Fault> {
    let mut reads = 0;
    let read = |at: u16| {
        reads += 1;
        assert!(at.is_multiple_of(4) && at < 256, "a read at {at:#x}");
        (!no_space).then(|| bench.0.borrow().space[usize::from(at / 4)])
    };
    let mut asked = 0u8;
    let bar = |bar: u8| {
        assert!(bar < 6 && asked & 1 << bar == 0, "BAR {bar} asked twice");
        asked |= 1 << bar;
        bench.0.borrow().bar(bar)
    };
    let regions = Regions::find(read, bar);
    // The head and the BAR of each of 48, and what else four of them hold.
    assert!(reads <= 1 + 2 * 48 + 2 * 4 + 1, "{reads} reads");
    let regions = regions?;
    let (common, notify) = (regions.common, regions.notify);
    let all = [Some(common), Some(notify), Some(regions.interrupt)];
    for r in all.into_iter().chain([regions.device]).flatten() {
        let size = bench.0.borrow().bar(r.bar).expect("a BAR of memory");
        let end = u128::from(r.offset) + u128::from(r.length);
        assert!(r.length > 0 && end <= size.into(), "{r:?} past its BAR");
    }
    assert!(common.length >= 0x38);
    Ok(regions)
}

/// The bench runs a step with `changes`: `f`, which makes at most `most`
/// accesses.
fn step<'d, T>(bench: Bench<'_, 'd>, changes: &'d [u8], most: u64, f: impl FnOnce() -> T) -> T {
    let before = {
        let mut d = bench.0.borrow_mut();
        d.next_step(changes);
        d.accesses()
    };
    let result = f();
    let made = bench.0.borrow().accesses() - before;
    assert!(made <= most, "{made} accesses, over {most}");
    result
}

impl<'d> Script<'_, 'd> {
    /// Starts the device, from its reset to its queues.
    fn start(&mut self, changes: &'d [u8], errs: u8) -> Result<(), Fault> {
        let wrong_page = if errs & op::WRONG_PAGE != 0 { 8 } else { 0 };
        let more = if errs & op::NEEDS_MORE != 0 {
            1 << 5
        } else {
            0
        };
        self.runs = false;
        let most = u64::from(RESET_LOOKS) + 2 * (RINGS as u64 / 8 + 32) + 32;
        let Script {
            transport,
            queues,
            known,
            slots,
            bench,
            ..
        } = self;
        let mut bench = *bench;
        step(bench, changes, most, || {
            transport.reset(&mut bench)?;
            let features = Features {
                needed: more,
                wanted: FEATURE,
            };
            let master = || {
                let on = errs & op::NO_MASTER == 0;
                if on {
                    bench.0.borrow_mut().master();
                }
                on
            };
            let taken = transport.negotiate(features, master)?;
            assert_eq!(
                taken & !(more | FEATURE | 3 << 32),
                0,
                "a feature unasked for"
            );
            assert_ne!(taken & 1 << 32, 0, "a legacy device");
            transport.configuration_vector(0)?;
            for q in 0..QUEUES {
                // Whatever comes of it, the queue forgets what it had.
                known[q] = NONE;
                for s in slots.iter_mut().filter(|s| **s == Some(q)) {
                    *s = None;
                }
                if q == 1 {
                    queues[q] = Queue::new(RINGS + wrong_page);
                }
                let vector = (q as u16 + 1 < VECTORS).then_some(q as u16 + 1);
                let size = transport.attach(&mut bench, &mut queues[q], q as u16, vector)?;
                assert!((4..=MAX_SIZE).contains(&size) && size.is_power_of_two());
                known[q].attached = true;
                known[q].size = size;
            }
            transport.run()
        })?;
        self.runs = true;
        Ok(())
    }

    /// Holds a queue to what the script knows of it.
    fn check(&self, q: usize) {
        let (queue, known) = (&self.queues[q], &self.known[q]);
        assert_eq!(queue.broken(), known.broken);
        assert_eq!(queue.size(), known.size);
        if known.broken.is_none() {
            let taken: u16 = known.requests().map(|r| r.count).sum();
            assert_eq!(usize::from(queue.out()), known.requests().count());
            assert_eq!(queue.free(), known.size - taken);
        }
    }

    /// What a queue says to a request before it looks at it.
    fn closed(&self, q: usize) -> Option<Refused> {
        match self.known[q] {
            Known {
                broken: Some(_), ..
            } => Some(Refused::Broken),
            Known {
                attached: false, ..
            } => Some(Refused::Detached),
            _ => None,
        }
    }

    /// Submits a request of `count` segments, the first `readable` of which
    /// the device reads.
    fn submit(&mut self, q: usize, changes: &'d [u8], count: usize, readable: usize, sizes: u8) {
        let mut bench = self.bench;
        let mut segments = [None; SEGMENTS];
        let mut free = (0..SLOTS).filter(|&s| self.slots[s].is_none());
        for (i, segment) in segments.iter_mut().enumerate().take(count) {
            let Some(slot) = free.next() else { return };
            let octets = 1 + usize::from(sizes) * (i + 1) % SLOT;
            *segment = Some(Segment {
                at: DATA + SLOT * slot,
                octets: octets as u32,
                writable: i >= readable,
            });
        }
        self.tags += 1;
        let tag = self.tags;
        let mut list = [Segment::readable(0, 0); SEGMENTS];
        for (to, from) in list.iter_mut().zip(segments.iter().flatten()) {
            *to = *from;
        }
        let list = &list[..count];
        let writable = list.iter().filter(|s| s.writable).map(|s| s.octets).sum();

        let queue = &mut self.queues[q];
        let free = usize::from(queue.free());
        let result = step(bench, changes, 5 * (SEGMENTS as u64 + 1), || {
            for s in list.iter().filter(|s| !s.writable) {
                let octets = [tag as u8 ^ s.at as u8; SLOT];
                bench.copy_in(s.at, &octets[..s.octets as usize]);
            }
            queue.submit(&mut bench, list, tag)
        });
        let expected = match self.closed(q) {
            Some(r) => Err(r),
            None if count > usize::from(self.known[q].size) => Err(Refused::Segments),
            None if count > free => Err(Refused::Full),
            None => Ok(()),
        };
        assert_eq!(result, expected);
        if let Err(e) = result {
            self.out.met(Event::Refused(e));
            return self.check(q);
        }

        for s in list {
            self.slots[(s.at - DATA) / SLOT] = Some(q);
        }
        let descriptors = changes.is_empty().then(|| self.walk(q, list));
        let known = &mut self.known[q];
        known.given = known.given.wrapping_add(1);
        let place = known.out.iter_mut().find(|r| r.is_none());
        *place.expect("more requests than entries") = Some(Request {
            tag,
            writable,
            segments,
            count: count as u16,
            descriptors,
        });
        self.check(q);
    }

    /// Reads the request that was just submitted as a device would, and
    /// gives its descriptors.
    fn walk(&self, q: usize, list: &[Segment]) -> [u16; SEGMENTS] {
        let d = self.bench.0.borrow();
        let known = &self.known[q];
        let page = q * RINGS;
        assert_eq!(d.half(page + DRIVER + 2), known.given.wrapping_add(1));
        let entry = usize::from(known.given % known.size);
        let mut at = d.half(page + DRIVER + 4 + 2 * entry);
        let mut all = [u16::MAX; SEGMENTS];
        // The descriptors of the requests that are out, and this one's.
        let mut taken = 0u64;
        for r in known.requests() {
            let Some(d) = r.descriptors else { continue };
            for n in &d[..usize::from(r.count)] {
                taken |= 1 << n;
            }
        }
        for (i, s) in list.iter().enumerate() {
            assert!(at < known.size, "descriptor {at}");
            assert_eq!(taken & 1 << at, 0, "descriptor {at} is another's");
            taken |= 1 << at;
            all[i] = at;
            let word = |n: usize| u64::from(d.half(page + 16 * usize::from(at) + 2 * n));
            let address = word(0) | word(1) << 16 | word(2) << 32 | word(3) << 48;
            assert_eq!(address, ADDRESS + s.at as u64);
            assert_eq!(word(4) | word(5) << 16, s.octets.into());
            let last = i + 1 == list.len();
            assert_eq!(word(6), u64::from(s.writable) << 1 | u64::from(!last));
            at = word(7) as u16;
        }
        all
    }

    /// Submits something that no queue takes.
    fn wrong(&mut self, q: usize, changes: &'d [u8], how: u8) {
        let mut bench = self.bench;
        let ok = Segment::readable(DATA, 8);
        let one = |s: Segment| ([s; 65], 1);
        let mut order = [Segment::writable(DATA, 8); 65];
        order[1] = ok;
        let ((list, count), expected) = match how % 8 {
            0 => (([ok; 65], 0), Refused::Segments),
            1 => {
                let over = usize::from(self.known[q].size) + 1;
                (([ok; 65], over), Refused::Segments)
            }
            2 => ((order, 2), Refused::Order),
            3 => (one(Segment::readable(DATA, 0)), Refused::Length),
            4 => (one(Segment::writable(MEMORY - 7, 8)), Refused::Place),
            5 => (one(Segment::readable(q * RINGS + 4095, 1)), Refused::Place),
            6 => (one(Segment::readable(DATA, u32::MAX)), Refused::Place),
            _ => (one(Segment::writable(usize::MAX, 8)), Refused::Place),
        };
        let queue = &mut self.queues[q];
        let result = step(bench, changes, 0, || {
            queue.submit(&mut bench, &list[..count], 0)
        });
        let expected = self.closed(q).unwrap_or(expected);
        assert_eq!(result, Err(expected));
        self.out.met(Event::Refused(expected));
        self.check(q);
    }

    fn poll(&mut self, q: usize, changes: &'d [u8]) {
        let mut bench = self.bench;
        bench.0.borrow_mut().next_step(&[]);
        let expected = match changes.is_empty() {
            true => self.known[q].expects(&bench.0.borrow(), q),
            false => None,
        };
        let queue = &mut self.queues[q];
        let most = 1 + 2 * u64::from(MAX_SIZE);
        let result = step(bench, changes, most, || queue.poll(&mut bench));
        if let Some(expected) = expected {
            let expected = expected.as_ref().map(List::as_slice);
            assert_eq!(result.as_ref().map(|c| c.as_slice()), expected);
        }
        let known = &mut self.known[q];
        match result {
            Ok(done) => {
                assert_eq!(known.broken, None, "taken from a broken queue");
                for c in done.as_slice() {
                    let is_it = |r: &&mut Option<Request>| r.is_some_and(|r| r.tag == c.tag);
                    let place = known.out.iter_mut().find(is_it);
                    let r = place.and_then(Option::take).expect("a request that is out");
                    assert!(c.octets <= r.writable, "too long an answer");
                    for s in r.segments.iter().flatten() {
                        self.slots[(s.at - DATA) / SLOT] = None;
                    }
                    known.taken = known.taken.wrapping_add(1);
                    self.out.met(match c.octets == r.writable {
                        true => Event::Completed,
                        false => Event::Short,
                    });
                }
            }
            Err(b) => {
                assert!(known.broken.is_none_or(|k| k == b));
                known.broken = Some(b);
                self.out.met(Event::Broken(b));
            }
        }
        self.check(q);
    }

    fn notify(&mut self, q: usize, changes: &'d [u8]) {
        let mut bench = self.bench;
        let (transport, queue) = (&mut self.transport, &self.queues[q]);
        let result = step(bench, changes, 2, || transport.notify(&mut bench, queue));
        match result {
            Ok(told) => {
                assert!(self.runs, "told before it runs");
                assert!(!told || self.known[q].broken.is_none());
                if !told {
                    self.out.met(Event::Quiet);
                }
            }
            Err(e) => {
                assert!(!self.runs && e == Fault::Stage);
                self.out.met(Event::Fault(e));
            }
        }
    }

    fn configuration(&mut self, changes: &'d [u8], at: u8, width: u8) {
        let (at, bench) = (u32::from(at), self.bench);
        let transport = &mut self.transport;
        let result = step(bench, changes, 8 * 4, || {
            transport.configuration(|c| match width % 4 {
                0 => c.read8(at).map(u64::from),
                1 => c.read16(at).map(u64::from),
                2 => c.read32(at).map(u64::from),
                _ => c.read64(at),
            })
        });
        self.out.met(match result {
            Ok(_) => Event::Configured,
            Err(e) => Event::Fault(e),
        });
    }

    fn step(&mut self, [what, a, b]: [u8; 3], changes: &'d [u8], starts: &mut u32) {
        let q = usize::from(what & op::SECOND != 0);
        match what & 7 {
            op::SUBMIT => {
                let count = 1 + usize::from(a & 15) % SEGMENTS;
                let readable = usize::from(a >> 4) % (count + 1);
                self.submit(q, changes, count, readable, b);
            }
            op::NOTIFY => self.notify(q, changes),
            op::POLL => self.poll(q, changes),
            op::SERVE => step(self.bench, changes, 0, || {
                let mut d = self.bench.0.borrow_mut();
                let limit = if b == 255 { u32::MAX } else { b.into() };
                d.serve(q, a.into(), limit);
            }),
            op::CONFIGURATION => self.configuration(changes, a, b),
            op::START if *starts < STARTS => {
                *starts += 1;
                let result = self.start(changes, a);
                self.out.met(match result {
                    Ok(()) => Event::Started,
                    Err(e) => Event::Fault(e),
                });
            }
            op::WRONG => self.wrong(q, changes, a),
            _ => step(self.bench, changes, 0, || {}),
        }
    }

    /// An honest device after all that: it starts, and answers.
    fn honest(&mut self) {
        let mut bench = self.bench;
        {
            let mut d = bench.0.borrow_mut();
            d.next_step(&[]);
            d.behave();
            d.serves = true;
        }
        let regions = find(bench, false).expect("an honest device's registers");
        self.transport = Transport::new(bench, regions);
        assert_eq!(self.start(&[], 0), Ok(()), "an honest device");
        for round in 0..2 * QUEUES {
            let q = round % QUEUES;
            assert_eq!(self.known[q].size, MAX_SIZE);
            // Requests of three segments: a few, and then all that fit.
            let count = if round < QUEUES { 3 } else { 21 };
            for _ in 0..count {
                self.submit(q, &[], 3, 2, 37 + round as u8);
            }
            self.notify(q, &[]);
            let requests = self.known[q].out;
            self.poll(q, &[]);
            assert_eq!(self.queues[q].out(), 0, "an answer is missing");
            assert_eq!(self.queues[q].broken(), None);
            for r in requests.iter().flatten() {
                assert_eq!(r.count, 3, "a request that was refused");
                let mut sum = EMPTY;
                let mut octets = [0; SLOT];
                for s in r.segments.iter().flatten() {
                    let octets = &mut octets[..s.octets as usize];
                    bench.copy_out(s.at, octets);
                    for (i, o) in octets.iter().enumerate() {
                        match s.writable {
                            false => sum = add(sum, *o),
                            true => assert_eq!(*o, answer(sum, i as u32)),
                        }
                    }
                }
            }
            assert_eq!(requests.iter().flatten().count(), count);
        }
        bench.0.borrow_mut().next_step(&[]);
        let last = CONFIGURATION_LENGTH - 8;
        let read = self.transport.configuration(|c| c.read64(last));
        let octets = core::array::from_fn(|i| 0xa0 + last as u8 + i as u8);
        assert_eq!(read, Ok(u64::from_le_bytes(octets)));
    }
}

/// Runs the script of `data` (module docs).
pub fn run(data: &[u8]) -> Outcome {
    let mut input = Reader(&data[..data.len().min(INPUT)]);
    let [flags, looks, s0, s1] = input.take();
    let features = u64::from_le_bytes(input.take());
    let places = [(); QUEUES].map(|()| u16::from_le_bytes(input.take()));
    let [words] = input.take();

    let mut device = Device::new();
    let has = |flag: u8| flags & flag != 0;
    device.drops_features_ok = has(flags::DROPS_FEATURES_OK);
    device.generation_moves = has(flags::GENERATION_MOVES);
    device.no_vectors = has(flags::NO_VECTORS);
    device.serves = has(flags::SERVES);
    device.no_notify = has(flags::NO_NOTIFY);
    device.clock_stands = has(flags::CLOCK_STANDS);
    device.reset_looks = if looks == 255 { u32::MAX } else { looks.into() };
    device.queue_size ^= u16::from_le_bytes([s0, s1]);
    device.offered ^= features;
    for (to, by) in device.notify_off.iter_mut().zip(places) {
        *to ^= by;
    }
    device.longest = SEGMENTS * SLOT;
    for _ in 0..words % 8 {
        let [word, a, b, c, d] = input.take();
        device.space[usize::from(word) % 64] ^= u32::from_le_bytes([a, b, c, d]);
    }

    let device = RefCell::new(device);
    let bench = Bench(&device);
    let mut out = Outcome::default();
    let found = find(bench, has(flags::NO_SPACE));
    if let Err(e) = found {
        out.met(Event::Fault(e));
    }
    let usable = found.is_ok();
    // Without its registers nothing is done with a device. The honest one at
    // the end is another.
    let regions = found.unwrap_or_else(|_| {
        device.borrow_mut().behave();
        find(bench, false).expect("an honest device's registers")
    });
    let mut script = Script {
        bench,
        transport: Transport::new(bench, regions),
        queues: [Queue::new(0), Queue::new(RINGS)],
        known: [NONE; QUEUES],
        slots: [None; SLOTS],
        tags: 0,
        runs: false,
        out,
    };
    let mut starts = 0;
    if usable {
        script.step([op::START, 0, 0], &[], &mut starts);
    }
    while usable && !input.0.is_empty() {
        let [what, a, b, n] = input.take();
        let changes = input.changes(usize::from(n) % 16);
        script.step([what, a, b], changes, &mut starts);
    }
    let out = script.out;
    script.honest();
    out
}
