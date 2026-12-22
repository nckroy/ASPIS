// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R48: how long the entropy service's requests take at EL0 (C21; ADR 0076,
//! rule 11). It runs `aspis-entropy` in this thread, with no session, and
//! nothing around it but a counter for its signals.
//!
//! A passive server runs on its caller's budget, so what counts is how long a
//! request keeps the processor. The clock says that, unless the thread's own
//! budget ends in the middle and it waits for the next. Its scheduling
//! context tells when that happened, since the kernel charges it only then.
//! Such a time is left out, and the request made once more. A host that takes
//! QEMU's thread off its processor still makes a time longer, so nothing is
//! asserted: the numbers are for the log.

use aspis_entropy::{
    Entropy, Kind, Outside, Refusal, Signal, Waits,
    limits::{OUTPUT, SUBMISSION},
};
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::{
    interfaces::sched_context::v1 as sched_context, kernel::SchedContext, start::Start, time,
};
use aspis_session::Manager;
use idl_rt::kernel::Slot;

use crate::{Calls, limit, manager};

/// How often each request is made.
const TIMES: usize = 200;

/// Nothing ever restores this machine.
#[derive(Default)]
struct Still {
    signals: u32,
}

impl Outside for Still {
    fn restores(&mut self) -> u64 {
        0
    }

    fn signal(&mut self, _: Signal) {
        self.signals = self.signals.wrapping_add(1);
    }
}

/// The thread's own context.
struct Clock(SchedContext);

impl Clock {
    /// Whether a budget ended since this was last asked.
    fn cut(&self) -> bool {
        match sched_context::Calls::consumed(&self.0) {
            Ok(n) => n > 0,
            Err(e) => panic!("the context's use: {e:?}"),
        }
    }

    fn now() -> u64 {
        match time::now() {
            Ok(n) => n,
            Err(e) => panic!("no clock: {e:?}"),
        }
    }

    /// How long `what` takes, in counts. None: a budget ended in it.
    fn times<T>(&self, what: impl FnOnce() -> T) -> (T, Option<u64>) {
        self.cut();
        let from = Self::now();
        let r = what();
        let took = Self::now() - from;
        (r, (!self.cut()).then_some(took))
    }
}

/// The times of one request.
struct Times {
    all: [u64; TIMES],
    n: usize,
    /// How many were left out.
    cut: usize,
}

impl Times {
    const NONE: Times = Times {
        all: [0; TIMES],
        n: 0,
        cut: 0,
    };

    fn add(&mut self, took: Option<u64>) {
        match took {
            Some(t) if self.n < TIMES => {
                self.all[self.n] = t;
                self.n += 1;
            }
            Some(_) => {}
            None => self.cut += 1,
        }
    }

    /// Whether there are enough. A request longer than a budget would be cut
    /// each time, so there is an end to it.
    fn done(&self) -> bool {
        assert!(self.cut < TIMES, "a request is longer than a budget");
        self.n == TIMES
    }
}

/// Octets that are no two words alike.
struct Device(u64);

impl Device {
    fn fill(&mut self, samples: &mut [u8]) {
        for word in samples.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            word.copy_from_slice(&(z ^ (z >> 31)).to_be_bytes()[..word.len()]);
        }
    }
}

/// Reports the longest and the median, in microseconds, of 16 bits each.
fn tell(manager: &mut Manager<'_, aspis_session::Rt>, mut times: Times) {
    times.all.sort_unstable();
    say(manager, times.all[TIMES - 1], times.all[TIMES / 2]);
}

fn say(manager: &mut Manager<'_, aspis_session::Rt>, longest: u64, median: u64) {
    let us = |counts: u64| match time::to_nanos(counts) {
        Ok(ns) => (ns.div_ceil(1_000)).min(0xffff) as u32,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let detail = us(longest) << 16 | us(median);
    if let Err(e) = manager.report(Status::RUNNING, detail, None, limit()) {
        panic!("report: {e:?}");
    }
}

/// Times the first `submit` of all, alone, since it finds its code neither
/// mapped nor known to QEMU. Then times 200 of each, and reports in this
/// order: `submit` of 512 octets in a
/// start-up run, and after it; `submit` with a timed reseed; and 512 octets of
/// `generate`, the same of `generate_pr`, and `instantiate_child`.
#[inline(never)]
pub fn entropy(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut manager = manager(start, caller);
    let clock = Clock(SchedContext::from(Slot(start.block.self_.main_sc)));
    let mut out = Still::default();
    let mut service = Entropy::new(None, &mut out);
    let mut device = Device(1);
    let mut samples = [0; SUBMISSION];
    let mut octets = [0; OUTPUT];
    let mut now = 1_000;

    device.fill(&mut samples);
    let from = Clock::now();
    let r = service.submit(Kind::Rndrrs, 0, &samples, now, &mut out);
    let took = Clock::now() - from;
    assert_eq!(r, Ok(true));
    say(&mut manager, took, took);

    // Each on a session of its own begins a start-up test.
    let (mut times, mut session) = (Times::NONE, 0);
    while !times.done() {
        session += 1;
        device.fill(&mut samples);
        let (r, took) =
            clock.times(|| service.submit(Kind::Rndrrs, session, &samples, now, &mut out));
        assert_eq!(r, Ok(true));
        times.add(took);
    }
    tell(&mut manager, times);

    // The gate opens, and the last session's start-up test is over.
    for _ in 0..2 {
        device.fill(&mut samples);
        let r = service.submit(Kind::Rndrrs, session, &samples, now, &mut out);
        assert!(r.is_ok(), "{r:?}");
    }

    // A client waits for physical entropy, so each submission is wanted, and
    // its bits are there for the request that comes after.
    let (mut times, mut physical) = (Times::NONE, Times::NONE);
    while !(times.done() && physical.done()) {
        let r = service.generate_pr(0, &mut octets, now, &mut out);
        assert_eq!(r, Err(Refusal::NotYet(Waits::Physical)));
        device.fill(&mut samples);
        let (r, took) =
            clock.times(|| service.submit(Kind::Rndrrs, session, &samples, now, &mut out));
        assert_eq!(r, Ok(false));
        times.add(took);
        let (r, took) = clock.times(|| service.generate_pr(0, &mut octets, now, &mut out));
        assert_eq!(r, Ok(()));
        physical.add(took);
    }
    tell(&mut manager, times);

    // A minute later a reseed is due, and the submission makes it.
    let mut times = Times::NONE;
    while !times.done() {
        now += 60_000;
        let before = service.status(now, &mut out).generation;
        device.fill(&mut samples);
        let (r, took) =
            clock.times(|| service.submit(Kind::Rndrrs, session, &samples, now, &mut out));
        assert_eq!(r, Ok(false));
        assert_eq!(service.status(now, &mut out).generation, before + 1);
        times.add(took);
    }
    tell(&mut manager, times);

    let mut times = Times::NONE;
    while !times.done() {
        let (r, took) = clock.times(|| service.generate(0, &mut octets, now, &mut out));
        assert_eq!(r, Ok(()));
        times.add(took);
    }
    tell(&mut manager, times);
    tell(&mut manager, physical);
    let mut times = Times::NONE;
    while !times.done() {
        let (r, took) = clock.times(|| service.child(0, now, &mut out).map(|(_, n)| n));
        assert!(r.is_ok(), "{r:?}");
        times.add(took);
    }
    tell(&mut manager, times);
    assert!(out.signals > 0, "the service told nobody");
}
