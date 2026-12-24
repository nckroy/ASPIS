// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sampler: a client inside the process, on its own time.
//!
//! - It reads the register RNDRRS, where the processor has it, and hands in
//!   what it gives when the service wants it. `aspis_entropy::Feeder` is that
//!   loop, as a driver's is.
//! - It measures the jitter of the clock, which earns nothing.
//! - **It is the service's tick.** Each submission of jitter has the service
//!   look for a restore and for a due reseed, on a node where nobody asks for
//!   anything. So it goes on for good, also when the service has stopped both
//!   of its sources.
//! - It tells the root server that the gate is open (`report`, detail 1).

use aspis_call::limits::Timing;
use aspis_driver::{Log, now_ms, say, sleep_ms};
use aspis_entropy::limits::SUBMISSION;
use aspis_entropy::service::interval;
use aspis_entropy::{Answer, Feeder, Kind, Next, feeder};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::exit::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::rndrrs::Rndrrs;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::{id, time};
use aspis_session::kernel::WaitError;
use aspis_session::{Caller, Kernel, Manager, Rt, Session, Space, Until};
use idl_rt::channel::CallOptions;
use idl_rt::view::{Bytes, Unknown};
use zeroize::Zeroize;

use crate::code;
use crate::outside::Points;
use crate::service::is_ending;
use crate::worker::Made;

use source::errors::Error;
use source::methods::submit::Request;

/// The slots of the sampler's own. Its calls bring no capabilities.
pub const SLOTS: u64 = 12;

/// How long the sampler waits before the gate is open, at most.
const CLOSED_MS: u64 = 100;
/// The time limits of a submission and of a report.
const SUBMIT_MS: u64 = 2_000;
const REPORT_MS: u64 = 5_000;
/// How often a report is tried, a second apart.
const REPORTS: u32 = 30;
/// How often RNDRRS is read for one word, before it counts as failing.
const READS: u32 = 16;

/// The report's detail that says that the gate is open, which the entry's
/// condition `gate` waits for.
const OPEN: u32 = 1;

/// What the sampler starts with.
pub struct Given {
    pub start: &'static Start<'static>,
    pub slots: Slots,
    pub timing: Timing,
    pub log: Log,
    pub points: Points,
    pub sessions: Made,
}

pub static GIVEN: Handoff<Given> = Handoff::new();

fn until(ms: u64) -> Until {
    match time::Deadline::after(ms * 1_000_000) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// A session of the service's, for one source.
struct Source<'c> {
    client: source::Client<Session<'c, Rt>>,
}

impl<'c> Source<'c> {
    fn new(caller: &Caller<'c, Rt>, session: CSlot) -> Source<'c> {
        Source {
            // The process's own, for as long as it lives.
            client: source::Client {
                channel: Session::borrowed(caller, session, source::MINOR),
            },
        }
    }

    fn submit(&mut self, samples: &mut [u8; SUBMISSION]) -> Answer {
        let request = Request {
            samples: Bytes::Borrowed(samples),
            unknown_: Unknown::default(),
        };
        let opts = CallOptions::new(until(SUBMIT_MS).deadline());
        let answer = match self.client.submit(&opts, request) {
            Ok(r) => Answer::Taken { more: r.more },
            Err(e) => match e.app() {
                Some(Error::NotWanted(_)) => Answer::NotWanted,
                Some(Error::Stopped(_)) => Answer::Stopped,
                _ => Answer::Lost,
            },
        };
        samples.zeroize();
        answer
    }
}

/// The source RNDRRS.
struct Register<'c> {
    rndrrs: Rndrrs,
    source: Source<'c>,
    feeder: Feeder,
    /// The service's demand, and its count before the last round.
    wanted: CSlot,
    seen: u64,
    /// When the next round begins at the latest.
    again: Option<u64>,
    /// It gave nothing once in this boot, and the log says so.
    failed: bool,
}

impl Register<'_> {
    fn count(&self, kernel: &Rt) -> u64 {
        match kernel.count(self.wanted) {
            Some(n) => n,
            None => panic!("no count of the demand"),
        }
    }

    fn is_due(&self, kernel: &Rt) -> bool {
        self.count(kernel) > self.seen || self.again.is_some_and(|at| now_ms() >= at)
    }

    /// Submits for as long as the service wants more, and for one round at
    /// most. False once the service has stopped this source.
    fn round(&mut self, kernel: &Rt, samples: &mut [u8; SUBMISSION], log: &Log) -> bool {
        self.seen = self.count(kernel);
        self.feeder.begin();
        loop {
            let next = if self.read(samples) {
                self.feeder.answered(self.source.submit(samples))
            } else {
                if !self.failed {
                    say!(log, "RNDRRS gives nothing for now");
                    self.failed = true;
                }
                self.feeder.nothing()
            };
            match next {
                Next::Submit => {}
                Next::Wait { at_most_ms } => {
                    self.again = at_most_ms.map(|ms| now_ms().saturating_add(ms.into()));
                    return true;
                }
                Next::Stop => return false,
            }
        }
    }

    /// Fills `samples`. False when the register didn't give every word: what
    /// it gave is then cleared, since half a batch is none.
    fn read(&self, samples: &mut [u8; SUBMISSION]) -> bool {
        for to in samples.as_chunks_mut::<8>().0 {
            let Some(word) = (0..READS).find_map(|_| self.rndrrs.read()) else {
                samples.zeroize();
                return false;
            };
            *to = word.to_ne_bytes();
        }
        true
    }
}

/// Fills `samples` with the low octets of how long each read of the clock
/// took.
fn jitter(samples: &mut [u8; SUBMISSION]) {
    let now = || match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let mut last = now();
    for to in samples {
        let next = now();
        *to = next.wrapping_sub(last) as u8;
        last = next;
    }
}

/// Whether the root server knows that the gate is open.
enum Gate {
    /// It isn't, as far as the sampler knows.
    Closed,
    /// It is, and so many reports failed.
    Open {
        failed: u32,
    },
    Reported,
}

impl Gate {
    fn is_open(&self, kernel: &Rt, gate: CSlot) -> bool {
        !matches!(self, Gate::Closed) || kernel.count(gate).is_some_and(|n| n > 0)
    }

    /// Reports the gate once it is open, unless that is done.
    fn look(&mut self, kernel: &Rt, gate: CSlot, manager: &mut Manager<'_, Rt>, log: &Log) {
        if !self.is_open(kernel, gate) {
            return;
        }
        let failed = match self {
            Gate::Reported => return,
            Gate::Open { failed } => *failed,
            Gate::Closed => {
                say!(log, "the gate is open");
                0
            }
        };
        let done = manager.report(Status::RUNNING, OPEN, None, until(REPORT_MS));
        *self = match done {
            Ok(()) => Gate::Reported,
            Err(e) if failed + 1 >= REPORTS => {
                say!(log, "the root server takes no report: {e:?}");
                exit(code::UNREPORTED)
            }
            Err(_) => Gate::Open { failed: failed + 1 },
        };
    }
}

pub extern "C" fn sampler(_: u64) -> ! {
    let Some(mut g) = GIVEN.take() else {
        panic!("the sampler was given nothing");
    };
    let Some(kernel) = Rt::new() else {
        panic!("the sampler can't make calls");
    };
    let space = Space::new(&mut g.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: g.timing,
    };
    let Some(mut manager) = Manager::of(g.start, &caller) else {
        panic!("no manager session");
    };
    let Some(&wanted) = g.points.demand(Kind::Rndrrs) else {
        panic!("RNDRRS has no demand");
    };
    let mut register = Rndrrs::of(g.start).map(|rndrrs| Register {
        rndrrs,
        source: Source::new(&caller, g.sessions.rndrrs),
        feeder: Feeder::default(),
        wanted,
        seen: 0,
        again: Some(0),
        failed: false,
    });
    let mut clock = Source::new(&caller, g.sessions.jitter);
    let mut clock_stopped = false;
    let mut gate = Gate::Closed;
    let mut samples = [0; SUBMISSION];
    loop {
        if let Some(r) = &mut register
            && r.is_due(&kernel)
            && !r.round(&kernel, &mut samples, &g.log)
        {
            if !is_ending() {
                say!(g.log, "RNDRRS failed its tests for good");
            }
            register = None;
        }
        jitter(&mut samples);
        // It is the tick, whatever the answer.
        let stopped = clock.submit(&mut samples) == Answer::Stopped;
        if stopped && !clock_stopped && !is_ending() {
            say!(g.log, "the clock's jitter failed its tests for good");
            clock_stopped = true;
        }
        gate.look(&kernel, g.points.gate, &mut manager, &g.log);
        wait(&kernel, &gate, &g.points, register.as_ref());
    }
}

/// Waits for the next tick, or for something to do before it.
fn wait(kernel: &Rt, gate: &Gate, points: &Points, register: Option<&Register<'_>>) {
    let now = now_ms();
    let (mut ms, mut on) = match gate {
        Gate::Closed => (CLOSED_MS, Some((points.gate, 1))),
        Gate::Open { .. } => (1_000, None),
        Gate::Reported => (interval(now), None),
    };
    if let Some(r) = register {
        // Behind a closed gate a round follows each tick by itself.
        on = on.or(Some((r.wanted, r.seen + 1)));
        ms = feeder::until_next(ms, r.again, now);
    }
    let Some((count, target)) = on else {
        return sleep_ms(ms);
    };
    let Until::At(by) = until(ms) else {
        return;
    };
    match kernel.wait_count(count, target, Some(by)) {
        Ok(_) | Err(WaitError::TimedOut | WaitError::Canceled) => {}
        Err(WaitError::Other) => panic!("an eventcount of the service's own is gone"),
    }
}
