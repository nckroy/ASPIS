// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a thread waits for its pages, and what it takes for one to be
//! refused.
//!
//! A refused page is a memory fault, and the root server ends an entry that
//! has one. So [`Growth`] touches pages with a thread of its own, whose
//! faults come to the process.

use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{endpoint::v1 as endpoint, thread::v1 as thread};
use aspis_rt::kernel::Endpoint;
use aspis_rt::thread::Builder;
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use idl_rt::kernel::Slot;

use crate::{PAGE, Process, lent, stay};

/// The clock, in microseconds.
pub fn now_us() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns / 1_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The classes of [`Waits`]: under 1 ms, under 2, under 4 and so on.
const CLASSES: usize = 18;

/// What touches took. The kernel's work for a page is in it, and the time
/// that the thread waited for its own share.
pub struct Waits {
    longest_us: AtomicU64,
    of: [AtomicU64; CLASSES],
}

impl Waits {
    pub const fn new() -> Waits {
        Waits {
            longest_us: AtomicU64::new(0),
            of: [const { AtomicU64::new(0) }; CLASSES],
        }
    }

    pub fn note(&self, us: u64) {
        self.longest_us.fetch_max(us, Relaxed);
        let class = (us / 1_000).checked_ilog2().map_or(0, |b| b as usize + 1);
        if let Some(n) = self.of.get(class.min(CLASSES - 1)) {
            n.fetch_add(1, Relaxed);
        }
    }

    pub fn longest_ms(&self) -> u64 {
        self.longest_us.load(Relaxed) / 1_000
    }

    /// Touches these pages, and notes what each took.
    pub fn touch(&self, there: &Rw, which: Range<u64>) {
        for n in which {
            let began = now_us();
            crate::touch(there, n..n + 1);
            self.note(now_us().saturating_sub(began));
        }
    }

    /// Fails when a page took longer than an honest job may ever wait.
    pub fn check(&self) {
        let ms = self.longest_ms();
        assert!(ms < MOST_MS, "a page took {ms} ms");
    }
}

/// The most milliseconds that a page may take which the memory server owes a
/// job, on any machine. With the settings of the table `attack`, reclaim, an
/// original on its way and a second more take 8 s one after another. A job
/// that has a pager may wait 2 s more for that, but by then no original is
/// left to wait for.
pub const MOST_MS: u64 = 10_000;

/// The longest, and how many took a millisecond or more, by twos.
impl fmt::Display for Waits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the longest wait {} ms", self.longest_ms())?;
        for (class, n) in self.of.iter().enumerate().skip(1) {
            let n = n.load(Relaxed);
            if n > 0 {
                write!(
                    f,
                    ", {n} of {} to {} ms",
                    1u64 << (class - 1),
                    1u64 << class
                )?;
            }
        }
        Ok(())
    }
}

/// The pages that the thread touches, and what they took.
static PAGES: Handoff<Rw> = Handoff::new();
pub static GROWTH: Waits = Waits::new();
/// How many it has.
static HAS: AtomicU64 = AtomicU64::new(0);
/// When it began with the next one.
static SINCE_US: AtomicU64 = AtomicU64::new(0);

extern "C" fn grows(pages: u64) -> ! {
    if let Some(there) = PAGES.take() {
        for n in 0..pages {
            let began = now_us();
            SINCE_US.store(began, Relaxed);
            crate::touch(&there, n..n + 1);
            GROWTH.note(now_us().saturating_sub(began));
            HAS.store(n + 1, Relaxed);
        }
    }
    stay()
}

/// A thread that touches one page after the other, up to the first that it
/// is refused.
pub struct Growth(Endpoint, u64);

/// What it had by then, and how long it waited for the answer.
pub struct Refused {
    pub pages: u64,
    pub waited_ms: u64,
}

impl Growth {
    /// Starts it, for all `pages` of `there`.
    pub fn start(
        p: &mut Process<'_, '_>,
        there: Rw,
        pages: u64,
        core: u16,
        share: (u64, u64),
    ) -> Growth {
        if PAGES.put(there).is_err() {
            panic!("the process grows twice");
        }
        let (faults, answer) = (p.make(Object::Endpoint), p.make(Object::Reply));
        let b = Builder::new(p.start.block.self_, 0).priority(100, 100);
        let span = match b.span() {
            Ok(n) => n.div_ceil(PAGE),
            Err(e) => panic!("a thread's addresses: {e:?}"),
        };
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let made = match space.with(|slots| b.make_in(area, pool, slots, grows, pages)) {
            Ok(m) => m,
            Err(e) => panic!("can't make a thread: {e:?}"),
        };
        let role = thread::types::EndpointRole::FAULT;
        let to = Some(Slot(faults.address));
        if let Err(e) = thread::Calls::set_endpoint(&made.thread, role, to) {
            panic!("its fault endpoint: {e:?}");
        }
        lent::give_share(p, made.sc.address(), core, share);
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread: {e:?}");
        }
        Growth(Endpoint::from(Slot(faults.address)), answer.address)
    }

    /// Waits until a page is refused, and not for good. The fault stays
    /// unanswered, so the thread is over.
    pub fn refused(self, p: &mut Process<'_, '_>) -> Refused {
        for tens in 0.. {
            let Ok(until) = time::Deadline::after(10_000_000_000) else {
                panic!("no clock");
            };
            let until = Some(until.counts());
            match endpoint::Calls::recv(&self.0, Slot(self.1), &[], until) {
                Ok(_) => break,
                Err(e) if tens == 24 => panic!("no page was refused: {e:?}"),
                Err(_) => {
                    let has = HAS.load(Relaxed);
                    say!(p, "has {has} pages so far; {GROWTH}");
                }
            }
        }
        Refused {
            pages: HAS.load(Relaxed),
            waited_ms: now_us().saturating_sub(SINCE_US.load(Relaxed)) / 1_000,
        }
    }
}
