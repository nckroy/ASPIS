// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a server logs with: one [`Log`] for the process, and a macro for
//! each level.
//!
//! ```
//! # use aspis_log::{Kernel, Level, Log, Setup, ring, counters, info, fixed};
//! # use core::sync::atomic::AtomicU64;
//! # struct Ring;
//! # impl Kernel for Ring {
//! #     fn now(&self) -> u64 { 0 }
//! #     fn offer(&self, _: Level, _: &str) -> bool { true }
//! # }
//! # static MEMORY: [AtomicU64; ring::WORDS] = [const { AtomicU64::new(0) }; ring::WORDS];
//! # static PAGE: [AtomicU64; counters::WORDS] = [const { AtomicU64::new(0) }; counters::WORDS];
//! static LOG: Log<&[AtomicU64; ring::WORDS], &[AtomicU64; counters::WORDS], Ring> =
//!     Log::new(&MEMORY, &PAGE, Ring);
//!
//! LOG.start(&Setup { name: "names", run: 1, serial: Level::NOTICE, frequency: 1_000_000 });
//! let entries = 12;
//! info!(LOG, "{entries} entries read");
//! fixed!(LOG, NOTICE, "the gate is open after {} samples", 1024);
//! ```
//!
//! **Before [`Log::start`],** and for a server without a ring, a line goes
//! to the kernel's ring alone, if its level is high enough for that. The log
//! service skips the lines there that the server's own ring has too, so a line
//! that its ring doesn't have shows it ([`copied`]).
//!
//! A line takes some 1.4 KiB of stack.

use core::fmt::{self, Write as _};
use core::sync::atomic::{
    AtomicU8, AtomicU16, AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

use aspis_interfaces::aspis::log::v1::consts::{MAX_ACTION, MAX_WRITER};
use aspis_interfaces::aspis::log::v1::types::{Call, Date, Level, Written};
use idl_rt::view::{Array, Seq};
use idl_rt::wire::Id;

use crate::counters::{CALLS, Counters, LINES, REFUSED};
use crate::fixed::{Number, render};
use crate::record::{self, TEXT};
use crate::ring::{RECORD, Ring};
use crate::text::Text;
use crate::words::{Words, to_octets, to_words};

/// The longest name of a server, in octets.
pub const NAME: usize = MAX_WRITER as usize;
/// The longest line of the kernel's ring, in octets (ADR 0042).
pub const SERIAL: usize = 512;
/// How many lines about calls a server writes in a minute.
pub const CALLS_A_MINUTE: u64 = 10;

/// What a line of the kernel's ring says after the server's name if the
/// server's own ring dropped it.
pub const ONLY_HERE: &str = "(only here) ";

/// Whether a line of the kernel's ring is a copy of one in the ring of the
/// server of this name, if it has one. What the server said before
/// [`Log::start`] has no name before it, and what its ring dropped has
/// [`ONLY_HERE`].
pub fn copied(name: &str, line: &str) -> bool {
    let text = line.strip_prefix(name).and_then(|l| l.strip_prefix(": "));
    text.is_some_and(|text| !text.starts_with(ONLY_HERE))
}

/// What the front end needs of the kernel.
pub trait Kernel {
    /// The node's count now.
    fn now(&self) -> u64;

    /// Offers a line to the kernel's log ring, once. False if the ring
    /// refused it. **It must not wait.**
    fn offer(&self, level: Level, line: &str) -> bool;
}

/// What a server knows of itself at its start.
#[derive(Clone, Copy, Debug)]
pub struct Setup<'a> {
    /// Its entry's name, which each of its lines in the kernel's ring begins
    /// with.
    pub name: &'a str,
    /// Which run of the entry it is.
    pub run: u16,
    /// Lines of this level and above go to the kernel's ring too.
    pub serial: Level,
    /// The node's counts in a second.
    pub frequency: u64,
}

/// A line, before its text.
#[derive(Clone, Debug)]
pub struct Line {
    level: Level,
    event: Option<u32>,
    date: Option<Date>,
}

impl Line {
    pub const fn at(level: Level) -> Line {
        Line {
            level,
            event: None,
            date: None,
        }
    }

    /// Gives the line the server's own number for this kind of line.
    pub const fn event(self, event: u32) -> Line {
        Line {
            event: Some(event),
            ..self
        }
    }

    /// Says what the date is now. Only the server that keeps the node's time
    /// is believed.
    pub const fn date(self, date: Date) -> Line {
        Line {
            date: Some(date),
            ..self
        }
    }
}

/// A call that the server refused, or that failed.
#[derive(Clone, Copy, Debug)]
pub struct Failed {
    /// The call's action (ADR 0063, rule 8), as the program has it. **Not
    /// from the client.**
    pub action: &'static str,
    /// The ID of the object that it was for. Never a path.
    pub target: Option<Id>,
    /// The request's ID.
    pub request: Option<[u8; 16]>,
    /// The number of the error that the client got.
    pub outcome: Option<u32>,
}

/// A server's log. All of its threads use the same one.
///
/// `R` is the ring's memory, `C` the counters' page, and `K` the kernel.
#[derive(Debug)]
pub struct Log<R, C, K> {
    ring: Ring<R>,
    counters: Counters<C>,
    kernel: K,
    name: [AtomicU64; NAME / 8],
    name_len: AtomicU8,
    run: AtomicU16,
    serial: AtomicU8,
    frequency: AtomicU64,
    /// Lines that the kernel's ring refused since the last that it took.
    refused: AtomicU32,
    /// The minute of the last line about a call, times 2^16, and how many
    /// there were in it.
    calls: AtomicU64,
}

impl<R: Words, C: Words, K: Kernel> Log<R, C, K> {
    /// A log that isn't started. Its serial level is `info`.
    pub const fn new(ring: R, counters: C, kernel: K) -> Log<R, C, K> {
        Log {
            ring: Ring::new(ring),
            counters: Counters::new(counters),
            kernel,
            name: [const { AtomicU64::new(0) }; NAME / 8],
            name_len: AtomicU8::new(0),
            run: AtomicU16::new(0),
            serial: AtomicU8::new(Level::INFO.0),
            frequency: AtomicU64::new(0),
            refused: AtomicU32::new(0),
            calls: AtomicU64::new(0),
        }
    }

    /// Takes what the server knows of itself, and makes the ring ready for
    /// this run. The process calls it once, before it has a second thread.
    /// False if there is no ring, or if it was started before: lines then go
    /// to the kernel's ring alone, or as before.
    pub fn start(&self, setup: &Setup<'_>) -> bool {
        let mut name = Text::<NAME>::new(NAME);
        let _ = name.write_str(setup.name);
        let mut octets = [0; NAME];
        octets[..name.as_str().len()].copy_from_slice(name.as_str().as_bytes());
        for (to, from) in self.name.iter().zip(to_words(&octets)) {
            to.store(from, Relaxed);
        }
        self.run.store(setup.run, Relaxed);
        self.serial.store(setup.serial.0, Relaxed);
        self.frequency.store(setup.frequency, Relaxed);
        self.name_len.store(name.as_str().len() as u8, Release);
        self.counters.start();
        self.ring.start()
    }

    /// The server's counters.
    pub fn counters(&self) -> &Counters<C> {
        &self.counters
    }

    /// How many lines of this run were dropped because two threads met in a
    /// slot of the ring.
    pub fn dropped(&self) -> u32 {
        self.ring.dropped()
    }

    /// Writes a line, for the macros. What doesn't fit of the text is cut.
    pub fn say(&self, line: Line, text: fmt::Arguments<'_>) {
        self.write(line, None, |to| to.write_fmt(text));
    }

    /// Writes a line of fixed words and integers, for
    /// [`fixed!`](crate::fixed!).
    pub fn fixed(&self, line: Line, text: &'static str, numbers: &[Number]) {
        self.write(line, None, |to| render(to, text, numbers));
    }

    /// Writes a line about a call that the server refused or that failed,
    /// **and never about another.** At most [`CALLS_A_MINUTE`] go into a
    /// minute, since a client can fail as often as it likes. All are counted
    /// ([`CALLS`]). In the kernel's ring the line has the action and the
    /// outcome, and no ID.
    pub fn call(&self, line: Line, failed: &Failed, text: fmt::Arguments<'_>) {
        self.counters.add(CALLS, 1);
        if self.one_more_call() {
            self.write(line, Some(failed), |to| to.write_fmt(text));
        }
    }

    /// Whether this minute has room for a line about a call. Of two threads
    /// that begin a minute at once, one gets no line.
    fn one_more_call(&self) -> bool {
        let minute = self.frequency.load(Relaxed).saturating_mul(60).max(1);
        // 48 bits of minutes are 535 million years.
        let now = (self.kernel.now() / minute) << 16;
        let found = self.calls.load(Relaxed);
        if found & !0xffff != now {
            let to = now | 1;
            return self
                .calls
                .compare_exchange(found, to, Relaxed, Relaxed)
                .is_ok();
        }
        if found & 0xffff >= CALLS_A_MINUTE {
            return false;
        }
        let found = self.calls.fetch_add(1, Relaxed);
        found & !0xffff == now && found & 0xffff < CALLS_A_MINUTE
    }

    fn write(
        &self,
        line: Line,
        failed: Option<&Failed>,
        text: impl FnOnce(&mut Text<TEXT>) -> fmt::Result,
    ) {
        let mut action = Text::<{ MAX_ACTION as usize }>::new(MAX_ACTION as usize);
        let _ = failed.map_or(Ok(()), |f| action.write_str(f.action));
        let mut record = Written {
            at: self.kernel.now(),
            level: line.level,
            run: self.run.load(Relaxed),
            text: "".into(),
            event: line.event,
            date: line.date,
            call: failed.map(|f| Call {
                action: action.as_str().into(),
                target: f.target,
                request: f.request.as_ref().map(|r| Array(Seq::Slice(r))),
                outcome: f.outcome,
                trace: None,
                unknown_: Default::default(),
            }),
            unknown_: Default::default(),
        };
        let mut said = Text::new(record::room(&record));
        // An error is the cut.
        let _ = text(&mut said);
        record.text = said.as_str().into();
        let has_ring = self.ring.started();
        let mut kept = false;
        if has_ring {
            let mut octets = [0; RECORD];
            let length = record::encode(&record, &mut octets).unwrap_or(0);
            let octets = octets.get(..length).unwrap_or(&[]);
            kept = !octets.is_empty() && self.ring.push(octets).is_some();
            if kept {
                self.counters.add(LINES, 1);
            }
        }
        if line.level.0 >= self.serial.load(Relaxed) {
            self.offer(
                line.level,
                said.as_str(),
                failed.map(|f| (action.as_str(), f.outcome)),
                has_ring && !kept,
            );
        }
    }

    /// Offers the line to the kernel's ring, once.
    fn offer(&self, level: Level, text: &str, call: Option<(&str, Option<u32>)>, only_here: bool) {
        let refused = self.refused.swap(0, Relaxed);
        let mut line = Text::<SERIAL>::new(SERIAL);
        // An error is the cut.
        let _ = self.serial_line(&mut line, refused, text, call, only_here);
        let line = if line.is_empty() { "-" } else { line.as_str() };
        if !self.kernel.offer(level, line) {
            self.refused.fetch_add(refused.saturating_add(1), Relaxed);
            self.counters.add(REFUSED, 1);
        }
    }

    fn serial_line(
        &self,
        to: &mut Text<SERIAL>,
        refused: u32,
        text: &str,
        call: Option<(&str, Option<u32>)>,
        only_here: bool,
    ) -> fmt::Result {
        let len = usize::from(self.name_len.load(Acquire));
        if len > 0 {
            let name = to_octets(self.name.each_ref().map(|w| w.load(Relaxed)));
            let name = core::str::from_utf8(name.get(..len).unwrap_or(&[]));
            write!(to, "{}: ", name.unwrap_or("?"))?;
        }
        if only_here {
            to.write_str(ONLY_HERE)?;
        }
        match refused {
            0 => {}
            1 => to.write_str("(1 line dropped) ")?,
            n => write!(to, "({n} lines dropped) ")?,
        }
        to.write_str(text)?;
        match call {
            Some((action, Some(outcome))) => write!(to, " [{action}: error {outcome}]"),
            Some((action, None)) => write!(to, " [{action}]"),
            None => Ok(()),
        }
    }
}

/// Logs a line at `debug`: `debug!(LOG, "{n} left")`.
#[macro_export]
macro_rules! debug {
    ($log:expr, $($text:tt)+) => {
        $log.say($crate::Line::at($crate::Level::DEBUG), ::core::format_args!($($text)+))
    };
}

/// Logs a line at `info`: what an engineer wants to know of a day.
#[macro_export]
macro_rules! info {
    ($log:expr, $($text:tt)+) => {
        $log.say($crate::Line::at($crate::Level::INFO), ::core::format_args!($($text)+))
    };
}

/// Logs a line at `notice`: a change that whoever looks after the node wants
/// to see.
#[macro_export]
macro_rules! notice {
    ($log:expr, $($text:tt)+) => {
        $log.say($crate::Line::at($crate::Level::NOTICE), ::core::format_args!($($text)+))
    };
}

/// Logs a line at `warning`: something went wrong, and the server goes on.
#[macro_export]
macro_rules! warning {
    ($log:expr, $($text:tt)+) => {
        $log.say($crate::Line::at($crate::Level::WARNING), ::core::format_args!($($text)+))
    };
}

/// Logs a line at `error`: the server can't do what it is there for.
#[macro_export]
macro_rules! error {
    ($log:expr, $($text:tt)+) => {
        $log.say($crate::Line::at($crate::Level::ERROR), ::core::format_args!($($text)+))
    };
}

/// Logs a line of fixed words and integers, for a server that holds secrets
/// ([`fixed`](mod@crate::fixed)): `fixed!(LOG, INFO, "{} keys", keys)`.
///
/// A text that isn't written in the program doesn't build:
///
/// ```compile_fail
/// # use aspis_log::{Kernel, Level, Log, fixed};
/// # struct Ring;
/// # impl Kernel for Ring {
/// #     fn now(&self) -> u64 { 0 }
/// #     fn offer(&self, _: Level, _: &str) -> bool { true }
/// # }
/// # let none: &[core::sync::atomic::AtomicU64] = &[];
/// # let log = Log::new(none, none, Ring);
/// let passphrase = String::from("open");
/// fixed!(log, INFO, passphrase.as_str());
/// ```
///
/// Nor does anything but an integer in its place:
///
/// ```compile_fail
/// # use aspis_log::{Kernel, Level, Log, fixed};
/// # struct Ring;
/// # impl Kernel for Ring {
/// #     fn now(&self) -> u64 { 0 }
/// #     fn offer(&self, _: Level, _: &str) -> bool { true }
/// # }
/// # let none: &[core::sync::atomic::AtomicU64] = &[];
/// # let log = Log::new(none, none, Ring);
/// fixed!(log, INFO, "it is {}", "open");
/// ```
///
/// Nor a text without a place for each integer:
///
/// ```compile_fail
/// # use aspis_log::{Kernel, Level, Log, fixed};
/// # struct Ring;
/// # impl Kernel for Ring {
/// #     fn now(&self) -> u64 { 0 }
/// #     fn offer(&self, _: Level, _: &str) -> bool { true }
/// # }
/// # let none: &[core::sync::atomic::AtomicU64] = &[];
/// # let log = Log::new(none, none, Ring);
/// fixed!(log, INFO, "no place", 1);
/// ```
#[macro_export]
macro_rules! fixed {
    ($log:expr, $level:ident, $text:literal $(, $number:expr)* $(,)?) => {{
        const {
            ::core::assert!(
                $crate::fixed::fits($text, <[&str]>::len(&[$(::core::stringify!($number)),*])),
                "a fixed line needs a place in braces for each of its integers, and no other brace",
            )
        };
        $log.fixed(
            $crate::Line::at($crate::Level::$level),
            $text,
            &[$($crate::Number::from($number)),*],
        )
    }};
}
