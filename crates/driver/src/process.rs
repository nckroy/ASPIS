// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process, as its program sees it.

use core::fmt::{self, Write as _};
use core::sync::atomic::AtomicU64;

use aspis_boot::env;
use aspis_call::limits::Timing;
use aspis_log::Number;
use aspis_log::fixed::Filled;
use aspis_rt::interfaces::{
    address_space::v1 as space, log_ring::v1 as log_ring, untyped::v1 as untyped,
};
use aspis_rt::kernel::{AddressSpace, DeviceMemory, LogRing, Untyped};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Area, Mmio};
use aspis_rt::{id, time};
use aspis_session::{Caller, Manager, Rt, Space, Until};
use idl_rt::channel::CallOptions;
use idl_rt::kernel::Slot;

/// What the process's calls are made with, on the real kernel.
pub type Calls<'a> = Caller<'a, Rt>;

/// The longest line of the log, in octets. What is longer is cut.
const LINE: usize = 256;

/// How often a line that the log refuses is offered again, and how long the
/// process waits before each.
const TRIES: u32 = 50;
const TRY_MS: u64 = 20;

/// A process, as the one thread that calls servers has it: the main thread,
/// or a worker ([`crate::worker`]).
pub struct Process<'p, 's> {
    pub start: &'p mut Start<'s>,
    pub caller: &'p Calls<'p>,
    /// The addresses that nothing uses yet.
    area: Option<Area>,
    /// What its lines of the log begin with.
    pub name: &'static str,
    /// Which run of its entry it is.
    pub run: u16,
}

/// Sets up the process that `start` started, and has `f` do its work. Its
/// lines of the log begin with `name`.
pub fn with<R>(
    start: &mut Start<'_>,
    name: &'static str,
    f: impl FnOnce(&mut Process<'_, '_>) -> R,
) -> R {
    let area = start.area();
    with_area(start, name, area, |p| f(p))
}

/// The same, with these addresses for what the process maps. When `f` is
/// done, `start` has its slots again. For a thread that takes the process over
/// from the main one: it gets `start`, and what [`Process::rest`] left.
pub fn with_area<R>(
    start: &mut Start<'_>,
    name: &'static str,
    area: Option<Area>,
    f: impl FnOnce(&mut Process<'_, '_>) -> R,
) -> R {
    let Some(run) = env::run(start.environment()) else {
        panic!("no run number: the root server didn't start this");
    };
    let hz = match time::frequency() {
        Ok(hz) => hz,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let Some(kernel) = Rt::new() else {
        panic!("no IPC buffer, or no root CNode");
    };
    let space = Space::new(&mut start.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: Timing::at(hz),
    };
    let r = f(&mut Process {
        area,
        start,
        caller: &caller,
        name,
        run,
    });
    start.slots = space.into_slots();
    r
}

/// How long a call may take: 20 s from now. The root server's threads run
/// at a small share, on a machine that may be slow.
pub fn limit() -> Until {
    match time::Deadline::after(20_000_000_000) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The same, for a generated client's call.
pub fn opts() -> CallOptions {
    CallOptions::new(limit().deadline())
}

/// The time since the machine started, in milliseconds.
pub fn now_ms() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns / 1_000_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

pub fn sleep_ms(ms: u64) {
    if let Err(e) = time::sleep(ms.saturating_mul(1_000_000)) {
        panic!("can't sleep: {e:?}");
    }
}

/// Does nothing more, until the root server ends the process.
pub fn stay() -> ! {
    static NEVER: AtomicU64 = AtomicU64::new(0);
    loop {
        let _ = <AddressSpace as space::Calls>::word_wait(NEVER.as_ptr() as u64, 8, 0, None);
    }
}

/// The process's log, for whoever has no [`Process`] at hand.
#[derive(Clone, Copy, Debug)]
pub struct Log {
    ring: u64,
    name: &'static str,
}

impl Log {
    /// Logs a line. The ring takes few at once from one writer, so this
    /// waits when it is refused, and not for good: a driver must go on
    /// without its log.
    pub fn say(&self, what: fmt::Arguments<'_>) {
        let line = self.line(what);
        for _ in 0..TRIES {
            if self.offer(&line) {
                return;
            }
            sleep_ms(TRY_MS);
        }
    }

    /// Logs a line of fixed words and integers, for [`aspis_log::fixed!`], as
    /// [`Log::say`] does: a program that holds secrets logs nothing else. What
    /// the line says before its text isn't kept, its level neither. The
    /// kernel's ring gets every line of these programs as `info`.
    pub fn fixed(&self, _: aspis_log::Line, text: &'static str, numbers: &[Number]) {
        self.say(format_args!("{}", Filled { text, numbers }));
    }

    /// Logs a line, or gives up at once when the ring refuses it. Then it is
    /// false. For a server whose clients would wait for the log.
    pub fn try_say(&self, what: fmt::Arguments<'_>) -> bool {
        self.offer(&self.line(what))
    }

    /// The line of `what`, cut if it is too long.
    fn line(&self, what: fmt::Arguments<'_>) -> Line {
        let mut line = Line {
            octets: [0; LINE],
            len: 0,
        };
        let _ = write!(line, "{}: {what}", self.name);
        line
    }

    /// Whether the ring took the line.
    fn offer(&self, line: &Line) -> bool {
        let ring = LogRing::from(Slot(self.ring));
        let text = line.octets.get(..line.len).unwrap_or(&[]);
        let text = core::str::from_utf8(text).unwrap_or("?");
        log_ring::Calls::write(&ring, log_ring::types::Level::INFO, text).is_ok()
    }
}

/// One line of the log.
struct Line {
    octets: [u8; LINE],
    len: usize,
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = LINE - self.len;
        // As much as fits, in whole characters.
        let mut n = s.len().min(room);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let to = self.octets.get_mut(self.len..self.len + n);
        to.ok_or(fmt::Error)?.copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        if n < s.len() { Err(fmt::Error) } else { Ok(()) }
    }
}

impl<'p> Process<'p, '_> {
    /// The log, through the capability `log`.
    pub fn log(&self) -> Log {
        match self.start.cap("log") {
            Some(ring) => Log {
                ring,
                name: self.name,
            },
            None => panic!("no log"),
        }
    }

    /// Logs a line ([`say!`](crate::say)), as [`Log::say`] does.
    pub fn say(&self, what: fmt::Arguments<'_>) {
        self.log().say(what);
    }

    /// The text of a variable of the environment, or "".
    pub fn text(&self, name: &str) -> &'static str {
        let v = env::get(self.start.environment(), name).unwrap_or(&[]);
        core::str::from_utf8(v).unwrap_or("")
    }

    /// The slot of the capability that CAPS names `name`.
    pub fn named(&self, name: &str) -> CSlot {
        match self.start.cap(name).and_then(|a| self.start.slot(a)) {
            Some(s) => s,
            None => panic!("CAPS names no {name}"),
        }
    }

    /// The session with the root server.
    pub fn manager(&self) -> Manager<'p, Rt> {
        match Manager::of(self.start, self.caller) {
            Some(m) => m,
            None => panic!("no manager session"),
        }
    }

    /// Says that it is ready to serve.
    pub fn ready(&self) {
        if let Err(e) = self.manager().ready(limit()) {
            panic!("ready: {e:?}");
        }
    }

    pub fn slot(&self) -> CSlot {
        match self.caller.space.alloc() {
            Some(s) => s,
            None => panic!("no free slot"),
        }
    }

    /// Makes an object from the process's own memory, in a slot of its own.
    pub fn make(&mut self, what: Object) -> CSlot {
        let s = self.slot();
        match self.start.untyped.retype(what, 1, &s) {
            Ok(_) => s,
            Err(e) => panic!("can't make {what:?}: {e:?}"),
        }
    }

    /// All the addresses that nothing uses yet, for another thread.
    pub fn rest(&mut self) -> Option<Area> {
        self.area.take()
    }

    /// Cuts `pages` off the addresses that nothing uses yet.
    pub fn addresses(&mut self, pages: u64) -> Area {
        match self.area.take().map(|a| a.split(pages)) {
            Some(Ok((there, rest))) => {
                self.area = rest;
                there
            }
            _ => panic!("no addresses for {pages} pages"),
        }
    }

    /// Maps the device's registers that CAPS names `name`: 2^`bits` octets,
    /// which is what the device manager asked for.
    pub fn registers(&mut self, name: &str, bits: u8) -> Mmio {
        let piece = Untyped::from(Slot(self.named(name).address));
        let object = self.slot();
        if let Err(e) = untyped::Calls::make_device_memory(&piece, bits, object.address) {
            panic!("{name} isn't 2^{bits} octets of registers: {e:?}");
        }
        let pages = 1 << (bits - 12);
        let memory = DeviceMemory::from(Slot(object.address));
        match Mmio::map_in(self.addresses(pages), memory, 0) {
            Ok(m) => m,
            Err((_, e)) => panic!("can't map {name}: {e:?}"),
        }
    }
}
