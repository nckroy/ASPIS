// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program: its octets, its normal form, and the words of its calls.
//!
//! **The octets.** A header of [`HEADER_BYTES`], then up to
//! [`MAX_RECORDS`] records of [`RECORD_BYTES`] each. Numbers are
//! little-endian. This is an internal format of test builds, so it has no
//! grammar (ADR 0013).
//!
//! | Header octet | Holds |
//! |---|---|
//! | 0 | [`VERSION`] |
//! | 1 | How many executors, 1 to 3 |
//! | 2 | How many victims, 1 to 3 |
//! | 3-5 | Each victim's [`Mode`] |
//! | 6 | [`Flags`] |
//! | 7 | 0 |
//! | 8-15 | The seed of what the victims do |
//!
//! | Record octet | Holds |
//! |---|---|
//! | 0 | Its number, which names its slots in the pool ([`crate::pool`]) |
//! | 1 | Its actor: 0 the supervisor, 1 to 3 an executor |
//! | 2 | The low octet of its interface's ADR 0070 number, or [`SUPERVISOR_OPS`] |
//! | 3 | The interface's major |
//! | 4 | The method's number, or which of the supervisor's own operations |
//! | 5 | How it fills the IPC buffer ([`Fill`]) |
//! | 6-13 | How to choose the target and each of the seven words ([`Choice`]) |
//! | 14-21 | The choice's first argument, for each |
//! | 22-23 | 0 |
//! | 24-31 | The seed of what goes in the IPC buffer |
//! | 32-95 | The choice's second argument, or the raw word, for each |
//!
//! **Operands are symbolic.** A record says "the slot record 7 fills", "5 ms
//! from now" or "the victims' code, 12 octets in", and whoever makes the
//! call turns that into a word ([`Env`]). So a record can be taken out of a
//! program without changing what the others mean, and the same program
//! works at other addresses.
//!
//! **The normal form.** [`Program::decode`] accepts any octets and gives
//! the program in its normal form, where each record:
//!
//! - calls a method the table has, or is one of the supervisor's own
//!   operations;
//! - has an actor that may make the call, among the executors there are;
//! - has a zero wherever the method has no operand, or the choice takes no
//!   argument;
//! - waits until a deadline that has passed, until one at most
//!   [`SOON_US`] away, or for ever, and then the supervisor cancels it
//!   ([`Record::waits_for_ever`]);
//! - asks for fewer than [`MAX_STEP_INTERVAL`] instructions between steps;
//! - if it calls a global method, has exactly one thing wrong
//!   ([`crate::hostile`]).
//!
//! A program and its octets in normal form give each other exactly.

use crate::hostile::Own;
use crate::pool::{self, Seed, WINDOW_BYTES, Window};
use crate::rows::{self, Class, Role};
use crate::sandbox::{
    MAX_EXECUTORS, MAX_STEP_INTERVAL, MAX_VICTIMS, RUN_EXECUTORS, RUN_VICTIMS, SOON_US,
};
use crate::table::{MAX_WORDS, Method, MethodId, Type, kind};

/// The format's version. It changes when the octets' meaning does.
pub const VERSION: u8 = 1;
/// The most records in a program.
pub const MAX_RECORDS: usize = 64;
/// The header's octets.
pub const HEADER_BYTES: usize = 16;
/// A record's octets.
pub const RECORD_BYTES: usize = 96;
/// The most octets of a program.
pub const MAX_BYTES: usize = HEADER_BYTES + MAX_RECORDS * RECORD_BYTES;
/// A record's operands: the target, then the words.
pub const OPERANDS: usize = 1 + MAX_WORDS;
/// The interface octet of the supervisor's own operations. No `[kernel]`
/// interface has it: their numbers end at 0x011f (ADR 0070).
pub const SUPERVISOR_OPS: u8 = 0xff;
/// The most pages one record lends or takes back.
pub const MAX_LENT: u64 = 64;

/// What a victim does until the program ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Computes.
    Compute,
    /// Reads and writes its memory, the paged part included.
    Touch,
    /// Waits on [`Seed::EventcountWaited`], again and again.
    Wait,
    /// Serves [`Seed::EndpointServed`], as a passive server.
    Serve,
    /// Issues system calls from outside the library, and by numbers no
    /// call has.
    BadCalls,
    /// Makes random calls on itself.
    Calls,
}

impl Mode {
    pub const ALL: [Mode; 6] = [
        Mode::Compute,
        Mode::Touch,
        Mode::Wait,
        Mode::Serve,
        Mode::BadCalls,
        Mode::Calls,
    ];

    const fn wrap(n: u8) -> Mode {
        Mode::ALL[n as usize % Mode::ALL.len()]
    }

    pub const fn name(self) -> &'static str {
        match self {
            Mode::Compute => "compute",
            Mode::Touch => "touch",
            Mode::Wait => "wait",
            Mode::Serve => "serve",
            Mode::BadCalls => "bad-calls",
            Mode::Calls => "calls",
        }
    }
}

/// A program's flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(pub u8);

impl Flags {
    /// Every preemption point of the long calls finds an interrupt waiting.
    pub const FORCE_PREEMPT: u8 = 1;
    /// The supervisor makes a round of legal global calls too.
    pub const GLOBALS: u8 = 2;
    /// Every flag, with its name.
    pub const ALL: [(u8, &'static str); 2] = [
        (Flags::FORCE_PREEMPT, "force-preempt"),
        (Flags::GLOBALS, "globals"),
    ];

    pub const fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

/// A program's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// 1 to [`MAX_EXECUTORS`].
    pub executors: u8,
    /// 1 to [`MAX_VICTIMS`].
    pub victims: u8,
    /// Each victim's mode, [`Mode::Compute`] past the last victim.
    pub modes: [Mode; MAX_VICTIMS as usize],
    pub flags: Flags,
    /// The seed of what the victims do: the numbers a
    /// [`Mode::BadCalls`] victim issues, the calls of a [`Mode::Calls`]
    /// one.
    pub victim_seed: u64,
}

impl Default for Header {
    fn default() -> Self {
        Header {
            executors: 1,
            victims: 1,
            modes: [Mode::Compute; MAX_VICTIMS as usize],
            flags: Flags(0),
            victim_seed: 0,
        }
    }
}

/// How to choose one operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Choice {
    /// The raw word.
    Raw,
    /// Seed `pick`'s slot.
    Seed,
    /// Slot `raw` of those record `pick` fills.
    Made,
    /// Slot `raw` of run `pick`.
    Run,
    /// The pool CNode's capability.
    PoolCnode,
    /// `raw` octets into window `pick`.
    Page,
    /// A deadline that has passed.
    Past,
    /// A deadline `raw` microseconds from now.
    Soon,
    /// No deadline.
    Never,
    /// The supervisor's own legal value. Only its records have it.
    Good,
    /// What the supervisor keeps to break a global call with: [`Own`]
    /// number `pick`. Only its records have it.
    Own,
}

impl Choice {
    pub const ALL: [Choice; 11] = [
        Choice::Raw,
        Choice::Seed,
        Choice::Made,
        Choice::Run,
        Choice::PoolCnode,
        Choice::Page,
        Choice::Past,
        Choice::Soon,
        Choice::Never,
        Choice::Good,
        Choice::Own,
    ];

    const fn wrap(n: u8) -> Choice {
        Choice::ALL[n as usize % Choice::ALL.len()]
    }
}

/// One operand ([`Choice`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operand {
    pub choice: Choice,
    pub pick: u8,
    pub raw: u64,
}

impl Operand {
    /// The raw word 0: no operand, or the simplest one.
    pub const ZERO: Operand = Operand::raw(0);
    const GOOD: Operand = Operand::of(Choice::Good, 0, 0);

    /// The raw word `v`.
    pub const fn raw(v: u64) -> Operand {
        Operand::of(Choice::Raw, 0, v)
    }

    pub(crate) const fn of(choice: Choice, pick: u8, raw: u64) -> Operand {
        Operand { choice, pick, raw }
    }

    pub(crate) const fn seed(s: Seed) -> Operand {
        Operand::of(Choice::Seed, s as u8, 0)
    }

    /// The same choice with its arguments in range, and zero where it
    /// takes none.
    const fn bounded(self) -> Operand {
        let Operand { choice, pick, raw } = self;
        match choice {
            Choice::Raw => Operand::raw(raw),
            Choice::Seed => Operand::seed(Seed::wrap(pick)),
            Choice::Made => Operand::of(choice, pick % MAX_RECORDS as u8, raw % pool::PER_RECORD),
            Choice::Run => Operand::of(choice, pick % pool::WINDOWS as u8, raw % pool::PER_WINDOW),
            Choice::Page => Operand::of(choice, Window::wrap(pick) as u8, raw % WINDOW_BYTES),
            Choice::Own => Operand::of(choice, Own::wrap(pick) as u8, 0),
            Choice::Soon => Operand::of(choice, 0, raw % (SOON_US + 1)),
            Choice::PoolCnode | Choice::Past | Choice::Never | Choice::Good => {
                Operand::of(choice, 0, 0)
            }
        }
    }
}

/// What a record puts in the IPC buffer before its call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Fill {
    /// Nothing: what the last call left there.
    Stale,
    /// What the method expects.
    Typed,
    /// The same, with one word wrong.
    OneWrong,
    /// Any words.
    Noise,
}

impl Fill {
    pub const ALL: [Fill; 4] = [Fill::Stale, Fill::Typed, Fill::OneWrong, Fill::Noise];

    const fn wrap(n: u8) -> Fill {
        Fill::ALL[n as usize % Fill::ALL.len()]
    }

    pub const fn name(self) -> &'static str {
        match self {
            Fill::Stale => "stale",
            Fill::Typed => "typed",
            Fill::OneWrong => "one-wrong",
            Fill::Noise => "noise",
        }
    }
}

/// What a record does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Calls this method.
    Call(MethodId),
    /// Raises the shared interrupt that [`Seed::InterruptSpi`] handles, as
    /// its device would.
    RaiseSpi,
    /// Raises the message-signaled interrupt that [`Seed::InterruptMsi`]
    /// handles.
    RaiseMsi,
}

/// The supervisor's actor number.
pub const SUPERVISOR: u8 = 0;

/// One record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// Its number, which names the slots it fills. It isn't its place in
    /// the program, which changes when an earlier record goes.
    pub id: u8,
    /// [`SUPERVISOR`], or an executor from 1.
    pub actor: u8,
    pub op: Op,
    /// The target, then the request's words.
    pub operands: [Operand; OPERANDS],
    pub fill: Fill,
    /// The seed of what goes in the IPC buffer. For a global method, which
    /// of its [`hostile`](crate::hostile) breaks this is.
    pub fill_seed: u64,
}

/// Where a program's symbols are, for whoever makes its calls. The
/// defaults are an executor's, whose capability space is
/// [`crate::pool`]'s. The supervisor has a space of its own, so it says
/// where everything is.
pub trait Env {
    /// The address of seed `s`'s capability.
    fn seed(&self, s: Seed) -> u64 {
        s.slot()
    }

    /// The address of pool slot `index`.
    fn slot(&self, index: u64) -> u64 {
        index
    }

    /// The address of the pool CNode's capability.
    fn pool_cnode(&self) -> u64 {
        pool::POOL_CNODE
    }

    /// The virtual address `offset` octets into window `w`.
    fn page(&self, w: Window, offset: u64) -> u64;

    /// The virtual count `us` microseconds from now.
    fn deadline(&self, us: u64) -> u64;

    /// The address of what the supervisor keeps to break a global call
    /// with, in its own space.
    fn own(&self, o: Own) -> u64 {
        let _ = o;
        0
    }

    /// The supervisor's legal value for operand `i` of `m`.
    fn good(&self, m: &Method, i: usize) -> u64 {
        let _ = (m, i);
        0
    }
}

impl Record {
    /// The record number 0 of the first executor's simplest call of `m`.
    pub fn new(m: MethodId) -> Record {
        Record {
            id: 0,
            actor: 1,
            op: Op::Call(m),
            operands: [Operand::ZERO; OPERANDS],
            fill: Fill::Stale,
            fill_seed: 0,
        }
    }

    /// The method it calls, unless it is one of the supervisor's own
    /// operations.
    pub fn method(&self) -> Option<&'static Method> {
        match self.op {
            Op::Call(m) => Some(m.get()),
            Op::RaiseSpi | Op::RaiseMsi => None,
        }
    }

    /// Whether the call waits with no deadline. The supervisor then cancels
    /// it, so every wait in a program ends.
    pub fn waits_for_ever(&self) -> bool {
        self.operands.iter().any(|o| o.choice == Choice::Never)
    }

    /// The target's address, or 0 for a method without one.
    pub fn target(&self, env: &impl Env) -> u64 {
        self.operand(0, env)
    }

    /// The request's words, 0 past the method's last.
    pub fn words(&self, env: &impl Env) -> [u64; MAX_WORDS] {
        core::array::from_fn(|i| self.operand(i + 1, env))
    }

    fn operand(&self, i: usize, env: &impl Env) -> u64 {
        match (self.operands.get(i), self.method()) {
            (Some(o), Some(m)) if o.choice == Choice::Good => env.good(m, i),
            (Some(o), _) => resolve(*o, env),
            _ => 0,
        }
    }

    /// Puts the record in its normal form (module docs), in a program of
    /// this many executors.
    fn normalize(&mut self, executors: u8) {
        self.id %= MAX_RECORDS as u8;
        let Op::Call(id) = self.op else {
            *self = Record {
                id: self.id,
                actor: SUPERVISOR,
                op: self.op,
                ..Record::new(MethodId::wrap(0))
            };
            return;
        };
        let m = id.get();
        let class = rows::class(m);
        self.actor = match class {
            Class::Global => SUPERVISOR,
            _ if self.actor == SUPERVISOR && rows::is_lending(m) => SUPERVISOR,
            _ => 1 + self.actor.saturating_sub(1) % executors,
        };
        if class == Class::Global {
            self.break_one(m);
        } else if self.actor == SUPERVISOR {
            self.lend(m);
        } else {
            let row = rows::of(m);
            for (i, o) in self.operands.iter_mut().enumerate() {
                *o = match m.operand(i) {
                    None => Operand::ZERO,
                    Some((name, ty)) => restrict(*o, ty, row.and_then(|r| r.role(name))),
                };
            }
        }
        if self.actor == SUPERVISOR || !m.buffer_in() {
            self.fill = Fill::Stale;
        }
        if self.fill == Fill::Stale && class != Class::Global {
            self.fill_seed = 0;
        }
    }

    /// A global method's operands: the supervisor's own, but for the one
    /// that break `fill_seed` breaks.
    fn break_one(&mut self, m: &Method) {
        let breaks = crate::hostile::breaks(m);
        let which = self.fill_seed % breaks.len().max(1) as u64;
        self.fill_seed = which;
        let found = breaks.get(which as usize);
        for (i, o) in self.operands.iter_mut().enumerate() {
            *o = match (m.operand(i), found) {
                (None, _) => Operand::ZERO,
                (Some((name, _)), Some((at, b))) if name == *at => b.apply(*o),
                (Some(_), _) => Operand::GOOD,
            };
        }
    }

    /// The supervisor's lend or take-back: of at most [`MAX_LENT`] pages,
    /// from the root job's pool, to or from one of the pool's jobs.
    fn lend(&mut self, m: &Method) {
        let taking = m.name == "take_back";
        for (i, o) in self.operands.iter_mut().enumerate() {
            *o = match m.operand(i) {
                // The pool: the root job. (A lend has a word called
                // `target` as well, the job that borrows.)
                Some(_) if i == 0 && !taking => Operand::GOOD,
                Some((_, Type::Slot { kind, .. })) => borrower(kind, o.pick),
                Some(("amount", _)) => Operand::raw(o.raw % (MAX_LENT + 1)),
                // The unit, pages, and no destination.
                _ => Operand::ZERO,
            };
        }
    }
}

/// The seeded job, or job memory, numbered `pick`, which keeps the pick of
/// one that is such a job already.
fn borrower(k: u16, pick: u8) -> Operand {
    const JOBS: [Seed; 3] = [Seed::Job, Seed::JobChild, Seed::JobVictims];
    if k == kind::JOB_MEMORY {
        return Operand::seed(Seed::JobMemory);
    }
    let s = JOBS
        .iter()
        .find(|s| **s as u8 == pick)
        .unwrap_or(&JOBS[pick as usize % JOBS.len()]);
    Operand::seed(*s)
}

/// An executor's operand, kept to what can't stop the fuzzer.
fn restrict(o: Operand, ty: Type, role: Option<Role>) -> Operand {
    match (ty, o.choice) {
        // Every wait ends (module docs).
        (Type::Deadline, Choice::Past | Choice::Soon | Choice::Never) => o.bounded(),
        (Type::Deadline, _) => Operand::of(Choice::Past, 0, 0),
        _ if role == Some(Role::Interval) => Operand::raw(match o.choice {
            Choice::Raw => o.raw % MAX_STEP_INTERVAL,
            _ => 0,
        }),
        // The supervisor's values are its own, and a time is only for a
        // wait.
        (_, Choice::Good | Choice::Own | Choice::Past | Choice::Soon | Choice::Never) => {
            Operand::raw(o.raw)
        }
        _ => o.bounded(),
    }
}

/// An operand's word, but for [`Choice::Good`]'s.
pub(crate) fn resolve(o: Operand, env: &impl Env) -> u64 {
    let Operand { choice, pick, raw } = o.bounded();
    match choice {
        Choice::Raw => raw,
        Choice::Seed => env.seed(Seed::wrap(pick)),
        Choice::Made => env.slot(pool::made(pick, raw)),
        Choice::Run => env.slot(pool::window(pick, raw)),
        Choice::PoolCnode => env.pool_cnode(),
        Choice::Own => env.own(Own::wrap(pick)),
        Choice::Page => env.page(Window::wrap(pick), raw),
        // 1 has passed on any machine that has booted, and isn't 0, which
        // means never.
        Choice::Past => 1,
        Choice::Soon => env.deadline(raw).max(1),
        Choice::Never | Choice::Good => 0,
    }
}

/// Why octets aren't a program of this build's ([`Program::read_exact`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stale {
    /// Their format's version, which isn't [`VERSION`].
    Version(u8),
    /// No whole header, part of a record, or too many records.
    Length(usize),
    /// The header says something this build doesn't know.
    Header,
    /// This record does: its method is gone, or has changed.
    Record(usize),
}

impl core::fmt::Display for Stale {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Stale::Version(v) => write!(f, "format version {v}, not {VERSION}"),
            Stale::Length(n) => write!(f, "{n} octets aren't a whole program"),
            Stale::Header => write!(f, "the header isn't one this build writes"),
            Stale::Record(i) => write!(
                f,
                "record {i} isn't one this build writes: its method has gone or changed"
            ),
        }
    }
}

/// A program in its normal form (module docs). About 9 KiB, so a thread
/// with a small stack keeps it in a static and passes it by reference.
#[derive(Clone, Copy, Debug)]
pub struct Program {
    header: Header,
    len: usize,
    records: [Record; MAX_RECORDS],
}

impl PartialEq for Program {
    fn eq(&self, o: &Program) -> bool {
        self.header == o.header && self.records() == o.records()
    }
}

impl Eq for Program {}

impl Default for Program {
    fn default() -> Self {
        Program::new()
    }
}

impl Program {
    /// A program of no records.
    pub fn new() -> Program {
        Program {
            header: Header::default(),
            len: 0,
            records: [Record::new(MethodId::wrap(0)); MAX_RECORDS],
        }
    }

    /// Takes every record out, and puts the first header back.
    pub fn clear(&mut self) {
        self.header = Header::default();
        self.len = 0;
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The records, in the order each actor makes its own.
    pub fn records(&self) -> &[Record] {
        self.records.get(..self.len).unwrap_or(&[])
    }

    /// Whether an endpoint the executors receive on may become calls-only
    /// (C18): a record marks one, or a victim makes random calls, in the
    /// executors' capability space. A receive on such an endpoint gives up
    /// the executor's own scheduling context, which the supervisor then
    /// binds to it again.
    pub fn may_mark_calls_only(&self) -> bool {
        self.header.modes.contains(&Mode::Calls)
            || self.records().iter().any(|r| {
                r.method()
                    .is_some_and(|m| m.interface == kind::ENDPOINT && m.name == "set_calls_only")
            })
    }

    /// Replaces the header, then puts the program in its normal form.
    pub fn set_header(&mut self, h: Header) {
        self.header = h;
        self.normalize();
    }

    /// Cuts the header to the executors and victims the supervisor runs
    /// ([`crate::sandbox::RUN_EXECUTORS`]) on a machine of `cores` cores:
    /// one of each at most on a core, from core 1. The guest does this to
    /// every program it runs, and the host to every program it keeps, so
    /// both see the program that ran.
    pub fn fit(&mut self, cores: usize) {
        let h = self.header;
        let most = cores.saturating_sub(1).clamp(1, usize::from(u8::MAX)) as u8;
        self.set_header(Header {
            executors: h.executors.min(RUN_EXECUTORS).min(most),
            victims: h.victims.min(RUN_VICTIMS).min(most),
            ..h
        });
    }

    /// Adds `r` in its normal form. False, with nothing added, when the
    /// program is full.
    pub fn push(&mut self, mut r: Record) -> bool {
        r.normalize(self.header.executors);
        let Some(slot) = self.records.get_mut(self.len) else {
            return false;
        };
        *slot = r;
        self.len += 1;
        true
    }

    /// Keeps the records for which `keep` is true, given their places, as
    /// `keep` leaves them, then puts the program in its normal form.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(usize, &mut Record) -> bool) {
        let mut n = 0;
        for i in 0..self.len {
            let Some(mut r) = self.records.get(i).copied() else {
                break;
            };
            if keep(i, &mut r)
                && let Some(to) = self.records.get_mut(n)
            {
                *to = r;
                n += 1;
            }
        }
        self.len = n;
        self.normalize();
    }

    fn normalize(&mut self) {
        let h = &mut self.header;
        h.executors = h.executors.clamp(1, MAX_EXECUTORS);
        h.victims = h.victims.clamp(1, MAX_VICTIMS);
        h.flags.0 &= Flags::ALL[0].0 | Flags::ALL[1].0;
        for m in h.modes.iter_mut().skip(h.victims as usize) {
            *m = Mode::Compute;
        }
        let n = h.executors;
        for r in self.records.iter_mut().take(self.len) {
            r.normalize(n);
        }
    }

    /// The program that any octets are: the rest of a header or a record
    /// cut short is zeros, and octets past the last record are left out. A
    /// method the table lacks becomes some method it has.
    pub fn decode(bytes: &[u8]) -> Program {
        let mut p = Program::new();
        p.decode_from(bytes);
        p
    }

    /// [`Program::decode`] in place, for a caller with a small stack.
    pub fn decode_from(&mut self, bytes: &[u8]) {
        self.clear();
        let mut h = [0; HEADER_BYTES];
        copy(&mut h, bytes);
        self.header = Header {
            executors: h[1],
            victims: h[2],
            modes: [Mode::wrap(h[3]), Mode::wrap(h[4]), Mode::wrap(h[5])],
            flags: Flags(h[6]),
            victim_seed: word(&h, 8),
        };
        self.normalize();
        let rest = bytes.get(HEADER_BYTES..).unwrap_or(&[]);
        for chunk in rest.chunks(RECORD_BYTES).take(MAX_RECORDS) {
            let mut b = [0; RECORD_BYTES];
            copy(&mut b, chunk);
            self.push(read_record(&b));
        }
    }

    /// The program in `bytes`, if this build would write those octets for
    /// it: how to read a program that was kept, such as a regression. The
    /// calls a program names can change under it, so one that now means
    /// something else is refused, never run as another.
    pub fn read_exact(bytes: &[u8]) -> Result<Program, Stale> {
        let records = match bytes.len().checked_sub(HEADER_BYTES) {
            Some(n) if n % RECORD_BYTES == 0 && n / RECORD_BYTES <= MAX_RECORDS => n / RECORD_BYTES,
            _ => return Err(Stale::Length(bytes.len())),
        };
        match bytes.first() {
            Some(&VERSION) => {}
            v => return Err(Stale::Version(v.copied().unwrap_or(0))),
        }
        let p = Program::decode(bytes);
        if bytes.get(..HEADER_BYTES) != Some(&p.header_bytes()[..]) {
            return Err(Stale::Header);
        }
        for i in 0..records {
            let at = HEADER_BYTES + i * RECORD_BYTES;
            let same = p
                .records()
                .get(i)
                .is_some_and(|r| bytes.get(at..at + RECORD_BYTES) == Some(&write_record(r)[..]));
            if !same {
                return Err(Stale::Record(i));
            }
        }
        Ok(p)
    }

    /// How many octets [`Program::encode`] writes.
    pub fn encoded_len(&self) -> usize {
        HEADER_BYTES + self.len * RECORD_BYTES
    }

    /// Writes the program's octets at the start of `out`, and returns how
    /// many; None when they don't fit.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let n = self.encoded_len();
        let out = out.get_mut(..n)?;
        let (h, rest) = out.split_at_mut(HEADER_BYTES);
        h.copy_from_slice(&self.header_bytes());
        let (places, _) = rest.as_chunks_mut::<RECORD_BYTES>();
        for (to, r) in places.iter_mut().zip(self.records()) {
            *to = write_record(r);
        }
        Some(n)
    }

    fn header_bytes(&self) -> [u8; HEADER_BYTES] {
        let h = &self.header;
        let mut b = [0; HEADER_BYTES];
        b[0] = VERSION;
        b[1] = h.executors;
        b[2] = h.victims;
        b[3] = h.modes[0] as u8;
        b[4] = h.modes[1] as u8;
        b[5] = h.modes[2] as u8;
        b[6] = h.flags.0;
        b[8..].copy_from_slice(&h.victim_seed.to_le_bytes());
        b
    }
}

/// Copies as much of `from` as fits.
fn copy(to: &mut [u8], from: &[u8]) {
    for (t, f) in to.iter_mut().zip(from) {
        *t = *f;
    }
}

/// The word at octet `at`.
fn word(b: &[u8], at: usize) -> u64 {
    let mut w = [0; 8];
    copy(&mut w, b.get(at..).unwrap_or(&[]));
    u64::from_le_bytes(w)
}

/// Where a record's parts are (module docs).
const CHOICES: usize = 6;
const PICKS: usize = CHOICES + OPERANDS;
const FILL_SEED: usize = 24;
const RAWS: usize = 32;
const _: () = assert!(PICKS + OPERANDS <= FILL_SEED && RAWS + 8 * OPERANDS == RECORD_BYTES);

/// A record as its octets say, before its normal form.
fn read_record(b: &[u8; RECORD_BYTES]) -> Record {
    let op = if b[2] == SUPERVISOR_OPS {
        if b[4].is_multiple_of(2) {
            Op::RaiseSpi
        } else {
            Op::RaiseMsi
        }
    } else {
        let callable = |m: &MethodId| rows::class(m.get()) != Class::Unbuilt;
        let named = MethodId::find(0x100 | b[2] as u16, b[3] as u16, b[4] as u16);
        // No such method, or not yet: some other, by all three numbers.
        let other = || {
            let n = u64::from_le_bytes([b[4], b[2], b[3], 0, 0, 0, 0, 0]);
            (0..)
                .map(|k| MethodId::wrap(n + k))
                .take(crate::table::METHODS.len())
                .find(callable)
        };
        Op::Call(
            named
                .filter(callable)
                .or_else(other)
                .unwrap_or(MethodId::wrap(0)),
        )
    };
    Record {
        id: b[0],
        actor: b[1],
        op,
        operands: core::array::from_fn(|i| {
            Operand::of(
                Choice::wrap(b[CHOICES + i]),
                b[PICKS + i],
                word(b, RAWS + 8 * i),
            )
        }),
        fill: Fill::wrap(b[5]),
        fill_seed: word(b, FILL_SEED),
    }
}

/// A record's octets.
fn write_record(r: &Record) -> [u8; RECORD_BYTES] {
    let mut b = [0; RECORD_BYTES];
    b[0] = r.id;
    b[1] = r.actor;
    match r.op {
        Op::Call(m) => {
            let m = m.get();
            b[2] = m.interface as u8;
            b[3] = m.major as u8;
            b[4] = m.index as u8;
        }
        Op::RaiseSpi => b[2] = SUPERVISOR_OPS,
        Op::RaiseMsi => {
            b[2] = SUPERVISOR_OPS;
            b[4] = 1;
        }
    }
    b[5] = r.fill as u8;
    for (i, o) in r.operands.iter().enumerate() {
        b[CHOICES + i] = o.choice as u8;
        b[PICKS + i] = o.pick;
        copy(&mut b[RAWS + 8 * i..], &o.raw.to_le_bytes());
    }
    b[FILL_SEED..RAWS].copy_from_slice(&r.fill_seed.to_le_bytes());
    b
}
