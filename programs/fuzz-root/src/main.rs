// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel-call fuzzer's supervisor (C71; ADR 0068, rule 11;
//! docs/design/call-language.md, "The kernel-call fuzzer").
//!
//! It is the root server of a test kernel booted with `test.fuzz`
//! (`kernel/src/testing/fuzz.rs`). The initial image's `fuzz-plan` entry
//! (`aspis_kfuzz::plan`) says what to run. For each program (`aspis_kfuzz`)
//! the supervisor:
//!
//! 1. builds a world: three jobs, the executors' and the victims'
//!    processes, both `fuzz-worker`, their threads, and the pool of objects
//!    the random calls work on ([`world`]);
//! 2. starts the threads, makes its own share of the program's calls, and
//!    waits for the executors to finish. Meanwhile it answers or judges
//!    every fault and message ([`watch`]);
//! 3. has the kernel audit itself, tears the world down, has it audit
//!    itself again, and checks that the root job's accounts are what they
//!    were ([`Accounts`]).
//!
//! Whatever is wrong ends the run, through the kernel's panic path, which
//! names the program: [`finding`] for a bug of the kernel's, and this
//! program's own panic when the fuzzer can't go on.
//!
//! **Faults, messages and calls come to one endpoint.** It tells them apart
//! by their badge ([`badge`]).
//!
//! **Each program also makes legal global calls** ([`world`]): a handler of
//! a shared interrupt and an MSI vector's, and a device from narrowed device
//! control, for the pool, and in one program in eight device memory given to
//! a job and mapped. `its_setup`, `device/setup` and each `give_root`, the
//! root job's and its job memory's, succeed once a boot ([`setup`]). The
//! boot framebuffer is claimed and retired there too.
//!
//! **A run ends with what it reached:** every method's calls made, ok and
//! refused, the refusals that found a capability gone or a job ending, and
//! the faults by kind, which a night's coverage check adds up
//! (`aspis_kfuzz::coverage`).

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("fuzz-root is a test program: build it with `cargo xtask build --test-build`");

mod setup;
mod watch;
mod world;

use core::fmt::Write as _;

use aspis_kfuzz::coverage::FAULT_KINDS;
use aspis_kfuzz::exec::{Count, ERROR_CODES, Tally};
use aspis_kfuzz::generate::generate;
use aspis_kfuzz::plan::{OUTSIDE, Plan, Shrinking, Source};
use aspis_kfuzz::program::{Flags, Header, MAX_BYTES, Program};
use aspis_kfuzz::reports as say;
use aspis_kfuzz::sandbox;
use aspis_kfuzz::table::METHODS;
use aspis_rt::interfaces::{address_space::v1 as space, job::v1 as job};
use aspis_rt::kernel::{AddressSpace, Job};
use aspis_rt::start::Start;
use aspis_rt::testing::{self, count, frequency, tell};

use crate::setup::Lab;
use crate::world::World;

/// How long the kernel may take to give back what a program held, in
/// milliseconds: other cores still work on it when the calls have returned.
const DRAIN_MS: u64 = 1_000;
/// How many pages more than after the warm-up program the root job's
/// records may take. A page goes back only when its last record goes, so
/// one record of the supervisor's own can keep one.
const SLAB_SLACK: u64 = 4;

/// The badges of the supervisor's endpoint. A process's first thread has
/// the number the spawn engine gives it, below all of these.
mod badge {
    /// An executor's fault; its number is in the low octet.
    pub const EXECUTOR: u64 = 1 << 32;
    /// A victim's.
    pub const VICTIM: u64 = 2 << 32;
    /// A process's first thread says where it is.
    pub const HELLO: u64 = 3 << 32;
    /// A message through `Seed::EndpointMemory` or `Seed::EndpointFault`,
    /// which the random calls hold too, so it may say anything.
    pub const POOL: u64 = 4 << 32;
    /// The starved job's memory requests, through an endpoint that no
    /// random call holds, so the supervisor knows whose they are.
    pub const STARVED: u64 = POOL + 2;
    /// A page request for the pool's pager object.
    pub const PAGER: u64 = 5 << 32;
    /// The pool's log-ring capability, whose records the kernel tags
    /// `user:f`. No message carries it.
    pub const LOG: u64 = 0xf;
}

/// Text on its way to the kernel, 8 octets at a time.
struct Text;

impl core::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for c in s.as_bytes().chunks(8) {
            let mut w = [0; 8];
            for (to, from) in w.iter_mut().zip(c) {
                *to = *from;
            }
            tell(say::TEXT, u64::from_le_bytes(w));
        }
        Ok(())
    }
}

/// Sends a text, then `word`, which says what it is.
fn send(word: u64, text: core::fmt::Arguments<'_>) {
    let _ = Text.write_fmt(text);
    tell(word, 0);
}

/// Prints a line.
macro_rules! print {
    ($($t:tt)*) => { $crate::send(aspis_kfuzz::reports::PRINT, format_args!($($t)*)) };
}
/// Ends the run with a bug of the kernel's. What it says first must not vary
/// from one run of a bug to the next.
macro_rules! finding {
    ($($t:tt)*) => {{
        $crate::send(aspis_kfuzz::reports::FINDING, format_args!($($t)*));
        aspis_rt::testing::end()
    }};
}
pub(crate) use {finding, print};

/// The fuzzer can't go on. The kernel panics with the message, and says
/// that the run found nothing.
fn broken(info: &core::panic::PanicInfo<'_>) -> ! {
    match info.location() {
        Some(l) => send(
            say::BROKEN,
            format_args!("{}:{}: {}", l.file(), l.line(), info.message()),
        ),
        None => send(say::BROKEN, format_args!("{}", info.message())),
    }
    testing::end()
}

/// `ms` milliseconds from now.
fn after_ms(ms: u64) -> u64 {
    count().saturating_add(ms.saturating_mul(frequency()) / 1_000)
}

/// Sleeps `ms` milliseconds: a wait on a word that never changes.
fn sleep_ms(ms: u64) {
    static NEVER: u64 = 0;
    let _ = <AddressSpace as space::Calls>::word_wait(
        core::ptr::addr_of!(NEVER) as u64,
        8,
        0,
        Some(after_ms(ms)),
    );
}

/// What a job has out: everything a program's world takes, and must give
/// back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Accounts {
    frames: u64,
    tables: u64,
    /// Its free pages and the kernel's records of it, which trade places.
    free_and_slab: u64,
    reserved: u64,
    borrowed: u64,
    pieces: u64,
    bound: u64,
    subtree: u64,
}

impl Accounts {
    fn of(j: Job) -> (Accounts, u64) {
        let d = match job::Calls::info(&j) {
            Ok(r) => r.details,
            Err(e) => panic!("job/info of the root job: {e:?}"),
        };
        let a = Accounts {
            frames: d.frames,
            tables: d.tables,
            free_and_slab: d.free + d.slab,
            reserved: d.reserved,
            borrowed: d.borrowed,
            pieces: d.piece_reserved + d.piece_borrowed,
            bound: d.bound_reserved + d.bound_borrowed,
            subtree: d.subtree,
        };
        (a, d.slab)
    }

    /// Checks the root job's accounts after program `index` against the
    /// baseline, once the kernel has had time to finish; the first check,
    /// after the warm-up, takes the baseline.
    fn check(j: Job, base: &mut Option<Baseline>, index: u64) {
        let Some(b) = base.as_mut() else {
            let (want, slab) = Accounts::of(j);
            *base = Some(Baseline {
                want,
                slab,
                since: None,
                most: 0,
            });
            return;
        };
        let end = after_ms(DRAIN_MS);
        loop {
            let (now, records) = Accounts::of(j);
            if now == b.want && records <= b.slab + SLAB_SLACK {
                // Records above the baseline that never go back down are a
                // leak too slow to show at once: the finding names where it
                // began.
                if records > b.slab {
                    b.since.get_or_insert(index);
                } else {
                    b.since = None;
                }
                b.most = b.most.max(records.saturating_sub(b.slab));
                return;
            }
            if count() > end {
                let (want, slab) = (b.want, b.slab);
                if now != want {
                    finding!(
                        "leak: the root job's accounts differ after a program: {now:?} with {records} pages of records, not {want:?} with {slab}"
                    );
                }
                match b.since {
                    Some(since) if since != index => finding!(
                        "leak: the root job's records take {records} pages, not {slab}, and have taken more than {slab} since program {since}: a slow leak, which this program alone may not show"
                    ),
                    _ => finding!(
                        "leak: the root job's records take {records} pages after a program, not {slab}"
                    ),
                }
            }
        }
    }
}

/// The root job's accounts after the warm-up program, which every later
/// program must leave as they were ([`Accounts::check`]).
struct Baseline {
    want: Accounts,
    /// The pages of its records.
    slab: u64,
    /// The first program since which its records have taken more pages
    /// than [`Baseline::slab`], within [`SLAB_SLACK`].
    since: Option<u64>,
    /// The most pages more than that, which a run reports.
    most: u64,
}

/// The run's totals: for each method, the calls made, ok and refused;
/// the refusals by their error's code; and the faults by kind.
struct Totals {
    methods: [[u64; 3]; METHODS.len()],
    errors: [u64; ERROR_CODES],
    faults: [u64; FAULT_KINDS.len()],
}

impl Totals {
    fn new() -> Totals {
        Totals {
            methods: [[0; 3]; METHODS.len()],
            errors: [0; ERROR_CODES],
            faults: [0; FAULT_KINDS.len()],
        }
    }

    fn add(&mut self, method: usize, c: Count) {
        if let Some(t) = self.methods.get_mut(method) {
            for (t, n) in t.iter_mut().zip([c.made, c.ok, c.refused]) {
                *t += u64::from(n);
            }
        }
    }

    fn add_error(&mut self, code: usize, n: u64) {
        if let Some(t) = self.errors.get_mut(code) {
            *t += n;
        }
    }

    /// Adds the supervisor's own calls and faults since the last time, and
    /// starts them again from zero.
    fn take(&mut self, lab: &mut Lab<'_>) {
        for (m, c) in lab.tally.methods.iter().enumerate() {
            self.add(m, *c);
        }
        for (code, n) in lab.tally.errors.iter().enumerate() {
            self.add_error(code, u64::from(*n));
        }
        for (t, n) in self.faults.iter_mut().zip(&mut lab.faults) {
            *t += core::mem::take(n);
        }
        lab.tally = Tally::default();
    }

    /// The lines a run ends with, which the host reads
    /// (`xtask/src/fuzz_kernel.rs`): one a method, the run's health, and
    /// one a fault kind.
    fn print(&self) {
        for (m, [made, ok, refused]) in METHODS.iter().zip(self.methods) {
            print!(
                "fuzz: method {}/{} {} made {} ok {} refused",
                m.interface_name, m.name, made, ok, refused
            );
        }
        let made: u64 = self.methods.iter().map(|[m, _, _]| m).sum();
        print!(
            "fuzz: health: {} made, {} invalid capability, {} job dying",
            made, self.errors[INVALID_CAPABILITY], self.errors[JOB_DYING]
        );
        for (name, n) in FAULT_KINDS.iter().zip(self.faults) {
            print!("fuzz: fault {name} {n}");
        }
    }
}

/// The error codes of the run's health: the shares of the calls that found
/// their capability gone, and their job ending. A rise means programs
/// destroy their own pools early, and waste their later calls.
const INVALID_CAPABILITY: usize = 4;
const JOB_DYING: usize = 19;

/// Where the run's programs come from (`aspis_kfuzz::plan`, "Which
/// programs run").
enum Programs<'a> {
    Generated,
    Listed,
    Shrink(&'a mut Shrinking),
}

impl Programs<'_> {
    /// Makes the run's program number `n`, of index `index`, in `p`. False
    /// when a shrink has no proposal left.
    fn make(&mut self, plan: &Plan<'_>, n: u64, index: u64, cores: usize, p: &mut Program) -> bool {
        match self {
            Programs::Generated => generate(plan.seed, index, p),
            Programs::Listed => {
                let count = plan.listed_count().max(1) as u64;
                p.decode_from(plan.listed((n % count) as usize).unwrap_or(&[]));
            }
            Programs::Shrink(s) => match s.shrinker.propose() {
                Some(q) => *p = q,
                None => return false,
            },
        }
        p.fit(cores);
        true
    }
}

/// Runs one program, whose executors do `check` first
/// (`aspis_kfuzz::area::check`).
fn run(lab: &mut Lab<'_>, plan: &Plan<'_>, p: &Program, check: u64, totals: &mut Totals) {
    let mut octets = [0; MAX_BYTES];
    let Some(len) = p.encode(&mut octets) else {
        panic!("the program doesn't fit its octets");
    };
    let mut w = World::build(lab, plan, p, octets.get(..len).unwrap_or(&[]), check);
    tell(
        say::FORCE_PREEMPT,
        u64::from(p.header().flags.has(Flags::FORCE_PREEMPT)),
    );
    w.start(lab);
    watch::until_done(lab, &mut w, p, check);
    tell(say::EXECUTORS_DONE, 0);
    w.counts(totals);
    totals.take(lab);
    // Before the teardown, which would destroy the evidence.
    tell(say::AUDIT, 0);
    w.tear_down(lab);
}

fn main(start: &mut Start<'_>) -> u64 {
    let mut octets = [0; aspis_kfuzz::plan::MAX_PLAN];
    let control = setup::controls(start);
    let (mut lab, len) = setup::lab(start, &control, &mut octets);
    let plan = match Plan::decode(octets.get(..len).unwrap_or(&[])) {
        Ok(p) => p,
        Err(e) => panic!("the fuzz-plan entry isn't a plan: {e:?}"),
    };
    tell(say::SEED, plan.seed);
    tell(say::SPACING, plan.spacing);
    let cores = lab.control.len();
    let mut totals = Totals::new();
    let mut p = Program::new();
    let mut accounts = None;
    let end = match plan.seconds {
        0 => u64::MAX,
        s => after_ms(s.saturating_mul(1_000)),
    };

    let mut shrinking;
    let mut source = match plan.source() {
        Source::Generated => Programs::Generated,
        Source::Listed => Programs::Listed,
        Source::Shrink => {
            p.decode_from(plan.listed(0).unwrap_or(&[]));
            p.fit(cores);
            shrinking = Shrinking::new(p, plan.kept());
            if !shrinking.pass_over(plan.first) {
                panic!("the shrink has fewer than {} proposals", plan.first);
            }
            Programs::Shrink(&mut shrinking)
        }
    };

    let checks: &[u64] = match plan.checks {
        true => {
            use aspis_kfuzz::area::check;
            &[check::CNODE, check::PANIC]
        }
        false => &[],
    };
    // The self-checks and the warm-up are none of the run's programs, and
    // say so by their index.
    for &check in checks {
        generate(plan.seed, plan.first, &mut p);
        p.fit(cores);
        tell(say::BEGIN, OUTSIDE);
        run(&mut lab, &plan, &p, check, &mut totals);
        tell(say::AUDIT, 1);
        tell(say::END, 0);
    }

    // A program of no calls first, after which the root job's accounts are
    // what every later program must leave them: so the first program's
    // leak shows too. It counts as no program of the run. It has every
    // executor and victim the machine runs, so the translation tables of
    // the supervisor's views of their areas are made now: an unmap leaves
    // them, so a later program's first use of an area would look like a
    // leak.
    p.clear();
    p.set_header(Header {
        executors: sandbox::MAX_EXECUTORS,
        victims: sandbox::MAX_VICTIMS,
        ..Header::default()
    });
    p.fit(cores);
    tell(say::BEGIN, OUTSIDE);
    run(&mut lab, &plan, &p, 0, &mut totals);
    tell(say::AUDIT, 0);
    Accounts::check(lab.job, &mut accounts, OUTSIDE);
    tell(say::END, 0);

    let mut done = 0;
    while (plan.programs == 0 || done < plan.programs) && count() < end {
        let index = plan.first.saturating_add(done);
        if !source.make(&plan, done, index, cores, &mut p) {
            print!("fuzz: shrink: no proposals left after {index}");
            break;
        }
        tell(say::BEGIN, index);
        run(&mut lab, &plan, &p, 0, &mut totals);
        done += 1;
        let full = plan.full_every != 0 && done % plan.full_every == 0;
        tell(say::AUDIT, u64::from(full));
        Accounts::check(lab.job, &mut accounts, index);
        tell(say::END, 0);
    }
    totals.print();
    if let Some(b) = &accounts {
        print!(
            "fuzz: records: the root job's took at most {} pages more than after the warm-up, of {SLAB_SLACK} allowed",
            b.most
        );
    }
    lab.times.print(done);
    tell(say::DONE, 0);
    // The kernel ends the run from its own loop.
    loop {
        sleep_ms(1_000);
    }
}

aspis_rt::entry!(main, panic = broken);
