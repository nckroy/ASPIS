// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel-call fuzzer's worker (C71; ADR 0068, rule 11;
//! docs/design/call-language.md, "The kernel-call fuzzer").
//!
//! The supervisor, `programs/fuzz-root`, spawns it twice for each program
//! (`aspis_kfuzz`): once for the *executors*, which make the program's
//! random calls, and once for their *victims*. The process's first thread
//! tells the supervisor where [`thread`] is and then sleeps: it waits for an
//! answer that never comes. The supervisor makes every other thread, each
//! with an area of its own (`aspis_kfuzz::area`), which says what the
//! thread is.
//!
//! **An executor** makes its records' calls (`aspis_kfuzz::exec`), writes
//! what it counted and found into its area, and exits. Its capability space
//! is `aspis_kfuzz::pool`'s. A panic takes the usual way out of a process:
//! the exit `brk`, with the message's address, which the supervisor reads.
//!
//! **A victim** does one thing again and again ([`Mode`]) until the
//! supervisor tears it down. Anything may happen to it: the executors hold
//! capabilities to its thread, its memory and its job. So a fault of its
//! own is no finding.

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("fuzz-worker is a test program: build it with `cargo xtask build --test-build`");

mod sweep;

use aspis_kfuzz::area::{self, FINISHED, Main, check, word};
use aspis_kfuzz::exec::{self, Audit, Finding, MAX_OUTS, Machine, Tally};
use aspis_kfuzz::pool::{WINDOW_BYTES, WINDOW_PAGES, Window};
use aspis_kfuzz::program::{Env, MAX_BYTES, Mode, Program};
use aspis_kfuzz::reports::{AUDIT_OFF, AUDIT_ON};
use aspis_kfuzz::rng::Rng;
use aspis_kfuzz::table::{MAX_WORDS, Method};
use aspis_kfuzz::{generate, victim};
use aspis_rt::buffer::Page;
use aspis_rt::interfaces::{endpoint::v1 as endpoint, eventcount::v1 as eventcount};
use aspis_rt::kernel::{Endpoint, Eventcount};
use aspis_rt::start::Start;
use aspis_rt::testing::{self, count, frequency};
use aspis_rt::{exit::exit, raw};
use core::arch::asm;
use idl_rt::kernel::{Bytes, Slot};

/// `us` microseconds from now.
fn after(us: u64) -> u64 {
    count().saturating_add(us.saturating_mul(frequency()) / 1_000_000)
}

/// The calling thread's area, whose shared part the supervisor maps too.
#[derive(Clone, Copy)]
struct Area(u64);

impl Area {
    fn word(self, i: usize) -> *mut u64 {
        core::ptr::with_exposed_provenance_mut::<u64>(self.0 as usize).wrapping_add(i % 512)
    }

    fn read(self, i: usize) -> u64 {
        // SAFETY: the first page of the area's shared part, which the
        // supervisor mapped read-write before it started the thread, and
        // which stays mapped for the thread's life.
        unsafe { self.word(i).read_volatile() }
    }

    fn write(self, i: usize, v: u64) {
        // SAFETY: as for `read`.
        unsafe { self.word(i).write_volatile(v) }
    }

    /// The program the supervisor put in the shared part.
    fn program(self, p: &mut Program) {
        let mut b = [0u8; MAX_BYTES];
        let n = (self.read(word::LENGTH) as usize).min(MAX_BYTES);
        let from = core::ptr::with_exposed_provenance::<u8>((self.0 + area::PROGRAM) as usize);
        // SAFETY: the shared part holds `MAX_BYTES` from there
        // (`aspis_kfuzz::area`). The supervisor wrote them before it started
        // the thread, and writes no more.
        unsafe { core::ptr::copy_nonoverlapping(from, b.as_mut_ptr(), n) };
        p.decode_from(b.get(..n).unwrap_or(&[]));
    }
}

/// Where a program's symbols are for this thread.
struct Here {
    area: Area,
    code: u64,
}

impl Env for Here {
    fn page(&self, w: Window, offset: u64) -> u64 {
        area::window(w, offset, self.area.0, self.code)
    }

    fn deadline(&self, us: u64) -> u64 {
        after(us)
    }
}

/// The calls, through the kernel interface library. A victim that makes
/// calls is no executor, so it asks for no audits.
struct Guest(Area);

impl Machine for Guest {
    fn call(
        &mut self,
        m: &'static Method,
        target: u64,
        words: &[u64; MAX_WORDS],
        outs: &mut [u64; MAX_OUTS],
    ) -> Option<u64> {
        // SAFETY: `MAX_OUTS` is the most words of any method's result. No
        // capability in the pool names an executor's space, threads or job,
        // so no call changes what this process relies on. A victim's calls
        // may, and then it faults, or goes wrong in its own space: nothing
        // it says is believed.
        unsafe { raw::call(m.interface, m.major, m.index, target, words, outs) }.ok()
    }

    fn put(&mut self, offset: usize, word: u64) {
        if let Some(p) = Page::current() {
            p.write_word(offset, word);
        }
    }

    fn audit(&mut self, on: bool) {
        testing::tell(if on { AUDIT_ON } else { AUDIT_OFF }, 0);
    }

    fn begin(&mut self, place: usize) {
        self.0.write(word::AT, place as u64 + 1);
    }

    fn count(&mut self) -> u64 {
        count()
    }

    fn frequency(&mut self) -> u64 {
        frequency()
    }
}

/// Where the supervisor starts a thread, with its area's address in x0.
extern "C" fn thread(area: u64) -> ! {
    let area = Area(area);
    match area.read(word::ROLE) {
        role @ word::VICTIM.. => victim(area, (role - word::VICTIM) as usize),
        actor => executor(area, actor as u8),
    }
}

/// Makes `actor`'s calls (module docs).
fn executor(area: Area, actor: u8) -> ! {
    match area.read(word::CHECK) {
        check::CNODE => sweep::run(),
        check::PANIC => panic!("{}", check::MESSAGE),
        _ => {}
    }
    let mut p = Program::new();
    area.program(&mut p);
    let env = Here {
        area,
        code: area.read(word::CODE),
    };
    // The executors' shared window, every page resident, so word waits
    // find their words (`aspis_kfuzz::area::window`). The first executor
    // does it, and changes no word.
    if actor == 1 {
        for page in 0..WINDOW_PAGES {
            let at = env.page(Window::Own, page * 4096);
            let p = core::ptr::with_exposed_provenance_mut::<u64>(at as usize);
            // SAFETY: the window is the first executor's scratch pages,
            // mapped read-write in this process, which hold nothing the
            // process needs.
            unsafe { p.write_volatile(p.read_volatile()) };
        }
    }
    let audit = Audit {
        spacing: area.read(word::SPACING),
        offset: p.header().victim_seed,
    };
    let mut tally = Tally::default();
    let end = exec::run(&p, actor, audit, &env, &mut Guest(area), &mut tally);
    for (i, c) in tally.methods.iter().enumerate() {
        area.write(word::COUNTS + i, c.word());
    }
    for (i, n) in tally.errors.iter().enumerate() {
        area.write(word::ERRORS + i, u64::from(*n));
    }
    if let Err(Finding { why, place, detail }) = end {
        area.write(word::PLACE, place as u64);
        area.write(word::DETAIL, detail);
        area.write(word::WHY, why as u64);
    }
    exit(FINISHED)
}

/// Goes round a victim's loop until the supervisor ends it.
fn victim(area: Area, n: usize) -> ! {
    let mut p = Program::new();
    area.program(&mut p);
    let h = *p.header();
    let mode = h.modes.get(n).copied().unwrap_or(Mode::Compute);
    let mut rng = Rng::new(h.victim_seed ^ n as u64);
    let env = Here {
        area,
        code: area.read(word::CODE),
    };
    // Every page of the window first, so its object's pages are resident
    // before the executors start (`aspis_kfuzz::pool::Seed::MemoryTouched`),
    // and an IPC buffer can be registered there. Only the first victim
    // needs to: the victims share the window. Not a starved job's window,
    // whose pages come only as the supervisor answers, and it doesn't
    // until the executors start.
    if (n == 0 || mode == Mode::Touch) && area.read(word::STARVED) == 0 {
        for page in 0..WINDOW_PAGES {
            touch(&env, page * 4096);
        }
    }
    let passive = area.read(word::PASSIVE) != 0;
    let mut answer = None;
    let mut round = 0;
    loop {
        // Rounds begun, so the supervisor can tell the victim has started.
        area.write(word::LOOPS, round + 1);
        match mode {
            Mode::Compute => {
                for _ in 0..4096 {
                    rng.word();
                }
            }
            Mode::Touch => {
                let v = rng.word();
                // The paged window one time in four: its pages come from the
                // supervisor, which may fail them or not answer.
                let w = if v & 3 == 0 {
                    Window::Paged
                } else {
                    Window::Data
                };
                touch_in(&env, w, v >> 2);
            }
            Mode::Wait => {
                let e = Eventcount::from(Slot(victim::EVENTCOUNT));
                // The first wait has no deadline, so the victim still waits
                // when the program's first advance comes, however late: the
                // supervisor starts the executors once it does. A deadline
                // would leave gaps, longest where audits are frequent: a
                // wait for the kernel lock is charged to the victim, whose
                // small budget then ends between two waits. The later waits
                // have one, so that some end by it. A wait that a random
                // call or a deadline ended is made again: the next round
                // reads the count again.
                if let Ok(n) = eventcount::Calls::read(&e) {
                    let deadline = (round != 0).then(|| after(20_000));
                    let _ = eventcount::Calls::wait(&e, n.saturating_add(1), deadline);
                }
            }
            Mode::Serve => serve(passive, &mut answer),
            Mode::BadCalls => bad_call(&mut rng),
            Mode::Calls => {
                generate::generate(h.victim_seed, round, &mut p);
                let none = Audit {
                    spacing: 0,
                    offset: 0,
                };
                let _ = exec::run(&p, 1, none, &env, &mut Guest(area), &mut Tally::default());
            }
        }
        round += 1;
    }
}

/// Reads and writes a word of the victims' data window.
fn touch(env: &Here, v: u64) {
    touch_in(env, Window::Data, v);
}

/// Reads and writes a word of window `w`, which the victims have mapped.
fn touch_in(env: &Here, w: Window, v: u64) {
    let at = env.page(w, (v % WINDOW_BYTES) & !7);
    let p = core::ptr::with_exposed_provenance_mut::<u64>(at as usize);
    // SAFETY: the window is this process's own, mapped read-write from an
    // object that holds nothing else. If a random call has unmapped it, the
    // access faults, and the supervisor leaves the thread stopped.
    unsafe { p.write_volatile(p.read_volatile().wrapping_add(v)) };
}

/// Answers the last call on the endpoint the victims serve, if any, and
/// takes the next, in one call. A passive server runs only on its callers'
/// contexts, so it answers and receives at once, and waits with no
/// deadline: a wait that ended would leave it with no context to run on.
fn serve(passive: bool, answer: &mut Option<endpoint::plain::Message>) {
    let reply = Slot(victim::REPLY);
    let e = Endpoint::from(Slot(victim::ENDPOINT));
    let deadline = (!passive).then(|| after(20_000));
    let got = match answer.take() {
        Some(m) => endpoint::Calls::reply_recv(&e, reply, &m, &[], deadline),
        None => endpoint::Calls::recv(&e, reply, &[], deadline),
    };
    if let Ok(d) = got {
        // The server works a while, one call in two: so that a caller's
        // deadline can take a passive server's context back before the
        // answer, a context-withdrawn fault, and an executor can answer an
        // active server's caller through the shared reply object first.
        if d.label & 1 == 0 {
            let mut x = d.label;
            for _ in 0..PASSIVE_WORK {
                x = core::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
        }
        *answer = Some(endpoint::plain::Message {
            label: d.label,
            data: Bytes::from_slice(d.data.as_slice()).unwrap_or_default(),
            ..Default::default()
        });
    }
}

/// The steps of a server's work on a call: some milliseconds, past most
/// callers' deadlines (`sandbox::SOON_US`).
const PASSIVE_WORK: u32 = 2_000_000;

/// One bad call in this many is an undefined instruction instead: a
/// user-exception fault, which the victim makes again each time the
/// supervisor answers, until the supervisor leaves it stopped.
const UNDEFINED_EVERY: u64 = 256;

/// Executes one `svc` that isn't the library's: a real call's number, the
/// test trap's, or no call's, with any words. Each is an unknown system
/// call (ADR 0059, rule 4).
fn bad_call(rng: &mut Rng) {
    macro_rules! svc {
        ($n:literal) => {{
            let x: [u64; 3] = [rng.word() % 128, rng.word(), rng.word()];
            // SAFETY: the kernel raises a fault, and dispatches nothing. If
            // the supervisor answers it, the thread goes on after the `svc`
            // with its registers as they were.
            unsafe {
                asm!(concat!("svc #", $n), in("x0") x[1], in("x1") x[2], in("x8") x[0],
                    clobber_abi("C"))
            }
        }};
    }
    if rng.below(UNDEFINED_EVERY) == 0 {
        // SAFETY: the kernel raises a user-exception fault, and the thread
        // never gets past the instruction.
        unsafe { asm!("udf #0") }
    }
    match rng.below(8) {
        0 => svc!("0"),
        1 => svc!("0x0003"),
        2 => svc!("0x0401"),
        3 => svc!("0x0701"),
        4 => svc!("0x0c0c"),
        5 => svc!("0xffff"),
        // The test trap, closed to all but the supervisor: with any of its
        // call numbers in x8.
        _ => svc!("0x7e57"),
    }
    // Not so many that the supervisor does nothing else.
    for _ in 0..4096 {
        rng.word();
    }
}

/// The first thread (module docs).
fn main(start: &mut Start<'_>) -> u64 {
    let Some(svc) = start.cap("svc") else {
        panic!("no supervisor to tell");
    };
    let entry = thread as *const () as u64;
    let here = Main {
        entry,
        code: entry & !0xfff,
    };
    let message = endpoint::plain::Message {
        data: Bytes::from_slice(&here.encode()).unwrap_or_default(),
        ..Default::default()
    };
    let e = Endpoint::from(Slot(svc));
    let _ = endpoint::Calls::call(&e, &message, &[], None);
    panic!("the supervisor answered")
}

aspis_rt::entry!(main);
