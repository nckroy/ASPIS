// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the supervisor does while the executors run: its own records, every
//! message on its endpoint, and a look at each executor's progress.
//!
//! **An executor's only fault is its exit.** Any other is a finding: no
//! random call can touch its thread, its space or its job. An executor
//! whose wait has no deadline is canceled, and one that stays
//! [`STUCK_S`] at a call, while the supervisor itself runs, is a finding.
//!
//! **An executor may give up its own scheduling context:** a receive on an
//! endpoint that is marked calls-only does so (ADR 0051, rule 3; C18). It
//! then runs only on a caller's context, and stops when that caller leaves,
//! when it answers, or when its receive is canceled. So the supervisor binds
//! the executor's context to it again ([`restore`]), but only in a program
//! that may have marked an endpoint: in any other, an executor without a
//! context is the kernel's fault, and stays stuck.
//!
//! **A victim's faults are the random calls' doing**, so most say nothing.
//! The findings are a message that doesn't decode, a capability fault,
//! which nothing in the kernel raises, and an unknown system call from the
//! library's own code. The supervisor answers a victim's faults, so that it
//! goes on, up to a limit ([`ANSWERS`], [`STEPS`]), and then leaves it
//! stopped.
//!
//! **The pool's two endpoints to the supervisor** may carry anything. A
//! memory request on the first is answered through whichever of the pool's
//! jobs asked: by a lend from the root job and "lent", or "refused", in
//! turn. The request doesn't name its job, so the supervisor tries each,
//! and takes a lend back from a job that didn't ask. The starved job asks
//! through an endpoint of its own. Any other message is answered with an
//! empty one, up to a limit.
//!
//! **The pool's pager** is the supervisor. It supplies most page requests
//! from its own pages, fails one in [`PAGES_IN`], and leaves one in
//! [`PAGES_IN`] unanswered, so the toucher's fetch times out.
//!
//! **Every fault is counted by its kind,** for a night's coverage
//! (`aspis_kfuzz::coverage`).

use aspis_kfuzz::area::{FINISHED, check, word};
use aspis_kfuzz::coverage::FAULT_KINDS;
use aspis_kfuzz::exec::{self, Audit, MAX_OUTS, Machine, Tally, Why};
use aspis_kfuzz::hostile::Own;
use aspis_kfuzz::pool::{Seed, WINDOW_PAGES, Window};
use aspis_kfuzz::program::{Env, Op, Program};
use aspis_kfuzz::rows::{self, Class};
use aspis_kfuzz::sandbox::SOON_US;
use aspis_kfuzz::table::{MAX_WORDS, Method, kind};
use aspis_rt::buffer::Page;
use aspis_rt::exit::{PANIC, is_exit};
use aspis_rt::interfaces::{
    address_space::v1 as space, endpoint::v1 as endpoint, job::v1 as job,
    job_memory::v1 as job_memory, pager_object::v1 as pager_object, reply::v1 as reply,
    thread::v1 as thread,
};
use aspis_rt::kernel::{JobMemory, PagerObject, Reply, Thread};
use aspis_rt::raw;
use aspis_rt::testing::{count, frequency};
use aspis_startup_block::layout::{ENVIRONMENT_BASE, LIBRARY_BASE};
use idl_rt::error::RpcError;
use idl_rt::kernel::Slot;
use kmsg::{Fault, Site};

use crate::setup::{Lab, SOURCE_PAGES, note};
use crate::world::{Made, World};
use crate::{badge, finding, print};

/// How often the supervisor looks at the executors' progress.
const POLL_US: u64 = 2_000;
/// How long an executor may be at a call that has a deadline before the
/// supervisor makes sure that it has a scheduling context to go on with:
/// longer than any deadline a program asks for.
const RESTORE_US: u64 = 2 * SOON_US;
/// How long a call may take once its deadline has passed, in seconds.
const STUCK_S: u64 = 5;
/// The most of the time between two of the supervisor's looks that counts
/// towards [`STUCK_S`], in microseconds. A longer gap means that the
/// supervisor didn't run either: the host stalled the whole machine, which
/// the host tool's silence check covers, and no call is stuck for it.
const MAX_LOOK_US: u64 = 100_000;
/// How many debug faults of a program's victims are answered. The
/// supervisor then unsets their breakpoints and stops their stepping.
const STEPS: u32 = 64;
/// How many of a program's faults of other kinds, unknown system calls
/// aside, how many of its timeout faults, and how many of the pool's
/// messages.
const ANSWERS: u32 = 64;
/// One page request in this many is failed, and one more left unanswered.
const PAGES_IN: u32 = 8;

/// How far one executor is.
#[derive(Clone, Copy)]
struct Progress {
    done: bool,
    /// [`word::AT`], and for how long the supervisor has seen it there, in
    /// counts, each look adding at most [`MAX_LOOK_US`].
    at: u64,
    waited: u64,
}

/// What the supervisor has counted in this program.
struct Watch<'p> {
    p: &'p Program,
    check: u64,
    progress: [Progress; 3],
    debug_faults: u32,
    faults: u32,
    timeouts: u32,
    messages: u32,
    /// Page requests and memory requests seen.
    pages: u32,
    requests: u32,
    /// The faults that reached it, by kind.
    kinds: [u64; FAULT_KINDS.len()],
    /// Its own calls while it watches, for coverage.
    tally: Tally,
    /// Whether a call of the program's may have sent a victim into the
    /// library's code with registers of its own choosing.
    meddles: bool,
}

/// `us` microseconds from now.
fn after_us(us: u64) -> u64 {
    count().saturating_add(us.saturating_mul(frequency()) / 1_000_000)
}

/// Watches until every executor has finished (module docs).
pub fn until_done(lab: &mut Lab<'_>, w: &mut World, p: &Program, check: u64) {
    own_records(lab, w, p);
    let mut last = count();
    let marks = p.may_mark_calls_only();
    let mut s = Watch {
        p,
        check,
        progress: [Progress {
            done: false,
            at: 0,
            waited: 0,
        }; 3],
        debug_faults: 0,
        faults: 0,
        timeouts: 0,
        messages: 0,
        pages: 0,
        requests: 0,
        kinds: [0; FAULT_KINDS.len()],
        tally: Tally::default(),
        meddles: p
            .records()
            .iter()
            .filter_map(|r| r.method())
            .any(|m| matches!(m.name, "write_registers" | "write_memory" | "map")),
    };
    loop {
        let now = count();
        let step = (now - last).min(MAX_LOOK_US * frequency() / 1_000_000);
        last = now;
        let mut left = false;
        for (e, at) in w.executors.iter().zip(&mut s.progress) {
            if let Some(e) = e.as_ref().filter(|_| !at.done) {
                left = true;
                look(p, e, at, step, marks);
            }
        }
        if !left {
            for (to, n) in lab.faults.iter_mut().zip(s.kinds) {
                *to += n;
            }
            lab.tally.add(&s.tally);
            return;
        }
        let r = Slot(w.replies.get(w.reply).map_or(0, |r| r.address));
        match endpoint::Calls::recv(&lab.endpoint, r, &[], Some(after_us(POLL_US))) {
            Ok(d) => s.message(lab, w, d.badge, d.data.as_slice()),
            Err(e) if matches!(e.rpc(), Some(RpcError::DeadlinePassed(_))) => {}
            Err(e) => finding!("the supervisor's receive failed: {e:?}"),
        }
    }
}

/// Looks at one executor, `step` counts after the last look: cancels a
/// wait that has no deadline, gives the executor its context back if it may
/// have given it up (`marks`), and reports a call that doesn't end.
fn look(p: &Program, e: &Made, s: &mut Progress, step: u64, marks: bool) {
    let at = e.word(word::AT);
    if at != s.at {
        (s.at, s.waited) = (at, 0);
        return;
    }
    let Some(r) = p.records().get((at as usize).wrapping_sub(1)) else {
        return;
    };
    s.waited += step;
    let waited = s.waited;
    if waited > STUCK_S * frequency() {
        let m = r.method();
        finding!(
            "stuck: {}/{} hasn't returned for {STUCK_S} s, record {}",
            m.map_or("", |m| m.interface_name),
            m.map_or("", |m| m.name),
            at - 1
        );
    }
    let past = |us: u64| waited > us * frequency() / 1_000_000;
    let for_ever = r.waits_for_ever();
    if for_ever && past(POLL_US) {
        match thread::Calls::cancel(&e.thread()) {
            Ok(()) => {}
            // The call has returned meanwhile, or is yet to wait.
            Err(e) if matches!(e.app(), Some(thread::errors::Error::InvalidArgument(_))) => {}
            Err(e) => finding!("canceling an executor's wait failed: {e:?}"),
        }
    }
    // After the cancel, so that a receive that waits on a calls-only
    // endpoint has ended: bound to a thread that still waits there, the
    // context would only be given up again.
    if marks && past(if for_ever { POLL_US } else { RESTORE_US }) {
        restore(e);
    }
}

/// Binds an executor's own scheduling context to it again, if it gave it up
/// (module docs). It is busy while the executor has it, or runs on a
/// caller's.
fn restore(e: &Made) {
    match thread::Calls::bind_context(&e.thread(), e.context().slot()) {
        Ok(()) => {}
        Err(e) if matches!(e.app(), Some(thread::errors::Error::Busy(_))) => {}
        Err(e) => finding!("an executor's context can't be bound to it again: {e:?}"),
    }
}

/// Answers whatever the current reply object holds, with an empty message.
/// Nothing, if what came was no call.
/// Each reply is counted in `t`, for coverage: the supervisor's replies are
/// `reply/reply`'s calls that return ok.
fn answer(w: &World, t: &mut Tally) {
    if let Some(r) = w.replies.get(w.reply) {
        let r = Reply::from(Slot(r.address));
        let a = reply::Calls::reply(&r, &reply::plain::Message::default());
        note(t, ("reply", "reply"), &a);
    }
}

/// Leaves the thread that made the last call stopped: it keeps the reply
/// object. The last object is never left, so there is always one to receive
/// with.
fn leave(w: &mut World, t: &mut Tally) {
    if w.reply + 1 < w.replies.len() {
        w.reply += 1;
    } else {
        answer(w, t);
    }
}

impl Watch<'_> {
    /// Counts a fault of `fault`'s kind.
    fn count(&mut self, fault: &Fault) {
        let i = usize::from(fault.method()).wrapping_sub(1);
        if let Some(n) = self.kinds.get_mut(i) {
            *n += 1;
        }
    }

    /// Judges and answers one message, by its badge.
    fn message(&mut self, lab: &mut Lab<'_>, w: &mut World, from: u64, data: &[u8]) {
        let n = from as u8 as usize;
        match from & !0xffff_ffff {
            badge::EXECUTOR => self.executor(w, n, data),
            badge::VICTIM => self.victim(w, n, data),
            badge::PAGER => self.page_request(lab, w, data),
            badge::POOL => {
                if (from == badge::POOL || from == badge::STARVED)
                    && let Some(r) = kmsg::decode_memory_request(data)
                {
                    self.memory_request(lab, w, r, from == badge::STARVED);
                    return;
                }
                if let Some((site, fault)) = kmsg::decode_fault(data)
                    && !exited(&site)
                {
                    self.count(&fault);
                }
                self.messages += 1;
                if self.messages <= ANSWERS {
                    answer(w, &mut self.tally);
                } else {
                    leave(w, &mut self.tally);
                }
            }
            _ if from == w.worker.badge() => {
                panic!(
                    "the executors' first thread faulted: {:?}",
                    kmsg::decode_fault(data)
                )
            }
            // The victims' first thread, which a random call has woken.
            _ => leave(w, &mut self.tally),
        }
    }

    /// Executor `n` has faulted: it should be its exit.
    fn executor(&mut self, w: &mut World, n: usize, data: &[u8]) {
        let Some((site, fault)) = kmsg::decode_fault(data) else {
            finding!("a fault message that doesn't decode, from an executor");
        };
        let Some(Some(e)) = w.executors.get(n) else {
            finding!("a fault from executor {n}, which isn't there");
        };
        if !is_exit(site.esr) {
            finding!(
                "an executor faulted: {fault:x?} at {:#x}, record {}",
                site.pc,
                e.word(word::AT).wrapping_sub(1)
            );
        }
        let x = match thread::Calls::read_registers(&e.thread()) {
            Ok(r) => r.x,
            Err(e) => finding!("an executor's registers can't be read: {e:?}"),
        };
        match x[0] {
            FINISHED => {}
            PANIC => self.panicked(w, x[1], x[2]),
            status => panic!("an executor exited with {status:#x}"),
        }
        if let Some(s) = self.progress.get_mut(n) {
            s.done = true;
        }
        judge(self.p, n, e);
        leave(w, &mut self.tally);
    }

    /// An executor panicked, with its message at `at`.
    fn panicked(&self, w: &World, at: u64, len: u64) {
        let length = len.min(aspis_rt::exit::MESSAGE_LEN as u64) as u16;
        let text = match space::Calls::read_memory(&w.worker.address_space(), at, length) {
            Ok(r) => r,
            Err(e) => panic!("a worker panicked, and its message can't be read: {e:?}"),
        };
        let text = core::str::from_utf8(text.data.as_slice()).unwrap_or("not UTF-8");
        if self.check != check::PANIC || !text.ends_with(check::MESSAGE) {
            panic!("a worker panicked: {text}");
        }
        print!("fuzz: heard a worker's panic: {text}");
    }

    /// A page request for the pool's pager (module docs). It is one-way:
    /// the answer goes through the pager object, never as a reply. A refusal
    /// says nothing, since the random calls may have destroyed the object.
    fn page_request(&mut self, lab: &mut Lab<'_>, w: &World, data: &[u8]) {
        let Some(r) = kmsg::decode_page_request(data) else {
            finding!("a page request that doesn't decode");
        };
        let Some(p) = w.pager else {
            finding!("a page request, and the program has no pager");
        };
        let pager = PagerObject::from(Slot(p));
        self.pages += 1;
        // The request names octets, the pager's calls pages.
        let first = r.offset / 4096;
        let pages = u64::from(r.length)
            .min(SOURCE_PAGES)
            .min(WINDOW_PAGES.saturating_sub(first))
            .max(1);
        match self.pages % PAGES_IN {
            0 => {}
            1 => {
                // Any interface's error key but the kernel's fault's.
                let key = pager_object::plain::FailKey {
                    w0: u64::from_be_bytes(*b"aspis.fu"),
                    w4: 1 << 32,
                    ..Default::default()
                };
                let f = pager_object::Calls::fail(&pager, first, pages, key);
                note(&mut lab.tally, ("pager_object", "fail"), &f);
            }
            _ => {
                let s = pager_object::Calls::supply(&pager, first, pages, lab.source);
                note(&mut lab.tally, ("pager_object", "supply"), &s);
            }
        }
    }

    /// A memory request: the starved job's, or one from whichever of the
    /// pool's jobs a call pointed at the pool's endpoint (module docs). That
    /// request doesn't say which job sent it, and an answer to the others is
    /// refused, so a lend to a job whose answer is refused is taken back at
    /// once: no job but the one that asked keeps the root job's pages.
    fn memory_request(
        &mut self,
        lab: &mut Lab<'_>,
        w: &World,
        r: kmsg::MemoryRequest,
        starved: bool,
    ) {
        self.requests += 1;
        let lend = self.requests % 2 == 1;
        let pool = [Some(w.arena), w.child_job, Some(w.victims_job)];
        let jobs = if starved {
            [w.starved, None, None]
        } else {
            pool
        };
        for j in jobs.into_iter().flatten() {
            let pages = u64::from(r.pages);
            let lent = lend && {
                let l = job::Calls::lend(&lab.job, j.slot(), job::types::Unit::PAGES, pages, 0);
                note(&mut lab.tally, ("job", "lend"), &l);
                l.is_ok()
            };
            let answer = if lent {
                job::types::Answer::LENT
            } else {
                job::types::Answer::REFUSED
            };
            // Through the job's job-memory capability, one time in two, as
            // a memory server holds it.
            let memory = if starved {
                w.starved_memory
            } else if j.address() == w.arena.address() {
                w.job_memory
            } else {
                0
            };
            let ok = if memory != 0 && self.requests % 4 < 2 {
                let jm = JobMemory::from(Slot(memory));
                let answer = job_memory::types::Answer(answer.0);
                let a = job_memory::Calls::answer(&jm, u64::from(r.seq), answer);
                note(&mut lab.tally, ("job_memory", "answer"), &a);
                a.is_ok()
            } else {
                let a = job::Calls::answer(&j, u64::from(r.seq), answer);
                note(&mut lab.tally, ("job", "answer"), &a);
                a.is_ok()
            };
            if ok {
                return;
            }
            if lent {
                let t = job::Calls::take_back(&j, job::types::Unit::PAGES, pages);
                note(&mut lab.tally, ("job", "take_back"), &t);
            }
        }
    }

    /// Victim `n` has faulted (module docs).
    fn victim(&mut self, w: &mut World, n: usize, data: &[u8]) {
        let Some((site, fault)) = kmsg::decode_fault(data) else {
            finding!("a fault message that doesn't decode, from a victim");
        };
        if !exited(&site) {
            self.count(&fault);
        }
        let library = (LIBRARY_BASE..ENVIRONMENT_BASE).contains(&site.pc);
        let go_on = match fault {
            Fault::Capability { .. } => {
                finding!("a capability fault, which nothing raises: {fault:x?}")
            }
            Fault::UnknownSyscall { number } if library && !self.meddles => {
                finding!("an unknown system call from the library's code: {number:#x}")
            }
            Fault::UnknownSyscall { .. } => true,
            Fault::Timeout { .. } | Fault::ContextWithdrawn { .. } => {
                self.timeouts += 1;
                self.timeouts <= ANSWERS
            }
            Fault::Debug { .. } => {
                self.debug_faults += 1;
                if self.debug_faults == STEPS
                    && let Some(Some(v)) = w.victim_threads.get(n)
                {
                    disarm(v.thread());
                }
                self.debug_faults <= STEPS
            }
            _ if exited(&site) => false,
            _ => {
                self.faults += 1;
                self.faults <= ANSWERS
            }
        };
        if go_on {
            answer(w, &mut self.tally);
        } else {
            leave(w, &mut self.tally);
        }
    }
}

/// Whether a fault at `site` is an exit.
fn exited(site: &Site) -> bool {
    is_exit(site.esr)
}

/// Unsets a victim's breakpoints and watchpoints, and stops its stepping.
/// Its job may have ended, so an error says nothing.
fn disarm(t: Thread) {
    for number in 0..16 {
        for kind in [
            thread::types::DebugKind::BREAKPOINT,
            thread::types::DebugKind::WATCHPOINT,
        ] {
            let _ = thread::Calls::unset_breakpoint(&t, kind, number);
        }
    }
    let _ = thread::Calls::configure_single_stepping(&t, 0);
}

/// Reports what an executor found wrong, if anything.
fn judge(p: &Program, n: usize, e: &Made) {
    let place = e.word(word::PLACE);
    let method = p.records().get(place as usize).and_then(|r| r.method());
    if let Some(why) = Why::of(e.word(word::WHY)) {
        finding!(
            "{} {}/{}: {:#x}, executor {}, record {place}",
            why.text(),
            method.map_or("", |m| m.interface_name),
            method.map_or("", |m| m.name),
            e.word(word::DETAIL),
            n + 1
        );
    }
}

/// The supervisor's side of a program: the global methods' hostile calls,
/// each of which the kernel must refuse (`aspis_kfuzz::hostile`).
struct Hostile<'a, 'b> {
    lab: &'a Lab<'b>,
    w: &'a World,
    place: usize,
}

impl Env for Hostile<'_, '_> {
    /// The seeds the supervisor's records name: the pool's jobs, which its
    /// lends and take-backs move memory to and from. It names no other.
    fn seed(&self, s: Seed) -> u64 {
        match s {
            Seed::Job => self.w.arena.address(),
            Seed::JobChild => self.w.child_job.map_or(0, |j| j.address()),
            Seed::JobVictims => self.w.victims_job.address(),
            Seed::JobMemory => self.w.job_memory,
            _ => 0,
        }
    }

    fn page(&self, w: Window, offset: u64) -> u64 {
        self.w.page(w, offset)
    }

    fn deadline(&self, us: u64) -> u64 {
        after_us(us)
    }

    fn own(&self, o: Own) -> u64 {
        self.lab.broken_with.get(o as usize).copied().unwrap_or(0)
    }

    /// The legal values the supervisor has. It names no device memory
    /// here, so some calls have two things wrong.
    fn good(&self, m: &Method, i: usize) -> u64 {
        let Some((name, _)) = m.operand(i) else {
            return 0;
        };
        match (name, m.interface) {
            ("target", kind::JOB) => self.lab.job.address(),
            ("target", kind::JOB_MEMORY) => self.lab.root_memory,
            ("target", kind::INTERRUPT_CONTROL) => self.lab.interrupt_control,
            ("target", kind::BOOT_FRAMEBUFFER) => self.lab.boot_framebuffer.unwrap_or(0),
            ("target", kind::DEVICE) => self.lab.device_control,
            ("space", _) => self.lab.space.address(),
            ("piece", _) => self.own(Own::Ram),
            ("size_bits", _) => 12,
            ("pages" | "rights", _) => 1,
            // A shared interrupt, and one vector for core 0.
            ("intid", _) => 1019,
            ("count", _) => 1 << 32 | 1,
            // Requester 8 (`aspis_kfuzz::hostile`), and a device's size.
            ("first" | "last" | "requester", kind::DEVICE) => 8,
            ("bits", kind::DEVICE) => 15,
            ("memory", kind::DEVICE) => self.lab.bank.dma.slot,
            _ => 0,
        }
    }
}

impl Machine for Hostile<'_, '_> {
    fn call(
        &mut self,
        m: &'static Method,
        target: u64,
        words: &[u64; MAX_WORDS],
        outs: &mut [u64; MAX_OUTS],
    ) -> Option<u64> {
        // SAFETY: `MAX_OUTS` is the most words of any method's result. The
        // kernel refuses a global call, whatever state it is in
        // (`aspis_kfuzz::hostile`), so nothing changes; a lend or a
        // take-back moves the root job's memory to or from the pool's jobs,
        // which the teardown gives back.
        let word = unsafe { raw::call(m.interface, m.major, m.index, target, words, outs) }.ok();
        if word == Some(0) && rows::class(m) == Class::Global {
            finding!(
                "a global call that must be refused returned ok: {}/{}, record {}",
                m.interface_name,
                m.name,
                self.place
            );
        }
        word
    }

    fn put(&mut self, offset: usize, word: u64) {
        if let Some(p) = Page::current() {
            p.write_word(offset, word);
        }
    }

    fn audit(&mut self, _: bool) {}

    fn begin(&mut self, place: usize) {
        self.place = place;
    }

    fn count(&mut self) -> u64 {
        count()
    }

    fn frequency(&mut self) -> u64 {
        frequency()
    }

    /// Raises the pool's interrupt as its device would. The status says
    /// nothing of the kernel: the trap's SPI_PEND and MSI_WRITE refuse
    /// only what the supervisor never names.
    fn raise(&mut self, op: Op) {
        match op {
            Op::RaiseSpi => {
                aspis_rt::testing::raise_spi(crate::world::POOL_SPI);
            }
            Op::RaiseMsi => {
                if let Some(h) = self.w.msi {
                    aspis_rt::testing::raise_msi(h);
                }
            }
            Op::Call(_) => {}
        }
    }
}

/// Makes the supervisor's own records.
fn own_records(lab: &mut Lab<'_>, w: &World, p: &Program) {
    let none = Audit {
        spacing: 0,
        offset: 0,
    };
    let mut tally = Tally::default();
    let end = {
        let mut h = Hostile { lab, w, place: 0 };
        let env = Hostile { lab, w, place: 0 };
        exec::run(p, 0, none, &env, &mut h, &mut tally)
    };
    lab.tally.add(&tally);
    if let Err(f) = end {
        let m = p.records().get(f.place).and_then(|r| r.method());
        finding!(
            "{} {}/{}: {:#x}, the supervisor, record {}",
            f.why.text(),
            m.map_or("", |m| m.interface_name),
            m.map_or("", |m| m.name),
            f.detail,
            f.place
        );
    }
}
