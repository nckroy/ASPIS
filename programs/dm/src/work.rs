// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worker: one pass of all that has come, and then one wait. What a key, a
//! line or an answer means is decided by `aspis-dm`; here it is only handed on.

use alloc::vec::Vec;

use aspis_boot::env;
use aspis_crypto::stack;
use aspis_dm::ahead;
use aspis_dm::dm::{Cx, Dm};
use aspis_dm::limits::{AHEAD_AT, BATCH, DATE, NO_DATE};
use aspis_driver::{Process, sleep_ms};
use aspis_log::fixed;
use aspis_login::pad::{Call, What};
use aspis_rt::buffer::Page;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Copier;
use aspis_session::{Long, Rt, Space, Turn};
use zeroize::Zeroize;

use crate::binder::{self, Done, Ends, Heard, Task};
use crate::glass::Glass;
use crate::person;
use crate::served::{self, Both, Runtime, TURN};
use crate::shared::{HEAP, PAGE, WORKS, buffer, now, ring, room};
use crate::waker::{SET_BITS, Streams};

/// The thread's stack, of which a page has memory only once it is used. The pads
/// and the server's tables are moved on it. No run has used more than 727 KiB, so
/// more than a third is free.
pub const STACK: u64 = 1_280 << 10;
/// How much of it is overwritten after each turn: a key or a line was on it.
const WIPED: usize = 32 << 10;
/// A change of a picture, with its header.
const REQUEST: u64 = BATCH as u64 + PAGE;
/// How long dm waits for its first screen before it gives up. The root server
/// starts it after Display SVG.
const FIRST_SCREEN: u64 = 60_000_000_000;

const SECOND: u64 = 1_000_000_000;

/// The bar's time.
struct Clock {
    /// A date, and when it was so.
    known: Option<(i64, u64)>,
    is_asked: bool,
    /// When the date is asked for next, and when the bar changes next.
    ask_at: u64,
    shows_at: u64,
}

/// The sessions that dm asks for before a shell does.
struct Ahead {
    since: u64,
    /// How often they were asked for.
    asked: usize,
    /// Whether the console's window was opened, if it is to be. **Once:** whoever
    /// closes it doesn't get it back.
    has_log: bool,
}

impl Ahead {
    /// When they are asked for next.
    fn next(&self) -> Option<u64> {
        Some(self.since.saturating_add(*AHEAD_AT.get(self.asked)?))
    }
}

struct Worker<'s> {
    dm: Dm,
    glass: Glass<'s>,
    server: alloc::boxed::Box<Runtime<'s>>,
    both: Both<'s>,
    ends: Ends,
    clock: Clock,
    /// Of the login that there is.
    ahead: Option<Ahead>,
    /// A call of the pad's for which there was no room.
    call: Option<Call>,
    kernel: Rt,
    space: &'s Space,
}

/// The worker's work. It returns to nobody.
pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    assert!(HEAP.inner().claim(WORKS), "no heap for windows");
    let log = p.log();
    person::begins(&log);
    #[cfg(aspis_test_build)]
    crate::planted::asked(p);
    let caller = p.caller;
    let set = p.make(Object::WaitSet(SET_BITS));
    let long = Long {
        copier: Copier::new(p.addresses(2)),
        // Events come 16 at a time, in a message.
        answer: &mut [],
        out: Some({
            let room = room(p, REQUEST);
            buffer(caller, room)
        }),
    };
    let streams = Streams::new(set, bell);
    let mut glass = Glass::new(caller, p.named("screen"), streams, long);
    let ends = binder::start(p, bell);
    let (server, both) = served::start(p);
    let over = now().saturating_add(FIRST_SCREEN);
    let (size, console) = loop {
        match glass.open() {
            Some(screen) => break screen,
            None if now() < over => sleep_ms(20),
            None => panic!("no screen"),
        }
    };
    let mut dm = person::dm(&mut glass, size, console);
    // How large all letters are: `aspis_dm::look::SIZE`, or in a test image the
    // kernel's argument `root.dm.letters`. A production build doesn't read that.
    #[cfg(aspis_test_build)]
    if let Ok(size) = p.text("letters").parse() {
        dm.set_letters(size);
    }
    let run = env::get(p.start.environment(), env::RUN);
    if run.is_some_and(|run| run != b"1") {
        dm.has_started_again();
    }
    let mut worker = Worker {
        dm,
        glass,
        server,
        both,
        ends,
        clock: Clock {
            known: None,
            is_asked: false,
            ask_at: 0,
            shows_at: 0,
        },
        ahead: None,
        call: None,
        kernel: caller.kernel,
        space: caller.space,
    };
    p.ready();
    fixed!(log, INFO, "ready");
    #[cfg(aspis_test_build)]
    let mut measures = crate::measures::Measures::new(p);

    let mut buf: Vec<u8> = alloc::vec![0; TURN];
    loop {
        let until = worker.pass();
        // Before the wait, which can be long: what was typed, and what of it was
        // sent to be drawn.
        if wipes() {
            worker.glass.forgets();
            wipe(&mut []);
        }
        #[cfg(aspis_test_build)]
        let until = until.into_iter().chain(measures.turn()).min();
        let until = until.map(|ns| caller.timing.counts(ns));
        let turn = worker.server.turn_until(&mut worker.both, &mut buf, until);
        if let Turn::Stop(why) = turn {
            panic!("the server stopped: {why:?}");
        }
        if wipes() {
            wipe(&mut buf);
        }
    }
}

/// False if a test wants to find what was typed in this program's memory.
fn wipes() -> bool {
    #[cfg(aspis_test_build)]
    let leaves = crate::planted::leaves();
    #[cfg(not(aspis_test_build))]
    let leaves = false;
    !leaves
}

/// Overwrites what a key or a line was in.
fn wipe(buf: &mut [u8]) {
    buf.zeroize();
    if let Some(page) = Page::current() {
        page.clear_message();
    }
    stack::wiped::<WIPED, _>(|| ());
}

impl Worker<'_> {
    /// All that has come, and all that follows from it. When something is due
    /// next, in nanoseconds.
    fn pass(&mut self) -> Option<u64> {
        self.reopen();
        self.glass.listen(false);
        while let Some(heard) = self.glass.hears() {
            self.with(|dm, cx| dm.hear(cx, heard));
        }
        self.takes_answers();
        self.settles();
        self.both.0.after(self.server.split().0);
        if let Some(pad) = self.both.0.takes_log_out() {
            self.with(|dm, cx| dm.shell_logs_out(cx, pad));
        }
        self.tells_time();
        let next = self.with(|dm, cx| dm.turn(cx));
        self.gives_calls();
        let ahead = self.binds_ahead();
        // A logout ends what the programs of the login had, and waits for none.
        self.settles();
        self.gives_jobs();
        self.both.0.ring();
        let due = [
            next,
            ahead,
            self.both.0.errands.next_time(),
            Some(self.clock.shows_at),
            (!self.clock.is_asked).then_some(self.clock.ask_at),
            self.glass.next(),
        ];
        due.into_iter().flatten().min()
    }

    fn settles(&mut self) {
        let (core, port) = self.server.split();
        self.both.0.settles(core, port);
    }

    fn with<R>(
        &mut self,
        does: impl FnOnce(&mut Dm, &mut Cx<'_, Glass<'_>, crate::served::Sessions>) -> R,
    ) -> R {
        let mut cx = Cx {
            now: now(),
            display: &mut self.glass,
            pads: &mut *self.both.0.pads,
            sessions: &mut *self.both.0.errands,
        };
        does(&mut self.dm, &mut cx)
    }

    /// The screen of Display SVG's next run, if this one's has ended.
    fn reopen(&mut self) {
        if let Some((size, console)) = self.glass.open() {
            self.with(|dm, cx| dm.reopened(cx, size, console));
        }
    }

    // ---- The other thread ------------------------------------------------

    fn takes_answers(&mut self) {
        while let Some(heard) = self.ends.heard.receive() {
            self.with(|dm, cx| match heard {
                Heard::Said(number, said) => dm.answered(cx, number, said),
                Heard::Over(login, over) => dm.is_over(cx, login, over),
            });
        }
        while let Some(done) = self.ends.done.receive() {
            let Done {
                number,
                outcome,
                empty,
                closed,
                date,
            } = done;
            if let Some(slot) = empty {
                self.space.free(slot);
            }
            if let Some(slot) = closed {
                self.space.discard(&self.kernel, slot);
            }
            if let Some(date) = date {
                let now = now();
                self.clock.is_asked = false;
                self.clock.known = date.or(self.clock.known);
                let after = if date.is_some() { DATE } else { NO_DATE };
                self.clock.ask_at = now.saturating_add(after);
                self.clock.shows_at = now;
            }
            self.both.0.errands.done(now(), number, outcome);
        }
    }

    /// What the pad asks goes to the other thread. **A try that nobody waits for
    /// any more isn't made,** if it hasn't gone yet.
    fn gives_calls(&mut self) {
        while let Some(call) = self.call.take().or_else(|| self.dm.next_call()) {
            let is_try = matches!(call.what, What::LogIn { .. } | What::First { .. });
            if is_try && !self.dm.waits_for(call.number) {
                continue;
            }
            // If there is no room, the answer to another call wakes this thread.
            self.call = self.ends.calls.send(call).err();
            ring(&self.kernel, self.ends.bell);
            if self.call.is_some() {
                break;
            }
        }
    }

    fn gives_jobs(&mut self) {
        while let Some(job) = self.both.0.next_job(now()) {
            let Some(to) = self.space.alloc() else {
                panic!("no slot for a session");
            };
            let task = Task { job, to };
            assert!(self.ends.tasks.send(task).is_ok(), "one job at a time");
            ring(&self.kernel, self.ends.bell);
        }
    }

    /// Has the sessions bound that nearly every shell asks for first, and opens the
    /// console's window for whoever may see the log. When it has something to do
    /// next.
    fn binds_ahead(&mut self) -> Option<u64> {
        let errands = &mut *self.both.0.errands;
        if !errands.is_logged_in() {
            self.ahead = None;
            return None;
        }
        let now = now();
        // A trial has that window from its start.
        let is_trial = self.dm.person().is_trial();
        let ahead = self.ahead.get_or_insert(Ahead {
            since: now,
            asked: 0,
            has_log: is_trial,
        });
        if ahead.next().is_some_and(|at| at <= now) {
            ahead.asked += 1;
            let log = (!ahead.has_log).then(ahead::log);
            for wanted in ahead::all().chain(log) {
                let _ = errands.expect(wanted);
            }
        }
        let next = ahead.next();
        if !ahead.has_log && errands.has(&ahead::log()) {
            ahead.has_log = true;
            self.dm.opens_log();
        }
        next
    }

    // ---- The time --------------------------------------------------------

    fn tells_time(&mut self) {
        let now = now();
        let clock = &mut self.clock;
        if now >= clock.ask_at && !clock.is_asked {
            clock.is_asked = self.both.0.errands.ask_own(()).is_ok();
            // If there is no room for it, in a while.
            clock.ask_at = now.saturating_add(NO_DATE);
        }
        if now >= clock.shows_at {
            let date = clock.known.map(|(date, at)| {
                let since = now.saturating_sub(at) / SECOND;
                date.saturating_add_unsigned(since)
            });
            let next = self.dm.set_date(date);
            clock.shows_at =
                next.map_or(u64::MAX, |s| now.saturating_add(s.saturating_mul(SECOND)));
        }
    }
}
