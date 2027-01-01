// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's first thread without a screen: the pads, whose server is `aspis-dm`'s
//! own, and one person's hands. Whatever waits here serves meanwhile
//! ([`Desk::wait`]).

use alloc::{borrow::ToOwned, boxed::Box, string::String, vec, vec::Vec};

use aspis_call::authorize::Bootstrap;
use aspis_call::loans::Loan;
use aspis_dm::{
    errands::{Cause, Errands, Outcome, What},
    pads::{For, Pads},
    serve::{ANSWERS, Around, LIMITS, LONGEST_ANSWER, LONGEST_REQUEST, POINTS, PadServer, SERVED},
};
use aspis_driver::{Process, limit};
use aspis_interfaces::aspis::{base::v1 as base, directory::v1 as directory};
use aspis_pad::{copied::Copied, taste::Action, transcript::Who as Writer, view::Size};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_rt::window::Copier;
use aspis_session::{Kernel, LongParts, Parts, Rt, Server, Space, Turn};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::error::LocalError;

use crate::errands::{Done, Ends, Grants, Task, Who, begin};
use crate::node::buffers;

const PAGE: u64 = 4_096;
const MS: u64 = 1_000_000;
/// The pad that a person sees at 1024 by 768.
const SIZE: Size = Size {
    columns: 100,
    rows: 40,
};
/// The slots of the thread that binds: a session for each kept one, and a few.
const BINDS: u64 = 96;
/// How long a line may take, on a machine many times slower than ours.
pub const LINE_MS: u64 = 60_000;
/// The longest that a turn waits: something in the play may be due.
const TURN: u64 = 20 * MS;
/// How long dm waits here for a manager that is silent. It has 5 s in earnest.
const SILENT: u64 = 300 * MS;

pub fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// What dm's pads need of the kernel.
struct Points<'s> {
    kernel: Rt,
    space: &'s Space,
    points: [CSlot; POINTS],
}

impl Points<'_> {
    fn at(&self, place: usize) -> CSlot {
        self.points[place]
    }
}

impl Around<CSlot> for Points<'_> {
    fn now(&self) -> u64 {
        now()
    }

    fn copy(&self, place: usize) -> Result<CSlot, LocalError> {
        let from = self.at(place);
        self.space
            .fill(&self.kernel, |to| self.kernel.copy(from, to, Rights::READ))
    }

    fn second(&self, copy: &CSlot) -> Result<CSlot, LocalError> {
        self.space
            .fill(&self.kernel, |to| self.kernel.copy(*copy, to, Rights(15)))
    }

    fn ring(&self, place: usize) {
        assert!(
            self.kernel.advance(self.at(place)),
            "a program's eventcount"
        );
    }

    fn renew(&self, place: usize) {
        assert!(self.kernel.revoke(self.at(place)), "it isn't taken back");
    }
}

/// When the person stops a line.
#[derive(Clone, Copy)]
pub enum Stops {
    /// So many lines are there.
    After(usize),
    /// One of its calls waits for just that.
    InACall,
}

type Runtime<'s> = Server<'s, Rt, Bootstrap, 17, 18, 84, 0, 136, 0>;

pub struct Desk<'s> {
    server: Box<Runtime<'s>>,
    pads: PadServer<'static, CSlot, (), Points<'s>>,
    buf: Vec<u8>,
    ends: Ends,
    /// Wakes the thread that binds.
    bell: CSlot,
    kernel: Rt,
    space: &'s Space,
    log: aspis_driver::Log,
    /// Who is logged in.
    who: Who,
    /// The managers that give no answer: that of the names, and the node's.
    pub silent: [bool; 2],
    /// The job for one of those, and when it is over.
    held: Option<(u64, u64)>,
    pub pad: u32,
}

impl<'s> Desk<'s> {
    /// Who is logged in gets the sessions that these `grants` give.
    pub fn new(p: &mut Process<'s, '_>, bell: CSlot, grants: Grants) -> Desk<'s> {
        let caller = p.caller;
        let own = p.make(Object::Eventcount);
        let Some(slots) = caller.space.with(|s| s.split_off(BINDS)) else {
            panic!("no {BINDS} slots, of {}", caller.space.available());
        };
        let ends = begin(slots, caller.timing, grants, [bell, own]);
        // Nothing here is ever given back.
        let buffers = Vec::leak(buffers(p, ANSWERS.total, LONGEST_ANSWER));
        let loans = Vec::leak(vec![Loan::Free; buffers.len()]);
        let parts = Parts {
            endpoint: p.named("main"),
            reply: p.make(Object::Reply),
            limits: LIMITS,
            epoch: p.run,
            served: &SERVED,
            long: Some(LongParts {
                copier: Copier::new(p.addresses(LONGEST_REQUEST.div_ceil(PAGE) + 1)),
                room: Vec::leak(vec![0; LONGEST_REQUEST as usize]),
                buffers,
                loans,
                shares: ANSWERS,
            }),
        };
        let mut server = match Runtime::start(parts, caller, Bootstrap) {
            Ok(s) => Box::new(s),
            Err(e) => panic!("the server doesn't start: {e:?}"),
        };
        let minter: CSlot = {
            let (core, port) = server.split();
            match core.issue_minter(port) {
                Ok(m) => m.cap,
                Err(e) => panic!("no grant minter: {e:?}"),
            }
        };
        if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
            panic!("announce: {e:?}");
        }
        let Ok(errands) = Errands::new() else {
            panic!("no memory for questions");
        };
        let points = Points {
            kernel: caller.kernel,
            space: caller.space,
            points: [(); POINTS].map(|()| p.make(Object::Eventcount)),
        };
        let pads = PadServer::new(
            Box::leak(Box::new(Pads::new())),
            Box::leak(Box::new(errands)),
            points,
        );
        Desk {
            server,
            pads,
            buf: vec![0; LONGEST_ANSWER as usize + PAGE as usize],
            ends,
            bell: own,
            kernel: caller.kernel,
            space: caller.space,
            log: p.log(),
            who: Who::Administrator,
            silent: [false; 2],
            held: None,
            pad: 0,
        }
    }

    /// Serves until this is so, for `ms` at most. Whether it is.
    pub fn wait(&mut self, ms: u64, mut is_so: impl FnMut(&Self) -> bool) -> bool {
        let over = now().saturating_add(ms * MS);
        loop {
            if is_so(self) {
                return true;
            }
            let at = now();
            if at >= over {
                return false;
            }
            self.turn(over.min(at + TURN));
        }
    }

    fn turn(&mut self, until: u64) {
        let until = match time::to_counts(until) {
            Ok(count) => count,
            Err(e) => panic!("no clock: {e:?}"),
        };
        match self
            .server
            .turn_until(&mut self.pads, &mut self.buf, Some(until))
        {
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        let (core, port) = self.server.split();
        self.pads.settles(core, port);
        self.pads.after(core);
        if self.pads.takes_log_out().is_some() {
            self.pads.log_out();
        }
        self.follows();
    }

    /// What dm does after whatever happened.
    fn follows(&mut self) {
        while let Some(done) = self.ends.1.receive() {
            let Done {
                number,
                outcome,
                empty,
                closed,
            } = done;
            if let Some(slot) = empty {
                self.space.free(slot);
            }
            if let Some(slot) = closed {
                self.space.discard(&self.kernel, slot);
            }
            self.pads.errands.done(now(), number, outcome);
        }
        if let Some((number, at)) = self.held
            && now() >= at
        {
            self.held = None;
            let outcome = Outcome::Refused(Cause::NoAnswer);
            self.pads.errands.done(now(), number, outcome);
        }
        self.pads.ring();
        while let Some(job) = self.pads.errands.next_job(now()) {
            let [names, node] = self.silent;
            let is_silent = match &job.what {
                What::Bind(w) if [directory::ID, base::ID].contains(&w.interface) => names,
                What::Bind(_) => node,
                _ => false,
            };
            if is_silent {
                self.held = Some((job.number, now() + SILENT));
                continue;
            }
            let Some(to) = self.space.alloc() else {
                panic!("no slot for a session");
            };
            let who = self.who;
            assert!(
                self.ends.0.send(Task { job, who, to }).is_ok(),
                "one job at a time"
            );
            assert!(
                self.kernel.advance(self.bell),
                "the bell of the other thread"
            );
        }
    }

    // ---- A person -------------------------------------------------------

    /// Somebody logs in, whose sessions are all new. The pads stay as they are.
    pub fn is_now(&mut self, who: Who) {
        self.pads.errands.log_out();
        self.follows();
        self.who = who;
        self.pads.errands.log_in();
    }

    /// Opens the login's pad.
    pub fn opens_a_pad(&mut self) {
        match self.pads.pads.create(For::Shell, SIZE) {
            Ok(pad) => self.pad = pad,
            Err(_) => panic!("no pad"),
        }
        self.follows();
    }

    pub fn has_pads(&self) -> bool {
        self.pads.pads.iter().len() > 0
    }

    /// Whether a shell has the pad.
    pub fn has_a_shell(&self) -> bool {
        self.pads
            .pads
            .get(self.pad)
            .is_some_and(|pad| pad.has_program())
    }

    pub fn acts(&mut self, action: Action) {
        let done = self.pads.pads.act(self.pad, action, &mut Copied::new());
        assert!(matches!(done, Some(Ok(_))), "a key does nothing");
        self.follows();
    }

    /// Types a line and presses Enter.
    pub fn enters(&mut self, line: &str) {
        let typed = self.pads.pads.with(self.pad, |pad| pad.type_text(line));
        assert!(matches!(typed, Some(Ok(()))), "nothing can be typed");
        self.acts(Action::Enter);
    }

    /// Types something, and leaves it in the input line.
    pub fn types(&mut self, text: &str) {
        let typed = self.pads.pads.with(self.pad, |pad| pad.type_text(text));
        assert!(matches!(typed, Some(Ok(()))), "nothing can be typed");
    }

    /// What the test's shell tells (`programs/shell/src/seam.rs`).
    pub fn title(&self) -> &str {
        let pad = self.pads.pads.get(self.pad);
        pad.map_or("", |pad| pad.title())
    }

    pub fn input(&self) -> &str {
        let pad = self.pads.pads.get(self.pad);
        let input = pad.and_then(|pad| pad.text().input());
        input.map_or("", |input| input.edit().text())
    }

    /// Waits until the shell tells this, and not what it told before.
    pub fn hears(&mut self, what: &str, told: &mut String, from: u64, text: &str) {
        let is_told = |desk: &Self| desk.title().starts_with(what) && desk.title() != *told;
        if !self.wait(LINE_MS, is_told) {
            let told = format_args!("it tells {:?}, and not {what}", self.title());
            self.log.say(told);
            self.fails(from, text);
        }
        *told = self.title().into();
    }

    /// A line, with what the person answers, and all that comes of it. `stops`
    /// says after how many lines somebody stops it.
    pub fn line(
        &mut self,
        text: &str,
        answers: &[&str],
        stops: Option<Stops>,
    ) -> (Vec<String>, u64) {
        let from = self.end();
        let mut told = String::from(self.title());
        let began = now();
        self.enters(text);
        for answer in answers {
            self.hears("asks", &mut told, from, text);
            self.enters(answer);
        }
        match stops {
            Some(Stops::After(lines)) => {
                let there = |desk: &Self| desk.shown(from, usize::MAX).len() >= lines;
                if !self.wait(LINE_MS, there) {
                    self.fails(from, text);
                }
                self.acts(Action::Stop);
            }
            // There it waits for this.
            Some(Stops::InACall) => {
                self.hears("in a call", &mut told, from, text);
                self.acts(Action::Stop);
            }
            None => {}
        }
        self.enters("");
        // Each answer is a line as well.
        let people = 2 + answers.len();
        if !self.wait(LINE_MS, |desk| desk.typed(from) >= people) {
            self.fails(from, text);
        }
        let took = now().saturating_sub(began);
        (self.shown(from, people), took)
    }

    /// The same for a line that asks nothing and that nobody stops.
    pub fn runs(&mut self, text: &str) -> Vec<String> {
        self.line(text, &[], None).0
    }

    // ---- What the pad shows --------------------------------------------

    /// The number of the next line.
    pub fn end(&self) -> u64 {
        let pad = self.pads.pads.get(self.pad);
        pad.map_or(0, |pad| pad.text().transcript().end())
    }

    /// The lines from this number on, with who wrote them.
    pub fn lines(&self, from: u64) -> impl Iterator<Item = (Writer, &str)> {
        let pad = self.pads.pads.get(self.pad);
        let all = pad.map(|pad| pad.text().transcript()).into_iter();
        all.flat_map(move |all| {
            (from.max(all.gone())..all.end())
                .filter_map(|n| all.line(n))
                .map(|line| (line.who(), line.text()))
        })
    }

    /// Those of a program's, up to the person's line after `people` others.
    pub fn shown(&self, from: u64, people: usize) -> Vec<String> {
        let mut left = people;
        self.lines(from)
            .take_while(|(who, _)| {
                let is_person = *who == Writer::Person;
                left = left.saturating_sub(usize::from(is_person));
                left > 0 || !is_person
            })
            .filter(|(who, _)| *who == Writer::Program)
            .map(|(_, text)| text.to_owned())
            .collect()
    }

    /// How many lines of a person's there are from this one on.
    pub fn typed(&self, from: u64) -> usize {
        let all = self.lines(from);
        all.filter(|(who, _)| *who == Writer::Person).count()
    }

    /// Whether dm said this.
    pub fn dm_says(&self, from: u64, text: &str) -> bool {
        self.lines(from).any(|l| l == (Writer::Dm, text))
    }

    /// Ends the run, with what the pad shows in the log.
    pub fn fails(&self, from: u64, why: &str) -> ! {
        for (who, line) in self.lines(from).take(40) {
            self.log.say(format_args!("the pad: {who:?} {line:?}"));
        }
        // The boot test ends the run at this line.
        self.log.say(format_args!("FAILED: {why}"));
        panic!("the play went wrong");
    }
}
