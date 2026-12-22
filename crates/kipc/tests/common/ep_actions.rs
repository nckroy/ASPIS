// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The actions of `specs/IpcEndpoint.tla`, with its preconditions, applied
//! through kipc's endpoint module; and the projection of a store onto the
//! spec's state record.
//!
//! The universe is one endpoint, `nt` threads each running on its own
//! context, `nr` reply objects, and badges: thread t's capability carries
//! badge `1 + (t - 1) % nb`.
//!
//! With [`Consts::contexts`], the endpoint may be marked calls-only while
//! nothing is queued, and threads lose and get back their own contexts
//! (C18). The spec has no contexts, so to it a mark, a refused send and a
//! context bound are no step, and a context unbound is a `Cancel` of the
//! thread's queued or delivered call, if it waits in one. A mark is too rare
//! to leave to chance, so [`Consts::mark_from`] asks for one. [`World::seen`]
//! counts what the C18 steps reached.

use super::store::{Host, Shape, badged, c, cap, ep, r, t};
use super::{Lcg, tla_bool, tla_str, tup};
use kcap::preempt::{Always, Budget};
use kipc::msg::{Info, Status};
use kipc::store::Role;
use kipc::{Outcome, Rights, endpoint};
use ksched::donation::{self, RState, Res, TState};
use std::collections::{BTreeMap, BTreeSet};

/// One of the spec's actions, with its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Send(usize),
    NBSend(usize),
    Call(usize),
    Fault(usize),
    Recv(usize, usize),
    Reply(usize, usize),
    ReplyRecv(usize, usize),
    Cancel(usize),
    Deadline(usize),
    SetPrio(usize, u8),
    RevokeBadge(u64),
    CancelBadged(u64),
    DestroyEp,
    DrainStep,
    DestroyReply(usize),
    /// Marks the endpoint calls-only (C18).
    Mark,
    /// Unbinds and binds thread i's own context.
    Unbind(usize),
    Bind(usize),
    /// One step of the oldest pending walk.
    Walk,
}

/// The spec's constants.
#[derive(Clone, Debug)]
pub struct Consts {
    pub nt: usize,
    pub nr: usize,
    pub prios: Vec<u8>,
    pub nb: u64,
    pub with_prio: bool,
    pub with_badge: bool,
    pub with_destroy: bool,
    /// Whether [`Op::Mark`], [`Op::Unbind`] and [`Op::Bind`] are chosen
    /// (module docs).
    pub contexts: bool,
    /// With `contexts`, the step from which [`Op::Mark`] is chosen as soon
    /// as it is enabled. Without it, a mark is a rare choice among others.
    pub mark_from: Option<usize>,
    /// Whether the run is a trace for the spec, whose cancel ends one wait
    /// at once: walks are drained with the step that starts them, and a
    /// donated call is cut only while its server holds the context and runs.
    pub traced: bool,
}

/// A store and the spec's state that the capability layer keeps: whether
/// the endpoint is live, the released badges, the reply objects alive.
pub struct World {
    pub h: Host,
    pub k: Consts,
    pub ep: &'static str,
    pub revoked: BTreeSet<u64>,
    pub ralive: Vec<bool>,
    /// Messages sent, for labels.
    pub sent: u64,
    /// Steps picked.
    pub picked: usize,
    /// How often each of [`CASES`] happened.
    pub seen: BTreeMap<&'static str, u64>,
}

/// What C18's steps must reach over a set of runs, or the runs say nothing
/// of it ([`check_seen`]).
pub const CASES: [&str; 7] = [
    MARKED,
    GAVE_UP,
    ON_THE_CALLERS,
    REFUSED,
    CALL_ENDED,
    WITHDRAWN,
    NO_CALLER,
];
const MARKED: &str = "the endpoint is marked calls-only";
const GAVE_UP: &str = "a receive on a marked endpoint gives up a context";
const ON_THE_CALLERS: &str = "a receive on a marked endpoint gets a call, and its context";
const REFUSED: &str = "a marked endpoint refuses a send";
const CALL_ENDED: &str = "an unbind ends a queued call";
const WITHDRAWN: &str = "a server of a marked endpoint loses its caller's context";

const NO_CALLER: &str = "an answer on a marked endpoint has no caller, and receives nothing";

/// Run `seed`'s [`Consts::mark_from`]: every other run with contexts, the
/// odd ones, marks the endpoint in its first steps. The rest unbind contexts
/// on an endpoint that takes sends and faults too.
pub fn mark_from(seed: u64) -> Option<usize> {
    (seed % 4 == 1).then_some(1 + (seed / 4 % 8) as usize)
}

/// Adds one run's cases to `all`.
pub fn add_seen(all: &mut BTreeMap<&'static str, u64>, w: &World) {
    for (k, n) in &w.seen {
        *all.entry(k).or_insert(0) += n;
    }
}

/// Fails unless each of [`CASES`] happened in the runs `all` counts.
pub fn check_seen(all: &BTreeMap<&'static str, u64>) {
    for case in CASES {
        assert!(all.contains_key(case), "no run reached \"{case}\": {all:?}");
    }
}

impl World {
    /// The spec's `InitState`.
    pub fn init(k: Consts) -> World {
        let mut h = Host::new(Shape {
            threads: k.nt,
            replies: k.nr,
            eps: 1,
            ecs: 0,
            sets: 0,
            entries: 0,
        });
        let low = *k.prios.iter().min().expect("priorities");
        for p in h.prio.iter_mut() {
            *p = low;
        }
        World {
            h,
            ralive: vec![true; k.nr + 1],
            k,
            ep: "live",
            revoked: BTreeSet::new(),
            sent: 0,
            picked: 0,
            seen: BTreeMap::new(),
        }
    }

    fn saw(&mut self, case: &'static str) {
        *self.seen.entry(case).or_insert(0) += 1;
    }

    pub fn badge(&self, i: usize) -> u64 {
        1 + (i as u64 - 1) % self.k.nb
    }

    fn can_send(&self, i: usize) -> bool {
        self.ep == "live" && !self.revoked.contains(&self.badge(i))
    }

    /// Every action enabled now, or whose refusal changes nothing.
    pub fn enabled(&mut self) -> Vec<Op> {
        let mut ops = vec![];
        let live = self.ep == "live";
        let marked = self.h.eps[1].calls_only;
        for i in 1..=self.k.nt {
            let st = self.h.threads[i].state;
            if self.h.runs(i) {
                if self.can_send(i) {
                    ops.extend([Op::Send(i), Op::NBSend(i), Op::Call(i)]);
                    // No thread keeps a marked endpoint as its fault
                    // endpoint: the kernel refuses it.
                    if !marked {
                        ops.push(Op::Fault(i));
                    }
                }
                for j in 1..=self.k.nr {
                    if !self.ralive[j] {
                        continue;
                    }
                    ops.push(Op::Reply(i, j));
                    if live {
                        ops.extend([Op::Recv(i, j), Op::ReplyRecv(i, j)]);
                    }
                }
            }
            let whole = !self.k.traced || self.cuts_one(i);
            if st != TState::Ready && whole {
                ops.push(Op::Cancel(i));
            }
            let fault = matches!(st, TState::Fault(_)) || self.h.threads[i].fault.is_some();
            if st != TState::Ready && !fault && whole {
                ops.push(Op::Deadline(i));
            }
            if self.k.contexts {
                let (tr, sc) = (self.h.threads[i], self.h.scs[i]);
                if sc.home == Some(t(i)) && whole {
                    ops.push(Op::Unbind(i));
                } else if sc.home.is_none()
                    && tr.home.is_none()
                    && tr.sc.is_none()
                    && tr.serving.is_none()
                {
                    ops.push(Op::Bind(i));
                }
            }
            if self.k.with_prio {
                for &p in &self.k.prios {
                    if p != self.h.prio[i] {
                        ops.push(Op::SetPrio(i, p));
                    }
                }
            }
        }
        if self.k.with_badge {
            for b in 1..=self.k.nb {
                if self.revoked.contains(&b) {
                    if live {
                        ops.push(Op::CancelBadged(b));
                    }
                } else {
                    ops.push(Op::RevokeBadge(b));
                }
            }
        }
        if self.k.with_destroy {
            if live {
                ops.push(Op::DestroyEp);
            }
            for j in 1..=self.k.nr {
                let caller = self.h.replies[j].caller.map_or(0, |x| x.0 as usize);
                let whole = !self.k.traced || caller == 0 || self.cuts_one(caller);
                if self.ralive[j] && whole {
                    ops.push(Op::DestroyReply(j));
                }
            }
        }
        if self.k.contexts && live && !marked && self.h.queue(1).is_empty() {
            ops.push(Op::Mark);
        }
        if !self.h.walks.is_empty() {
            ops.push(Op::Walk);
        }
        if self.ep == "draining" {
            ops.push(Op::DrainStep);
        }
        ops
    }

    /// Whether ending thread `i`'s wait ends no other: it isn't a call that
    /// lent a context to a server which waits, or lent it on.
    fn cuts_one(&self, i: usize) -> bool {
        let TState::Call(q) = self.h.threads[i].state else {
            return true;
        };
        let rec = self.h.replies[q.0 as usize];
        let (Some(sc), Some(v)) = (rec.sc, rec.server) else {
            return true;
        };
        self.h.scs[sc.0 as usize].holder == Some(v)
            && self.h.threads[v.0 as usize].state == TState::Ready
    }

    /// After thread `i` received on the marked endpoint: it gave up its own
    /// context, `home` before, and whatever it got, it runs on its caller's.
    fn passive(&mut self, i: usize, home: bool, got: Result<Outcome, Status>) {
        let tr = self.h.threads[i];
        if home && tr.home.is_none() {
            self.saw(GAVE_UP);
        }
        if got == Ok(Outcome::Done) {
            self.saw(ON_THE_CALLERS);
        }
        match got {
            Ok(Outcome::Done) => {
                assert!(tr.sc.is_some(), "thread {i} runs on no context");
                assert_eq!(tr.home, None);
            }
            Ok(Outcome::Blocked) => assert_eq!(tr.home, None),
            Err(_) => {}
        }
    }

    fn info(&mut self) -> u64 {
        self.sent += 1;
        Info {
            label: self.sent,
            len: 8,
            caps: 0,
            unwrapped: 0,
            advance: false,
        }
        .encode()
    }

    /// Applies `op` through kipc and donation.
    pub fn apply(&mut self, op: Op) {
        let marked = self.h.eps[1].calls_only;
        // The threads that run on a context lent to them.
        let served = |w: &World, i: usize| {
            let tr = w.h.threads[i];
            tr.state == TState::Ready && tr.home.is_none() && tr.sc.is_some()
        };
        let lent: Vec<usize> = (1..=self.k.nt).filter(|&i| served(self, i)).collect();
        self.act(op);
        // A server's own answer or receive gives the context back too.
        let own = |i: usize| match op {
            Op::Reply(a, _) | Op::ReplyRecv(a, _) | Op::Recv(a, _) => a == i,
            _ => false,
        };
        let lost = |w: &World, i: usize| {
            let tr = w.h.threads[i];
            !own(i) && tr.state == TState::Ready && tr.sc.is_none()
        };
        if marked && lent.iter().any(|&i| lost(self, i)) {
            self.saw(WITHDRAWN);
        }
    }

    fn act(&mut self, op: Op) {
        let all = Rights::ALL;
        match op {
            Op::Send(i) | Op::NBSend(i) => {
                let info = self.info();
                let c = badged(1, self.badge(i), all);
                let block = matches!(op, Op::Send(_));
                let marked = self.h.eps[1].calls_only;
                let r = endpoint::send(&mut self.h, t(i), c, info, block);
                if marked {
                    assert_eq!(r, Err(Status::InvalidArgument));
                    self.saw(REFUSED);
                } else {
                    r.expect("send");
                }
            }
            Op::Call(i) => {
                let info = self.info();
                let c = badged(1, self.badge(i), all);
                endpoint::call(&mut self.h, t(i), c, info).expect("call");
            }
            Op::Fault(i) => {
                let b = self.badge(i);
                endpoint::fault(&mut self.h, t(i), ep(1), b);
            }
            Op::Recv(i, j) => {
                let home = self.h.threads[i].home.is_some();
                let got = endpoint::recv(&mut self.h, t(i), cap(1), r(j));
                if self.h.eps[1].calls_only {
                    self.passive(i, home, got);
                }
            }
            Op::Reply(i, j) => {
                let info = self.info();
                let _ = endpoint::reply(&mut self.h, t(i), r(j), info, false);
            }
            Op::ReplyRecv(i, j) => {
                let info = self.info();
                let home = self.h.threads[i].home.is_some();
                let got = endpoint::reply_recv(&mut self.h, t(i), cap(1), r(j), info, false);
                if self.h.eps[1].calls_only {
                    if got == Err(Status::NoCaller) {
                        assert_eq!(self.h.threads[i].state, TState::Ready);
                        self.saw(NO_CALLER);
                    }
                    self.passive(i, home, got);
                }
            }
            Op::Cancel(i) => {
                let _ = donation::cancel(&mut self.h, t(i));
            }
            Op::Deadline(i) => {
                let _ = donation::deadline(&mut self.h, t(i));
            }
            Op::SetPrio(i, p) => {
                self.h.prio[i] = p;
                endpoint::requeue(&mut self.h, t(i));
            }
            Op::RevokeBadge(b) => {
                self.revoked.insert(b);
            }
            Op::CancelBadged(b) => {
                // One unit: every check finds an interrupt pending.
                let mut budget = Budget::with_threshold(Always, 1);
                let _ = endpoint::cancel_badged(&mut self.h, ep(1), b, &mut budget);
            }
            Op::DestroyEp => self.ep = "draining",
            Op::DrainStep => {
                if endpoint::drain(&mut self.h, ep(1)) {
                    endpoint::finish(&mut self.h, ep(1));
                    self.ep = "gone";
                }
            }
            Op::DestroyReply(j) => {
                donation::destroy_reply(&mut self.h, r(j));
                self.ralive[j] = false;
            }
            Op::Mark => {
                endpoint::set_calls_only(&mut self.h, cap(1), true).expect("mark");
                self.saw(MARKED);
            }
            Op::Unbind(i) => {
                let queued =
                    self.h.threads[i].state == TState::Send && self.h.ipcs[i].role == Role::Call;
                donation::unbind_sc(&mut self.h, c(i)).expect("bound");
                if queued {
                    let tr = self.h.threads[i];
                    assert_eq!((tr.state, tr.result), (TState::Ready, Res::Canceled));
                    self.saw(CALL_ENDED);
                }
            }
            Op::Bind(i) => donation::bind_sc(&mut self.h, c(i), t(i)).expect("free"),
            Op::Walk => {
                let q = self.h.walks[0];
                donation::walk_step(&mut self.h, q);
            }
        }
        while self.k.traced && !self.h.walks.is_empty() {
            let q = self.h.walks[0];
            donation::walk_step(&mut self.h, q);
        }
    }

    /// Picks an enabled action at random: deliveries and receives are
    /// favored, so queues fill and drain; destruction is rare, so runs
    /// last. A mark that is due comes first.
    pub fn pick(&mut self, rng: &mut Lcg) -> Option<Op> {
        let mut ops = self.enabled();
        self.picked += 1;
        if self.k.mark_from.is_some_and(|n| self.picked >= n) && ops.contains(&Op::Mark) {
            return Some(Op::Mark);
        }
        let rare = |o: &Op| {
            matches!(
                o,
                Op::DestroyEp | Op::DestroyReply(_) | Op::RevokeBadge(_) | Op::Mark
            )
        };
        if !rng.chance(5) && ops.iter().any(|o| !rare(o)) {
            ops.retain(|o| !rare(o));
        }
        if ops.is_empty() {
            return None;
        }
        Some(ops[rng.below(ops.len() as u64) as usize])
    }

    /// The state as the spec's record.
    pub fn project(&mut self) -> String {
        let nt = self.k.nt;
        let nr = self.k.nr;
        let mut ts = vec![];
        let mut wr = vec![];
        let mut res = vec![];
        let mut flt = vec![];
        for i in 1..=nt {
            let tr = self.h.threads[i];
            let (s, w) = match tr.state {
                TState::Ready => ("ready", 0),
                TState::Recv(q) => ("recv", q.0 as usize),
                TState::Call(q) => ("call", q.0 as usize),
                TState::Send => match self.h.ipcs[i].role {
                    Role::Call => ("callq", 0),
                    _ => ("sendq", 0),
                },
                TState::Fault(_) => ("faultq", 0),
                TState::Other => ("other", 0),
            };
            ts.push(s);
            wr.push(w);
            res.push(res_name(tr.result));
            flt.push(tr.fault.is_some());
        }
        let mut rst = vec![];
        let mut rcaller = vec![];
        for j in 1..=nr {
            let rec = self.h.replies[j];
            rst.push(match rec.state {
                RState::Idle => "idle",
                RState::Recv => "recv",
                RState::Pending => "pending",
                RState::Invalid => "invalid",
            });
            rcaller.push(rec.caller.map_or(0, |x| x.0 as usize));
        }
        let q = self.h.queue(1);
        let num = |x: &usize| x.to_string();
        let prio: Vec<usize> = (1..=nt).map(|i| self.h.prio[i] as usize).collect();
        let revoked: Vec<String> = self.revoked.iter().map(|b| b.to_string()).collect();
        format!(
            "[ts |-> {}, prio |-> {}, q |-> {}, wr |-> {}, rst |-> {}, rcaller |-> {}, \
             res |-> {}, dbit |-> {}, flt |-> {}, rw |-> {}, ep |-> \"{}\", revoked |-> {{{}}}, \
             ralive |-> {}]",
            tup(&ts, tla_str),
            tup(&prio, num),
            tup(&q, num),
            tup(&wr, num),
            tup(&rst, tla_str),
            tup(&rcaller, num),
            tup(&res, tla_str),
            tup(&self.h.dbit[1..=nt], tla_bool),
            tup(&flt, tla_bool),
            tup(&self.h.rw[1..=nt], tla_bool),
            self.ep,
            revoked.join(", "),
            tup(&self.ralive[1..=nr], tla_bool),
        )
    }
}

/// A result as the specs name it.
pub fn res_name(x: Res) -> &'static str {
    match x {
        Res::None => "none",
        Res::Replied => "replied",
        Res::Canceled => "canceled",
        Res::TimedOut => "timedout",
        Res::Destroyed => "destroyed",
    }
}
