// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The actions of `specs/Pager.tla`, run on kvm's code over the host model
//! ([`super::world::World`]), with the projection of each state onto the
//! spec's record: the seeded random runs and the traces TLC validates.
//!
//! The model's kernel is the harness: it keeps each thread's state (running,
//! waiting on a page, or the fault it took until its handler resumes it),
//! the page of its access, the clock in ticks, and the set of waiters whose
//! deadline the last tick reached, which its batch ends one by one before
//! the next tick, as a core's batch does. Pages are 0 to NP - 1 here and 1
//! to NP in the spec; threads 0 to NT - 1 and 1 to NT.

use std::collections::BTreeSet;

use kcap::preempt::{Budget, Never};
use kvm::fault::{Access, Fault};
use kvm::index::Entry;
use kvm::pager::{self, Cause, PState, WaitEnd};
use kvm::range::{self, Phase};
use kvm::{PAGE_SIZE, Pend, object, space};

use super::world::{VA, World};
use super::{J1, Lcg, PageWait, every};

/// The spec's constants for a run.
#[derive(Clone, Copy, Debug)]
pub struct Consts {
    pub nt: usize,
    pub np: u64,
    pub pool: u64,
    pub t: u64,
    pub with_evict: bool,
    pub with_destroy: bool,
    pub with_unset: bool,
    /// How many threads, the last ones, map the clone: the spec's CT.
    pub ct: usize,
    /// The frames the clone's job may hold: the spec's CPool.
    pub cpool: u64,
    /// Whether the clone's copy of R's capability is revoked, cutting its
    /// read-through: the spec's WithCut (K78).
    pub with_cut: bool,
}

/// A thread's state, as the spec's `st` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum St {
    Run,
    Wait,
    Faulted(&'static str),
}

/// An action of the spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Touch(usize, u64, bool),
    Receive,
    ReadAhead(u64),
    Supply(u64),
    Fail(u64),
    WorkUnit,
    Expire(usize),
    Cancel(usize),
    Tick,
    Handle(usize),
    EvictStart,
    EvictStep,
    UnmapStep(usize),
    DestroyStep,
    UnsetStep,
    BadgeCancel(usize),
    DecommitC(u64),
    /// One unit of revoking the capability the clone was made from, which
    /// cuts its read-through (K78).
    CutStep,
}

/// The harness (module docs).
pub struct Harness {
    pub w: World,
    pub k: Consts,
    pub st: Vec<St>,
    pub pg: Vec<u64>,
    pub due: BTreeSet<usize>,
    /// The clock, in ticks of one count.
    pub ticks: u64,
    /// How often the interesting cases came up.
    pub seen: std::collections::BTreeMap<&'static str, u64>,
    unset_done: bool,
    destroy_done: bool,
    cut_done: bool,
}

impl Harness {
    pub fn new(k: Consts) -> Harness {
        let w = World::with_clone(k.nt, k.np, Some(k.pool), k.t, k.ct, Some(k.cpool));
        let ticks = w.now();
        Harness {
            w,
            k,
            st: vec![St::Run; k.nt],
            pg: vec![0; k.nt],
            due: BTreeSet::new(),
            ticks,
            seen: Default::default(),
            unset_done: false,
            destroy_done: false,
            cut_done: false,
        }
    }

    fn see(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn dead(&self) -> bool {
        object::flags(&self.w.sys, self.w.o).is_some_and(|f| f.destroyed)
    }

    /// The clone's record, if there is a clone.
    fn clone_rec(&self) -> Option<object::ObjRec> {
        object::read(&self.w.sys, self.w.clone?.1)
    }

    /// R is destroyed for the clone: its cut has begun (the spec's cdead).
    fn cut(&self) -> bool {
        self.clone_rec().is_some_and(|r| r.flags.root_destroyed)
    }

    /// The clone's threads' entries, as (thread, page).
    fn clone_entries(&self) -> usize {
        (0..self.k.nt)
            .filter(|&i| self.w.maps_clone(i))
            .map(|i| {
                (0..self.k.np)
                    .filter(|&p| self.w.leaf(i, p).is_some())
                    .count()
            })
            .sum()
    }

    fn op_on(&self) -> bool {
        let op = object::op(&self.w.sys, self.w.o);
        matches!(
            range::decode(&op),
            Some((_, Phase::Mappings | Phase::Pages))
        )
    }

    fn armed(&self, i: usize) -> bool {
        kvm::fault::attempt(&self.w.sys, self.w.t(i).tcb).deadline != 0
    }

    fn has_mapping(&self, i: usize) -> bool {
        kcap::mdb::first_child(&self.w.sys, self.w.t(i).mo).is_some()
    }

    /// The threads that map R, not the clone.
    fn r_threads(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.k.nt).filter(|&i| !self.w.maps_clone(i))
    }

    /// R's mappings are gone. The clone's stay: its copy of R's capability
    /// keeps R alive until its cut (K78).
    fn mappings_gone(&self) -> bool {
        self.r_threads().all(|i| !self.has_mapping(i))
            && self
                .r_threads()
                .all(|i| (0..self.k.np).all(|p| self.w.leaf(i, p).is_none()))
    }

    /// The actions enabled now.
    pub fn enabled(&self) -> Vec<Act> {
        let mut v = vec![];
        let dead = self.dead();
        let op = self.op_on();
        for i in 0..self.k.nt {
            match self.st[i] {
                St::Run => {
                    if self.armed(i) {
                        v.push(Act::Touch(i, self.pg[i], false));
                        v.push(Act::Touch(i, self.pg[i], true));
                    } else {
                        for p in 0..self.k.np {
                            v.push(Act::Touch(i, p, p % 2 == 1));
                            if self.w.maps_clone(i) {
                                // A clone's writes copy: both kinds.
                                v.push(Act::Touch(i, p, p % 2 == 0));
                            }
                        }
                    }
                }
                St::Wait => {
                    v.push(Act::Cancel(i));
                    if self.due.contains(&i) {
                        v.push(Act::Expire(i));
                    }
                }
                St::Faulted(_) => v.push(Act::Handle(i)),
            }
            if self.k.with_destroy && !self.w.maps_clone(i) && self.has_mapping(i) {
                v.push(Act::UnmapStep(i));
            }
        }
        if self.k.ct > 0 {
            for p in 0..self.k.np {
                v.push(Act::DecommitC(p));
            }
        }
        if !self.w.sys.queued().is_empty() {
            v.push(Act::Receive);
            if self.k.with_unset {
                v.push(Act::BadgeCancel(0));
            }
        }
        if !dead && !op {
            for p in 0..self.k.np {
                match self.w.entry(p) {
                    Entry::Absent => v.push(Act::ReadAhead(p)),
                    Entry::Pending(_) => {
                        v.push(Act::Supply(p));
                        v.push(Act::Fail(p));
                    }
                    _ => {}
                }
            }
            if self.k.with_evict {
                v.push(Act::EvictStart);
            }
        }
        if op {
            v.push(Act::EvictStep);
        }
        if self.w.sys.log(|l| !l.work.is_empty()) {
            v.push(Act::WorkUnit);
        }
        if self.due.is_empty() {
            v.push(Act::Tick);
        }
        if self.k.with_cut && self.k.ct > 0 && !self.cut_done {
            v.push(Act::CutStep);
        }
        if self.k.with_destroy
            && !self.destroy_done
            && self.mappings_gone()
            && (self.k.ct == 0 || self.cut_done)
        {
            v.push(Act::DestroyStep);
        }
        if self.k.with_unset && !self.unset_done {
            v.push(Act::UnsetStep);
        }
        v
    }

    /// One enabled action, at random, rarer for the ones that end the
    /// world's interesting part.
    pub fn pick(&self, rng: &mut Lcg) -> Option<Act> {
        let v = self.enabled();
        let dead = self.dead();
        let weight = |a: &Act| match a {
            // Once R's drain has begun, its steps come often, so the
            // clone's threads meet a dead original.
            Act::DestroyStep if dead => 10,
            // Once begun, the cut's units come often too.
            Act::CutStep if self.cut() => 10,
            Act::CutStep => 2,
            Act::UnmapStep(_) | Act::DestroyStep => 2,
            Act::UnsetStep | Act::BadgeCancel(_) | Act::EvictStart | Act::DecommitC(_) => 2,
            Act::Cancel(_) => 3,
            Act::Touch(..) | Act::Tick | Act::WorkUnit | Act::EvictStep => 12,
            _ => 6,
        };
        let total: u64 = v.iter().map(weight).sum();
        if total == 0 {
            return None;
        }
        let mut x = rng.below(total);
        for a in v {
            let wt = weight(&a);
            if x < wt {
                return Some(a);
            }
            x -= wt;
        }
        None
    }

    /// Runs `a`, then brings the harness's view up to date.
    pub fn apply(&mut self, a: Act, rng: &mut Lcg) {
        let sys = self.w.sys.clone();
        match a {
            Act::Touch(i, p, write) => {
                if write
                    && self.w.maps_clone(i)
                    && matches!(self.w.clone_entry(p), Some(Entry::Absent))
                    && matches!(self.w.entry(p), Entry::Resident { .. })
                    && !self.op_on()
                    && !self.dead()
                {
                    self.see("clone copies on write");
                }
                self.pg[i] = p;
                let access = if write { Access::Write } else { Access::Read };
                let f = self.w.touch_with(i, p, access, &mut every());
                self.st[i] = match f {
                    Fault::Retry => St::Run,
                    Fault::Wait => St::Wait,
                    Fault::Unmapped => St::Faulted("unmapped"),
                    Fault::Memory(..) => {
                        self.see("memory fault");
                        St::Faulted("memfault")
                    }
                    Fault::PageUnavailable => {
                        if self.dead() {
                            self.see("original destroyed");
                        } else if self.w.maps_clone(i) && self.cut() {
                            self.see("clone faults after the cut, R alive");
                        }
                        St::Faulted("unavail")
                    }
                    Fault::PageDeadline => {
                        self.see("deadline at a retry");
                        St::Faulted("deadline")
                    }
                };
            }
            Act::Receive => {
                sys.receive();
            }
            Act::ReadAhead(p) => {
                let _ = self.w.read_ahead(p, 1);
            }
            Act::Supply(p) => {
                if let Entry::Pending(r) = self.w.entry(p)
                    && pager::read(&sys, Pend(r)).waiters >= 2
                {
                    self.see("supply with two waiters");
                }
                self.see_clone_waiter_decided(p);
                let _ = self.w.supply(p, 1);
            }
            Act::Fail(p) => {
                if let Entry::Pending(r) = self.w.entry(p)
                    && pager::read(&sys, Pend(r)).waiters >= 2
                {
                    self.see("fail with two waiters");
                }
                self.see_clone_waiter_decided(p);
                let _ = self.w.fail(p, 1, 7);
            }
            Act::WorkUnit => {
                if let Some(p) = sys.log(|l| l.work.front().copied()) {
                    pager::work_unit(&mut sys.clone(), p);
                }
            }
            Act::Expire(i) => {
                let t = self.w.t(i).tcb;
                if let Some(p) = pager::waiting_on(&sys, t) {
                    let r = pager::read(&sys, p);
                    match r.state {
                        PState::Failed => self.see("timeout racing a fail's unit"),
                        PState::Resume => self.see("timeout racing a supply's unit"),
                        PState::Queued if r.carrier == t && r.waiters >= 2 => {
                            self.see("carrier passed")
                        }
                        _ => {}
                    }
                }
                pager::end_wait(&mut sys.clone(), t, Cause::TimedOut);
            }
            Act::Cancel(i) => {
                pager::cancel(&mut sys.clone(), self.w.t(i).tcb);
            }
            Act::Tick => {
                self.ticks += 1;
                sys.set_now(self.ticks);
                // Due by the deadline the kernel's timer got for the wait,
                // which `World::check` ties to the attempt's.
                for i in 0..self.k.nt {
                    if let Some(PageWait::Waiting(d)) = self.w.wait(i)
                        && d <= self.ticks
                    {
                        self.due.insert(i);
                    }
                }
            }
            Act::Handle(i) => self.st[i] = St::Run,
            Act::EvictStart => {
                let _ = range::evict(&mut sys.clone(), self.w.o, 0, self.k.np, &mut every());
            }
            Act::EvictStep => {
                if (0..self.k.np).any(|p| matches!(self.w.entry(p), Entry::Pending(_)))
                    && matches!(
                        range::decode(&object::op(&sys, self.w.o)),
                        Some((_, Phase::Pages))
                    )
                {
                    self.see("evict with a pending page");
                }
                let _ = range::step(&mut sys.clone(), self.w.o, &mut every());
            }
            Act::UnmapStep(i) => {
                let mo = self.w.t(i).mo;
                let _ = kcap::delete::revoke(&mut sys.clone(), &mut sys.clone(), mo, &mut every());
                kvm::hooks::after_delete(&mut sys.clone());
            }
            Act::DestroyStep => {
                let was_dead = self.dead();
                // The derived capabilities, with no mapping left, go at once;
                // then the pager capability, one unit a step.
                sys.revoke(self.w.pc);
                if self.w.threads.iter().any(|t| {
                    matches!(
                        self.w.wait(self.w.index_of(t.tcb)),
                        Some(PageWait::Waiting(_))
                    )
                }) {
                    self.see("destroyed with a waiter");
                }
                let r = kcap::delete::delete(
                    &mut sys.clone(),
                    &mut sys.clone(),
                    self.w.pc,
                    &mut every(),
                );
                kvm::hooks::after_delete(&mut sys.clone());
                if r.is_ok() {
                    self.destroy_done = true;
                }
                if !was_dead && self.dead() && self.cut_done {
                    self.see("destroyed after a cut");
                }
            }
            Act::CutStep => {
                let src = self.w.clone_src.expect("a clone's source");
                let before = self.clone_entries();
                let r = kcap::delete::revoke(&mut sys.clone(), &mut sys.clone(), src, &mut every());
                kvm::hooks::after_delete(&mut sys.clone());
                if self.clone_entries() < before {
                    self.see("cut clears an entry");
                }
                if r.is_ok() {
                    self.cut_done = true;
                }
            }
            Act::UnsetStep => {
                let r = kcap::delete::revoke(
                    &mut sys.clone(),
                    &mut sys.clone(),
                    self.w.ep,
                    &mut every(),
                );
                if r.is_ok() {
                    self.unset_done = true;
                }
            }
            Act::DecommitC(p) => {
                let (cs, _) = self.w.clone.expect("a clone");
                if matches!(self.w.clone_entry(p), Some(Entry::Resident { .. })) {
                    self.see("decommit of a clone's page");
                }
                let r = kvm::clone::decommit(&mut sys.clone(), &sys.cap(cs), p, 1, &mut never());
                assert_eq!(r, Ok(Ok(())));
            }
            Act::BadgeCancel(_) => {
                let q = sys.queued();
                let t = q[rng.below(q.len() as u64) as usize];
                sys.log(|l| l.requests.retain(|r| r.0 != t));
                pager::drop_request(&mut sys.clone(), t);
                self.see("badge cancel");
            }
        }
        self.sync();
    }

    /// Supply or Fail of page `p` decides a clone's waiter after the cut.
    fn see_clone_waiter_decided(&mut self, p: u64) {
        let sys = &self.w.sys;
        let decided = self.cut()
            && (0..self.k.nt).any(|i| {
                self.w.maps_clone(i)
                    && pager::waiting_on(sys, self.w.t(i).tcb)
                        .is_some_and(|r| pager::read(sys, r).page == p)
            });
        if decided {
            self.see("clone waiter decided after the cut");
        }
    }

    /// Takes in the page waits that ended: each thread's state follows,
    /// and it leaves the due set.
    fn sync(&mut self) {
        let ended = self.w.sys.log(|l| std::mem::take(&mut l.ended));
        for (t, end) in ended {
            let i = self.w.index_of(t);
            self.due.remove(&i);
            self.st[i] = match end {
                WaitEnd::Resume => St::Run,
                WaitEnd::Unavailable => St::Faulted("unavail"),
                WaitEnd::Deadline(_) => St::Faulted("deadline"),
            };
        }
        for i in 0..self.k.nt {
            if self.st[i] == St::Wait {
                assert!(self.w.waiting(i), "thread {i} waits in the harness only");
            }
        }
    }

    /// Checks kvm's invariants and the model's accounting.
    pub fn check(&self) {
        self.w.check();
    }

    /// The spec's `act` for the step `a`: a thread's touch or cancel, a
    /// decommit of the clone's page, or another (`specs/Pager.tla`).
    pub fn label(a: Act) -> String {
        match a {
            Act::Touch(i, ..) => format!("<<\"touch\", {}>>", i + 1),
            Act::Cancel(i) => format!("<<\"cancel\", {}>>", i + 1),
            Act::DecommitC(p) => format!("<<\"decommit\", {}>>", p + 1),
            _ => "<<\"other\", 0>>".to_string(),
        }
    }

    /// The state as `specs/Pager.tla`'s record.
    pub fn project(&self) -> String {
        let sys = &self.w.sys;
        let np = self.k.np;
        let mut idx = vec![];
        let mut rec = vec![];
        let mut carrier = vec![];
        for p in 0..np {
            match self.w.entry(p) {
                Entry::Absent => {
                    idx.push("\"absent\"".to_string());
                    rec.push("\"none\"".to_string());
                    carrier.push("0".to_string());
                }
                Entry::Pending(r) => {
                    let r = pager::read(sys, Pend(r));
                    idx.push("\"pending\"".into());
                    rec.push(
                        match r.state {
                            PState::Queued => "\"queued\"",
                            PState::Received => "\"received\"",
                            PState::ReadAhead => "\"readahead\"",
                            _ => "\"decided?\"",
                        }
                        .into(),
                    );
                    carrier.push(if r.carrier == 0 {
                        "0".into()
                    } else {
                        (self.w.index_of(r.carrier) + 1).to_string()
                    });
                }
                _ => {
                    idx.push("\"resident\"".into());
                    rec.push("\"none\"".into());
                    carrier.push("0".into());
                }
            }
        }
        let mut st = vec![];
        let mut pg = vec![];
        let mut dec = vec![];
        let mut armed = vec![];
        let mut pte = vec![];
        let mut mapped = vec![];
        for i in 0..self.k.nt {
            let t = self.w.t(i);
            st.push(match self.st[i] {
                St::Run => "\"run\"".to_string(),
                St::Wait => "\"wait\"".into(),
                St::Faulted(k) => format!("\"{k}\""),
            });
            // The page of the access, from the Rust, so `ResumeRepeats`'s
            // "the same page" checks it: a waiter's record's, else an
            // armed attempt's address; the harness's only for an idle
            // thread, whose page no property reads.
            let attempt = kvm::fault::attempt(sys, t.tcb);
            let page = match pager::waiting_on(sys, t.tcb) {
                Some(p) => pager::read(sys, p).page,
                None if attempt.deadline != 0 => (attempt.far - VA) / PAGE_SIZE,
                None => self.pg[i],
            };
            pg.push((page + 1).to_string());
            dec.push(
                match pager::waiting_on(sys, t.tcb).map(|p| pager::read(sys, p).state) {
                    Some(PState::Resume) => "\"resume\"",
                    Some(PState::Failed) => "\"failed\"",
                    _ => "\"none\"",
                }
                .to_string(),
            );
            let d = kvm::fault::attempt(sys, t.tcb).deadline;
            let a = if d == 0 {
                0
            } else {
                d.saturating_sub(self.ticks).saturating_add(1).max(1)
            };
            armed.push(a.to_string());
            let row: Vec<String> = (0..np)
                .map(|p| {
                    if self.w.leaf(i, p).is_some() {
                        "TRUE"
                    } else {
                        "FALSE"
                    }
                    .into()
                })
                .collect();
            pte.push(format!("<<{}>>", row.join(", ")));
            mapped.push(
                if space::find(sys, t.space, VA).is_some() {
                    "TRUE"
                } else {
                    "FALSE"
                }
                .to_string(),
            );
        }
        let frames = sys.charged(J1).frames - self.w.pages;
        let free = self.k.pool - frames;
        let due: Vec<String> = self.due.iter().map(|i| (i + 1).to_string()).collect();
        let op = match range::decode(&object::op(sys, self.w.o)) {
            Some((_, Phase::Mappings)) => "unmap",
            Some((_, Phase::Pages)) => "pages",
            _ => "none",
        };
        let flags = object::flags(sys, self.w.o).expect("R");
        let ep = !flags.pager_gone
            && matches!(
                kcap::slot::cap(sys, kcap::SlotRef(self.w.o.0 + 0x20)),
                kcap::cap::Cap::Endpoint { .. }
            );
        let cidx: Vec<String> = (0..np)
            .map(|p| {
                match self.w.clone_entry(p) {
                    Some(Entry::Resident { .. }) => "\"own\"",
                    _ => "\"absent\"",
                }
                .to_string()
            })
            .collect();
        let cfree = self.k.cpool - sys.charged(super::J2).frames;
        // The cut (K78): R is destroyed for the clone from its mark, and
        // the clone has left R's readers once it reads through to nothing.
        let (cdead, cgone) = match self.clone_rec() {
            Some(r) => (
                r.flags.root_destroyed,
                r.flags.root_destroyed && r.root == 0,
            ),
            None => (false, false),
        };
        let b = |x: bool| if x { "TRUE" } else { "FALSE" };
        let tup = |v: &[String]| format!("<<{}>>", v.join(", "));
        format!(
            "[idx |-> {}, rec |-> {}, carrier |-> {}, st |-> {}, pg |-> {}, dec |-> {}, armed |-> {}, pte |-> {}, mapped |-> {}, free |-> {free}, due |-> {{{}}}, op |-> \"{op}\", dead |-> {}, ep |-> {}, cidx |-> {}, cfree |-> {cfree}, cdead |-> {}, cgone |-> {}]",
            tup(&idx),
            tup(&rec),
            tup(&carrier),
            tup(&st),
            tup(&pg),
            tup(&dec),
            tup(&armed),
            tup(&pte),
            tup(&mapped),
            due.join(", "),
            if flags.destroyed { "TRUE" } else { "FALSE" },
            if ep { "TRUE" } else { "FALSE" },
            tup(&cidx),
            b(cdead),
            b(cgone),
        )
    }
}

/// A run's budget that never preempts, for the tests that drive whole calls.
pub fn never() -> Budget<Never> {
    Budget::new(Never)
}

/// A page's address in each thread's mapping.
pub const fn va(page: u64) -> u64 {
    VA + page * PAGE_SIZE
}
