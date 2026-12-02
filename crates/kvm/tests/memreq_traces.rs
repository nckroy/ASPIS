// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Traces for TLC (C16; kernel specification, "Model checking"; trace
//! validation, Cirstea and others, arXiv 2404.16075): seeded runs of kvm's
//! memory requests over the host model, with kjob's jobs, each state
//! projected onto `specs/MemoryRequest.tla`'s record. With
//! `KVM_MEMREQ_TRACE_OUT` set, they are written there as the TLA+ module
//! `MemoryRequestTraces`, which `specs/MemoryRequestTrace.tla` checks step
//! by step against the spec's `Next`; `cargo xtask tlc` does both. Without
//! it, the runs check kvm's invariants after every step.
//!
//! The universe is the trace model's constants
//! (specs/MemoryRequestTrace.cfg): three threads, the third another job's
//! (J3's), a pool of two pages, every action. The paying job J is J1: an
//! anonymous object of J1 whose page 0 every thread has touched, so its
//! index node and every thread's tables are there, and each later fault
//! needs one frame of J1 and nothing else. J1's free pages are the spec's
//! `free`; a Give is a lend from kjob's pool, or a page decommitted. The
//! threads' spaces are J3's. The test counts the cases the traces must
//! reach, and fails if a change to the harness loses one.

mod common;

use std::collections::BTreeMap;

use common::*;
use kcap::SlotRef;
use kvm::fault::{Access, Fault};
use kvm::memreq::{self, Answer, Cause, End, RState};
use kvm::{Obj, PAGE_SIZE};

const NT: usize = 3;
/// The threads of another job: the last one.
const KT: usize = 1;
const POOL: u64 = 2;
const VA: u64 = 0x40_0000;
const BADGE: u64 = 0xb1;

/// A thread's state, as the spec's `st` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Run,
    Wait,
    Faulted(&'static str),
    Dead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobSt {
    Live,
    Dying,
    Ended,
}

/// An action of the spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    Touch(usize),
    Receive,
    Answer(Answer),
    Give,
    WorkUnit,
    Expire(usize),
    Cancel(usize),
    Handle(usize),
    Unset,
    SetEp,
    BadgeCancel,
    SetLimit,
    EndStart,
    EndUnit,
}

/// The harness: the world, and the model's kernel's view of it.
struct H {
    sys: Sys,
    mo: SlotRef,
    o: Obj,
    threads: Vec<(u64, u64)>,
    st: Vec<St>,
    /// The page each thread touches next, or touched last.
    pg: Vec<u64>,
    /// The sequence number of the request the memory server holds.
    srv: Option<u32>,
    job: JobSt,
    seen: BTreeMap<&'static str, u64>,
}

/// Thread `i`'s two pages: page 0 is everyone's, resident.
fn pages_of(i: usize) -> [u64; 2] {
    [1 + 2 * i as u64, 2 + 2 * i as u64]
}

impl H {
    fn new() -> H {
        let sys = Sys::new(2, 64);
        sys.host(|h| h.add_job(J3, None, 512));
        sys.host(|h| h.back_with_kjob());
        let (mo, o) = sys.anonymous(1 + 2 * NT as u64, J1);
        let mut threads = vec![];
        for i in 0..NT {
            let (sc, sp) = sys.space(J3);
            map(&sys, mo, sc, VA, 0, 1 + 2 * NT as u64, RW).expect("map");
            let job = if i >= NT - KT { J3 } else { J1 };
            threads.push((sys.thread(job), sp));
        }
        let mut h = H {
            sys,
            mo,
            o,
            threads,
            st: vec![St::Run; NT],
            pg: (0..NT).map(|i| pages_of(i)[0]).collect(),
            srv: None,
            job: JobSt::Live,
            seen: BTreeMap::new(),
        };
        for i in 0..NT {
            assert_eq!(h.fault(i, 0), Fault::Retry, "page 0");
        }
        assert_eq!(h.sys.free(J1), 0);
        h.sys.set_memory_endpoint(J1, BADGE);
        // J2's limit at what it holds, so J1's may come down to its own.
        let sub2 = h.sys.host(|x| x.accounts(J2).subtree);
        h.sys.host(|x| x.set_limit(J2, sub2)).expect("J2's limit");
        h.sync();
        h
    }

    fn see(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn fault(&self, i: usize, page: u64) -> Fault {
        let (t, sp) = self.threads[i];
        self.sys.fault(
            t,
            sp,
            0x1000 + page * 4,
            VA + page * PAGE_SIZE,
            Access::Write,
        )
    }

    fn rec(&self) -> memreq::ReqRec {
        self.sys.request_of(J1)
    }

    fn ep(&self) -> bool {
        self.sys.host(|h| h.memory_eps.contains_key(&J1))
    }

    fn binds(&self) -> bool {
        kvm::job::JobMem::limit_info(&self.sys, J1, 1).is_some()
    }

    fn free(&self) -> u64 {
        if self.job == JobSt::Ended {
            0
        } else {
            self.sys.free(J1)
        }
    }

    fn resident(&self, page: u64) -> bool {
        matches!(
            kvm::index::lookup(&self.sys, &kvm::object::index_root(&self.sys, self.o), page),
            kvm::index::Entry::Resident { .. }
        )
    }

    /// Whether the server's request is the record's current one.
    fn fresh(&self) -> bool {
        let r = self.rec();
        self.srv == Some(r.seq) && r.state == RState::Received
    }

    /// The actions enabled now.
    fn enabled(&self) -> Vec<Act> {
        let mut v = vec![];
        let r = self.rec();
        for (i, st) in self.st.iter().enumerate() {
            match st {
                St::Run => v.push(Act::Touch(i)),
                St::Wait => {
                    v.push(Act::Expire(i));
                    v.push(Act::Cancel(i));
                }
                St::Faulted(_) => v.push(Act::Handle(i)),
                St::Dead => {}
            }
        }
        if r.state == RState::Queued {
            v.push(Act::Receive);
            v.push(Act::BadgeCancel);
        }
        if self.srv.is_some() {
            for a in [Answer::Lent, Answer::Freed, Answer::Refused] {
                v.push(Act::Answer(a));
            }
        }
        if self.job != JobSt::Ended && self.free() < POOL {
            v.push(Act::Give);
        }
        if r.state.decided() {
            v.push(Act::WorkUnit);
        }
        if self.job == JobSt::Live {
            v.push(Act::SetLimit);
            v.push(Act::EndStart);
            v.push(if self.ep() { Act::Unset } else { Act::SetEp });
        }
        if self.job == JobSt::Dying {
            v.push(Act::EndUnit);
        }
        v
    }

    fn pick(&self, rng: &mut Lcg) -> Option<Act> {
        let v = self.enabled();
        let weight = |a: &Act| match a {
            Act::EndStart => 1,
            Act::Unset | Act::SetEp | Act::BadgeCancel | Act::SetLimit => 2,
            Act::Cancel(_) | Act::Expire(_) => 3,
            Act::Touch(_) | Act::WorkUnit | Act::Receive | Act::EndUnit => 12,
            _ => 6,
        };
        let total: u64 = v.iter().map(weight).sum();
        if total == 0 {
            return None;
        }
        let mut x = rng.below(total);
        for a in v {
            let w = weight(&a);
            if x < w {
                return Some(a);
            }
            x -= w;
        }
        None
    }

    fn cause_name(c: Cause) -> &'static str {
        match c {
            Cause::AtLimit => "atlimit",
            Cause::Refused => "refused",
            Cause::TimedOut => "timedout",
            Cause::Canceled => "canceled",
            Cause::NoRequest => "norequest",
        }
    }

    /// Runs `a`; returns the spec's `act` for it.
    fn apply(&mut self, a: Act, rng: &mut Lcg) -> String {
        let sys = self.sys.clone();
        let mut label = "<<\"other\", 0>>".to_string();
        match a {
            Act::Touch(i) => {
                label = format!("<<\"touch\", {}>>", i + 1);
                // An armed attempt repeats its access; otherwise an absent
                // page of its own if it has one.
                let t = self.threads[i].0;
                if kvm::fault::attempt(&sys, t).deadline == 0 {
                    let ps = pages_of(i);
                    let absent: Vec<u64> =
                        ps.iter().copied().filter(|&p| !self.resident(p)).collect();
                    self.pg[i] = if absent.is_empty() {
                        ps[rng.below(2) as usize]
                    } else {
                        absent[rng.below(absent.len() as u64) as usize]
                    };
                }
                let r = self.rec();
                if r.state.decided() && self.free() == 0 && self.job == JobSt::Live && self.ep() {
                    self.see("help");
                }
                if self.job == JobSt::Dying && self.free() == 0 {
                    self.see("dying refuses");
                }
                let f = self.fault(i, self.pg[i]);
                self.st[i] = match f {
                    Fault::Retry => St::Run,
                    Fault::Wait => {
                        if r.state.outstanding() {
                            self.see("join");
                        }
                        St::Wait
                    }
                    Fault::Memory(_, c) => St::Faulted(H::cause_name(c)),
                    Fault::Unmapped => {
                        self.see("unmapped after the end");
                        St::Faulted("unmapped")
                    }
                    f => panic!("thread {i}: {f:?}"),
                };
            }
            Act::Receive => {
                let got = sys.mem_receive().expect("a request");
                if got.limit_up != memreq::NO_LIMIT {
                    self.see("received at a limit");
                }
                if self.srv.is_some() && !self.fresh() {
                    self.see("receive over a stale one");
                }
                self.srv = Some(got.seq);
            }
            Act::Answer(ans) => {
                let seq = self.srv.take().expect("held");
                let fresh = self.rec().state == RState::Received && self.rec().seq == seq;
                let r = memreq::answer(&mut sys.clone(), J1, seq, ans);
                if fresh {
                    assert_eq!(r, Ok(()));
                    if ans == Answer::Refused && self.rec().cause == Some(Cause::AtLimit) {
                        self.see("refused at a limit");
                    }
                } else {
                    assert_eq!(r, Err(kvm::Status::InvalidArgument));
                    label = "<<\"stale\", 0>>".to_string();
                    self.see("stale answer");
                }
            }
            Act::Give => {
                // A decommitted page, or a lend, which a binding limit
                // refuses.
                let resident: Vec<u64> = (1..1 + 2 * NT as u64)
                    .filter(|&p| self.resident(p))
                    .collect();
                let lend = resident.is_empty() || rng.below(2) == 0;
                if lend && sys.host(|h| h.lend(J1, 1)).is_ok() {
                    self.see("lend");
                } else if !resident.is_empty() {
                    let p = resident[rng.below(resident.len() as u64) as usize];
                    sys.decommit(self.mo, p, 1).expect("decommit");
                    self.see("decommit");
                }
            }
            Act::WorkUnit => {
                if let Some(r) = sys.log(|l| l.mem_work.front().copied()) {
                    memreq::work_unit(&mut sys.clone(), r);
                }
            }
            Act::Expire(i) | Act::Cancel(i) => {
                let t = self.threads[i].0;
                let r = self.rec();
                if r.state.decided() {
                    self.see("timeout racing a decision");
                } else if r.state == RState::Queued && r.carrier == t {
                    self.see(if r.waiters >= 2 {
                        "carrier passed"
                    } else {
                        "withdrawn"
                    });
                }
                if let Act::Cancel(_) = a {
                    label = format!("<<\"cancel\", {}>>", i + 1);
                    memreq::cancel(&mut sys.clone(), t);
                } else {
                    memreq::end_wait(&mut sys.clone(), t, Cause::TimedOut);
                }
            }
            Act::Handle(i) => self.st[i] = St::Run,
            Act::Unset => {
                if self.rec().state == RState::Received {
                    self.see("unset after receipt");
                }
                sys.unset_memory_endpoint(J1);
            }
            Act::SetEp => {
                sys.set_memory_endpoint(J1, BADGE);
            }
            Act::BadgeCancel => {
                let t = self.rec().carrier;
                sys.log(|l| l.mem_requests.retain(|q| q.0 != t));
                memreq::drop_request(&mut sys.clone(), t);
                self.see("badge cancel");
            }
            Act::SetLimit => {
                let limit = if self.binds() {
                    u64::MAX
                } else {
                    sys.host(|h| h.accounts(J1).subtree)
                };
                sys.host(|h| h.set_limit(J1, limit)).expect("J1's limit");
            }
            Act::EndStart => {
                if self.rec().state.outstanding() {
                    self.see("end with a request out");
                }
                sys.host(|h| h.dying.insert(J1));
                self.job = JobSt::Dying;
            }
            Act::EndUnit => {
                if self.rec().state == RState::Idle {
                    // The rest of the end: the memory endpoint goes, J's
                    // threads die, its object is destroyed.
                    assert!(memreq::finish_unit(&mut sys.clone(), J1));
                    sys.unset_memory_endpoint(J1);
                    for st in &mut self.st[..NT - KT] {
                        *st = St::Dead;
                    }
                    sys.revoke(self.mo);
                    sys.delete(self.mo);
                    self.job = JobSt::Ended;
                    self.see("ended");
                } else {
                    if self.rec().state == RState::Received {
                        self.see("end of a received request");
                    }
                    memreq::finish_unit(&mut sys.clone(), J1);
                }
            }
        }
        self.sync();
        label
    }

    /// Takes in the memory waits that ended.
    fn sync(&mut self) {
        for (t, end) in self.sys.take_mem_ends() {
            let i = self.threads.iter().position(|x| x.0 == t).expect("ours");
            self.st[i] = match end {
                End::Repeat => St::Run,
                End::Fault(c) => St::Faulted(H::cause_name(c)),
            };
        }
        for i in 0..NT {
            assert_eq!(
                self.st[i] == St::Wait,
                memreq::waiting_on(&self.sys, self.threads[i].0).is_some(),
                "thread {i}'s wait"
            );
        }
    }

    fn check(&self) {
        let spaces: Vec<u64> = self.threads.iter().map(|t| t.1).collect();
        let objects = if self.job == JobSt::Ended {
            vec![]
        } else {
            vec![self.o]
        };
        self.sys.check(&spaces, &objects);
        self.sys.check_requests();
    }

    /// The state as `specs/MemoryRequest.tla`'s record.
    fn project(&self) -> String {
        let r = self.rec();
        let rec = match r.state {
            RState::Idle => "idle",
            RState::Queued => "queued",
            RState::Received => "received",
            RState::Repeat => "repeat",
            RState::Refused => "refused",
        };
        let carrier = if r.carrier == 0 {
            0
        } else {
            self.threads
                .iter()
                .position(|x| x.0 == r.carrier)
                .expect("ours")
                + 1
        };
        let cause = match (r.state, r.cause) {
            (RState::Refused, Some(c)) => H::cause_name(c),
            _ => "none",
        };
        let atlim = r.state == RState::Received && r.limit_up != memreq::NO_LIMIT;
        let srv = match self.srv {
            None => "none",
            Some(_) if self.fresh() => "fresh",
            Some(_) => "stale",
        };
        let job = match self.job {
            JobSt::Live => "live",
            JobSt::Dying => "dying",
            JobSt::Ended => "ended",
        };
        let st: Vec<String> = self
            .st
            .iter()
            .map(|s| match s {
                St::Run => "\"run\"".to_string(),
                St::Wait => "\"wait\"".to_string(),
                St::Faulted(k) => format!("\"{k}\""),
                St::Dead => "\"dead\"".to_string(),
            })
            .collect();
        let b = |x: bool| if x { "TRUE" } else { "FALSE" };
        format!(
            "[free |-> {}, rec |-> \"{rec}\", carrier |-> {carrier}, cause |-> \"{cause}\", atlim |-> {}, binds |-> {}, srv |-> \"{srv}\", ep |-> {}, job |-> \"{job}\", st |-> <<{}>>]",
            self.free(),
            b(atlim),
            b(self.binds()),
            b(self.ep()),
            st.join(", ")
        )
    }
}

/// The traces' count and length: `KVM_TRACES` and `KVM_TRACE_STEPS`, or
/// 100 traces of 80 steps, as `cargo xtask tlc` runs them per change.
fn shape() -> (u64, usize) {
    let count = std::env::var("KVM_TRACES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let steps = std::env::var("KVM_TRACE_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(80);
    (count, steps)
}

/// Writes the traces as the TLA+ module `MemoryRequestTraces` to the path
/// in `KVM_MEMREQ_TRACE_OUT`, if it is set: a build artifact, never
/// committed, so it carries no copyright tags.
fn write_traces(traces: &[Vec<String>], acts: &[Vec<String>]) {
    let Ok(path) = std::env::var("KVM_MEMREQ_TRACE_OUT") else {
        return;
    };
    let mut m = String::new();
    m.push_str("---- MODULE MemoryRequestTraces ----\n");
    m.push_str("\\* Generated by crates/kvm/tests/memreq_traces.rs.\n");
    m.push_str("Traces == <<\n");
    let body: Vec<String> = traces
        .iter()
        .map(|t| format!("<<\n{}\n>>", t.join(",\n")))
        .collect();
    m.push_str(&body.join(",\n"));
    m.push_str("\n>>\nActs == <<\n");
    let body: Vec<String> = acts
        .iter()
        .map(|t| format!("<<{}>>", t.join(", ")))
        .collect();
    m.push_str(&body.join(",\n"));
    m.push_str("\n>>\n====\n");
    std::fs::write(&path, m).unwrap_or_else(|e| panic!("{path}: {e}"));
}

#[test]
fn write_memory_request_traces() {
    let (count, steps) = shape();
    let mut out = vec![];
    let mut labels = vec![];
    let mut seen: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in 0..count {
        let mut rng = Lcg(0x3e3e + seed);
        let mut h = H::new();
        let mut trace = vec![h.project()];
        let mut acts = vec!["<<\"other\", 0>>".to_string()];
        for _ in 0..steps {
            let Some(a) = h.pick(&mut rng) else {
                break;
            };
            let label = h.apply(a, &mut rng);
            h.check();
            trace.push(h.project());
            acts.push(label);
        }
        for (k, v) in std::mem::take(&mut h.seen) {
            *seen.entry(k).or_insert(0) += v;
        }
        out.push(trace);
        labels.push(acts);
    }
    // The cases the traces must reach (kernel specification, "Model
    // checking"): a change to the harness that loses one fails here.
    for case in [
        "join",
        "carrier passed",
        "withdrawn",
        "help",
        "stale answer",
        "received at a limit",
        "refused at a limit",
        "timeout racing a decision",
        "unset after receipt",
        "badge cancel",
        "lend",
        "decommit",
        "end with a request out",
        "end of a received request",
        "dying refuses",
        "ended",
        "unmapped after the end",
    ] {
        assert!(
            seen.get(case).is_some_and(|&n| n > 0),
            "no trace reached \"{case}\": {seen:?}"
        );
    }
    write_traces(&out, &labels);
}
