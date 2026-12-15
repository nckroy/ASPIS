// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Traces for TLC (kernel specification, "Model checking"; trace
//! validation, Cirstea and others, arXiv 2404.16075): seeded runs of kvm's
//! snapshot clones over the host model, each state projected onto
//! `specs/PagerShare.tla`'s record. With `KVM_SHARE_TRACE_OUT` set, they
//! are written there as the TLA+ module `PagerShareTraces`, which
//! `specs/PagerShareTrace.tla` checks step by step against the spec's
//! `Next`; `cargo xtask tlc` does both. Without it, the runs check kvm's
//! invariants after every step. C15 left this validation to C16
//! (specs/README.md, "The pager protocol").
//!
//! The universe is the trace model's constants (specs/PagerShareTrace.cfg):
//! an anonymous original A of J1, mapped by one thread of J1, and S, a
//! snapshot clone of all of A, of J2, J1's child, mapped by one thread of
//! J2 once it is made; three pages; three frames for J1 and two for J2,
//! each job's frame limit in the host model, so a memory fault comes when
//! the spec's pool is empty, and the pools hold pages enough that kernel
//! records never run out. The spec's `free1` and `free2` are the frames
//! each job may still take: its limit less the frames charged to it. The
//! two jobs are C16's (`crates/kjob`): every page comes from kjob's store,
//! each job's pool is its kjob free count, carved from its parent's, the
//! frames charged are kjob's counts, and kjob's invariants are checked
//! after every step. Kernel records take pages from the same free count,
//! so the frame limits, not the free counts, stand for the spec's pools.
//!
//! Each side has one mapping, so a write's copy-on-write break takes one
//! step in the Rust, as the spec's does; the host tests (`clone`,
//! `decommit`, `destroy`) check the long break. Long operations run one
//! unit a step: the Clone op's, one unit a `CloneStep` or a fault that
//! helps it, and the original's teardown, one unit a `DestroyStep`.
//! Decommit and unmapping run whole, as the spec's single steps do.
//!
//! A debugger's access to a side's memory (C70; `kvm::debug`) is no action
//! of the spec, since it maps nothing. Its help of the Clone op is one
//! unit of it, as a `CloneStep` is; its access is traced only where it
//! leaves the spec's state unchanged (a read, a write to a page the side
//! owns, a refusal), a stutter `specs/PagerShareTrace.tla` allows, and the
//! harness checks that it does. A debugger's write that breaks a share is
//! left to `tests/debug.rs`, so a `Helped` here is always a help, never a
//! break of its own preempted (phase 3).
//!
//! The test counts the cases the traces must reach, and fails if a change
//! to the harness loses one.

mod common;

use std::collections::BTreeMap;

use common::{J1, J2, Lcg, RW, Sys, every, leaf, map};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::Preempted;
use kcap::rights::Rights;
use kvm::fault::{Access, Fault};
use kvm::index::{self, Entry};
use kvm::range::{self, Kind, Phase};
use kvm::{Obj, PAGE_SIZE, object, space};

/// The spec's constants (specs/PagerShareTrace.cfg).
const NP: u64 = 3;
const POOL1: u64 = 3;
const POOL2: u64 = 2;

/// Where each side's thread maps its object.
const VA: u64 = 0x40_0000;

/// The two sides: A's thread is the spec's thread 1, S's thread 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    A,
    S,
}

const SIDES: [Side; 2] = [Side::A, Side::S];

/// An action of the spec, as the harness runs it on kvm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    /// A thread's access to page `.1`, a write if `.2`.
    Touch(Side, u64, bool),
    /// The thread's handler resumes it after a memory fault.
    Handle(Side),
    /// Decommit of one page of a side.
    Decommit(Side, u64),
    /// The Clone call, up to its first preemption point: the op begun.
    CloneStart,
    /// One unit of the Clone op on A.
    CloneStep,
    /// A's mapping deleted, whole.
    UnmapA,
    /// One unit of deleting A's last capability, which destroys A and
    /// kills S.
    DestroyStep,
    /// A debugger's access to the side's page `.1`, a write if `.2`,
    /// across into the next page if `.3` (module docs).
    DebugTouch(Side, u64, bool, bool),
}

/// A side's thread: its TCB and address space.
#[derive(Clone, Copy, Debug)]
struct Th {
    tcb: u64,
    space_cap: SlotRef,
    space: u64,
}

/// The harness: the host model, A and its thread, S once made and its
/// thread, and what the spec keeps that the Rust doesn't (module docs).
struct Harness {
    sys: Sys,
    /// A's capability, which its mapping's copy derives from, and A.
    mo: SlotRef,
    a: Obj,
    th: [Th; 2],
    /// S's capability and record, once the Clone call has made it.
    clone: Option<(SlotRef, Obj)>,
    /// S's thread maps S: from when the copy ends, as soon as it can.
    s_mapped: bool,
    /// Each thread's memory fault, until its handler resumes it.
    faulted: [bool; 2],
    /// The spec's cursor, which the Rust's op record holds only while the
    /// copy runs.
    cursor: u64,
    /// A's teardown has begun, and has ended.
    destroy_begun: bool,
    destroy_done: bool,
    /// A was seen destroyed: the spec's `dead`, which never clears.
    dead: bool,
    /// How often the interesting cases came up.
    seen: BTreeMap<&'static str, u64>,
}

impl Harness {
    fn new() -> Harness {
        // Pools far larger than the frames, so only the frame limits run
        // out, and the jobs kjob's (module docs).
        let sys = Sys::with_kjob(512, 512);
        let (mo, a) = sys.anonymous(NP, J1);
        let (asc, asp) = sys.space(J1);
        map(&sys, mo, asc, VA, 0, NP, RW).expect("map A");
        let (ssc, ssp) = sys.space(J2);
        let th = [
            Th {
                tcb: sys.thread(J1),
                space_cap: asc,
                space: asp,
            },
            Th {
                tcb: sys.thread(J2),
                space_cap: ssc,
                space: ssp,
            },
        ];
        sys.host(|h| {
            h.jobs.get_mut(&J1).expect("J1").frame_limit = Some(POOL1);
            h.jobs.get_mut(&J2).expect("J2").frame_limit = Some(POOL2);
        });
        Harness {
            sys,
            mo,
            a,
            th,
            clone: None,
            s_mapped: false,
            faulted: [false; 2],
            cursor: 1,
            destroy_begun: false,
            destroy_done: false,
            dead: false,
            seen: BTreeMap::new(),
        }
    }

    fn see(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    const fn ix(side: Side) -> usize {
        match side {
            Side::A => 0,
            Side::S => 1,
        }
    }

    /// The object a side's thread maps, if it exists.
    fn obj(&self, side: Side) -> Option<Obj> {
        match side {
            Side::A => Some(self.a),
            Side::S => self.clone.map(|(_, x)| x),
        }
    }

    /// The side's own index entry for page `p`: absent once its record is
    /// gone.
    fn entry(&self, side: Side, p: u64) -> Entry {
        match self.obj(side) {
            Some(o) if object::read(&self.sys, o).is_some() => {
                index::lookup(&self.sys, &object::index_root(&self.sys, o), p)
            }
            _ => Entry::Absent,
        }
    }

    /// The leaf the side's thread has for page `p`.
    fn leaf(&self, side: Side, p: u64) -> Option<kmem::desc::Leaf> {
        leaf(&self.sys, self.th[Self::ix(side)].space, VA + p * PAGE_SIZE)
    }

    /// A's mapping is there: the spec's `mapped[1]`.
    fn a_mapped(&self) -> bool {
        space::find(&self.sys, self.th[0].space, VA).is_some()
    }

    /// The Clone op runs on A: its phase, if so.
    fn clone_phase(&self) -> Option<Phase> {
        if self.dead {
            return None;
        }
        match range::decode(&object::op(&self.sys, self.a)) {
            Some((Kind::Clone, ph @ (Phase::Mappings | Phase::Pages))) => Some(ph),
            _ => None,
        }
    }

    /// The spec's `clone`.
    fn clone_word(&self) -> &'static str {
        match (self.clone, self.clone_phase()) {
            (None, _) => "none",
            (Some(_), Some(Phase::Mappings)) => "protect",
            (Some(_), Some(_)) => "copy",
            (Some(_), None) => "done",
        }
    }

    /// The spec's `Live(t)` for the side's thread, as the Rust can run it.
    fn live(&self, side: Side) -> bool {
        match side {
            Side::A => self.a_mapped() && !self.dead,
            Side::S => self.s_mapped && !self.dead,
        }
    }

    /// The actions enabled now: the spec's, where the Rust can take them.
    fn enabled(&self) -> Vec<Act> {
        let mut v = vec![];
        for side in SIDES {
            if self.faulted[Self::ix(side)] {
                v.push(Act::Handle(side));
            } else if self.live(side) {
                for p in 0..NP {
                    v.push(Act::Touch(side, p, false));
                    v.push(Act::Touch(side, p, true));
                }
            }
        }
        // Decommit waits for the Clone op on A, as every op on A does.
        if self.live(Side::A) && self.clone_phase().is_none() && !self.destroy_begun {
            for p in 0..NP {
                v.push(Act::Decommit(Side::A, p));
            }
        }
        if self.live(Side::S) {
            for p in 0..NP {
                v.push(Act::Decommit(Side::S, p));
            }
        }
        if self.clone.is_none() && !self.dead && !self.destroy_begun {
            v.push(Act::CloneStart);
        }
        if self.clone_phase().is_some() {
            v.push(Act::CloneStep);
        }
        if self.a_mapped() {
            v.push(Act::UnmapA);
        } else if !self.destroy_done {
            v.push(Act::DestroyStep);
        }
        // A debugger reads or writes either side's memory, whatever its
        // thread's state; a write only where it stutters (module docs).
        for side in SIDES {
            let stutters = |p| !matches!(self.entry(side, p), Entry::Shared(_));
            for p in 0..NP {
                let span = p + 1 < NP;
                v.push(Act::DebugTouch(side, p, false, false));
                if span {
                    v.push(Act::DebugTouch(side, p, false, true));
                }
                if stutters(p) {
                    v.push(Act::DebugTouch(side, p, true, false));
                    if span && stutters(p + 1) {
                        v.push(Act::DebugTouch(side, p, true, true));
                    }
                }
            }
        }
        v
    }

    /// One enabled action, at random: rarer for the ones that end the
    /// world's interesting part.
    fn pick(&self, rng: &mut Lcg) -> Option<Act> {
        let v = self.enabled();
        let weight = |a: &Act| match a {
            Act::Touch(..) | Act::CloneStep => 12,
            // Once A's teardown has begun, its units come often.
            Act::DestroyStep if self.destroy_begun => 12,
            Act::DestroyStep => 2,
            Act::UnmapA => 1,
            Act::CloneStart => 4,
            Act::Decommit(..) => 3,
            Act::Handle(_) => 6,
            Act::DebugTouch(..) => 1,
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

    /// Whether the side's leaf for page `p` allows the access.
    fn allows(&self, side: Side, p: u64, write: bool) -> bool {
        self.leaf(side, p)
            .is_some_and(|l| l.access_flag && l.el0_read && (!write || l.el0_write))
    }

    /// The side's thread faults on page `p`, as its abort would.
    fn fault(&self, side: Side, p: u64, write: bool) -> Fault {
        let t = self.th[Self::ix(side)];
        let access = if write { Access::Write } else { Access::Read };
        self.sys.fault_with(
            t.tcb,
            t.space,
            0x1000 + p * 4,
            VA + p * PAGE_SIZE,
            access,
            &mut every(),
        )
    }

    /// Runs `a`, then brings the harness's view up to date.
    fn apply(&mut self, a: Act) {
        let before = self.view();
        match a {
            Act::Touch(side, p, write) => {
                let helps = side == Side::A && self.clone_phase().is_some();
                let mut f = self.fault(side, p, write);
                // A write that takes the last share back with no entry
                // there yet retries, and the retry maps the page: one
                // access, which the spec takes as one step. A fault that
                // helped the Clone op is one unit of it, and its access
                // is retried later.
                if !helps && f == Fault::Retry && !self.allows(side, p, write) {
                    f = self.fault(side, p, write);
                }
                match f {
                    Fault::Retry => {}
                    Fault::Memory(..) => {
                        self.see("memory fault");
                        self.faulted[Self::ix(side)] = true;
                    }
                    other => panic!("{side:?}'s access to page {p}: {other:?}"),
                }
                if helps {
                    self.see("clone helped by a fault");
                } else if write && matches!(before.idx(side, p), Entry::Shared(_)) {
                    let own = matches!(self.entry(side, p), Entry::Resident { .. });
                    let more = self.frames(side) > before.frames(side);
                    match (side, own, more) {
                        (Side::A, true, true) => self.see("original copies on write"),
                        (Side::A, true, false) => self.see("last sharer takes back"),
                        (Side::S, true, true) => self.see("clone copies on write"),
                        _ => {}
                    }
                }
            }
            Act::Handle(side) => self.faulted[Self::ix(side)] = false,
            Act::Decommit(side, p) => {
                if matches!(before.idx(side, p), Entry::Shared(_)) {
                    self.see("decommit of a shared page");
                }
                let cap = match side {
                    Side::A => self.mo,
                    Side::S => self.clone.expect("S").0,
                };
                assert_eq!(self.sys.decommit(cap, p, 1), Ok(()));
            }
            Act::CloneStart => {
                let plan = kvm::clone::check(&self.sys, self.mo, J2, 0, NP).expect("a snapshot");
                let x = Obj(self.sys.alloc(512, 512));
                let cs = self.sys.root_cap(Cap::MemoryObject {
                    ptr: x.0,
                    rights: Rights::ALL,
                    binding: None,
                    page: 0,
                });
                // The call stops at its first preemption point, the op
                // begun; its later units are CloneStep's and the faults'.
                let r = kvm::clone::start(&mut self.sys.clone(), x, &plan, J2, 0, NP, &mut every());
                assert_eq!(r, Err(Preempted), "the Clone call ran past its start");
                self.clone = Some((cs, x));
            }
            Act::CloneStep => {
                let _ = range::step(&mut self.sys.clone(), self.a, &mut every());
            }
            Act::UnmapA => self.sys.revoke(self.mo),
            Act::DebugTouch(side, p, write, span) => {
                let projected = self.project();
                let (at, len) = if span {
                    (VA + (p + 1) * PAGE_SIZE - 4, 8)
                } else {
                    (VA + p * PAGE_SIZE + 16, 8)
                };
                let space = self.th[Self::ix(side)].space;
                let r = if write {
                    kvm::debug::write(
                        &mut self.sys.clone(),
                        space,
                        at,
                        &[0x5a; 8][..len],
                        None,
                        &mut every(),
                    )
                } else {
                    kvm::debug::read(
                        &mut self.sys.clone(),
                        space,
                        at,
                        &mut [0; 8][..len],
                        &mut every(),
                    )
                };
                match r {
                    Ok(kvm::debug::Step::Helped) => self.see("debugger helps the clone"),
                    Ok(kvm::debug::Step::Done) => {
                        self.see(if write {
                            "debugger writes"
                        } else {
                            "debugger reads"
                        });
                        assert_eq!(
                            self.project(),
                            projected,
                            "a debugger's {a:?} changed the state"
                        );
                    }
                    Err(_) => {
                        self.see("debugger refused");
                        assert_eq!(
                            self.project(),
                            projected,
                            "a debugger's {a:?} changed the state"
                        );
                    }
                }
            }
            Act::DestroyStep => {
                if !self.destroy_begun && self.clone_phase().is_some() {
                    self.see("destroyed while the clone is made");
                }
                self.destroy_begun = true;
                let r = kcap::delete::delete(
                    &mut self.sys.clone(),
                    &mut self.sys.clone(),
                    self.mo,
                    &mut every(),
                );
                kvm::hooks::after_delete(&mut self.sys.clone());
                if r.is_ok() {
                    self.destroy_done = true;
                }
            }
        }
        self.sync(&before);
    }

    /// The frames charged to the side's job.
    fn frames(&self, side: Side) -> u64 {
        self.sys
            .charged(match side {
                Side::A => J1,
                Side::S => J2,
            })
            .frames
    }

    /// What the cases are counted against: each side's entries and its
    /// job's frames, and the clone's phase, before a step.
    fn view(&self) -> View {
        let idx = |side| (0..NP).map(|p| self.entry(side, p)).collect();
        View {
            aidx: idx(Side::A),
            sidx: idx(Side::S),
            frames: [self.frames(Side::A), self.frames(Side::S)],
            s_entries: (0..NP).filter(|&p| self.leaf(Side::S, p).is_some()).count(),
            cursor: self.cursor,
        }
    }

    /// Takes in what the step changed: A's mark, the spec's cursor, and S's
    /// mapping once the copy has ended.
    fn sync(&mut self, before: &View) {
        if object::flags(&self.sys, self.a).is_none_or(|f| f.destroyed) {
            self.dead = true;
        }
        let x = self.clone.map(|(_, x)| x);
        match self.clone_phase() {
            Some(Phase::Pages) => {
                let op = object::op(&self.sys, self.a);
                self.cursor = op.cursor_at - op.first + 1;
            }
            Some(_) => {}
            // The copy ended with S made: past its last page.
            None => {
                if x.and_then(|x| object::flags(&self.sys, x))
                    .is_some_and(|f| !f.being_made && !f.destroyed)
                {
                    self.cursor = NP + 1;
                }
            }
        }
        if self.cursor > before.cursor + 1 {
            self.see("copy passes an absent page");
        }
        if self.destroy_begun {
            let now = (0..NP).filter(|&p| self.leaf(Side::S, p).is_some()).count();
            if now < before.s_entries {
                self.see("kill clears an entry");
            }
            for p in 0..NP {
                if matches!(before.sidx[p as usize], Entry::Shared(_))
                    && matches!(self.entry(Side::S, p), Entry::Absent)
                {
                    self.see("kill releases a share");
                }
            }
            if self.frames(Side::A) < before.frames[0]
                && (0..NP).any(|p| matches!(before.aidx[p as usize], Entry::Shared(_)))
            {
                self.see("destroy frees a frame A shared");
            }
        }
        // S is mapped as soon as it is made, and before A's teardown
        // begins: the mapping changes nothing the spec sees.
        if let (Some((cs, x)), false, false) = (self.clone, self.s_mapped, self.destroy_begun)
            && object::flags(&self.sys, x).is_some_and(|f| !f.being_made && !f.destroyed)
        {
            map(&self.sys, cs, self.th[1].space_cap, VA, 0, NP, RW).expect("map S");
            self.s_mapped = true;
        }
    }

    /// Checks kvm's invariants and the model's accounting.
    fn check(&self) {
        let spaces = [self.th[0].space, self.th[1].space];
        let mut objects = vec![];
        if !self.destroy_done {
            objects.push(self.a);
        }
        objects.extend(self.clone.map(|(_, x)| x));
        self.sys.check_all(&spaces, &objects);
    }

    /// The state as `specs/PagerShare.tla`'s record.
    fn project(&self) -> String {
        let tup = |v: Vec<String>| format!("<<{}>>", v.join(", "));
        let idx = |side| {
            tup((0..NP)
                .map(|p| {
                    match self.entry(side, p) {
                        Entry::Absent => "\"absent\"",
                        Entry::Resident { .. } => "\"own\"",
                        Entry::Shared(_) => "\"shared\"",
                        Entry::Pending(_) => "\"pending?\"",
                    }
                    .to_string()
                })
                .collect())
        };
        // Each entry as the spec names it, from the leaf and the side's own
        // index entry: a leaf over a page its object doesn't hold, or a
        // shared frame mapped writable, is named so TypeOK fails.
        let pte = |side| {
            tup((0..NP)
                .map(|p| {
                    let Some(l) = self.leaf(side, p) else {
                        return "\"none\"".to_string();
                    };
                    match (self.entry(side, p), l.el0_write) {
                        (Entry::Resident { .. }, true) => "\"own-rw\"",
                        (Entry::Resident { .. }, false) => "\"own-ro\"",
                        (Entry::Shared(_), false) => "\"sh-ro\"",
                        (Entry::Shared(_), true) => "\"sh-rw?\"",
                        _ => "\"stale?\"",
                    }
                    .to_string()
                })
                .collect())
        };
        let st = |side| {
            if self.faulted[Self::ix(side)] {
                "\"memfault\""
            } else {
                "\"run\""
            }
        };
        let b = |x: bool| if x { "TRUE" } else { "FALSE" };
        format!(
            "[aidx |-> {}, sidx |-> {}, pte |-> <<{}, {}>>, free1 |-> {}, free2 |-> {}, clone |-> \"{}\", cursor |-> {}, st |-> <<{}, {}>>, dead |-> {}, mapped |-> <<{}, TRUE>>]",
            idx(Side::A),
            idx(Side::S),
            pte(Side::A),
            pte(Side::S),
            POOL1 - self.frames(Side::A),
            POOL2 - self.frames(Side::S),
            self.clone_word(),
            self.cursor,
            st(Side::A),
            st(Side::S),
            b(self.dead),
            b(self.a_mapped()),
        )
    }
}

/// The harness's view before a step (`Harness::view`).
struct View {
    aidx: Vec<Entry>,
    sidx: Vec<Entry>,
    frames: [u64; 2],
    s_entries: usize,
    cursor: u64,
}

impl View {
    fn idx(&self, side: Side, p: u64) -> Entry {
        match side {
            Side::A => self.aidx[p as usize],
            Side::S => self.sidx[p as usize],
        }
    }

    fn frames(&self, side: Side) -> u64 {
        self.frames[Harness::ix(side)]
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

/// Writes traces as the TLA+ module `name`, to the path in `env`, if it is
/// set: a build artifact, never committed, so it carries no copyright tags.
fn write_traces(env: &str, name: &str, traces: &[Vec<String>]) {
    let Ok(path) = std::env::var(env) else {
        return;
    };
    let body: Vec<String> = traces
        .iter()
        .map(|t| format!("<<\n{}\n>>", t.join(",\n")))
        .collect();
    let m = format!(
        "---- MODULE {name} ----\n\\* Generated by crates/kvm/tests/share_traces.rs.\nTraces == <<\n{}\n>>\n====\n",
        body.join(",\n")
    );
    std::fs::write(&path, m).unwrap_or_else(|e| panic!("{path}: {e}"));
}

#[test]
fn write_share_traces() {
    let (count, steps) = shape();
    let mut out = vec![];
    let mut seen = BTreeMap::new();
    for seed in 0..count {
        let mut rng = Lcg(0x54a2e + seed);
        let mut h = Harness::new();
        let mut trace = vec![h.project()];
        for _ in 0..steps {
            let Some(a) = h.pick(&mut rng) else {
                break;
            };
            if h.clone_phase() == Some(Phase::Mappings)
                && matches!(a, Act::CloneStep | Act::Touch(Side::A, ..))
                && (0..NP).any(|p| h.leaf(Side::A, p).is_some_and(|l| l.el0_write))
            {
                h.see("clone protects an entry");
            }
            h.apply(a);
            h.check();
            trace.push(h.project());
        }
        for (k, v) in std::mem::take(&mut h.seen) {
            *seen.entry(k).or_insert(0u64) += v;
        }
        out.push(trace);
    }
    // The cases the traces must reach (kernel specification, "Model
    // checking"): a change to the harness that loses one fails here.
    for case in [
        "clone protects an entry",
        "clone helped by a fault",
        "copy passes an absent page",
        "original copies on write",
        "clone copies on write",
        "last sharer takes back",
        "memory fault",
        "decommit of a shared page",
        "destroyed while the clone is made",
        "kill clears an entry",
        "kill releases a share",
        "destroy frees a frame A shared",
        // A debugger's access (C70).
        "debugger reads",
        "debugger writes",
        "debugger refused",
        "debugger helps the clone",
    ] {
        assert!(
            seen.get(case).is_some_and(|&n| n > 0),
            "no trace reached \"{case}\": {seen:?}"
        );
    }
    write_traces("KVM_SHARE_TRACE_OUT", "PagerShareTraces", &out);
}
