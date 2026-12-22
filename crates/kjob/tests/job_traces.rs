// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Traces for TLC (kernel specification, "Model checking"; trace
//! validation, Cirstea and others, arXiv 2404.16075): seeded runs of kjob
//! over the host model, each state projected onto `specs/Job.tla`'s
//! record. With `KJOB_TRACE_OUT` set, they are written there as the TLA+
//! module `JobTraces`, which `specs/JobTrace.tla` checks step by step
//! against the spec's `Next`; `cargo xtask tlc` does both. Without it, the
//! runs check kjob's invariants after every step.
//!
//! The universe is the trace model's constants (specs/JobTrace.cfg): the
//! root job's store holds 64 pages; 16 one-page boot originals are the
//! givers, the spec's U, which the root server and the memory server would
//! hold; J1 and K are the root's children and J2 is
//! J1's, each with a limit of 8, their records made from the root server's
//! own memory, so no count holds them; four threads, 1 and 2 of J1, 3 of
//! J2 and 4 of K, numbered in the order a walk of J1's subtree visits
//! them. Every piece is one page: a root child's reserved piece and every
//! lent piece from a free root giver, J2's reserved piece from a process
//! copy of one of J1's reserved pieces with nothing made from it. A free
//! root giver may also be given to the store (C19a), reset first if a piece
//! was made from it, at most [`GIVES`] a trace, so lends and carves still
//! find givers. The projection's `gv` is the store's own count of the pages
//! given to it, and its `ru` U less the root's bound counts and the givers
//! the harness gave.
//!
//! Each harness step is one call into kjob: a carve, a lend, a take-back
//! (a piece's runs whole, from a job with no operation in progress, so it
//! is one of the spec's steps), a charge or uncharge of a memory object's
//! frame, a retype, a set limit, a thread made, a debugger's toggle, or one
//! unit of a stop, resume or end. A take-back may also stop once its walk
//! is done and it is removing its piece, its units so far invisible to the
//! spec; its job's next take-back call finishes it, as `TakeBackPiece`,
//! or, once an ancestor's end has begun and refuses the job's own calls,
//! that end reaches the job and finishes it before the job's own end
//! begins, as the spec's `FinishTakeBack`. A raw revoke of a giver, by a holder of
//! it, runs kcap's revoke one deletion unit at a time and records a state
//! after each unit that unbinds a piece, each the spec's `RawRevoke`: the
//! units that delete objects fold into the next unbind's step. So the
//! harness revokes only givers whose pieces hold no thread and no charged
//! frame, and at most one object in a borrowed piece. The module labels
//! the raw revoke's states (`Raw`), so the spec holds them to `RawRevoke`
//! and every other step to its kernel actions, `KernelNext`: a kjob step
//! that only a raw revoke may take fails. A take-back started, then
//! overtaken by a raw revoke of its piece's giver, ends with success: its
//! units are stutters. The test counts the cases the traces must
//! reach, and fails if a change to the harness loses one.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Lcg, ROOT, World};
use kcap::SlotRef;
use kcap::cap::{Cap, Piece};
use kcap::preempt::{Budget, Never};
use kcap::slot;
use kjob::accounts::{self, accounts as acc};
use kjob::object::{self, DYING, ENDED, OWN_END, STOPPED};
use kjob::op::{self, Want};
use kjob::piece::{self, Source};
use kjob::{Job, Unit, Use};
use kmem::untyped::ObjectType;

/// The spec's constants (specs/JobTrace.cfg).
const G_BITS: u8 = 18;
const U: u64 = 16;
const LIM: u64 = 8;
const NT: usize = 4;
const NAMES: [&str; 3] = ["J1", "J2", "K"];

/// The most givers a trace gives to the store.
const GIVES: u64 = 4;

/// Each thread's job, by index into the jobs.
const TJ: [usize; NT] = [0, 0, 1, 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Th {
    Unborn,
    Live(u64),
    Dead,
}

struct Harness {
    w: World,
    jobs: [Job; 3],
    /// Each job's pieces: the process's copy, borrowed or not.
    pieces: BTreeMap<Job, Vec<(SlotRef, bool)>>,
    /// The root givers, U one-page boot originals of the root job, but
    /// those the store took.
    givers: Vec<SlotRef>,
    /// Each piece's giver, by the process's copy.
    from: BTreeMap<SlotRef, SlotRef>,
    /// What was made from each process copy: threads and objects.
    made: BTreeMap<SlotRef, Vec<u64>>,
    /// States recorded inside a step, before its own, each with whether a
    /// raw revoke made it.
    extra: Vec<(String, bool)>,
    th: [Th; NT],
    flag: [bool; NT],
    dbg: [bool; NT],
    /// A take-back left removing its piece: its job and the piece's
    /// process copy.
    removing: Option<(Job, SlotRef)>,
    /// The states recorded so far, for the scripted trace.
    trace: Vec<(String, bool)>,
    seen: BTreeMap<&'static str, u64>,
}

impl Harness {
    fn new() -> Harness {
        let w = World::with_bits(G_BITS);
        let j1 = w.root_child(LIM);
        let k = w.root_child(LIM);
        let server = SlotRef(w.0.borrow().server);
        let j2 = w.child_from(j1, server, LIM).expect("J2");
        let givers = (0..U).map(|_| w.original(12)).collect();
        Harness {
            w,
            jobs: [j1, j2, k],
            pieces: BTreeMap::new(),
            givers,
            from: BTreeMap::new(),
            made: BTreeMap::new(),
            extra: vec![],
            th: [Th::Unborn; NT],
            flag: [false; NT],
            dbg: [false; NT],
            removing: None,
            trace: vec![],
            seen: BTreeMap::new(),
        }
    }

    fn see(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn flags(&self, j: Job) -> u64 {
        object::flags(&self.w, j)
    }

    /// The jobs a walk of `top`'s subtree visits, in order.
    fn sub(&self, top: usize) -> Vec<usize> {
        if top == 0 { vec![0, 1] } else { vec![top] }
    }

    /// One step: try actions until one applies. Returns false if none did.
    fn step(&mut self, rng: &mut Lcg) -> bool {
        // A take-back left removing its piece that has ended another way:
        // overtaken by a raw revoke, then a unit that found it stale.
        if let Some((j, copy)) = self.removing
            && op::kind(&self.w, j) != op::TAKE_BACK
        {
            self.removing = None;
            self.forget(j, copy);
        }
        for _ in 0..64 {
            if self.try_act(rng) {
                return true;
            }
        }
        false
    }

    fn try_act(&mut self, rng: &mut Lcg) -> bool {
        let ji = rng.below(3) as usize;
        let j = self.jobs[ji];
        let mut m = self.w.clone();
        match rng.below(25) {
            0 => accounts::carve_pages(&mut m, j, 1).is_ok(),
            1 => accounts::lend_pages(&mut m, ROOT, j, 1).is_ok(),
            2 | 3 | 21 => {
                let src = if rng.below(2) == 0 {
                    Source::Carve
                } else {
                    Source::Lend
                };
                self.give(ji, src, rng)
            }
            4 => accounts::take_back_pages(&mut m, ROOT, j, 1) == 1,
            5 => self.take_back_piece(j),
            6 | 7 => self.charge(j, true),
            8 => self.charge(j, false),
            9 => self.retype(j, rng),
            10 => {
                let l = rng.below(LIM + 1);
                if l == acc(&self.w, j).limit {
                    return false;
                }
                accounts::set_limit(&mut m, j, l).is_ok()
            }
            11 => self.make_thread(rng.below(NT as u64) as usize, rng),
            12 => {
                let t = rng.below(NT as u64) as usize;
                if !matches!(self.th[t], Th::Live(_)) {
                    return false;
                }
                self.dbg[t] = !self.dbg[t];
                true
            }
            13 => {
                if op::kind(&self.w, j) != op::NONE {
                    return false;
                }
                let want = if rng.below(2) == 0 {
                    Want::Stop
                } else {
                    Want::Resume
                };
                let ok = op::run(&mut m, ROOT, j, want).is_ok();
                if ok && want == Want::Stop && self.flags(self.jobs[0]) & STOPPED != 0 && ji == 1 {
                    self.see("nested stop");
                }
                ok
            }
            20 => self.raw_revoke(rng),
            22 => self.take_back_overtaken(j, rng),
            23 => self.take_back_partway(j),
            // One in four of these, so a trace's gives spread over it.
            24 => rng.below(4) == 0 && self.give_store(rng),
            14 => {
                if op::kind(&self.w, j) != op::NONE || self.flags(j) & (DYING | ENDED) != 0 {
                    return false;
                }
                if ji == 0 && self.flags(self.jobs[1]) & ENDED == 0 {
                    self.see("end of J1 with J2 live");
                }
                op::run(&mut m, ROOT, j, Want::End).is_ok()
            }
            _ => self.unit(j),
        }
    }

    /// A one-page piece given to job `ji`: J2's reserved piece from a
    /// process copy of one of J1's, every other from a free root giver.
    fn give(&mut self, ji: usize, src: Source, rng: &mut Lcg) -> bool {
        let j = self.jobs[ji];
        // A ninth piece's record would take a page more.
        if object::get(&self.w, j, object::PIECE_COUNT) >= 8 {
            return false;
        }
        let g = if src == Source::Carve && ji == 1 {
            self.free_copy_of_j1(rng)
        } else {
            self.free_root_giver(rng)
        };
        let Some(g) = g else { return false };
        match self.w.give(j, src, g) {
            Ok(copy) => {
                self.pieces
                    .entry(j)
                    .or_default()
                    .push((copy, src == Source::Lend));
                self.from.insert(copy, g);
                if ji == 1 && src == Source::Carve {
                    self.see("carve into J2 from J1's piece");
                }
                true
            }
            Err(_) => false,
        }
    }

    /// How many givers the store took.
    fn stored(&self) -> u64 {
        U - self.givers.len() as u64
    }

    /// A free root giver given to the store, as JOB_GIVE_ROOT gives a boot
    /// original: reset first if a piece was made from it, and credited to
    /// the root job.
    fn give_store(&mut self, rng: &mut Lcg) -> bool {
        if self.stored() == GIVES {
            return false;
        }
        let Some(g) = self.free_root_giver(rng) else {
            return false;
        };
        let used = !matches!(slot::cap(&self.w, g), Cap::Untyped { watermark: 0, .. });
        if used {
            let mut m = self.w.clone();
            kcap::ops::reset(&mut m, g, &mut Budget::new(Never)).expect("a free giver resets");
            self.see("a used giver given to the store");
        }
        assert_eq!(self.w.feed(g), Ok(1), "a free giver, given");
        self.givers.retain(|&x| x != g);
        self.see("a giver given to the store");
        if self.jobs.iter().any(|&j| self.flags(j) & DYING != 0) {
            self.see("a give while a job is dying");
        }
        true
    }

    /// One unit of the operation in progress on `j`.
    fn unit(&mut self, j: Job) -> bool {
        let want = match op::kind(&self.w, j) {
            op::STOP => Want::Stop,
            op::RESUME => Want::Resume,
            op::END => Want::End,
            _ => return false,
        };
        if self.flags(j) & ENDED != 0 && want != Want::End {
            return false;
        }
        let before = self.counts();
        let r = op::run(&mut self.w.clone(), ROOT, j, want);
        if r.is_err() {
            return false;
        }
        let after = self.counts();
        if let Some((pj, copy)) = self.removing
            && op::kind(&self.w, pj) != op::TAKE_BACK
        {
            let pi = self.jobs.iter().position(|&x| x == pj).expect("a job");
            if pj != j && after[pi].1 < before[pi].1 && self.flags(pj) & OWN_END == 0 {
                self.see("take-back finished by an ancestor's end");
            }
            self.removing = None;
            self.forget(pj, copy);
        }
        for (b, a) in before.iter().zip(&after) {
            if a.0 < b.0 {
                self.see("teardown frees frames");
            }
            if a.1 < b.1 {
                self.see("piece returned");
            }
        }
        if after[1].1 < before[1].1 && acc(&self.w, self.jobs[0]).piece_reserved > 0 {
            let (j1, j2) = (acc(&self.w, self.jobs[0]), acc(&self.w, self.jobs[1]));
            if j2.piece_reserved < before[1].2 && j1.piece_reserved > before[0].2 {
                self.see("J2's piece returned to J1's");
            }
        }
        if want == Want::End && r == Ok(Unit::Done) {
            self.see("end done");
        }
        true
    }

    /// Each job's charged pages, piece pages and net reserved piece pages.
    fn counts(&self) -> Vec<(u64, u64, u64)> {
        self.jobs
            .iter()
            .map(|&j| {
                let a = acc(&self.w, j);
                (a.charged(), a.pieces(), a.piece_reserved)
            })
            .collect()
    }

    /// A root giver that binds no piece.
    fn free_root_giver(&self, rng: &mut Lcg) -> Option<SlotRef> {
        let free: Vec<SlotRef> = self
            .givers
            .iter()
            .copied()
            .filter(|&g| !kcap::mdb::has_children(&self.w, g))
            .collect();
        (!free.is_empty()).then(|| free[rng.below(free.len() as u64) as usize])
    }

    /// A process copy of one of J1's reserved pieces with nothing made
    /// from it: a giver for J2's reserved piece.
    fn free_copy_of_j1(&self, rng: &mut Lcg) -> Option<SlotRef> {
        let free: Vec<SlotRef> = self
            .pieces
            .get(&self.jobs[0])?
            .iter()
            .filter(|&&(c, borrowed)| {
                !borrowed && !slot::is_empty(&self.w, c) && !kcap::mdb::has_children(&self.w, c)
            })
            .map(|&(c, _)| c)
            .collect();
        (!free.is_empty()).then(|| free[rng.below(free.len() as u64) as usize])
    }

    /// The process copies of the pieces a revoke of `g` unbinds, with
    /// whether each is borrowed: the piece made from it, and those made
    /// from that piece's copy.
    fn covered(&self, g: SlotRef) -> Vec<(SlotRef, bool)> {
        let mut out = vec![];
        let mut at = vec![g];
        while let Some(x) = at.pop() {
            for (&c, &f) in &self.from {
                if f == x && !slot::is_empty(&self.w, c) {
                    let borrowed = self.pieces.values().flatten().any(|&(p, b)| p == c && b);
                    out.push((c, borrowed));
                    at.push(c);
                }
            }
        }
        out
    }

    /// Whether a revoke of `g` is a run of the spec's `RawRevoke` steps:
    /// it binds at least one piece, and the pieces it unbinds hold no
    /// thread and no charged frame, and at most one object each if
    /// borrowed.
    fn revocable(&self, g: SlotRef) -> bool {
        let covered = self.covered(g);
        let b = self.w.0.borrow();
        !covered.is_empty()
            && covered.iter().all(|&(c, borrowed)| {
                let live: Vec<u64> = self
                    .made
                    .get(&c)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|o| b.threads.contains_key(o) || b.objects.contains_key(o))
                    .collect();
                live.iter().all(|o| {
                    !b.threads.contains_key(o) && b.objects.get(o).is_some_and(|x| x.1.is_empty())
                }) && (!borrowed || live.len() <= 1)
            })
    }

    /// A holder of a giver revokes it, one deletion unit at a time,
    /// recording a state after each unit that unbinds a piece.
    fn raw_revoke(&mut self, rng: &mut Lcg) -> bool {
        let j1 = self.jobs[0];
        let mut cands: Vec<SlotRef> = self.givers.clone();
        cands.extend(
            self.pieces
                .get(&j1)
                .into_iter()
                .flatten()
                .filter(|&&(_, b)| !b)
                .map(|&(c, _)| c),
        );
        cands.retain(|&g| !slot::is_empty(&self.w, g) && self.revocable(g));
        if cands.is_empty() {
            return false;
        }
        let g = cands[rng.below(cands.len() as u64) as usize];
        self.revoke_recording(g);
        true
    }

    /// Revokes `g` unit by unit into `extra`, noting the cases it reaches.
    fn revoke_recording(&mut self, g: SlotRef) {
        let mut states = vec![];
        let mut seen = vec![];
        let mut last = self.w.0.borrow().unbinds;
        let mut before: Vec<(u64, u64, u64)> = self.raw_counts();
        let w = self.w.clone();
        w.revoke_units(g, |w| {
            w.check();
            let n = w.0.borrow().unbinds;
            if n == last {
                return;
            }
            assert_eq!(n, last + 1, "one unit unbound two pieces");
            last = n;
            let now = self.raw_counts();
            for (b, a) in before.iter().zip(&now) {
                if a.0 < b.0 {
                    seen.push("raw revoke of a reserved piece");
                }
                if a.1 < b.1 {
                    seen.push(if a.2 < b.2 {
                        "raw revoke of a borrowed piece with an object"
                    } else {
                        "raw revoke of a borrowed piece"
                    });
                }
            }
            before = now;
            states.push((self.project(), true));
        });
        if states.len() > 1 {
            seen.push("a nested piece unbound before its parent's");
        }
        for c in seen {
            self.see(c);
        }
        self.extra.extend(states);
    }

    /// Each job's net reserved and borrowed piece pages, and its borrowed
    /// pieces in use.
    fn raw_counts(&self) -> Vec<(u64, u64, u64)> {
        self.jobs
            .iter()
            .map(|&j| {
                let a = acc(&self.w, j);
                (a.piece_reserved, a.piece_borrowed, self.pbu(j))
            })
            .collect()
    }

    /// A take-back of an empty borrowed piece started, then overtaken by a
    /// raw revoke of the piece's giver: its next unit ends it with success.
    fn take_back_overtaken(&mut self, j: Job, rng: &mut Lcg) -> bool {
        if op::kind(&self.w, j) != op::NONE || kjob::tree::dying(&self.w, j) {
            return false;
        }
        let Some(list) = self.pieces.get(&j) else {
            return false;
        };
        let cands: Vec<SlotRef> = list
            .iter()
            .filter(|&&(c, b)| {
                b && !slot::is_empty(&self.w, c)
                    && self.from.get(&c).is_some_and(|g| self.givers.contains(g))
                    && match slot::cap(&self.w, c) {
                        Cap::Untyped { base, .. } => piece::containing(&self.w, j, base)
                            .is_some_and(|n| piece::is_empty(&self.w, n)),
                        _ => false,
                    }
            })
            .map(|&(c, _)| c)
            .collect();
        if cands.is_empty() {
            return false;
        }
        let copy = cands[rng.below(cands.len() as u64) as usize];
        let g = self.from[&copy];
        if !self.revocable(g) {
            return false;
        }
        let Some((base, _)) = slot::cap(&self.w, copy).object() else {
            return false;
        };
        let mut m = self.w.clone();
        assert_eq!(
            op::run(&mut m, ROOT, j, Want::TakeBack(base)),
            Ok(Unit::More),
            "the take-back's first unit marks the piece"
        );
        self.extra.push((self.project(), false));
        self.revoke_recording(g);
        assert_eq!(
            op::run(&mut m, ROOT, j, Want::TakeBack(base)),
            Ok(Unit::Done),
            "a take-back whose piece is gone succeeds"
        );
        assert_eq!(op::kind(&self.w, j), op::NONE);
        self.see("take-back overtaken by a raw revoke");
        true
    }

    fn take_back_piece(&mut self, j: Job) -> bool {
        if let Some((pj, copy)) = self.removing
            && pj == j
        {
            return self.finish_take_back(j, copy);
        }
        let Some((copy, base)) = self.empty_borrowed(j) else {
            return false;
        };
        let mut m = self.w.clone();
        loop {
            match op::run(&mut m, ROOT, j, Want::TakeBack(base)) {
                Ok(Unit::More) => {}
                Ok(Unit::Done) => break,
                Err(_) => return false,
            }
        }
        self.forget(j, copy);
        self.see("take back a piece");
        true
    }

    /// An empty borrowed piece of `j`'s, and its process copy, for a
    /// take-back from a job with no operation in progress.
    fn empty_borrowed(&self, j: Job) -> Option<(SlotRef, u64)> {
        if op::kind(&self.w, j) != op::NONE {
            return None;
        }
        let &(copy, _) = self.pieces.get(&j)?.iter().find(|(c, b)| {
            *b && match slot::cap(&self.w, *c) {
                Cap::Untyped { base, .. } => {
                    piece::containing(&self.w, j, base).is_some_and(|n| piece::is_empty(&self.w, n))
                }
                _ => false,
            }
        })?;
        let (base, _) = slot::cap(&self.w, copy).object()?;
        Some((copy, base))
    }

    /// A take-back of an empty borrowed piece of `j`'s, run until its walk
    /// is done and it is removing the piece, then left there: none of its
    /// units so far is a step of the spec's.
    fn take_back_partway(&mut self, j: Job) -> bool {
        if self.removing.is_some() {
            return false;
        }
        let Some((copy, base)) = self.empty_borrowed(j) else {
            return false;
        };
        let mut m = self.w.clone();
        loop {
            match op::run(&mut m, ROOT, j, Want::TakeBack(base)) {
                Ok(Unit::More) if op::take_back_removing(&self.w, j) => break,
                Ok(Unit::More) => {}
                Ok(Unit::Done) => panic!("a take-back ended before it removed its piece"),
                Err(_) => return false,
            }
        }
        self.removing = Some((j, copy));
        self.see("take-back left removing its piece");
        true
    }

    /// The take-back left removing `copy`'s piece, finished by `j`'s own
    /// calls: refused once `j`, or an ancestor, is dying.
    fn finish_take_back(&mut self, j: Job, copy: SlotRef) -> bool {
        let Some((base, _)) = slot::cap(&self.w, copy).object() else {
            return false;
        };
        let mut m = self.w.clone();
        loop {
            match op::run(&mut m, ROOT, j, Want::TakeBack(base)) {
                Ok(Unit::More) => {}
                Ok(Unit::Done) => break,
                Err(_) => return false,
            }
        }
        self.removing = None;
        self.forget(j, copy);
        self.see("take-back finished by its job's call");
        true
    }

    /// `copy` is no longer one of `j`'s pieces.
    fn forget(&mut self, j: Job, copy: SlotRef) {
        if let Some(list) = self.pieces.get_mut(&j) {
            list.retain(|(c, _)| *c != copy);
        }
    }

    /// A frame charged to, or taken from, one of `j`'s memory objects.
    fn charge(&mut self, j: Job, up: bool) -> bool {
        if self.flags(j) & (OWN_END | ENDED) != 0 {
            return false;
        }
        let mut m = self.w.clone();
        let obj = {
            let b = self.w.0.borrow();
            b.objects
                .iter()
                .find(|(_, (oj, pages))| *oj == j && (up || !pages.is_empty()))
                .map(|(&o, _)| o)
        };
        let Some(o) = obj else {
            return false;
        };
        if up {
            let Some(pa) = accounts::take_page(&mut m, ROOT, j, Use::Frame) else {
                return false;
            };
            self.w
                .0
                .borrow_mut()
                .objects
                .get_mut(&o)
                .expect("object")
                .1
                .push((pa, Use::Frame));
        } else {
            let (pa, u) = self
                .w
                .0
                .borrow_mut()
                .objects
                .get_mut(&o)
                .expect("object")
                .1
                .pop()
                .expect("a page");
            accounts::give_page(&mut m, ROOT, j, u, pa);
        }
        true
    }

    /// A memory object retyped into one of `j`'s pieces, by whoever holds
    /// its untyped memory: K's retype actor for J1's.
    fn retype(&mut self, j: Job, rng: &mut Lcg) -> bool {
        let Some(list) = self.pieces.get(&j) else {
            return false;
        };
        let live: Vec<SlotRef> = list
            .iter()
            .map(|&(c, _)| c)
            .filter(|&c| !slot::is_empty(&self.w, c))
            .collect();
        if live.is_empty() {
            return false;
        }
        let copy = live[rng.below(live.len() as u64) as usize];
        match self.w.retype(copy, ObjectType::MemoryObject) {
            Ok(s) => {
                let o = self.w.ptr(s);
                self.w.0.borrow_mut().objects.insert(o, (j, vec![]));
                self.made.entry(copy).or_default().push(o);
                true
            }
            Err(kjob::Error::Dying) => {
                self.see("retype refused while dying");
                false
            }
            Err(_) => false,
        }
    }

    fn make_thread(&mut self, t: usize, rng: &mut Lcg) -> bool {
        // A job's threads are born in the order of their numbers, so their
        // join numbers, which a walk follows, keep the spec's order.
        if self.th[t] != Th::Unborn || (0..t).any(|u| TJ[u] == TJ[t] && self.th[u] == Th::Unborn) {
            return false;
        }
        let j = self.jobs[TJ[t]];
        let Some(list) = self.pieces.get(&j) else {
            return false;
        };
        let live: Vec<SlotRef> = list
            .iter()
            .map(|&(c, _)| c)
            .filter(|&c| !slot::is_empty(&self.w, c))
            .collect();
        if live.is_empty() {
            return false;
        }
        let copy = live[rng.below(live.len() as u64) as usize];
        match self.w.thread(j, copy) {
            Ok(tcb) => {
                self.made.entry(copy).or_default().push(tcb);
                self.th[t] = Th::Live(tcb);
                if object::thread_stopped(&self.w, tcb) {
                    self.see("thread made stopped");
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Notes threads that died since the last step, and each live one's
    /// flag.
    fn update(&mut self) {
        for t in 0..NT {
            if let Th::Live(tcb) = self.th[t] {
                if self.w.0.borrow().threads.contains_key(&tcb) {
                    self.flag[t] = object::thread_stopped(&self.w, tcb);
                } else {
                    self.th[t] = Th::Dead;
                    self.see("teardown kills a thread");
                }
            }
        }
    }

    fn pbu(&self, j: Job) -> u64 {
        let mut n = 0;
        piece::list(&self.w, j, 0, 64, |d| {
            if d.role == Piece::Borrowed && !d.empty {
                n += 1;
            }
        });
        n
    }

    fn op_name(&self, ji: usize) -> (&'static str, BTreeSet<usize>) {
        let j = self.jobs[ji];
        let k = op::kind(&self.w, j);
        let walk = match k {
            op::STOP => "stop",
            op::RESUME => "resume",
            op::END if op::phase(&self.w, j) == op::STOPPING => "end",
            op::END => return ("ending", BTreeSet::new()),
            _ => return ("none", BTreeSet::new()),
        };
        let (c, join) = op::cursor(&self.w, j);
        let mut todo = BTreeSet::new();
        if c != Job::NONE {
            let sub = self.sub(ji);
            let pos = |jj: usize| sub.iter().position(|&x| x == jj);
            let cpos =
                pos(self.jobs.iter().position(|&x| x == c).expect("a job")).expect("in the walk");
            for t in 0..NT {
                if let Th::Live(tcb) = self.th[t]
                    && let Some(p) = pos(TJ[t])
                {
                    let tj = self.w.read_word_of(tcb + object::THREAD_JOIN);
                    if (p, tj) >= (cpos, join) {
                        todo.insert(t + 1);
                    }
                }
            }
        }
        (walk, todo)
    }

    fn project(&self) -> String {
        let per = |f: &dyn Fn(Job) -> String| -> String {
            let v: Vec<String> = (0..3)
                .map(|i| format!("{} |-> {}", NAMES[i], f(self.jobs[i])))
                .collect();
            format!("[{}]", v.join(", "))
        };
        let with_root = |f: &dyn Fn(Job) -> u64| -> String {
            let v: Vec<String> = (0..3)
                .map(|i| format!("{} |-> {}", NAMES[i], f(self.jobs[i])))
                .chain(std::iter::once(format!("R |-> {}", f(ROOT))))
                .collect();
            format!("[{}]", v.join(", "))
        };
        let b = |x: bool| if x { "TRUE" } else { "FALSE" }.to_string();
        let ops: Vec<(&str, BTreeSet<usize>)> = (0..3).map(|i| self.op_name(i)).collect();
        let jobs = self.jobs;
        let op_of = |j: Job| {
            let i = jobs.iter().position(|&x| x == j).expect("a job");
            format!("\"{}\"", ops[i].0)
        };
        let todo_of = |j: Job| {
            let i = jobs.iter().position(|&x| x == j).expect("a job");
            let v: Vec<String> = ops[i].1.iter().map(|t| t.to_string()).collect();
            format!("{{{}}}", v.join(", "))
        };
        let tuple = |f: &dyn Fn(usize) -> String| -> String {
            let v: Vec<String> = (0..NT).map(f).collect();
            format!("<<{}>>", v.join(", "))
        };
        format!(
            "[free |-> {}, res |-> {}, bor |-> {}, chg |-> {}, pr |-> {}, pb |-> {}, pbu |-> {}, ru |-> {}, gv |-> {}, lim |-> {}, st |-> {}, own |-> {}, mark |-> {}, op |-> {}, todo |-> {}, th |-> {}, tflag |-> {}, dbg |-> {}]",
            with_root(&|j| acc(&self.w, j).free),
            with_root(&|j| acc(&self.w, j).reserved),
            per(&|j| acc(&self.w, j).borrowed.to_string()),
            per(&|j| acc(&self.w, j).charged().to_string()),
            per(&|j| acc(&self.w, j).piece_reserved.to_string()),
            per(&|j| acc(&self.w, j).piece_borrowed.to_string()),
            per(&|j| self.pbu(j).to_string()),
            {
                let r = acc(&self.w, ROOT);
                U - self.stored() - r.bound_reserved - r.bound_borrowed
            },
            kjob::store::given(&self.w, ROOT),
            per(&|j| acc(&self.w, j).limit.to_string()),
            per(&|j| {
                let f = self.flags(j);
                (if f & ENDED != 0 {
                    "\"ended\""
                } else if f & DYING != 0 {
                    "\"dying\""
                } else {
                    "\"live\""
                })
                .to_string()
            }),
            per(&|j| b(self.flags(j) & OWN_END != 0)),
            per(&|j| b(self.flags(j) & STOPPED != 0)),
            per(&op_of),
            per(&todo_of),
            tuple(&|t| match self.th[t] {
                Th::Unborn => "\"unborn\"".into(),
                Th::Live(_) => "\"live\"".into(),
                Th::Dead => "\"dead\"".into(),
            }),
            tuple(&|t| b(self.flag[t])),
            tuple(&|t| b(self.dbg[t])),
        )
    }
}

trait ReadWord {
    fn read_word_of(&self, pa: u64) -> u64;
}

impl ReadWord for World {
    fn read_word_of(&self, pa: u64) -> u64 {
        kcap::slot::Mem::read_word(self, pa)
    }
}

/// The traces' count and length: `KJOB_TRACES` and `KJOB_TRACE_STEPS`, or
/// 100 traces of 80 steps, as `cargo xtask tlc` runs them per change.
fn shape() -> (u64, usize) {
    let count = std::env::var("KJOB_TRACES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let steps = std::env::var("KJOB_TRACE_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(80);
    (count, steps)
}

/// Writes traces as the TLA+ module `name`, to the path in `env`, if it is
/// set: a build artifact, never committed, so it carries no copyright tags.
/// `Traces` holds the states and `Raw` whether a raw revoke made each, so
/// `specs/JobTrace.tla` holds every other step to the kernel's actions.
fn write_traces(env: &str, name: &str, traces: &[Vec<(String, bool)>]) {
    let Ok(path) = std::env::var(env) else {
        return;
    };
    let body: Vec<String> = traces
        .iter()
        .map(|t| {
            let states: Vec<&str> = t.iter().map(|(x, _)| x.as_str()).collect();
            format!("<<\n{}\n>>", states.join(",\n"))
        })
        .collect();
    let raw: Vec<String> = traces
        .iter()
        .map(|t| {
            let r: Vec<&str> = t
                .iter()
                .map(|&(_, r)| if r { "TRUE" } else { "FALSE" })
                .collect();
            format!("<<{}>>", r.join(", "))
        })
        .collect();
    let m = format!(
        "---- MODULE {name} ----\n\\* Generated by crates/kjob/tests/job_traces.rs.\nTraces == <<\n{}\n>>\nRaw == <<\n{}\n>>\n====\n",
        body.join(",\n"),
        raw.join(",\n")
    );
    std::fs::write(&path, m).unwrap_or_else(|e| panic!("{path}: {e}"));
}

/// Records the state after a harness step, and the states inside it.
fn record(h: &mut Harness, trace: &mut Vec<(String, bool)>) {
    h.update();
    h.w.check();
    trace.append(&mut h.extra);
    trace.push((h.project(), false));
}

/// A trace written step by step, so the traces reach the end of a parent
/// with a child's pieces in both ways, whatever the seeded ones do: J1
/// gets a reserved piece, J2 a reserved piece carved from it and a lent
/// piece, whose take-back is left removing it; then J1's end returns J2's
/// reserved piece to J1's, after it finishes J2's take-back as the spec's
/// `FinishTakeBack`.
fn scripted() -> Harness {
    let mut rng = Lcg(0x10b5_5c21);
    let mut h = Harness::new();
    h.trace = vec![(h.project(), false)];
    let done = |h: &mut Harness, ok: bool, what: &str| {
        assert!(ok, "the scripted trace's {what}");
        let mut t = std::mem::take(&mut h.trace);
        record(h, &mut t);
        h.trace = t;
    };
    let ok = h.give(0, Source::Carve, &mut rng);
    done(&mut h, ok, "reserved piece of J1's");
    let ok = h.give(1, Source::Carve, &mut rng);
    done(&mut h, ok, "reserved piece of J2's");
    let ok = h.give(1, Source::Lend, &mut rng);
    done(&mut h, ok, "lent piece of J2's");
    let j1 = h.jobs[0];
    let j2 = h.jobs[1];
    let ok = h.take_back_partway(j2);
    done(&mut h, ok, "take-back left removing");
    let ok = op::run(&mut h.w.clone(), ROOT, j1, Want::End).is_ok();
    done(&mut h, ok, "end of J1");
    let mut units = 0;
    while h.flags(j1) & ENDED == 0 {
        let ok = h.unit(j1);
        done(&mut h, ok, "unit of J1's end");
        units += 1;
        assert!(units < 1_000, "J1's end didn't end: {}", h.project());
    }
    h
}

#[test]
fn write_job_traces() {
    let (count, steps) = shape();
    let mut out = vec![];
    let mut seen = BTreeMap::new();
    // `count` traces in all, the last the scripted one, as `cargo xtask
    // tlc` checks.
    for seed in 0..count.saturating_sub(1) {
        let mut rng = Lcg(0x10b5 + seed);
        let mut h = Harness::new();
        let mut trace = vec![(h.project(), false)];
        for _ in 0..steps {
            if !h.step(&mut rng) {
                break;
            }
            record(&mut h, &mut trace);
        }
        for (k, v) in std::mem::take(&mut h.seen) {
            *seen.entry(k).or_insert(0u64) += v;
        }
        out.push(trace);
    }
    let mut h = scripted();
    for (k, v) in std::mem::take(&mut h.seen) {
        *seen.entry(k).or_insert(0u64) += v;
    }
    out.push(std::mem::take(&mut h.trace));
    // The cases the traces must reach (kernel specification, "Model
    // checking"): a change to the harness that loses one fails here.
    for case in [
        "nested stop",
        "end of J1 with J2 live",
        "end done",
        "teardown kills a thread",
        "teardown frees frames",
        "piece returned",
        "retype refused while dying",
        "take back a piece",
        "thread made stopped",
        "carve into J2 from J1's piece",
        "J2's piece returned to J1's",
        "raw revoke of a reserved piece",
        "raw revoke of a borrowed piece",
        "raw revoke of a borrowed piece with an object",
        "a nested piece unbound before its parent's",
        "take-back overtaken by a raw revoke",
        "take-back left removing its piece",
        "take-back finished by its job's call",
        "take-back finished by an ancestor's end",
        "a giver given to the store",
        "a used giver given to the store",
        "a give while a job is dying",
    ] {
        assert!(
            seen.get(case).is_some_and(|&n| n > 0),
            "no trace reached \"{case}\": {seen:?}"
        );
    }
    write_traces("KJOB_TRACE_OUT", "JobTraces", &out);
}
