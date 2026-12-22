// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded random runs over a growing tree of jobs, with the invariants of
//! `kjob::check` checked after every step (kernel specification, "Job
//! memory"): carving, lending and taking back, pages and pieces of several
//! sizes, past the eight inline slots, each piece from a giver of the
//! giving job's, nested along the job tree; a holder of a giver revoking
//! it, one deletion unit at a time, and lending it again; givers deleted
//! with their pieces out, nested ones included, so a binding waits below
//! what remains above it; revokes and deletions from above, of a parent's
//! process copy or, rarely, the whole pool; objects charging
//! frames; threads; stops, resumes and ends one unit a step, overlapping;
//! ends through a job's zombie when its last capability goes; limits and
//! shares, nested ones included, each parent's sums checked after every
//! step to be exactly its live children's shares; and boot originals given
//! to the store as the jobs run, in some runs past the end of a slot page
//! (C19a). At the end every job is
//! ended, the root holds everything again, its sums of every core's shares
//! included, and every piece is back with its giver (ADR 0047, rule 6:
//! accounting back to zero). `KSCHED_RUNS_SCALE` scales the runs.

mod common;

use common::{Lcg, ROOT, World, runs};
use kcap::SlotRef;
use kcap::slot;
use kjob::accounts::{self, accounts as acc};
use kjob::object::{self, ENDED};
use kjob::op::{self, Want};
use kjob::piece::Source;
use kjob::tree::{self, Which};
use kjob::{Job, Unit, Use, share, store};
use ksched::share::{Share, Used};
use std::collections::BTreeMap;

const ACTIONS: usize = 21;

struct Run {
    w: World,
    rng: Lcg,
    /// Untyped copies, by job.
    uts: Vec<(Job, SlotRef)>,
    /// The givers of the pieces given.
    givers: Vec<SlotRef>,
    /// Reserved pieces given below a child of the root job: nested.
    nested: u64,
    /// Givers of nested reserved pieces deleted with their pieces out.
    orphans: u64,
    /// Take-backs that removed a piece and reported it done (K23).
    taken: u64,
    /// Shares set on jobs below a child of the root job: nested.
    nested_shares: u64,
    ops: [u64; ACTIONS],
}

impl Run {
    fn jobs(&self) -> Vec<Job> {
        self.w.live()
    }

    fn pick<T: Copy>(&mut self, v: &[T]) -> Option<T> {
        (!v.is_empty()).then(|| v[self.rng.below(v.len() as u64) as usize])
    }

    fn ut_of(&mut self, j: Job) -> Option<SlotRef> {
        let w = &self.w;
        let v: Vec<SlotRef> = self
            .uts
            .iter()
            .filter(|(o, s)| *o == j && !slot::is_empty(w, *s))
            .map(|&(_, s)| s)
            .collect();
        self.pick(&v)
    }

    fn step(&mut self) {
        let jobs = self.jobs();
        let mut m = self.w.clone();
        let Some(j) = self.pick(&jobs) else {
            let l = 1 + self.rng.below(200);
            self.w.root_child(l);
            return;
        };
        let a = self.rng.below(ACTIONS as u64);
        let n = 1 + self.rng.below(6);
        let ok = match a {
            0 => accounts::carve_pages(&mut m, j, n).is_ok(),
            1 => accounts::lend_pages(&mut m, ROOT, j, n).is_ok(),
            2 => {
                let src = if self.rng.below(2) == 0 {
                    Source::Carve
                } else {
                    Source::Lend
                };
                let bits = 12 + self.rng.below(3) as u8;
                let g = match src {
                    Source::Lend => Some(self.w.giver(bits)),
                    Source::Carve => self.w.reserved_giver(j, bits),
                };
                let Some(g) = g else { return };
                match self.w.give(j, src, g) {
                    Ok(s) => {
                        self.uts.push((j, s));
                        self.givers.push(g);
                        if src == Source::Carve && object::parent(&self.w, j) != ROOT {
                            self.nested += 1;
                        }
                        true
                    }
                    Err(_) => false,
                }
            }
            3 => accounts::take_back_pages(&mut m, ROOT, j, n) > 0,
            4 => {
                let Some(ut) = self.ut_of(j) else { return };
                let base = slot::cap(&self.w, ut).object().map_or(0, |o| o.0);
                let held = tree::find(&self.w, j, Which::Pieces(j), base) != kjob::NIL;
                // One unit, or, half the time, every unit to the end, so
                // that take-backs of held pieces finish here as well as
                // being helped by other calls.
                let whole = self.rng.below(2) == 0;
                let mut r = op::run(&mut m, ROOT, j, Want::TakeBack(base));
                let mut guard = 0;
                while whole && r == Ok(Unit::More) {
                    self.w.check();
                    r = op::run(&mut m, ROOT, j, Want::TakeBack(base));
                    guard += 1;
                    assert!(guard < 100_000, "a take-back didn't end");
                }
                // Success means no piece of the job starts at the base
                // (K23).
                if r == Ok(Unit::Done) {
                    assert_eq!(tree::find(&self.w, j, Which::Pieces(j), base), kjob::NIL);
                    if held {
                        self.taken += 1;
                    }
                }
                r.is_ok()
            }
            5 => {
                let Some(ut) = self.ut_of(j) else { return };
                self.w.object(j, ut, n).is_ok()
            }
            6 => {
                let Some(ut) = self.ut_of(j) else { return };
                self.w.thread(j, ut).is_ok()
            }
            7 => {
                let Some(ut) = self.ut_of(j) else { return };
                let l = acc(&self.w, j).limit.min(1 + self.rng.below(100));
                self.w.child_from(j, ut, l).is_ok()
            }
            8 => {
                let l = self.rng.below(300);
                accounts::set_limit(&mut m, j, l).is_ok()
            }
            9 => {
                let want = [Want::Stop, Want::Resume][self.rng.below(2) as usize];
                op::run(&mut m, ROOT, j, want).is_ok()
            }
            10 => self.rng.below(4) == 0 && op::run(&mut m, ROOT, j, Want::End).is_ok(),
            11 => {
                // The job's capability deleted: its zombie's drain ends it.
                if self.rng.below(6) != 0 {
                    return;
                }
                let cap = self
                    .w
                    .0
                    .borrow()
                    .jobs
                    .iter()
                    .find(|(x, _)| *x == j)
                    .map(|x| x.1);
                match cap {
                    Some(c) if !slot::is_empty(&self.w, c) => {
                        self.w.delete(c);
                        true
                    }
                    _ => false,
                }
            }
            12 => {
                let core = self.rng.below(kjob::CORES as u64) as usize;
                let ok = share::set(&mut m, j, core, 1, 1 + self.rng.below(8)).is_ok();
                if ok && object::parent(&self.w, j) != ROOT {
                    self.nested_shares += 1;
                }
                ok
            }
            13 => accounts::take_page(&mut m, ROOT, j, Use::Frame)
                .map(|pa| {
                    // Charged to one of its objects, if it has one.
                    let o = self
                        .w
                        .0
                        .borrow()
                        .objects
                        .iter()
                        .find(|(_, (oj, _))| *oj == j)
                        .map(|(&o, _)| o);
                    match o {
                        Some(o) => self
                            .w
                            .0
                            .borrow_mut()
                            .objects
                            .get_mut(&o)
                            .expect("object")
                            .1
                            .push((pa, Use::Frame)),
                        None => accounts::give_page(&mut m, ROOT, j, Use::Frame, pa),
                    }
                })
                .is_some(),
            16 => {
                // A holder of a giver revokes it: a manager that breaks
                // its trust, or takes a piece back raw (ADR 0058, rule 3).
                if self.rng.below(3) != 0 {
                    return;
                }
                let live: Vec<SlotRef> = self
                    .givers
                    .iter()
                    .copied()
                    .filter(|&g| !slot::is_empty(&self.w, g))
                    .collect();
                let Some(g) = self.pick(&live) else { return };
                self.w.revoke_units(g, |w| w.check()) > 0
            }
            17 => {
                // The pool's giver of a piece revoked or taken back, lent
                // again.
                let free: Vec<SlotRef> = self
                    .givers
                    .iter()
                    .copied()
                    .filter(|&g| {
                        matches!(
                            slot::cap(&self.w, g),
                            kcap::cap::Cap::Untyped { job: 0, .. }
                        ) && !kcap::mdb::has_children(&self.w, g)
                    })
                    .collect();
                let Some(g) = self.pick(&free) else { return };
                match self.w.give(j, Source::Lend, g) {
                    Ok(s) => {
                        self.uts.push((j, s));
                        true
                    }
                    Err(_) => false,
                }
            }
            18 => {
                // A giver deleted with its piece out, not revoked: the
                // binding waits below what remains above it, invariant
                // 8(d), until a revoke from above, a take-back or the end
                // reaches it.
                if self.rng.below(2) != 0 {
                    return;
                }
                let out: Vec<SlotRef> = self
                    .givers
                    .iter()
                    .copied()
                    .filter(|&g| !slot::is_empty(&self.w, g) && kcap::mdb::has_children(&self.w, g))
                    .collect();
                let Some(g) = self.pick(&out) else { return };
                if !matches!(
                    slot::cap(&self.w, g),
                    kcap::cap::Cap::Untyped { job: 0, .. }
                ) {
                    self.orphans += 1;
                }
                self.w.delete(g);
                true
            }
            19 => {
                // From above: a parent's process copy of a reserved piece,
                // which nested givers are split from, revoked unit by unit
                // or deleted; or, rarely, the whole pool revoked. A
                // manager that breaks its trust (ADR 0058, rule 3).
                if self.rng.below(3) != 0 {
                    return;
                }
                if self.rng.below(20) == 0 {
                    let pool = self.w.pool();
                    return self.done(a, self.w.revoke_units(pool, |w| w.check()) > 0);
                }
                let copies: Vec<SlotRef> = self
                    .w
                    .0
                    .borrow()
                    .reserved
                    .values()
                    .flatten()
                    .copied()
                    .filter(|&c| !slot::is_empty(&self.w, c))
                    .collect();
                let Some(c) = self.pick(&copies) else { return };
                if self.rng.below(3) == 0 {
                    self.w.delete(c);
                    true
                } else {
                    self.w.revoke_units(c, |w| w.check()) > 0
                }
            }
            20 => {
                // One more boot original for the store, some of a single
                // page, which may have to supply a slot page.
                if self.rng.below(2) != 0 {
                    return;
                }
                let bits = 12 + self.rng.below(3) as u8;
                self.w.feed(self.w.original(bits)).expect("an original");
                true
            }
            _ => {
                // A unit of whatever runs on the job.
                let want = match op::kind(&self.w, j) {
                    op::STOP => Want::Stop,
                    op::RESUME => Want::Resume,
                    op::END => Want::End,
                    _ => return,
                };
                op::run(&mut m, ROOT, j, want).is_ok()
            }
        };
        self.done(a, ok);
    }

    fn done(&mut self, a: u64, ok: bool) {
        if ok {
            self.ops[a as usize] += 1;
        }
    }
}

/// Each live parent's sum of each core's shares, the root's included, is
/// exactly the sum of its live children's shares, each counted once (K13):
/// the host has no scheduling contexts to add to it.
fn shares_add_up(w: &World) {
    let live = w.live();
    for core in 0..kjob::CORES {
        let mut want: BTreeMap<u64, Used> = BTreeMap::new();
        for &c in &live {
            let s = share::share(w, c, core);
            if s.period_us != 0 {
                let p = object::parent(w, c);
                let e = want.entry(p.0).or_default();
                *e = e
                    .admit(Share::new(1, 1), s.budget_us, s.period_us)
                    .expect("the children's shares fit a core");
            }
        }
        for &p in live.iter().chain([ROOT].iter()) {
            assert_eq!(
                share::used(w, p, core),
                Ok(want.get(&p.0).copied().unwrap_or_default()),
                "{p:?}'s sum of core {core}'s shares"
            );
        }
    }
}

#[test]
fn random_runs_keep_the_invariants_and_end_at_zero() {
    let mut total = [0u64; ACTIONS];
    let mut nested = 0;
    let mut orphans = 0;
    let mut grown = 0;
    let mut taken = 0;
    let mut nested_shares = 0;
    for seed in 0..runs(40) {
        let mut r = Run {
            w: World::with_bits(20),
            rng: Lcg(0x10b_0000 + seed),
            uts: vec![],
            givers: vec![],
            nested: 0,
            orphans: 0,
            taken: 0,
            nested_shares: 0,
            ops: [0; ACTIONS],
        };
        // Some runs start a few slots short of the store's first slot page.
        if seed % 8 == 0 {
            for _ in 0..124 {
                r.w.feed(r.w.original(12)).expect("an original");
            }
        }
        for _ in 0..200 {
            r.step();
            r.w.check();
            shares_add_up(&r.w);
        }
        // End every job left, from the root's children down.
        let mut guard = 0;
        loop {
            let top: Vec<Job> = r
                .jobs()
                .into_iter()
                .filter(|&j| object::parent(&r.w, j) == ROOT)
                .collect();
            let Some(&j) = top.first() else { break };
            r.w.run(j, Want::End, 1_000_000).expect("end");
            r.w.check();
            shares_add_up(&r.w);
            guard += 1;
            assert!(guard < 1000);
        }
        assert!(r.jobs().is_empty());
        grown += store::slot_pages(&r.w, ROOT);
        assert_eq!(
            acc(&r.w, ROOT).free,
            store::given(&r.w, ROOT),
            "seed {seed}"
        );
        assert_eq!(
            acc(&r.w, ROOT).reserved,
            store::given(&r.w, ROOT),
            "seed {seed}"
        );
        assert_eq!(
            store::size(&r.w, ROOT),
            store::given(&r.w, ROOT),
            "seed {seed}"
        );
        let ra = acc(&r.w, ROOT);
        assert_eq!(
            (ra.bound_reserved, ra.bound_borrowed),
            (0, 0),
            "seed {seed}"
        );
        for (j, _) in r.w.0.borrow().jobs.iter() {
            let f = object::flags(&r.w, *j);
            assert!(f == 0 || f & ENDED != 0, "{j:?} left live");
        }
        for core in 0..kjob::CORES {
            assert_eq!(
                share::used(&r.w, ROOT, core),
                Ok(Used::EMPTY),
                "seed {seed}"
            );
        }
        nested += r.nested;
        orphans += r.orphans;
        taken += r.taken;
        nested_shares += r.nested_shares;
        for (t, x) in total.iter_mut().zip(r.ops) {
            *t += x;
        }
    }
    assert!(nested > 0, "no reserved piece nested");
    assert!(orphans > 0, "no nested piece's giver deleted");
    assert!(taken > 0, "no take-back of a held piece reported done");
    assert!(nested_shares > 0, "no share set below a child of the root");
    assert!(grown > 0, "the store never needed a second slot page");
    // Every kind of step ran.
    for (i, n) in total.iter().enumerate() {
        assert!(*n > 0, "action {i} never succeeded: {total:?}");
    }
}
