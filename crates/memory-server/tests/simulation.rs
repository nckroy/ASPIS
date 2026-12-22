// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The allocator against a simple model of the kernel's untyped memory, over
//! seeded runs. The model holds what is in each of the server's slots, and
//! refuses what the kernel would: a lend of memory that something was made
//! from, a carve past the end. It also refuses what S must never do: a carve
//! that would clear memory. At the end of each run all memory must be whole
//! again.

mod common;

use aspis_memory::pieces::*;
use aspis_memory::settings::ROWS;
use common::{Rng, runs};
use std::collections::BTreeMap;

const SEEDS: u64 = 2_000;
const STEPS: u64 = 500;
/// Longer runs of jobs that hoard, until the slots run short.
const LONG_SEEDS: u64 = 12;
const LONG_STEPS: u64 = 8_000;

/// The kernel's capability to a piece of untyped memory.
#[derive(Clone, Debug)]
struct Cap {
    id: u64,
    /// What it was made from.
    from: Option<u64>,
    base: u64,
    bits: u8,
    /// The kernel's watermark: what isn't clear.
    mark: u64,
    /// The job that has it.
    lent: Option<Lent>,
}

#[derive(Clone, Copy, Debug)]
struct Lent {
    row: usize,
    number: u32,
    empty: bool,
}

#[derive(Default)]
struct Kernel {
    keep: BTreeMap<usize, Cap>,
    slots: BTreeMap<usize, Cap>,
    ids: u64,
    given: Vec<(u64, u8)>,
}

impl Kernel {
    fn children(&self, id: u64) -> usize {
        self.slots.values().filter(|c| c.from == Some(id)).count()
    }

    fn step(&mut self, step: Step, row: usize, number: u32) {
        match step {
            Step::Out { original, to } => {
                let cap = self.keep.remove(&original.index()).expect("in the keep");
                assert!(self.slots.insert(to.index(), cap).is_none(), "slot taken");
            }
            Step::Carve { from, bits, to } => {
                let id = self.slots[&from.index()].id;
                let children = self.children(id);
                let region = self.slots.get_mut(&from.index()).unwrap();
                assert!(region.lent.is_none(), "carved from a lent piece");
                if children == 0 {
                    assert!(region.mark <= 4096, "S clears {} octets", region.mark);
                    region.mark = 0;
                }
                let at = region.mark.next_multiple_of(1 << bits);
                region.mark = at + (1 << bits);
                assert!(region.mark <= 1 << region.bits, "carved past the end");
                self.ids += 1;
                let cap = Cap {
                    id: self.ids,
                    from: Some(id),
                    base: region.base + at,
                    bits,
                    mark: 0,
                    lent: None,
                };
                assert!(self.slots.insert(to.index(), cap).is_none(), "slot taken");
            }
            Step::Lend { piece } => {
                let id = self.slots[&piece.index()].id;
                assert_eq!(self.children(id), 0, "something was made from it");
                let cap = self.slots.get_mut(&piece.index()).unwrap();
                assert!(cap.lent.is_none(), "lent twice");
                cap.mark = 1 << cap.bits;
                let empty = true;
                cap.lent = Some(Lent { row, number, empty });
            }
        }
    }

    /// Deletes all that was made from what `slot` holds.
    fn revoke(&mut self, slot: usize) {
        let mut ids = vec![self.slots[&slot].id];
        while let Some(id) = ids.pop() {
            let below: Vec<usize> = self
                .slots
                .iter()
                .filter(|(_, c)| c.from == Some(id))
                .map(|(&s, _)| s)
                .collect();
            for s in below {
                let cap = self.slots.remove(&s).unwrap();
                assert!(cap.lent.is_none(), "a job lost {cap:?}");
                ids.push(cap.id);
            }
        }
        assert!(self.slots[&slot].lent.is_none());
    }

    /// Takes an original for a task, with nothing made from it.
    fn original(&mut self, original: Original, out: Option<Slot>) -> Cap {
        match out {
            None => self.keep.remove(&original.index()).expect("in the keep"),
            Some(s) => {
                self.revoke(s.index());
                self.slots.remove(&s.index()).unwrap()
            }
        }
    }

    fn give(&mut self, cap: Cap) {
        assert!(cap.from.is_none() && cap.lent.is_none());
        self.given.push((cap.base, cap.bits));
    }

    fn work(&mut self, task: Task) -> Ended {
        match task {
            Task::Give { original, out } => {
                let cap = self.original(original, out);
                self.give(cap);
            }
            Task::KeepOriginal {
                original,
                out,
                reset,
            } => {
                let mut cap = self.original(original, out);
                if reset {
                    cap.mark = 4096;
                }
                self.keep.insert(original.index(), cap);
            }
            Task::Merge { piece, reset } => {
                self.revoke(piece.index());
                if reset {
                    self.slots.get_mut(&piece.index()).unwrap().mark = 4096;
                }
            }
            Task::Drop { piece } => {
                let cap = self.slots.remove(&piece.index()).unwrap();
                assert!(cap.lent.is_none() && cap.from.is_some());
                assert_eq!(self.children(cap.id), 0);
                assert!(self.children(cap.from.unwrap()) > 0, "a region lost all");
            }
            Task::TakeBack { piece, row, base } => {
                let cap = self.slots.get_mut(&piece.index()).unwrap();
                assert_eq!(cap.base, base);
                // Else its job has ended, and the piece is back.
                if let Some(l) = cap.lent {
                    assert_eq!(l.row, row);
                    if !l.empty {
                        return Ended::InUse;
                    }
                    cap.lent = None;
                }
            }
            Task::Delete(_) => {}
        }
        Ended::Done
    }

    fn lent(&self) -> impl Iterator<Item = (&Cap, Lent)> {
        self.slots.values().filter_map(|c| c.lent.map(|l| (c, l)))
    }

    /// The base of the original that a piece is from.
    fn original_of(&self, cap: &Cap) -> u64 {
        let mut at = cap;
        for _ in 0..20 {
            match at.from {
                None => return at.base,
                Some(id) => at = self.slots.values().find(|c| c.id == id).unwrap(),
            }
        }
        panic!("too deep");
    }

    /// The originals that nobody has anything of, with their sizes, by base.
    fn whole(&self) -> BTreeMap<u64, u8> {
        let all = self.keep.values().chain(self.slots.values());
        let mut whole: BTreeMap<u64, u8> = all
            .filter(|c| c.from.is_none())
            .map(|c| (c.base, c.bits))
            .collect();
        for (c, _) in self.lent() {
            whole.remove(&self.original_of(c));
        }
        whole
    }

    /// The allocator's table is what the slots hold.
    fn check(&self, p: &Pieces) {
        let mut leaves: Vec<_> = p.leaves().collect();
        leaves.sort();
        for w in leaves.windows(2) {
            assert!(w[0].0 + (1 << w[0].1) <= w[1].0, "they overlap: {w:?}");
        }
        let mut lent: Vec<_> = self
            .lent()
            .map(|(c, l)| (c.base, c.bits, Some(l.row)))
            .collect();
        lent.sort();
        leaves.retain(|l| l.2.is_some());
        assert_eq!(leaves, lent);
    }
}

/// How W's current task goes on.
struct Work {
    task: Task,
    /// The kernel has done it, with this result.
    ended: Option<Ended>,
}

/// What happened, so that a test can say that it tested something.
#[derive(Default, Debug)]
struct Seen {
    lent: u64,
    soon: u64,
    short: u64,
    gives: u64,
    resets: u64,
    merges: u64,
    drops: u64,
    taken_back: u64,
    filled: u64,
}

impl Seen {
    fn add(&mut self, o: &Seen) {
        self.lent += o.lent;
        self.soon += o.soon;
        self.short += o.short;
        self.gives += o.gives;
        self.resets += o.resets;
        self.merges += o.merges;
        self.drops += o.drops;
        self.taken_back += o.taken_back;
        self.filled += o.filled;
    }

    fn work(&mut self, task: Task, ended: Ended) {
        let n = match (task, ended) {
            (_, Ended::InUse) => &mut self.filled,
            (Task::Give { .. }, _) => &mut self.gives,
            (Task::KeepOriginal { reset: true, .. } | Task::Merge { reset: true, .. }, _) => {
                &mut self.resets
            }
            (Task::KeepOriginal { .. } | Task::Merge { .. }, _) => &mut self.merges,
            (Task::Drop { .. }, _) => &mut self.drops,
            (Task::TakeBack { .. } | Task::Delete(_), _) => &mut self.taken_back,
        };
        *n += 1;
    }
}

struct Run {
    rng: Rng,
    k: Kernel,
    p: Pieces,
    work: Option<Work>,
    /// Sizes that this run's jobs like.
    sizes: (u8, u8),
    jobs: u64,
    /// The jobs take more than they return, and want one size for a while,
    /// then the next.
    hoard: bool,
    steps: u64,
    seen: Seen,
    all: Vec<(u64, u8)>,
}

impl Run {
    fn new(seed: u64, hoard: bool) -> Run {
        let mut rng = Rng::new(seed);
        let (mut k, mut p) = (Kernel::default(), Pieces::new());
        let mut all = Vec::new();
        let same = hoard || rng.percent(60);
        let count = if hoard { 8 } else { 1 + rng.below(8) };
        for i in 0..count {
            let bits = if same { 26 } else { 18 + rng.below(9) as u8 };
            let used = rng.percent(30);
            let base = (i + 16) << 26;
            let place = i as usize * 3;
            assert!(p.add(place, base, bits, used));
            k.ids += 1;
            let mark = if used { 1 << bits } else { 0 };
            k.keep.insert(
                place,
                Cap {
                    id: k.ids,
                    from: None,
                    base,
                    bits,
                    mark,
                    lent: None,
                },
            );
            all.push((base, bits));
        }
        let sizes = [(12, 14), (12, 26), (20, 26), (12, 20)][rng.below(4) as usize];
        let sizes = if hoard { (12, 18) } else { sizes };
        let jobs = if hoard {
            32
        } else {
            1 + rng.below(ROWS as u64)
        };
        Run {
            rng,
            k,
            p,
            work: None,
            sizes,
            jobs,
            hoard,
            steps: 0,
            seen: Seen::default(),
            all,
        }
    }

    fn row(&mut self) -> usize {
        self.rng.below(self.jobs) as usize
    }

    /// One of the lent pieces, if there is any.
    fn some_piece(&mut self) -> Option<(usize, Lent)> {
        let n = self.k.lent().count() as u64;
        if n == 0 {
            return None;
        }
        let at = self.rng.below(n) as usize;
        let mut lent = self.k.slots.iter().filter(|(_, c)| c.lent.is_some());
        lent.nth(at).map(|(&s, c)| (s, c.lent.unwrap()))
    }

    fn is_empty(&self, row: usize, number: u32) -> bool {
        let mut all = self.k.lent();
        let of = all.find(|(_, l)| (l.row, l.number) == (row, number));
        of.is_some_and(|(_, l)| l.empty)
    }

    fn take(&mut self) {
        let row = self.row();
        let number = self.rng.below(48) as u32;
        let (low, high) = self.sizes;
        let bits = low + self.rng.below(u64::from(high - low) + 1) as u8;
        // What was free of the last size is of no use to the next.
        let bits = if self.hoard && self.rng.percent(90) {
            low + (self.steps / 500 % u64::from(high - low + 1)) as u8
        } else {
            bits
        };
        let had = self.p.piece(row, number);
        let empty = self.is_empty(row, number);
        let whole = self.k.whole();
        let held = self.k.lent().filter(|(_, l)| l.row == row).count();
        let g = match self.p.take(row, number, bits, empty) {
            Ok(g) => g,
            Err(why) => {
                match why {
                    NoPiece::Soon { .. } => self.seen.soon += 1,
                    NoPiece::Short => self.seen.short += 1,
                    NoPiece::InUse => assert!(had.is_some() && !empty),
                    NoPiece::TooLarge => panic!("{bits} bits"),
                }
                return;
            }
        };
        assert_eq!(had, None, "the number was taken");
        assert!(held < PIECES_OF_JOB);
        assert_eq!(g.bits, bits);
        for step in g.steps.into_iter().flatten() {
            if matches!(step, Step::Lend { .. }) && self.rng.percent(3) {
                self.p.not_lent(row, number, NotLent::Refused);
                return;
            }
            self.k.step(step, row, number);
        }
        self.seen.lent += 1;
        let (cap, _) = self
            .k
            .lent()
            .find(|(_, l)| (l.row, l.number) == (row, number))
            .unwrap();
        assert_eq!((cap.base, cap.bits), (g.base, g.bits));
        // The last whole original is the store's.
        let of = self.k.original_of(cap);
        // While W takes a piece back, S sees its original as shared still.
        let taking = matches!(&self.work, Some(w) if matches!(w.task, Task::TakeBack { .. }));
        if !taking && let Some(&size) = whole.get(&of) {
            let other = whole.iter().any(|(&b, &s)| b != of && s >= size);
            assert!(other, "the last whole original was opened");
        }
    }

    /// W's task begins, the kernel does it, or S hears of it: each at any
    /// time after the one before.
    fn helper(&mut self) {
        match self.work.take() {
            None => {
                let task = self.p.next_task(None);
                assert_eq!(self.p.working(), task);
                self.work = task.map(|task| Work { task, ended: None });
            }
            Some(w) if w.ended.is_none() => {
                let ended = self.k.work(w.task);
                self.seen.work(w.task, ended);
                self.work = Some(Work {
                    ended: Some(ended),
                    ..w
                });
            }
            Some(w) => {
                self.p.done(w.ended.unwrap());
            }
        }
    }

    fn end_job(&mut self, row: usize) {
        for c in self.k.slots.values_mut() {
            if c.lent.is_some_and(|l| l.row == row) {
                c.lent = None;
            }
        }
        self.p.job_ended(row);
    }

    fn store(&mut self, pages: u64) -> Supply {
        let supply = self.p.for_store(pages);
        if let Supply::Now(o) = supply {
            let cap = self.k.original(o, None);
            assert!(cap.mark <= 4096, "S clears an original");
            self.k.give(cap);
            self.p.given(o, true);
        }
        supply
    }

    fn step(&mut self) {
        self.steps += 1;
        let what = match self.rng.below(100) {
            // A take or work for W instead.
            40..74 if self.hoard && self.rng.percent(80) => self.rng.below(2) * 99,
            n => n,
        };
        match what {
            0..40 => self.take(),
            40..55 => {
                if let Some((slot, _)) = self.some_piece() {
                    let cap = self.k.slots.get_mut(&slot).unwrap();
                    let l = cap.lent.as_mut().unwrap();
                    l.empty = !l.empty;
                }
            }
            55..70 => {
                if let Some((_, l)) = self.some_piece() {
                    let got = self.p.release(l.row, l.number, l.empty);
                    let taking = got.is_ok() && !l.empty;
                    // It filled after an earlier release.
                    assert!(got.is_ok() == l.empty || taking, "{got:?}");
                }
            }
            70..74 => {
                if let Some((slot, l)) = self.some_piece()
                    && l.empty
                {
                    let base = self.k.slots[&slot].base;
                    self.p.reclaim(l.row, base);
                }
            }
            74..76 => {
                let row = self.row();
                self.end_job(row);
            }
            76..77 => {
                if !self.hoard && self.rng.percent(60) {
                    let pages = 1 + self.rng.below(20_000);
                    self.store(pages);
                }
            }
            _ => self.helper(),
        }
    }

    /// Everything returns, and all the memory goes to the store.
    fn finish(mut self) {
        for row in 0..ROWS {
            self.end_job(row);
        }
        self.p.store_has_enough();
        for i in 0.. {
            assert!(i < 10_000, "W never ends");
            self.helper();
            if self.work.is_none() && self.p.working().is_none() {
                self.helper();
                if self.work.is_none() {
                    break;
                }
            }
        }
        let left = self.all.len() - self.k.given.len();
        assert_eq!(self.p.whole_originals(), left);
        for i in 0.. {
            assert!(i < 10_000, "the store never gets all");
            match self.store(1) {
                Supply::Now(_) => {}
                Supply::Coming => self.helper(),
                Supply::None => break,
            }
        }
        assert_eq!(self.p.leaves().count(), 0);
        assert!(self.k.keep.is_empty() && self.k.slots.is_empty());
        self.k.given.sort();
        assert_eq!(self.k.given, self.all);
    }
}

/// One run, and what happened in it.
fn run(seed: u64, steps: u64, hoard: bool) -> Seen {
    // The seed of a run that fails is in the output.
    let _named = Named(seed);
    let mut run = Run::new(seed, hoard);
    for step in 0..steps {
        run.step();
        // After a step of S's, not amid one of W's.
        if step % 8 == 0 && run.work.is_none() {
            run.k.check(&run.p);
            assert_eq!(run.k.whole().len(), run.p.whole_originals());
        }
    }
    let seen = std::mem::take(&mut run.seen);
    run.finish();
    seen
}

fn all(seeds: u64, steps: u64, hoard: bool) -> Seen {
    let mut all = Seen::default();
    for seed in 0..runs(seeds) {
        all.add(&run(seed, steps, hoard));
    }
    println!("{all:?}");
    all
}

#[test]
fn all_memory_is_whole_again() {
    let s = all(SEEDS, STEPS, false);
    assert!(s.lent > 20 * SEEDS, "the runs lend too little");
    for n in [s.soon, s.short, s.gives, s.resets] {
        assert!(n > SEEDS / 20);
    }
    assert!(s.merges > 0);
    assert!(s.taken_back > SEEDS && s.filled > SEEDS / 20);
}

#[test]
fn slots_run_short_and_come_back() {
    let s = all(LONG_SEEDS, LONG_STEPS, true);
    assert!(s.lent > 100 * LONG_SEEDS);
    assert!(s.drops > LONG_SEEDS);
}

struct Named(u64);

impl Drop for Named {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("seed {}", self.0);
        }
    }
}
