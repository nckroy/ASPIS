// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A simple model of the kernel's untyped memory: what is in each of the
//! server's slots and in its keep node. It refuses what the kernel would,
//! and what S must never do: a carve that would clear memory.

// Each test uses a part of it.
#![allow(dead_code)]

use aspis_memory::pieces::*;
use std::collections::BTreeMap;

/// The kernel's capability to a piece of untyped memory.
#[derive(Clone, Debug)]
pub struct Cap {
    pub id: u64,
    /// What it was made from.
    pub from: Option<u64>,
    pub base: u64,
    pub bits: u8,
    /// The kernel's watermark: what isn't clear.
    pub mark: u64,
    /// The job that has it.
    pub lent: Option<Lent>,
}

#[derive(Clone, Copy, Debug)]
pub struct Lent {
    pub row: usize,
    pub number: u32,
    pub empty: bool,
}

#[derive(Default)]
pub struct Kernel {
    pub keep: BTreeMap<usize, Cap>,
    pub slots: BTreeMap<usize, Cap>,
    pub ids: u64,
    pub given: Vec<(u64, u8)>,
    /// The job's copy of the piece that was lent last, until C has sent it:
    /// the giver's slot, the row and the number.
    pub copy: Option<(usize, usize, u32)>,
}

impl Kernel {
    pub fn children(&self, id: u64) -> usize {
        self.slots.values().filter(|c| c.from == Some(id)).count()
    }

    pub fn step(&mut self, step: Step, row: usize, number: u32) {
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
                let copy = (piece.index(), row, number);
                assert_eq!(self.copy.replace(copy), None, "the slot is full");
                cap.mark = 1 << cap.bits;
                let empty = true;
                cap.lent = Some(Lent { row, number, empty });
            }
        }
    }

    /// C sends the job's copy, and empties its slot. The giver stays.
    pub fn send_copy(&mut self, row: usize, number: u32) {
        let (slot, r, n) = self.copy.take().expect("a copy to send");
        assert_eq!((r, n), (row, number), "another job's piece");
        assert!(self.slots.contains_key(&slot), "the giver is gone");
    }

    /// Deletes all that was made from what `slot` holds.
    pub fn revoke(&mut self, slot: usize) {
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
    pub fn original(&mut self, original: Original, out: Option<Slot>) -> Cap {
        match out {
            None => self.keep.remove(&original.index()).expect("in the keep"),
            Some(s) => {
                self.revoke(s.index());
                self.slots.remove(&s.index()).unwrap()
            }
        }
    }

    pub fn give(&mut self, cap: Cap) {
        assert!(cap.from.is_none() && cap.lent.is_none());
        self.given.push((cap.base, cap.bits));
    }

    pub fn work(&mut self, task: Task) -> Ended {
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

    /// How many originals are out.
    pub fn top_slots(&self) -> usize {
        self.slots.values().filter(|c| c.from.is_none()).count()
    }

    pub fn lent(&self) -> impl Iterator<Item = (&Cap, Lent)> {
        self.slots.values().filter_map(|c| c.lent.map(|l| (c, l)))
    }

    /// The base of the original that a piece is from.
    pub fn original_of(&self, cap: &Cap) -> u64 {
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
    pub fn whole(&self) -> BTreeMap<u64, u8> {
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
    pub fn check(&self, p: &Pieces) {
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
