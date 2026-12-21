// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Smaller programs that may fail the same way.
//!
//! A [`Shrinker`] holds the smallest program known to fail, and proposes
//! smaller ones in turn. Its caller runs each, and says of one that failed
//! with the same title that it should be kept. The passes go from what
//! makes a program hardest to read to what matters least:
//!
//! 1. its actors: one executor's records alone, every record on one
//!    executor, and none of the supervisor's;
//! 2. its records: runs of half of them, then of half that, down to single
//!    ones;
//! 3. its header: fewer victims, simpler modes, no flags;
//! 4. its operands: zero, then one, then the same choice with nothing
//!    added, and nothing new in the IPC buffer.
//!
//! When a pass kept anything, the passes run again, since a record that
//! was needed before may not be now.
//!
//! **It ends.** Every proposal is strictly smaller than the program it
//! would replace ([`size`]), and sizes can't go down for ever. In
//! particular a proposal never has more records.
//!
//! **Many proposals share a boot.** Most runs of a proposal don't fail, and
//! a boot costs more than a program. So a caller may take several from a
//! copy of the shrinker and run them one after another until one fails. If
//! it was the `n`th, it moves its own shrinker on by `n` and keeps that
//! one. A race can spoil any single run, so the caller decides how often to
//! try one.

use crate::program::{
    Choice, Fill, Flags, Header, Mode, OPERANDS, Operand, Program, Record, SUPERVISOR,
};

/// A program's size, compared from its first number on: its records, its
/// actors, then what its header and its operands add.
pub fn size(p: &Program) -> (usize, u32, u32, u64) {
    let h = p.header();
    let supervised = p.records().iter().any(|r| r.actor == SUPERVISOR);
    let actors = u32::from(h.executors) + u32::from(supervised);
    let modes: u32 = h.modes.iter().map(|m| *m as u32).sum();
    let header =
        u32::from(h.victims) + modes + h.flags.0.count_ones() + u32::from(h.victim_seed != 0);
    let operands = p.records().iter().map(weight).sum();
    (p.records().len(), actors, header, operands)
}

/// What a record's operands and its IPC buffer add to a program's size.
fn weight(r: &Record) -> u64 {
    let operand = |o: &Operand| {
        let raw = match o.raw {
            0 => 0,
            1 => 1,
            _ => 2,
        };
        // The supervisor's own value is as simple as zero.
        let choice = match o.choice {
            Choice::Raw | Choice::Good => 0,
            Choice::Past => 1,
            _ => 2,
        };
        4 * choice + raw + u64::from(o.pick != 0)
    };
    r.operands.iter().map(operand).sum::<u64>()
        + u64::from(r.actor > 1)
        + r.fill as u64
        + u64::from(r.fill_seed != 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pass {
    Actors,
    /// Runs of this many records.
    Records(usize),
    Header,
    Operands,
}

/// The search (module docs).
#[derive(Clone, Debug)]
pub struct Shrinker {
    best: Program,
    pass: Pass,
    /// The next proposal's place in the pass.
    at: usize,
    /// Whether these passes kept anything.
    kept: bool,
    /// The last proposal.
    last: Option<Program>,
}

/// The proposals for one operand, and for one record: its operands', then
/// its IPC buffer's.
const PER_OPERAND: usize = 3;
const PER_RECORD: usize = OPERANDS * PER_OPERAND + 2;

impl Shrinker {
    /// Starts from `p`, which failed.
    pub fn new(p: Program) -> Shrinker {
        Shrinker {
            best: p,
            pass: Pass::Actors,
            at: 0,
            kept: false,
            last: None,
        }
    }

    /// The smallest program known to fail.
    pub fn best(&self) -> &Program {
        &self.best
    }

    /// The next program to try, or None when there are none left.
    pub fn propose(&mut self) -> Option<Program> {
        self.last = None;
        loop {
            match self.candidate() {
                Some(c) => {
                    self.at += 1;
                    if let Some(c) = c.filter(|c| size(c) < size(&self.best)) {
                        self.last = Some(c);
                        return self.last;
                    }
                }
                None => self.next_pass()?,
            }
        }
    }

    /// Keeps the last proposal: it failed the same way.
    pub fn keep(&mut self) {
        let Some(p) = self.last.take() else {
            return;
        };
        self.best = p;
        self.kept = true;
        if matches!(self.pass, Pass::Records(_)) {
            // The records after the ones that went are at this place now.
            self.at -= 1;
        }
    }

    /// Goes on to the next pass; None after the last, when these passes
    /// kept nothing.
    fn next_pass(&mut self) -> Option<()> {
        let half = |n: usize| match n / 2 {
            0 => Pass::Header,
            n => Pass::Records(n),
        };
        self.pass = match self.pass {
            // A single record is worth a try too: the failure may need none
            // but the victims.
            Pass::Actors => Pass::Records((self.best.records().len() / 2).max(1)),
            Pass::Records(n) => half(n),
            Pass::Header => Pass::Operands,
            Pass::Operands if self.kept => {
                self.kept = false;
                Pass::Actors
            }
            Pass::Operands => return None,
        };
        self.at = 0;
        Some(())
    }

    /// The program at this place in this pass, whatever its size:
    /// `Some(None)` for a place with nothing to try, None past the last.
    fn candidate(&self) -> Option<Option<Program>> {
        let mut p = self.best;
        let h = *p.header();
        match self.pass {
            Pass::Actors => {
                let alone = |p: &mut Program, n: u8| {
                    p.retain(|_, r| {
                        let mine = r.actor == n || r.actor == SUPERVISOR;
                        if r.actor == n {
                            r.actor = 1;
                        }
                        mine
                    });
                    p.set_header(Header { executors: 1, ..h });
                };
                match self.at {
                    n @ 0..=2 if n < h.executors as usize => alone(&mut p, n as u8 + 1),
                    0..=2 => return Some(None),
                    3 => p.retain(|_, r| r.actor != SUPERVISOR),
                    // Every executor's records, on one, then on one fewer.
                    4 => p.set_header(Header { executors: 1, ..h }),
                    5 => p.set_header(Header {
                        executors: h.executors - 1,
                        ..h
                    }),
                    _ => return None,
                }
            }
            Pass::Records(n) => {
                let from = self.at.checked_mul(n)?;
                if from >= p.records().len() {
                    return None;
                }
                p.retain(|i, _| !(from..from + n).contains(&i));
            }
            Pass::Header => {
                let mut to = h;
                match self.at {
                    0 => to.victims = 1,
                    1 => to.victims = h.victims.saturating_sub(1),
                    2..=4 => {
                        if let Some(m) = to.modes.get_mut(self.at - 2) {
                            *m = Mode::Compute;
                        }
                    }
                    5 | 6 => to.flags.0 &= !Flags::ALL[self.at - 5].0,
                    7 => to.victim_seed = 0,
                    _ => return None,
                }
                p.set_header(to);
            }
            Pass::Operands => {
                let (place, what) = (self.at / PER_RECORD, self.at % PER_RECORD);
                if place >= p.records().len() {
                    return None;
                }
                p.retain(|i, r| {
                    if i == place {
                        simplify(r, what);
                    }
                    true
                });
            }
        }
        Some(Some(p))
    }
}

/// Makes a record simpler in one way, by number, below [`PER_RECORD`].
fn simplify(r: &mut Record, what: usize) {
    match (r.operands.get_mut(what / PER_OPERAND), what % PER_OPERAND) {
        (Some(o), 0) => *o = Operand::ZERO,
        (Some(o), 1) => *o = Operand::raw(1),
        (Some(o), _) => {
            *o = Operand { raw: 0, ..*o };
        }
        (None, 0) => r.fill = Fill::Stale,
        (None, _) => r.fill_seed = 0,
    }
}
