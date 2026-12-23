// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which request-ID prefix each new process gets (ADR 0071, rule 1; C21).
//!
//! No two processes of a boot may have the same, or a server could take one's
//! call for the other's. Until the entropy service's gate opens, a prefix is
//! a tag and the number of the spawn. From then on it is 64 random bits, from
//! a stock:
//!
//! - **The stock holds [`STOCK`] prefixes**, one request of the service. It
//!   is filled when the gate opens. With [`LOW`] or fewer left, the root
//!   server asks for [`STOCK`] - [`LOW`] more, and goes on with what is there
//!   when none come.
//! - **What failed is tried again**, [`RETRY_MS`] later, also when nothing
//!   starts meanwhile. A start that finds the stock empty tries at once.
//! - **So a service that gives nothing for a while stops no start.** After a
//!   restore it gives nothing until it has reseeded, and on a machine whose
//!   processor has no random number register, a driver may have to start
//!   again for that.
//! - **An empty stock fails the start.** Nothing falls back to a tagged
//!   number once the gate was open.
//! - **None is given twice,** also when a refill fails in the middle: a
//!   prefix leaves the stock before it is given, and what a failed refill
//!   brought never gets in.
//!
//! A manifest whose entropy service makes no condition, or that has none,
//! keeps the tagged numbers.

use aspis_startup_block::{SPAWN_TAG, spawn_prefix};

/// A request-ID prefix.
pub type Prefix = [u8; 8];

/// The prefixes that the stock holds.
pub const STOCK: usize = 64;
/// With so many or fewer left, a start asks for more.
pub const LOW: usize = 32;
/// How long the root server rests after a request that brought too few, in
/// ms. A request to a service that says nothing takes it seconds, in which it
/// does nothing else.
pub const RETRY_MS: u64 = 5_000;
/// The most octets of one request.
pub const OCTETS: usize = 8 * STOCK;

/// The entropy service, as the stock sees it.
pub trait Draw {
    /// Fills `out` with random octets. False when none came. What `out`
    /// holds then is never used.
    fn draw(&mut self, out: &mut [u8]) -> bool;
    /// The time, in ms.
    fn now_ms(&self) -> u64;
}

/// The entropy service's gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The manifest has no such condition.
    None,
    /// It isn't open, or the run that said so has ended.
    Closed,
    Open,
}

/// The prefixes of the processes to come.
#[derive(Debug)]
pub struct Prefixes {
    /// The first `left` are there, and the others are zeros.
    stock: [Prefix; STOCK],
    left: usize,
    /// The gate was open once.
    opened: bool,
    /// When the last request is made again, if it brought too few.
    retry: Option<u64>,
}

impl Prefixes {
    pub const NEW: Prefixes = Prefixes {
        stock: [[0; 8]; STOCK],
        left: 0,
        opened: false,
        retry: None,
    };

    /// How many random prefixes are there.
    pub fn left(&self) -> usize {
        self.left
    }

    /// When [`look`](Prefixes::look) has something to do next, in ms: 0 for
    /// now, and None for never, as things are.
    pub fn due(&self, gate: Gate) -> Option<u64> {
        let short = gate == Gate::Open && self.left <= LOW;
        short.then(|| self.retry.unwrap_or(0))
    }

    /// Fills the stock when the gate is open and [`LOW`] or fewer are left,
    /// unless that was just tried in vain. Call it before each step of the
    /// boot, and at the time that [`due`](Prefixes::due) says. So the stock
    /// is full before a restore can stop the service, whether or not anything
    /// has started since.
    pub fn look(&mut self, gate: Gate, service: &mut impl Draw) {
        self.opened |= gate == Gate::Open;
        if self.due(gate).is_some_and(|at| service.now_ms() >= at) {
            self.fill(service);
        }
    }

    /// The prefix of this boot's `spawn`th process, counted from 1. None
    /// fails the start: a process without one, or with another's, could have
    /// its calls taken for another's.
    pub fn next(&mut self, spawn: u64, gate: Gate, service: &mut impl Draw) -> Option<Prefix> {
        self.look(gate, service);
        if !self.opened {
            // Number 0 is the root server's own.
            let n = u32::try_from(spawn).ok().filter(|&n| n > 0)?;
            return Some(spawn_prefix(n));
        }
        if self.left == 0 && gate == Gate::Open {
            // In vain a moment ago, perhaps. But there is nothing to lose.
            self.fill(service);
        }
        self.left = self.left.checked_sub(1)?;
        self.stock.get_mut(self.left).map(core::mem::take)
    }

    /// Asks once: for a whole stock when there is none, and for half of one
    /// when [`LOW`] or fewer are left.
    fn fill(&mut self, service: &mut impl Draw) {
        let want = if self.left == 0 { STOCK } else { STOCK - LOW };
        let mut octets = [0; OCTETS];
        if let Some(out) = octets.get_mut(..8 * want)
            && service.draw(out)
        {
            for new in out.as_chunks::<8>().0 {
                self.add(*new);
            }
        }
        // From when the answer came, and not from the question.
        let again = service.now_ms().saturating_add(RETRY_MS);
        self.retry = (self.left <= LOW).then_some(again);
    }

    /// Puts one in, unless it looks like none, like a tagged number, or like
    /// one that is there. Random octets do that once in 2^32 boots.
    fn add(&mut self, new: Prefix) {
        let there = self.stock.iter().take(self.left).any(|p| *p == new);
        if new == [0; 8] || new.starts_with(&SPAWN_TAG) || there {
            return;
        }
        if let Some(to) = self.stock.get_mut(self.left) {
            *to = new;
            self.left += 1;
        }
    }
}
