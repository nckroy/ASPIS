// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Store`]: random octets that one thread draws ahead, for the engine,
//! which waits for nobody.
//!
//! The entropy service may take a while to answer, and after a restore from
//! a snapshot it has nothing to give until its reseed (ADR 0076, rule 8). So
//! the thread that may wait fills the store ([`Filler`]), and the engine's
//! takes from it ([`Purse`]).
//!
//! - **No octet is given twice.** A block goes from one thread to the other,
//!   and what was used of it is cleared.
//! - **None from before a restore is given after it.** Each block has the
//!   count of restores that it was drawn at, before and after the request
//!   alike. The purse is told the count of now, and throws away what is from
//!   another.
//! - **None is made up.** A purse that has none left, or that finds that the
//!   node was restored, is *broken*: it gives zeros, and says so. **Then
//!   nothing that was made with it may leave the node,** and nothing that was
//!   made before the restore either. Whoever has the purse forgets all of it,
//!   and begins again once [`Purse::renew`] says that there are new octets.
//!
//! A snapshot that is taken between the look at the count and the use of what
//! was made is not noticed. No look can close that gap.

use aspis_rt::handoff::Handoff;
use zeroize::Zeroizing;

/// Octets of a block, which is one request to the service.
pub const BLOCK: usize = 512;
/// Blocks that are drawn ahead. One turn of the engine's needs less than one:
/// 32 octets for each connection that begins, and 48 for each hello.
pub const BLOCKS: usize = 4;
/// What an engine needs to begin again: four seeds, and the same once more
/// for its first turn. A block has it.
pub const BEGIN: usize = 256;

const _: () = assert!(BEGIN <= BLOCK);

struct Block {
    /// The count of restores at which it was drawn.
    at: u64,
    octets: Zeroizing<[u8; BLOCK]>,
}

/// The blocks on their way (module docs), in a static.
pub struct Store {
    blocks: [Handoff<Block>; BLOCKS],
}

impl core::fmt::Debug for Store {
    /// Without the octets.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Store")
    }
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    pub const fn new() -> Store {
        Store {
            blocks: [const { Handoff::new() }; BLOCKS],
        }
    }

    /// The engine's side.
    pub const fn purse(&self) -> Purse<'_> {
        Purse {
            store: self,
            block: None,
            used: 0,
            at: None,
            emptied: false,
        }
    }

    /// The other thread's.
    pub const fn filler(&self) -> Filler<'_> {
        Filler {
            store: self,
            next: None,
        }
    }
}

/// Where the octets come from: the entropy service.
pub trait Source {
    /// How often the node was restored. None if nobody can say now.
    fn restores(&mut self) -> Option<u64>;
    /// Fills `out`. It may wait. False: there is nothing now.
    fn draw(&mut self, out: &mut [u8; BLOCK]) -> bool;
}

/// Puts blocks into the store.
pub struct Filler<'s> {
    store: &'s Store,
    /// One that found no place.
    next: Option<Block>,
}

impl core::fmt::Debug for Filler<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Filler")
    }
}

impl Filler<'_> {
    /// Fills every place that is empty. It gives how many blocks it put
    /// there, and whether the source had enough.
    pub fn fill(&mut self, source: &mut impl Source) -> (usize, bool) {
        let mut put = 0;
        for place in &self.store.blocks {
            let block = match self.next.take() {
                Some(b) if source.restores() == Some(b.at) => b,
                _ => match draw(source) {
                    Some(b) => b,
                    None => return (put, false),
                },
            };
            match place.put(block) {
                Ok(()) => put += 1,
                Err(back) => self.next = Some(back),
            }
        }
        (put, true)
    }
}

/// One block. A restore while it was drawn may have given its octets to
/// another copy of this machine.
fn draw(source: &mut impl Source) -> Option<Block> {
    let at = source.restores()?;
    let mut octets = Zeroizing::new([0; BLOCK]);
    let is_new = source.draw(&mut octets) && source.restores() == Some(at);
    is_new.then_some(Block { at, octets })
}

/// Takes octets out of the store (module docs).
pub struct Purse<'s> {
    store: &'s Store,
    block: Option<Block>,
    /// Octets of the block that are gone.
    used: usize,
    /// The count of restores that its octets are from. None: it is broken.
    at: Option<u64>,
    emptied: bool,
}

impl core::fmt::Debug for Purse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Purse").field("at", &self.at).finish()
    }
}

impl Purse<'_> {
    /// Whether what was made with its octets may be used, when the node was
    /// restored so many times. Once it is broken it stays so, until
    /// [`Purse::renew`].
    pub fn is_good(&mut self, restores: Option<u64>) -> bool {
        if restores.is_none() || self.at != restores {
            self.at = None;
        }
        self.at.is_some()
    }

    /// Fills `out`, with zeros if it is broken or breaks. True: the octets are
    /// new.
    pub fn take(&mut self, out: &mut [u8], restores: Option<u64>) -> bool {
        out.fill(0);
        if !self.is_good(restores) {
            return false;
        }
        let mut rest = &mut *out;
        while !rest.is_empty() {
            let Some(at) = self.at.filter(|at| self.has(1, *at)) else {
                self.at = None;
                out.fill(0);
                return false;
            };
            debug_assert_eq!(restores, Some(at));
            let left = self.block.as_mut();
            let left = left.and_then(|b| b.octets.get_mut(self.used..));
            let left = left.unwrap_or_default();
            let n = left.len().min(rest.len());
            let (to, more) = rest.split_at_mut(n);
            for (to, from) in to.iter_mut().zip(left) {
                *to = core::mem::take(from);
            }
            self.used += n;
            rest = more;
        }
        true
    }

    /// Begins again, with octets from after the restore. False: there are
    /// none yet, and the other thread has to draw.
    pub fn renew(&mut self, restores: Option<u64>) -> bool {
        self.at = restores.filter(|at| self.has(BEGIN, *at));
        self.at.is_some()
    }

    /// Whether it emptied a place since the last time that this was asked, so
    /// that the other thread has something to do.
    pub fn has_emptied(&mut self) -> bool {
        core::mem::take(&mut self.emptied)
    }

    /// Whether the block in hand has `n` octets left that were drawn at this
    /// count, after another was taken out if need be.
    fn has(&mut self, n: usize, at: u64) -> bool {
        let is_enough = |b: &Block, used: usize| b.at == at && used + n <= BLOCK;
        if self.block.as_ref().is_some_and(|b| is_enough(b, self.used)) {
            return true;
        }
        for place in &self.store.blocks {
            // One from before a restore goes, and its place is empty.
            let Some(block) = place.take() else { continue };
            self.emptied = true;
            if block.at == at {
                self.block = Some(block);
                self.used = 0;
                return true;
            }
        }
        self.block = None;
        self.used = 0;
        false
    }
}
