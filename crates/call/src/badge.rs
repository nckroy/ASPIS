// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The badges a server mints, and the index of its sessions' (ADR 0066,
//! rule 5; ADR 0082, rule 4; docs/design/call-language.md, "Sessions,
//! badges and proxies").
//!
//! ```text
//! bits 63..61  the kind: 1 session, 2 grant, 3 kernel sender
//! session      60..49 epoch, 48..10 generation, 9..0 index
//! grant        60..32 zero, 31..0 the grant's number
//! kernel       60..0 the server's own value
//! ```
//!
//! No kind is 0, so no badge is 0, which means unbadged to the kernel. The
//! kind keeps a grant from passing as a session, and the reverse.

const KIND: u32 = 61;
const SESSION: u64 = 1;
const GRANT: u64 = 2;
const KERNEL: u64 = 3;

const EPOCH_AT: u32 = 49;
const GENERATION_AT: u32 = 10;

/// The last epoch a server may have.
pub const MAX_EPOCH: u16 = (1 << (KIND - EPOCH_AT)) - 1;
/// The last generation of an index.
pub const MAX_GENERATION: u64 = (1 << (EPOCH_AT - GENERATION_AT)) - 1;
/// The most session badges a server has at once.
pub const MAX_INDEXES: usize = 1 << GENERATION_AT;
/// The last value a kernel sender's badge can carry.
pub const MAX_KERNEL_VALUE: u64 = (1 << KIND) - 1;

/// A badge, as the kernel delivers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Badge(pub u64);

/// What a badge says of its holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeKind {
    /// One of a session's badges.
    Session {
        epoch: u16,
        generation: u64,
        index: u16,
    },
    /// The bind grant of this number.
    Grant(u32),
    /// The kernel, sending for an object the server registered under this
    /// value: a thread's faults, or a memory object's pages.
    Kernel(u64),
}

impl Badge {
    /// The badge of a grant follows from its number alone, so minting the
    /// number again after a restart makes the capability its client holds
    /// work again (ADR 0082, rule 4).
    pub fn grant(number: u32) -> Badge {
        Badge(GRANT << KIND | u64::from(number))
    }

    /// The badge of an endpoint capability a server gives the kernel. None
    /// for a value over [`MAX_KERNEL_VALUE`].
    pub fn kernel(value: u64) -> Option<Badge> {
        (value <= MAX_KERNEL_VALUE).then_some(Badge(KERNEL << KIND | value))
    }

    /// None when a part is out of its range. A generation is never 0.
    fn session(epoch: u16, generation: u64, index: u16) -> Option<Badge> {
        let fits = epoch <= MAX_EPOCH
            && (1..=MAX_GENERATION).contains(&generation)
            && usize::from(index) < MAX_INDEXES;
        fits.then_some(Badge(
            SESSION << KIND
                | u64::from(epoch) << EPOCH_AT
                | generation << GENERATION_AT
                | u64::from(index),
        ))
    }

    /// What the badge says, or None for one that no server mints.
    pub fn kind(self) -> Option<BadgeKind> {
        let rest = self.0 & MAX_KERNEL_VALUE;
        match self.0 >> KIND {
            SESSION => {
                let generation = (rest >> GENERATION_AT) & MAX_GENERATION;
                (generation != 0).then_some(BadgeKind::Session {
                    epoch: (rest >> EPOCH_AT) as u16,
                    generation,
                    index: (rest & (MAX_INDEXES as u64 - 1)) as u16,
                })
            }
            GRANT => u32::try_from(rest).ok().map(BadgeKind::Grant),
            KERNEL => Some(BadgeKind::Kernel(rest)),
            _ => None,
        }
    }
}

/// The epochs of a server's badges are used up, or the one given is past
/// the last. It never wraps, since an old client could hold a badge of the
/// first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSpent;

/// What an index table knows of a badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The index's badge now.
    Live(u16),
    /// The last badge the index had, now released.
    Last(u16),
    /// An older one.
    Old,
    /// Not one this table made: another kind, another epoch, or a value
    /// never minted.
    Never,
}

/// Which session badges are live. Each index has a generation of its own,
/// so a lookup is an index and a full comparison: nothing a client picks is
/// hashed or searched for.
///
/// No badge is made twice. An index that has used every generation is
/// retired. At 10 microseconds for a bind and a close, that takes two
/// months of nothing else.
#[derive(Debug, Clone)]
pub struct Indexes<const N: usize> {
    epoch: u16,
    /// Each index's next generation. Past [`MAX_GENERATION`], it is
    /// retired.
    next: [u64; N],
    live: [bool; N],
    /// Where to look for a free index next.
    cursor: usize,
}

impl<const N: usize> Indexes<N> {
    /// An index table for one run of a server.
    ///
    /// Two runs that serve on one endpoint must have different epochs, or
    /// an old client's capability would act as a new client's session (ADR
    /// 0082, rule 4). So there is no default. Nothing restarts a server on
    /// its endpoint before C73, which will say where the epoch comes from.
    pub fn new(epoch: u16) -> Result<Self, EpochSpent> {
        const { assert!(N <= MAX_INDEXES) };
        if epoch > MAX_EPOCH {
            return Err(EpochSpent);
        }
        Ok(Indexes {
            epoch,
            next: [1; N],
            live: [false; N],
            cursor: 0,
        })
    }

    /// One whose first index has got this far, for tests.
    #[cfg(feature = "testing")]
    pub fn at_generation(epoch: u16, next: u64) -> Result<Self, EpochSpent> {
        let mut t = Self::new(epoch)?;
        if let Some(n) = t.next.first_mut() {
            *n = next;
        }
        Ok(t)
    }

    /// A badge never made before, at a free index: the next one round from
    /// the last taken, so that none wears out before the others. None when
    /// every index is live or retired.
    pub fn take(&mut self) -> Option<(u16, Badge)> {
        for i in (self.cursor..N).chain(0..self.cursor.min(N)) {
            let (Some(next), Some(live)) = (self.next.get_mut(i), self.live.get_mut(i)) else {
                continue;
            };
            let index = i as u16;
            if *live {
                continue;
            }
            let Some(b) = Badge::session(self.epoch, *next, index) else {
                continue;
            };
            *next += 1;
            *live = true;
            self.cursor = i + 1;
            return Some((index, b));
        }
        None
    }

    /// Frees a live badge's index. Its badge is never live again.
    pub fn release(&mut self, b: Badge) -> bool {
        let State::Live(i) = self.state(b) else {
            return false;
        };
        if let Some(l) = self.live.get_mut(usize::from(i)) {
            *l = false;
        }
        true
    }

    /// The live badge at an index.
    pub fn live_at(&self, index: usize) -> Option<Badge> {
        if !*self.live.get(index)? {
            return None;
        }
        Badge::session(
            self.epoch,
            self.next.get(index)?.checked_sub(1)?,
            u16::try_from(index).ok()?,
        )
    }

    pub fn state(&self, b: Badge) -> State {
        let Some(BadgeKind::Session {
            epoch,
            generation,
            index,
        }) = b.kind()
        else {
            return State::Never;
        };
        let i = usize::from(index);
        let (Some(&next), Some(&live)) = (self.next.get(i), self.live.get(i)) else {
            return State::Never;
        };
        if epoch != self.epoch || generation >= next {
            State::Never
        } else if generation + 1 < next {
            State::Old
        } else if live {
            State::Live(index)
        } else {
            State::Last(index)
        }
    }
}
