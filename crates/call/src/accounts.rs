// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who holds how much of a server (docs/design/call-language.md, "Stream
//! limits and rundown"). Each grant has an account, and so has each holder
//! of sessions that no bind made, and the server itself, for its grant
//! minter.
//!
//! A charge is met from the account's floor first, which no other account
//! can use, then from the pool that all share, up to the account's
//! maximum. So whatever one client does, the others keep their floors.

use crate::limits::{Bound, Limits, Shared};

/// An account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Payer(u16);

impl Payer {
    /// The server's own account, always open.
    pub const SERVER: Payer = Payer(0);

    /// A grant's account, by the grant's row.
    pub(crate) fn of_grant(row: u8) -> Payer {
        Payer(1 + u16::from(row))
    }

    /// Its number, which no other account of the server has.
    pub fn number(self) -> u16 {
        self.0
    }

    /// Its place among the clients' accounts, from 0. None of the server's
    /// own.
    pub(crate) fn client(self) -> Option<u16> {
        self.0.checked_sub(1)
    }
}

/// What an account is charged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A session's badge, whose kept copy takes a slot.
    Badge,
    /// A capability that a cached answer holds, in a slot.
    Held,
    /// An open stream, whose eventcount takes a slot.
    Stream,
    /// A cell of the reply cache.
    Cell,
    /// The mark of a one-way request.
    Mark,
    /// Of the cells, those whose request's deadline is further ahead than
    /// the window for calls with none. A client picks the deadline, so it
    /// could keep such a cell for as long as it likes. An account has at
    /// most its floor of them, so that what it takes from the pool always
    /// comes back within the window.
    FarCell,
    /// The same, of the marks.
    FarMark,
}

const KINDS: usize = 7;

/// Which pool a kind draws on once its floor is used up.
#[derive(Clone, Copy)]
enum Pool {
    Slots,
    Cells,
    Marks,
    None,
}

impl Kind {
    fn pool(self) -> Pool {
        match self {
            Kind::Badge | Kind::Held | Kind::Stream => Pool::Slots,
            Kind::Cell => Pool::Cells,
            Kind::Mark => Pool::Marks,
            Kind::FarCell | Kind::FarMark => Pool::None,
        }
    }
}

/// A charge that doesn't fit. Nothing was charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Short {
    /// The account holds its maximum, which is this.
    Account { maximum: u32 },
    /// The account has room left, but the pool is empty. It holds this
    /// many now.
    Shared { held: u32 },
    /// No such account.
    Closed,
}

impl Short {
    /// What a `resource_limit` names as the maximum: the most the account
    /// can hold as things are.
    pub fn maximum(self) -> u32 {
        match self {
            Short::Account { maximum } => maximum,
            Short::Shared { held } => held,
            Short::Closed => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Use {
    counts: [u8; KINDS],
    spilled: u32,
}

/// The accounts, and the pools they share.
#[derive(Debug, Clone)]
pub struct Accounts<const A: usize> {
    rows: [Option<Use>; A],
    bounds: [Bound; KINDS],
    spilled: u32,
    shared: Shared,
    /// The rows of the accounts that aren't grants' nor the server's.
    issued: core::ops::Range<u16>,
}

impl<const A: usize> Accounts<A> {
    /// For limits that [`check`](crate::limits::check) took, with the pools
    /// it returned. The server's own account is open.
    pub fn new(l: &Limits, shared: Shared) -> Self {
        let mut rows = [None; A];
        if let Some(own) = rows.first_mut() {
            *own = Some(Use::default());
        }
        let far = |floor| Bound { floor, max: floor };
        let table = |t: &crate::limits::Table| Bound {
            floor: t.floor,
            max: t.max,
        };
        Accounts {
            rows,
            // In `Kind`'s order.
            bounds: [
                l.badges,
                l.held,
                l.streams,
                table(&l.cells),
                table(&l.marks),
                far(l.cells.floor),
                far(l.marks.floor),
            ],
            spilled: l.spilled_per_account,
            shared,
            issued: 1 + u16::from(l.grants)..l.accounts(),
        }
    }

    /// Opens a grant's account.
    pub(crate) fn open_grant(&mut self, row: u8) -> Payer {
        let p = Payer::of_grant(row);
        if let Some(r) = self.rows.get_mut(usize::from(p.0)) {
            *r = Some(Use::default());
        }
        p
    }

    /// Opens an account for a holder of sessions that no bind made. None
    /// when the server's limits name no more.
    pub fn open_issued(&mut self) -> Option<Payer> {
        for i in self.issued.clone() {
            if let Some(r @ None) = self.rows.get_mut(usize::from(i)) {
                *r = Some(Use::default());
                return Some(Payer(i));
            }
        }
        None
    }

    /// Closes an account that [`open_issued`](Accounts::open_issued) made,
    /// once it holds nothing.
    pub fn close_issued(&mut self, p: Payer) -> bool {
        match self.rows.get_mut(usize::from(p.0)) {
            Some(r) if self.issued.contains(&p.0) && *r == Some(Use::default()) => {
                *r = None;
                true
            }
            _ => false,
        }
    }

    /// How many of a kind the account holds.
    pub fn held(&self, p: Payer, k: Kind) -> u8 {
        self.row(p)
            .and_then(|u| u.counts.get(k as usize).copied())
            .unwrap_or(0)
    }

    /// Whether the account holds nothing.
    pub fn is_empty(&self, p: Payer) -> bool {
        self.row(p).is_none_or(|u| *u == Use::default())
    }

    /// What is left in the pools.
    pub fn shared(&self) -> Shared {
        self.shared
    }

    /// Charges the account for `n` more of a kind, or for none.
    pub fn charge(&mut self, p: Payer, k: Kind, n: u8) -> Result<(), Short> {
        let bound = self.bound(k);
        let held = self.held(p, k);
        if self.row(p).is_none() {
            return Err(Short::Closed);
        }
        let Some(after) = held.checked_add(n).filter(|&a| a <= bound.max) else {
            return Err(Short::Account {
                maximum: bound.max.into(),
            });
        };
        let draw = u16::from(above(after, bound) - above(held, bound));
        if let Some(pool) = self.pool(k) {
            *pool = pool
                .checked_sub(draw)
                .ok_or(Short::Shared { held: held.into() })?;
        }
        self.set(p, k, after);
        Ok(())
    }

    /// Charges for several kinds and for a spilled reply's octets: all of
    /// it, or nothing. The error is the first that doesn't fit.
    pub fn charge_all(
        &mut self,
        p: Payer,
        needs: &[(Kind, u8)],
        spilled: u32,
    ) -> Result<(), Short> {
        let limit = self.spilled;
        let short = Short::Account { maximum: limit };
        let u = self.row_mut(p).ok_or(Short::Closed)?;
        u.spilled = match u.spilled.checked_add(spilled) {
            Some(s) if s <= limit => s,
            _ => return Err(short),
        };
        for (i, &(k, n)) in needs.iter().enumerate() {
            if let Err(e) = self.charge(p, k, n) {
                for &(k, n) in needs.iter().take(i) {
                    self.release(p, k, n);
                }
                self.release_spilled(p, spilled);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Gives back `n` of a kind.
    pub fn release(&mut self, p: Payer, k: Kind, n: u8) {
        let bound = self.bound(k);
        let held = self.held(p, k);
        let after = held.saturating_sub(n);
        let back = u16::from(above(held, bound) - above(after, bound));
        if let Some(pool) = self.pool(k) {
            *pool = pool.saturating_add(back);
        }
        self.set(p, k, after);
    }

    /// Gives back a spilled reply's octets.
    pub fn release_spilled(&mut self, p: Payer, octets: u32) {
        if let Some(u) = self.row_mut(p) {
            u.spilled = u.spilled.saturating_sub(octets);
        }
    }

    fn row(&self, p: Payer) -> Option<&Use> {
        self.rows.get(usize::from(p.0))?.as_ref()
    }

    fn row_mut(&mut self, p: Payer) -> Option<&mut Use> {
        self.rows.get_mut(usize::from(p.0))?.as_mut()
    }

    fn bound(&self, k: Kind) -> Bound {
        self.bounds
            .get(k as usize)
            .copied()
            .unwrap_or(Bound { floor: 0, max: 0 })
    }

    fn pool(&mut self, k: Kind) -> Option<&mut u16> {
        match k.pool() {
            Pool::Slots => Some(&mut self.shared.slots),
            Pool::Cells => Some(&mut self.shared.cells),
            Pool::Marks => Some(&mut self.shared.marks),
            Pool::None => None,
        }
    }

    fn set(&mut self, p: Payer, k: Kind, n: u8) {
        if let Some(c) = self.row_mut(p).and_then(|u| u.counts.get_mut(k as usize)) {
            *c = n;
        }
    }
}

/// How many of `n` come from the pool.
fn above(n: u8, b: Bound) -> u8 {
    n.saturating_sub(b.floor)
}
