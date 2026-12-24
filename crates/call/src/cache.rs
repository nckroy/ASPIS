// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reply cache: what a server remembers of the requests it ran, so that
//! none runs twice (ADR 0071, rules 2 to 5; docs/design/call-language.md,
//! "The reply cache").
//!
//! A request is known by its badge and its request ID. Its answer is kept
//! until no valid retry can arrive any more, or until the transport says
//! that the caller has it ([`Cache::confirmed`]). Nothing is evicted for
//! lack of room: a new request is refused instead, before it runs.
//!
//! So a server looks a request up, reserves all that its answer may take,
//! runs it, and stores the answer. A one-way request has no answer, and
//! leaves a [mark](Cache::mark).
//!
//! **A session in an answer that nobody got** is given again with the answer
//! if the client asks again. Once it can't any more, nobody will ever have the
//! session, and [`Cache::take_unheard`] names it for the server to end.

use aspis_crypto::hash::Sha3_256;
use idl_rt::cap::Rights;

use crate::{
    MAX_CAPS, MAX_INLINE,
    accounts::{Accounts, Kind, Payer},
    badge::Badge,
    header::RequestId,
    limits::{Limits, Worst},
    port::Port,
};

/// Whose request, and which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub badge: Badge,
    pub id: RequestId,
}

/// What a request asks for, hashed: a retry has the same one.
pub type Digest = [u8; 32];

/// The digest of a request: its method, how many capabilities its
/// parameters name, and its body as the method reads it, wherever that was.
/// The rest of the header may differ in a retry, such as its trace context.
/// Which capabilities came isn't covered: a retry of the same call brings
/// other copies.
pub fn digest(method: u16, caps: u8, body: &[u8]) -> Digest {
    let mut h = Sha3_256::new();
    h.update(&method.to_be_bytes());
    h.update(&[caps]);
    h.update(body);
    h.finalize()
}

/// A capability that a kept answer gave, for its replays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept<C> {
    /// A badge of this server's, which the registry keeps. It takes no
    /// slot here.
    Own(Badge),
    /// A copy of anything else, in a slot, and the rights that the first
    /// reply gave with it. A replay gives those, and never the copy's own.
    Copy { cap: C, rights: Rights },
}

/// The capabilities of an answer, in list order, a spilled body's memory
/// object the last.
pub type KeptCaps<C> = [Option<Kept<C>>; MAX_CAPS as usize];

/// An answer to keep.
#[derive(Debug)]
pub struct Answer<'a, C> {
    /// The whole message, of at most [`MAX_INLINE`] octets.
    pub octets: &'a [u8],
    pub caps: KeptCaps<C>,
    /// The octets of its spilled body, or 0.
    pub spilled: u32,
    /// The count at which no valid retry can arrive any more.
    pub expires: u64,
    /// The transport can tell that the caller has it. False for a remote
    /// session, whose caller is on another node.
    pub confirmable: bool,
}

#[derive(Debug)]
enum State<C> {
    Running,
    Done {
        len: u16,
        caps: KeptCaps<C>,
        expires: u64,
        confirmable: bool,
        /// The transport said that nobody got it, and it gave a badge.
        unheard: bool,
    },
}

#[derive(Debug)]
struct Entry<C> {
    key: Key,
    digest: Digest,
    payer: Payer,
    /// What the account is charged for now, besides the cell.
    held: Worst,
    far: bool,
    state: State<C>,
}

#[derive(Debug)]
struct Cell<C> {
    /// How many entries the cell has had. It tells a late confirmation from
    /// one of the entry that is there now.
    generation: u64,
    entry: Option<Entry<C>>,
    octets: [u8; MAX_INLINE],
}

/// A one-way request seen.
#[derive(Debug)]
struct Mark {
    key: Key,
    digest: Digest,
    payer: Payer,
    expires: u64,
    far: bool,
}

/// The place of a request that is running, whose answer has room.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a request that is never stored nor refused runs forever"]
pub struct Slot(u16);

/// Names one answer in the cache, for the transport to say that its caller
/// has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmToken {
    cell: u16,
    generation: u64,
}

/// What the cache knows of a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup<'c, C> {
    /// Nothing: it may run.
    Miss,
    /// It runs now.
    Running,
    /// The ID came before, with another request.
    Conflict,
    /// It ran, and this was its answer.
    Replay(Replay<'c, C>),
    /// A one-way request that ran.
    Seen,
}

/// An answer, as it was first sent.
#[derive(Debug, PartialEq, Eq)]
pub struct Replay<'c, C> {
    pub octets: &'c [u8],
    pub caps: &'c KeptCaps<C>,
    /// None when no confirmation can be trusted.
    pub confirm: Option<ConfirmToken>,
}

/// No room for a request, which wasn't run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    /// When the first of the answers in its way goes, unless they all still
    /// run, or are other clients'.
    pub until: Option<u64>,
}

/// An entry, as [`Cache::peek`] shows it.
#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peek<'c> {
    pub one_way: bool,
    pub digest: Digest,
    /// None while the request runs.
    pub expires: Option<u64>,
    /// The answer, once there is one.
    pub octets: &'c [u8],
}

/// The cache, of `CELLS` answers and `MARKS` one-way requests.
#[derive(Debug)]
pub struct Cache<C, const CELLS: usize, const MARKS: usize> {
    cells: [Cell<C>; CELLS],
    marks: [Option<Mark>; MARKS],
    cells_per_badge: u8,
    marks_per_badge: u8,
    /// Where [`Cache::expire`] goes on.
    next_cell: usize,
    next_mark: usize,
    /// An answer may be there that nobody got and that gave a badge.
    unheard: bool,
}

impl<C, const CELLS: usize, const MARKS: usize> Cache<C, CELLS, MARKS> {
    pub fn new(l: &Limits) -> Self {
        Cache {
            cells: core::array::from_fn(|_| Cell {
                generation: 0,
                entry: None,
                octets: [0; MAX_INLINE],
            }),
            marks: core::array::from_fn(|_| None),
            cells_per_badge: l.cells_per_badge,
            marks_per_badge: l.marks_per_badge,
            next_cell: 0,
            next_mark: 0,
            unheard: false,
        }
    }

    /// Looks a request up. An answer that has expired is dropped here,
    /// whether or not [`expire`](Cache::expire) got to it.
    ///
    /// `now` is the count that the request's deadline was checked against. A
    /// later one could find the answer to a retry that came in time expired,
    /// when the server stalled in between, and the method would run again.
    pub fn lookup<P: Port<Cap = C>, const A: usize>(
        &mut self,
        key: Key,
        d: &Digest,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) -> Lookup<'_, C> {
        if let Some(i) = self.find_mark(key) {
            if self.mark_expired(i, now) {
                self.free_mark(i, accounts);
                return Lookup::Miss;
            }
            return match self.marks.get(i) {
                Some(Some(m)) if m.digest == *d => Lookup::Seen,
                _ => Lookup::Conflict,
            };
        }
        let Some(i) = self.find(key) else {
            return Lookup::Miss;
        };
        if self.cell_expired(i, now) {
            self.free(i, accounts, port);
            return Lookup::Miss;
        }
        let Some(cell) = self.cells.get(i) else {
            return Lookup::Miss;
        };
        match &cell.entry {
            None => Lookup::Miss,
            Some(e) if e.digest != *d => Lookup::Conflict,
            Some(Entry {
                state: State::Running,
                ..
            }) => Lookup::Running,
            Some(Entry {
                state:
                    State::Done {
                        len,
                        caps,
                        confirmable,
                        ..
                    },
                ..
            }) => Lookup::Replay(Replay {
                octets: cell.octets.get(..usize::from(*len)).unwrap_or(&[]),
                caps,
                confirm: confirmable.then_some(ConfirmToken {
                    cell: i as u16,
                    generation: cell.generation,
                }),
            }),
        }
    }

    /// Takes a cell for a request that is about to run, and all that its
    /// answer may take besides. So a request that ran always has its answer
    /// kept, and one that might not is refused before it runs.
    ///
    /// `far` says that its deadline is beyond the window
    /// ([`Kind::FarCell`]). The key must be one that
    /// [`lookup`](Cache::lookup) missed.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve<P: Port<Cap = C>, const A: usize>(
        &mut self,
        key: Key,
        digest: Digest,
        payer: Payer,
        worst: Worst,
        far: bool,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) -> Result<Slot, Full> {
        let needs = [
            (Kind::Cell, 1),
            (Kind::FarCell, u8::from(far)),
            (Kind::Held, worst.held),
        ];
        let fits = |c: &Self, a: &mut Accounts<A>| {
            c.of_badge(key.badge) < usize::from(c.cells_per_badge)
                && a.charge_all(payer, &needs, worst.spilled).is_ok()
        };
        if !fits(self, accounts) {
            // The client's own expired answers mustn't refuse it.
            for i in 0..CELLS {
                if self.payer(i) == Some(payer) && self.cell_expired(i, now) {
                    self.free(i, accounts, port);
                }
            }
            if !fits(self, accounts) {
                return Err(self.full(key.badge, payer));
            }
        }
        // There are as many cells as the accounts can be charged for.
        let Some((i, cell)) = self
            .cells
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.entry.is_none())
        else {
            uncharge(accounts, payer, worst, far);
            return Err(Full { until: None });
        };
        cell.generation += 1;
        cell.entry = Some(Entry {
            key,
            digest,
            payer,
            held: worst,
            far,
            state: State::Running,
        });
        Ok(Slot(i as u16))
    }

    /// Keeps the answer of a request that ran, and gives back what it had
    /// reserved and didn't use. Returns what to confirm it with, when that
    /// can be.
    pub fn store<const A: usize>(
        &mut self,
        slot: Slot,
        answer: Answer<'_, C>,
        accounts: &mut Accounts<A>,
    ) -> Option<ConfirmToken> {
        let cell = self.cells.get_mut(usize::from(slot.0))?;
        let e = cell.entry.as_mut()?;
        let copies = answer
            .caps
            .iter()
            .filter(|k| matches!(k, Some(Kept::Copy { .. })))
            .count() as u8;
        accounts.release(e.payer, Kind::Held, e.held.held.saturating_sub(copies));
        accounts.release_spilled(e.payer, e.held.spilled.saturating_sub(answer.spilled));
        e.held = Worst {
            held: copies,
            spilled: answer.spilled,
        };
        let len = answer.octets.len().min(MAX_INLINE);
        if let (Some(to), Some(from)) = (cell.octets.get_mut(..len), answer.octets.get(..len)) {
            to.copy_from_slice(from);
        }
        e.state = State::Done {
            len: len as u16,
            caps: answer.caps,
            expires: answer.expires,
            confirmable: answer.confirmable,
            unheard: false,
        };
        answer.confirmable.then_some(ConfirmToken {
            cell: slot.0,
            generation: cell.generation,
        })
    }

    /// Forgets a request that was refused: nothing ran, so a retry may.
    pub fn refused<P: Port<Cap = C>, const A: usize>(
        &mut self,
        slot: Slot,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        self.free(usize::from(slot.0), accounts, port);
    }

    /// Marks a one-way request as seen, before it runs. It is kept until
    /// `expires`, since nobody can confirm a request that has no answer.
    #[allow(clippy::too_many_arguments)]
    pub fn mark<const A: usize>(
        &mut self,
        key: Key,
        digest: Digest,
        payer: Payer,
        expires: u64,
        far: bool,
        now: u64,
        accounts: &mut Accounts<A>,
    ) -> Result<(), Full> {
        let needs = [(Kind::Mark, 1), (Kind::FarMark, u8::from(far))];
        let fits = |c: &Self, a: &mut Accounts<A>| {
            let n = c.marks.iter().flatten();
            let n = n.filter(|m| m.key.badge == key.badge).count();
            n < usize::from(c.marks_per_badge) && a.charge_all(payer, &needs, 0).is_ok()
        };
        if !fits(self, accounts) {
            for i in 0..MARKS {
                let own = matches!(self.marks.get(i), Some(Some(m)) if m.payer == payer);
                if own && self.mark_expired(i, now) {
                    self.free_mark(i, accounts);
                }
            }
            if !fits(self, accounts) {
                let own = self.marks.iter().flatten().filter(|m| m.payer == payer);
                let badge = own.clone().filter(|m| m.key.badge == key.badge);
                let until = if badge.clone().count() >= usize::from(self.marks_per_badge) {
                    badge.map(|m| m.expires).min()
                } else {
                    own.map(|m| m.expires).min()
                };
                return Err(Full { until });
            }
        }
        match self.marks.iter_mut().find(|m| m.is_none()) {
            Some(m) => {
                *m = Some(Mark {
                    key,
                    digest,
                    payer,
                    expires,
                    far,
                });
                Ok(())
            }
            None => {
                for (k, n) in needs {
                    accounts.release(payer, k, n);
                }
                Err(Full { until: None })
            }
        }
    }

    /// Forgets a one-way request that was refused.
    pub fn unmark<const A: usize>(&mut self, key: Key, accounts: &mut Accounts<A>) {
        if let Some(i) = self.find_mark(key) {
            self.free_mark(i, accounts);
        }
    }

    /// The transport says that the caller has this answer. A client never
    /// sends a request ID again once it has an answer for it that isn't
    /// refused, so the answer goes at once. False when it went before.
    pub fn confirmed<P: Port<Cap = C>, const A: usize>(
        &mut self,
        t: ConfirmToken,
        accounts: &mut Accounts<A>,
        port: &P,
    ) -> bool {
        let i = usize::from(t.cell);
        let there = self.cells.get(i).is_some_and(|c| {
            c.generation == t.generation
                && matches!(
                    c.entry,
                    Some(Entry {
                        state: State::Done {
                            confirmable: true,
                            ..
                        },
                        ..
                    })
                )
        });
        if there {
            self.free(i, accounts, port);
        }
        there
    }

    /// The transport says that nobody got this answer. The caller may ask
    /// again until the answer expires.
    pub fn unheard(&mut self, t: ConfirmToken) {
        let cell = self.cells.get_mut(usize::from(t.cell));
        if let Some(cell) = cell.filter(|c| c.generation == t.generation)
            && let Some(Entry {
                state: State::Done { caps, unheard, .. },
                ..
            }) = &mut cell.entry
            && caps.iter().any(|k| matches!(k, Some(Kept::Own(_))))
        {
            *unheard = true;
            self.unheard = true;
        }
    }

    /// The answer goes out again. Until the transport says that nobody got it
    /// this time either, the caller may have it.
    pub fn sent_again(&mut self, t: ConfirmToken) {
        let cell = self.cells.get_mut(usize::from(t.cell));
        if let Some(cell) = cell.filter(|c| c.generation == t.generation)
            && let Some(Entry {
                state: State::Done { unheard, .. },
                ..
            }) = &mut cell.entry
        {
            *unheard = false;
        }
    }

    /// The badges of the next answer that nobody got and nobody can ask for
    /// again: it has expired, or the badge that asked is this one, which is
    /// about to go. Each answer is named once, and stays until it is dropped as
    /// any other.
    pub fn take_unheard(
        &mut self,
        now: u64,
        going: Option<Badge>,
    ) -> Option<[Option<Badge>; MAX_CAPS as usize]> {
        if !self.unheard {
            return None;
        }
        self.unheard = false;
        for e in self.cells.iter_mut().filter_map(|c| c.entry.as_mut()) {
            let State::Done {
                caps,
                expires,
                unheard,
                ..
            } = &mut e.state
            else {
                continue;
            };
            if !*unheard {
                continue;
            }
            // There may be more.
            self.unheard = true;
            if now > *expires || going == Some(e.key.badge) {
                *unheard = false;
                return Some([0, 1, 2].map(|i: usize| match caps.get(i) {
                    Some(Some(Kept::Own(b))) => Some(*b),
                    _ => None,
                }));
            }
        }
        None
    }

    /// A badge in an answer that nobody got to a request of this badge's, if it
    /// is `live`.
    pub fn unheard_through(&self, asked: Badge, live: impl Fn(Badge) -> bool) -> Option<Badge> {
        if !self.unheard {
            return None;
        }
        let all = self.cells.iter().filter_map(|c| c.entry.as_ref());
        all.filter(|e| e.key.badge == asked)
            .filter_map(|e| match &e.state {
                State::Done {
                    caps,
                    unheard: true,
                    ..
                } => Some(caps),
                _ => None,
            })
            .flatten()
            .find_map(|k| match k {
                Some(Kept::Own(b)) if live(*b) => Some(*b),
                _ => None,
            })
    }

    /// Drops what has expired of the next `budget` cells and marks. Every
    /// message does a few, so the work of one is bounded.
    pub fn expire<P: Port<Cap = C>, const A: usize>(
        &mut self,
        budget: u8,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        for _ in 0..usize::from(budget).min(CELLS) {
            let i = self.next_cell;
            self.next_cell = (i + 1) % CELLS;
            if self.cell_expired(i, now) {
                self.free(i, accounts, port);
            }
        }
        for _ in 0..usize::from(budget).min(MARKS) {
            let i = self.next_mark;
            self.next_mark = (i + 1) % MARKS;
            if self.mark_expired(i, now) {
                self.free_mark(i, accounts);
            }
        }
    }

    /// Drops everything of a badge that has ended.
    pub fn drop_badge<P: Port<Cap = C>, const A: usize>(
        &mut self,
        badge: Badge,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        for i in 0..CELLS {
            if self.badge(i) == Some(badge) {
                self.free(i, accounts, port);
            }
        }
        for i in 0..MARKS {
            if matches!(self.marks.get(i), Some(Some(m)) if m.key.badge == badge) {
                self.free_mark(i, accounts);
            }
        }
    }

    /// How many answers and marks it holds, for a server's own statistics.
    pub fn len(&self) -> (usize, usize) {
        (
            self.cells.iter().filter(|c| c.entry.is_some()).count(),
            self.marks.iter().flatten().count(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.len() == (0, 0)
    }

    /// Whether every cell without an answer is all zero, for tests.
    #[cfg(feature = "testing")]
    pub fn free_cells_are_zero(&self) -> bool {
        self.cells
            .iter()
            .filter(|c| c.entry.is_none())
            .all(|c| c.octets.iter().all(|o| *o == 0))
    }

    /// Every request it knows: its account, and whether it is one-way. For
    /// tests, which count them again.
    #[cfg(feature = "testing")]
    pub fn requests(&self) -> impl Iterator<Item = (Key, Payer, bool)> + '_ {
        let cells = self.cells.iter().filter_map(|c| c.entry.as_ref());
        let marks = self.marks.iter().flatten();
        cells
            .map(|e| (e.key, e.payer, false))
            .chain(marks.map(|m| (m.key, m.payer, true)))
    }

    /// What is there of a request, for tests, which compare it with a
    /// spec's state.
    #[cfg(feature = "testing")]
    pub fn peek(&self, key: Key) -> Option<Peek<'_>> {
        if let Some(i) = self.find_mark(key) {
            let m = self.marks.get(i)?.as_ref()?;
            return Some(Peek {
                one_way: true,
                digest: m.digest,
                octets: &[],
                expires: Some(m.expires),
            });
        }
        let i = self.find(key)?;
        let cell = self.cells.get(i)?;
        let len = match cell.entry.as_ref()?.state {
            State::Running => 0,
            State::Done { len, .. } => usize::from(len),
        };
        Some(Peek {
            one_way: false,
            digest: cell.entry.as_ref()?.digest,
            octets: cell.octets.get(..len)?,
            expires: self.expires(i),
        })
    }

    fn find(&self, key: Key) -> Option<usize> {
        self.cells
            .iter()
            .position(|c| c.entry.as_ref().is_some_and(|e| e.key == key))
    }

    fn find_mark(&self, key: Key) -> Option<usize> {
        self.marks
            .iter()
            .position(|m| m.as_ref().is_some_and(|m| m.key == key))
    }

    fn entry(&self, i: usize) -> Option<&Entry<C>> {
        self.cells.get(i)?.entry.as_ref()
    }

    fn badge(&self, i: usize) -> Option<Badge> {
        self.entry(i).map(|e| e.key.badge)
    }

    fn payer(&self, i: usize) -> Option<Payer> {
        self.entry(i).map(|e| e.payer)
    }

    fn of_badge(&self, badge: Badge) -> usize {
        (0..CELLS).filter(|&i| self.badge(i) == Some(badge)).count()
    }

    /// Whether an answer may go: its last moment has passed.
    fn cell_expired(&self, i: usize, now: u64) -> bool {
        self.expires(i).is_some_and(|e| now > e)
    }

    fn expires(&self, i: usize) -> Option<u64> {
        match self.entry(i)?.state {
            State::Running => None,
            State::Done { expires, .. } => Some(expires),
        }
    }

    fn mark_expired(&self, i: usize, now: u64) -> bool {
        matches!(self.marks.get(i), Some(Some(m)) if now > m.expires)
    }

    /// Why a request of this badge doesn't fit, and until when.
    fn full(&self, badge: Badge, payer: Payer) -> Full {
        let whole = self.of_badge(badge) >= usize::from(self.cells_per_badge);
        let in_the_way = |i: &usize| {
            if whole {
                self.badge(*i) == Some(badge)
            } else {
                self.payer(*i) == Some(payer)
            }
        };
        Full {
            until: (0..CELLS)
                .filter(in_the_way)
                .filter_map(|i| self.expires(i))
                .min(),
        }
    }

    /// Empties a cell, deletes the capabilities its answer kept, and gives
    /// back all that it took. The octets may be secrets, so they are
    /// zeroed.
    fn free<P: Port<Cap = C>, const A: usize>(
        &mut self,
        i: usize,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        let Some(cell) = self.cells.get_mut(i) else {
            return;
        };
        let Some(e) = cell.entry.take() else {
            return;
        };
        cell.octets.fill(0);
        if let State::Done { caps, .. } = e.state {
            for k in caps.into_iter().flatten() {
                if let Kept::Copy { cap, .. } = k {
                    port.delete(cap);
                }
            }
        }
        uncharge(accounts, e.payer, e.held, e.far);
    }

    fn free_mark<const A: usize>(&mut self, i: usize, accounts: &mut Accounts<A>) {
        if let Some(m) = self.marks.get_mut(i).and_then(Option::take) {
            accounts.release(m.payer, Kind::Mark, 1);
            accounts.release(m.payer, Kind::FarMark, u8::from(m.far));
        }
    }
}

/// Gives back a cell, and what its answer held.
fn uncharge<const A: usize>(a: &mut Accounts<A>, payer: Payer, held: Worst, far: bool) {
    a.release(payer, Kind::Cell, 1);
    a.release(payer, Kind::FarCell, u8::from(far));
    a.release(payer, Kind::Held, held.held);
    a.release_spilled(payer, held.spilled);
}
