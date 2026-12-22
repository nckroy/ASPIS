// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The allocator of untyped memory: which memory a piece comes from, and
//! what becomes of it.
//!
//! **Originals and pieces.** An *original* is untyped memory as the kernel
//! gave it at boot, of at most 64 MiB. The *keep node* holds each one that is
//! whole. To be used, an original moves out into a [`Slot`], and everything
//! made from it has a slot too. So the memory that is out is a tree: an
//! original on top, pieces below it, and at the bottom those that jobs have.
//!
//! **Regions.** A piece that is carved into smaller ones is a *region*. It is
//! carved in order, from its start, as the kernel's own untyped memory is.
//! The kernel never goes back inside it. So a piece that came back is lent
//! again whole, or its region starts over once everything in it is back.
//! Starting over needs a *reset*, which clears the memory and takes as long
//! as the region is large. **Only the helper W resets.** S never asks the
//! kernel for something that would.
//!
//! **Which memory a piece gets**, the first of these that there is:
//!
//! 1. a free piece of that size;
//! 2. the region with the least room in which it fits;
//! 3. the smallest larger free piece, which becomes a region;
//! 4. another original.
//!
//! An original from which nobody has anything counts as another original,
//! even while it is out: the first two are looked for in shared originals
//! first, and the third there alone. So originals stay whole for as long as
//! they can.
//!
//! **The last one is the store's.** No piece comes from a whole original
//! unless another whole one is left, at least as large ([`Pieces::spare`]).
//!
//! **Merging is lazy.** A region that is all free stays as it is until its
//! memory is wanted whole, so a job that takes and releases one page can't
//! make W clear 64 MiB each time.
//!
//! **A lent piece has two capabilities.** The allocator's own, the *giver*,
//! stays in its slot for as long as the piece is lent, and can't be copied.
//! The kernel puts the job's copy into one more slot, the [`JobsCopy`], from
//! which C sends it. C deletes that one, and never one of the allocator's.
//!
//! **What W has** is absent for S. W does one [`Task`] at a time
//! ([`Pieces::next_task`]).

use core::cmp::Reverse;

use crate::rows::Fixed;
use crate::settings::ROWS;

/// The bits of a page, the smallest piece.
pub const MIN_BITS: u8 = 12;
/// The largest piece, which is the largest original too: 64 MiB.
pub const MAX_BITS: u8 = 26;

/// The most originals.
pub const ORIGINALS: usize = 256;
/// The most pieces that jobs have at once.
pub const PIECES: usize = 304;
/// The most regions that jobs' pieces keep open. One counts once for each
/// job that has something in it ([`REGIONS_KEPT`]).
pub const REGIONS: usize = 192;
/// The slots: one for each piece, lent or free, and for each region.
pub const SLOTS: usize = PIECES + REGIONS;

/// How many pieces each job can have whatever the others have, as far as
/// their number goes. It needs memory for them too, and they may lie in
/// [`REGIONS_KEPT`] regions at least.
pub const PIECES_KEPT: usize = 4;
/// The most pieces of one job.
pub const PIECES_OF_JOB: usize = 32;

/// In how many regions each job can have pieces, whatever the others have.
///
/// A region counts for each job with a piece in it. So what one job returns
/// never raises the sum, though others keep the region open, and jobs that
/// hold many regions can't use up what is kept for the others.
pub const REGIONS_KEPT: usize = 4;
const _: () = assert!(ROWS * PIECES_KEPT <= PIECES && ROWS * REGIONS_KEPT <= REGIONS);

/// With fewer empty slots than this, W empties one after another.
const EMPTY_SLOTS: usize = 16;

/// The octets of a piece.
fn size(bits: u8) -> u64 {
    1 << bits.min(MAX_BITS)
}

/// The pages of a piece.
pub fn pages(bits: u8) -> u64 {
    size(bits) >> MIN_BITS
}

/// A place in the server's capability table for an original that is out, or
/// for a piece: one of [`SLOTS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(u16);

impl Slot {
    pub fn index(self) -> usize {
        self.0.into()
    }
}

/// The one fixed slot, outside the allocator's table, that the kernel puts a
/// job's copy of its piece into ([`Step::Lend`]). S lends only while it
/// answers a call of C's, and C hands over the next call only once it has
/// sent the copy, or failed to, and has emptied the slot. So it is empty
/// before each lend. It is a type of its own so that no [`Slot`] can be
/// taken for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobsCopy;

/// An original's place in the keep node: one of [`ORIGINALS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Original(u16);

impl Original {
    pub fn index(self) -> usize {
        self.0.into()
    }
}

/// Whose a lent piece is: the job's row, and the job's own number for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Holder {
    row: usize,
    number: u32,
}

/// What a slot holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Empty,
    /// A piece that nobody has, with nothing made from it.
    Free,
    /// It is being carved, so something was made from it.
    Region,
    Lent(Holder),
    /// W is to take it back, or is about it. Without a holder, the job has
    /// ended meanwhile.
    Taking(Option<Holder>),
    /// W deletes it, or resets it.
    Going,
    /// Something failed that only a bug can make fail. It stays as it is.
    Stuck,
}

impl State {
    /// What it counts for in every slot above it: whether a job has it, or
    /// it is stuck, and whether W is about it.
    fn counts(self) -> (bool, bool) {
        match self {
            State::Empty | State::Free | State::Region => (false, false),
            State::Lent(_) | State::Taking(_) | State::Stuck => (true, false),
            State::Going => (false, true),
        }
    }

    fn holder(self) -> Option<Holder> {
        match self {
            State::Lent(h) | State::Taking(Some(h)) => Some(h),
            _ => None,
        }
    }
}

/// What a slot's memory was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Above {
    /// It is this original.
    Is(Original),
    Piece(Slot),
}

#[derive(Clone, Copy, Debug)]
struct Node {
    state: State,
    bits: u8,
    base: u64,
    above: Above,
    /// How much of a region was carved, in octets.
    carved: u64,
    /// How many slots at or below this one jobs have, or are stuck.
    had: u16,
    /// How many W is about.
    going: u16,
    /// Its memory isn't clear, so carving it would reset it first.
    used: bool,
}

impl Node {
    const EMPTY: Node = Node {
        state: State::Empty,
        bits: 0,
        base: 0,
        above: Above::Is(Original(0)),
        carved: 0,
        had: 0,
        going: 0,
        used: false,
    };

    /// Where the next piece of this size begins, from the region's start.
    fn next(&self, bits: u8) -> u64 {
        self.carved.next_multiple_of(size(bits))
    }

    /// Whether a piece of this size fits a region.
    fn fits(&self, bits: u8) -> bool {
        self.state == State::Region && self.next(bits) + size(bits) <= size(self.bits)
    }

    /// Whether all of it is free, and W isn't about it.
    fn is_free(&self) -> bool {
        self.had == 0 && self.going == 0
    }

    fn room(&self) -> u64 {
        size(self.bits).saturating_sub(self.carved)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Place {
    /// There is no such original, or the store has it.
    #[default]
    Gone,
    /// It is in the keep node, whole.
    Kept {
        used: bool,
    },
    /// It is in this slot.
    Out(Slot),
    /// S or W gives it to the store, or W resets it.
    Going,
    Stuck,
}

#[derive(Clone, Copy, Debug, Default)]
struct Origin {
    place: Place,
    bits: u8,
    base: u64,
}

/// What S does for one piece, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Move an original out of the keep node.
    Out { original: Original, to: Slot },
    /// Make a piece of untyped memory from the next of `from`. The kernel
    /// never clears more than a page for it.
    Carve { from: Slot, bits: u8, to: Slot },
    /// Lend it to the job. `piece` is the giver, and the kernel's
    /// destination is the [`JobsCopy`].
    Lend { piece: Slot },
}

/// A piece for a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub steps: [Option<Step>; 3],
    pub piece: Slot,
    pub base: u64,
    pub bits: u8,
}

/// Why there is no piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPiece {
    /// It is over [`MAX_BITS`].
    TooLarge,
    /// The piece of that number isn't empty.
    InUse,
    /// W has something to do first. If it must reset memory, this is how
    /// much, as a power of two, and else 0.
    Soon { resets: u8 },
    /// There is no memory for it, or no slot.
    Short,
    /// The job has its most pieces, or its pieces lie in as many regions as
    /// the others leave it. Nothing that they could free would help, short
    /// of whole regions.
    Most,
}

/// How a grant ended, when it didn't end well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotLent {
    /// The kernel didn't lend the piece: a limit, or too little memory for
    /// its record.
    Refused,
    /// An earlier step failed, which only a bug can cause.
    NotMade,
}

/// Why a piece isn't released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReleased {
    NoSuchPiece,
    InUse,
}

/// Where the store's next original comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supply {
    /// S gives this one, which is clean, and then says so
    /// ([`Pieces::given`]).
    Now(Original),
    /// W is about it, or will be next. The pool isn't short.
    Coming,
    /// There is none.
    None,
}

/// Work for W, whose length is that of the memory. Where a slot is named,
/// the first thing is a revoke of what it holds: it deletes the free pieces
/// below it, and nobody has any of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    /// Give an original to the store, from `out` or from the keep node.
    Give {
        original: Original,
        out: Option<Slot>,
    },
    /// Put an original into the keep node, if it is out, and reset it first
    /// if `reset`.
    KeepOriginal {
        original: Original,
        out: Option<Slot>,
        reset: bool,
    },
    /// Make a region one piece again, and reset it if `reset`.
    Merge { piece: Slot, reset: bool },
    /// Take the piece at this address back from the row's job. W looks once
    /// more whether it is certainly empty, right before.
    TakeBack { piece: Slot, row: usize, base: u64 },
    /// Delete a free piece, only for its slot.
    Drop { piece: Slot },
    /// Delete a job's capabilities ([`crate::rows::Rows::next_delete`]).
    Delete(Fixed),
}

/// How a task ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Done,
    /// The piece to take back wasn't empty after all.
    InUse,
    /// The kernel took no piece back since the job is dying ("job dying").
    /// That is no bug: a job may release a piece and then die. The end
    /// returns the piece, so it stays the job's until S sees that the job
    /// has ended ([`Pieces::job_ended`]).
    Dying,
    /// The kernel refused, which only a bug can cause. What it was about is
    /// left as it is.
    Failed,
}

/// Where a piece may come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// This one, whole.
    Whole(Slot),
    /// The next of this one, a region already or not yet.
    Carve(Slot),
    /// A kept original, whole or as a new region.
    Original(Original),
    /// W has to do this first.
    Wait(Task),
}

/// Every index is one of a table's own, so nothing here can panic. One that
/// weren't would be taken modulo the table's length.
#[derive(Clone, Debug)]
struct Table<T, const N: usize>([T; N]);

#[allow(clippy::indexing_slicing)]
impl<T, const N: usize> core::ops::Index<u16> for Table<T, N> {
    type Output = T;

    fn index(&self, at: u16) -> &T {
        &self.0[usize::from(at) % N]
    }
}

#[allow(clippy::indexing_slicing)]
impl<T, const N: usize> core::ops::IndexMut<u16> for Table<T, N> {
    fn index_mut(&mut self, at: u16) -> &mut T {
        &mut self.0[usize::from(at) % N]
    }
}

/// The allocator (module docs).
#[derive(Clone, Debug)]
pub struct Pieces {
    originals: Table<Origin, ORIGINALS>,
    nodes: Table<Node, SLOTS>,
    /// What W is at.
    working: Option<Task>,
    /// The store needs an original that covers this many pages, and whether
    /// it may have the last one.
    store: Option<(u64, bool)>,
    /// What a piece waits for.
    wanted: Option<Task>,
    /// Where the search for the next piece to take back begins, so that each
    /// has its turn.
    turn: u16,
}

impl Default for Pieces {
    fn default() -> Pieces {
        Pieces::new()
    }
}

impl Pieces {
    pub const fn new() -> Pieces {
        const NONE: Origin = Origin {
            place: Place::Gone,
            bits: 0,
            base: 0,
        };
        Pieces {
            originals: Table([NONE; ORIGINALS]),
            nodes: Table([Node::EMPTY; SLOTS]),
            working: None,
            store: None,
            wanted: None,
            turn: 0,
        }
    }

    /// Takes over the original at this place of the keep node, at the start.
    /// `used` says that something was made from it before. False, with
    /// nothing changed, for one that can't be: no such place, one that is
    /// taken, or a size or an address that no original has.
    pub fn add(&mut self, place: usize, base: u64, bits: u8, used: bool) -> bool {
        let sound = (MIN_BITS..=MAX_BITS).contains(&bits)
            && base.is_multiple_of(size(bits))
            && base.checked_add(size(bits)).is_some();
        let Some(o) = self.originals.0.get_mut(place) else {
            return false;
        };
        if !sound || o.place != Place::Gone || o.bits != 0 {
            return false;
        }
        *o = Origin {
            place: Place::Kept { used },
            bits,
            base,
        };
        true
    }

    // The tree.

    fn slots(&self) -> impl Iterator<Item = (Slot, &Node)> {
        let all = (0..).map(Slot).zip(&self.nodes.0);
        all.filter(|(_, n)| n.state != State::Empty)
    }

    fn all_originals(&self) -> impl Iterator<Item = (Original, &Origin)> {
        (0..).map(Original).zip(&self.originals.0)
    }

    /// The slots from this one up to its original's. Each step goes to
    /// memory twice as large at least, so there are few.
    fn up(&self, from: Slot) -> impl Iterator<Item = Slot> + '_ {
        core::iter::successors(Some(from), |s| match self.nodes[s.0].above {
            Above::Piece(p) => Some(p),
            Above::Is(_) => None,
        })
        .take(usize::from(MAX_BITS - MIN_BITS) + 1)
    }

    /// The slot of the original that this one's memory is from, and the
    /// original.
    fn top(&self, s: Slot) -> (Slot, Original) {
        let top = self.up(s).last().unwrap_or(s);
        match self.nodes[top.0].above {
            Above::Is(o) => (top, o),
            // Not reached: the way up ends at an original.
            Above::Piece(_) => (top, Original(0)),
        }
    }

    /// Whether nobody has anything of the slot's original. W may be about
    /// some of it.
    fn is_from_whole(&self, s: Slot) -> bool {
        self.nodes[self.top(s).0.0].had == 0
    }

    fn set(&mut self, s: Slot, to: State) {
        let (was, is) = (self.nodes[s.0].state.counts(), to.counts());
        self.nodes[s.0].state = to;
        if was == is {
            return;
        }
        let change = |n: &mut u16, was: bool, is: bool| {
            *n = n.saturating_add(is.into()).saturating_sub(was.into());
        };
        let mut at = Some(s);
        while let Some(n) = at {
            let node = &mut self.nodes[n.0];
            change(&mut node.had, was.0, is.0);
            change(&mut node.going, was.1, is.1);
            at = match node.above {
                Above::Piece(p) => Some(p),
                Above::Is(_) => None,
            };
        }
    }

    /// Everything below `s`, and `s` itself if `with`.
    fn set_below(&mut self, s: Slot, with: bool, to: State) {
        for at in (0..SLOTS as u16).map(Slot) {
            let empty = self.nodes[at.0].state == State::Empty;
            if !empty && (at != s || with) && self.up(at).any(|a| a == s) {
                // An emptied slot keeps what was above it, so the way up
                // from those below it stays.
                self.set(at, to);
            }
        }
    }

    fn empty_slot(&self) -> Option<Slot> {
        let all = (0..).map(Slot).zip(&self.nodes.0);
        let mut empty = all.filter(|(_, n)| n.state == State::Empty);
        empty.next().map(|(s, _)| s)
    }

    fn empty_slots(&self) -> usize {
        SLOTS - self.slots().count()
    }

    fn fill(&mut self, state: State, above: Above, base: u64, bits: u8, used: bool) -> Slot {
        // The caller has made sure that one is empty.
        let s = self.empty_slot().unwrap_or(Slot(0));
        self.nodes[s.0] = Node {
            above,
            base,
            bits,
            used,
            ..Node::EMPTY
        };
        self.set(s, state);
        s
    }

    // Originals.

    /// Whether nobody has anything of it, and neither S nor W is about it.
    fn is_whole(&self, o: Original) -> bool {
        match self.originals[o.0].place {
            Place::Kept { .. } => true,
            Place::Out(s) => self.nodes[s.0].is_free(),
            Place::Gone | Place::Going | Place::Stuck => false,
        }
    }

    fn is_clean(&self, o: Original) -> bool {
        self.originals[o.0].place == Place::Kept { used: false }
    }

    fn out(&self, o: Original) -> Option<Slot> {
        match self.originals[o.0].place {
            Place::Out(s) => Some(s),
            _ => None,
        }
    }

    fn whole(&self) -> impl Iterator<Item = (Original, u8)> + '_ {
        let all = self.all_originals().map(|(o, of)| (o, of.bits));
        all.filter(|&(o, _)| self.is_whole(o))
    }

    /// How many originals are whole.
    pub fn whole_originals(&self) -> usize {
        self.whole().count()
    }

    /// Whether another whole original is left that is at least as large, so
    /// that jobs may have this one.
    fn spare(&self, o: Original) -> bool {
        let bits = self.originals[o.0].bits;
        self.whole().any(|(other, b)| other != o && b >= bits)
    }

    /// How many pages an original has.
    pub fn pages_of(&self, original: Original) -> u64 {
        pages(self.originals[original.0].bits)
    }

    // A piece for a job.

    /// How many pieces the row's job has, those included that W is to take
    /// back.
    pub fn held(&self, row: usize) -> usize {
        let of = |n: &Node| n.state.holder().is_some_and(|h| h.row == row);
        self.slots().filter(|(_, n)| of(n)).count()
    }

    fn find(&self, row: usize, number: u32) -> Option<Slot> {
        let holder = Holder { row, number };
        let mut all = self.slots();
        all.find(|(_, n)| n.state.holder() == Some(holder))
            .map(|(s, _)| s)
    }

    /// The address and the size of the job's piece of this number, for a
    /// look at whether it is empty.
    pub fn piece(&self, row: usize, number: u32) -> Option<(u64, u8)> {
        let n = &self.nodes[self.find(row, number)?.0];
        Some((n.base, n.bits))
    }

    /// Whether the job may have one more piece, as far as their number goes.
    pub fn may_have_more(&self, row: usize) -> bool {
        let held = self.held(row);
        if held < PIECES_KEPT {
            return true;
        }
        let others = (0..ROWS).filter(|&r| r != row);
        let kept: usize = others.map(|r| self.held(r).max(PIECES_KEPT)).sum();
        held < PIECES_OF_JOB && kept + held < PIECES
    }

    /// Lends the row's job a piece of this size, under the job's own number
    /// for it. `empty` says whether the piece that has this number now is
    /// certainly empty; it doesn't matter if none has.
    ///
    /// S does the grant's steps in order. If one fails, it stops there and
    /// says so ([`Pieces::not_lent`]).
    pub fn take(
        &mut self,
        row: usize,
        number: u32,
        bits: u8,
        empty: bool,
    ) -> Result<Grant, NoPiece> {
        if row >= ROWS {
            return Err(NoPiece::Short);
        }
        if bits > MAX_BITS {
            return Err(NoPiece::TooLarge);
        }
        match self.release(row, number, empty) {
            Ok(()) => return Err(NoPiece::Soon { resets: 0 }),
            Err(NotReleased::InUse) => return Err(NoPiece::InUse),
            Err(NotReleased::NoSuchPiece) => {}
        }
        if !self.may_have_more(row) {
            return Err(NoPiece::Most);
        }
        let bits = bits.max(MIN_BITS);
        let mut source = self.source(bits).ok_or(NoPiece::Short)?;
        if !self.may_open(row, source, bits) {
            // One of its own original opens one region at most.
            source = self.source_original(bits).ok_or(NoPiece::Most)?;
            if !self.may_open(row, source, bits) {
                return Err(NoPiece::Most);
            }
        }
        if let Source::Wait(task) = source {
            // The first stays: its piece has waited longest.
            if !self.wanted.is_some_and(|t| self.can_do(t)) {
                self.wanted = Some(task);
            }
            let (Task::KeepOriginal { reset, .. } | Task::Merge { reset, .. }) = task else {
                return Err(NoPiece::Soon { resets: 0 });
            };
            let resets = if reset { self.bits_of(task) } else { 0 };
            return Err(NoPiece::Soon { resets });
        }
        if self.empty_slots() < self.slots_for(source, bits) {
            return Err(match self.tidy() {
                Some(_) => NoPiece::Soon { resets: 0 },
                None => NoPiece::Short,
            });
        }
        Ok(self.grant(source, bits, Holder { row, number }))
    }

    /// Where a piece of this size comes from (module docs).
    fn source(&self, bits: u8) -> Option<Source> {
        self.source_in(bits, false)
            .or_else(|| self.source_in(bits, true))
            .or_else(|| self.source_original(bits))
    }

    /// From an original that is out: one that jobs share already, or a whole
    /// one that is to spare.
    fn source_in(&self, bits: u8, whole: bool) -> Option<Source> {
        let here =
            |s: Slot| self.is_from_whole(s) == whole && (!whole || self.spare(self.top(s).1));

        // Used memory first: clean memory can be carved.
        let same = self
            .slots()
            .filter(|(_, n)| n.state == State::Free && n.bits == bits);
        let same = same.filter(|&(s, _)| here(s));
        if let Some((s, _)) = same.min_by_key(|(_, n)| !n.used) {
            return Some(Source::Whole(s));
        }
        let fits = self.slots().filter(|(_, n)| n.fits(bits));
        let fits = fits.filter(|&(s, _)| here(s));
        if let Some((s, _)) = fits.min_by_key(|(_, n)| n.room()) {
            return Some(Source::Carve(s));
        }
        if whole {
            return None;
        }
        // A region that is all free counts as a free piece, but W must merge
        // it first.
        let larger = self.slots().filter(|(_, n)| match n.state {
            State::Free => n.bits > bits,
            State::Region => n.bits >= bits && n.is_free(),
            _ => false,
        });
        let larger = larger.filter(|&(s, _)| here(s));
        let best = larger.min_by_key(|(_, n)| (n.bits, n.state == State::Region, n.used));
        best.map(|(piece, n)| match n.state {
            State::Free if !n.used => Source::Carve(piece),
            _ => Source::Wait(Task::Merge {
                piece,
                reset: n.bits > bits,
            }),
        })
    }

    /// From a whole original: the smallest that is large enough and to
    /// spare. Of the same size, one that S can use at once, then a used one
    /// of the keep node, then one that is out. For all of an original, a used
    /// one goes first, since the job resets what it gets.
    fn source_original(&self, bits: u8) -> Option<Source> {
        let fit = self.whole().filter(|&(o, b)| b >= bits && self.spare(o));
        let (original, b) = fit.min_by_key(|&(o, b)| {
            let out = self.out(o).is_some();
            (b, out, (b == bits) == self.is_clean(o))
        })?;
        let out = self.out(original);
        if out.is_none() && (b == bits || self.is_clean(original)) {
            return Some(Source::Original(original));
        }
        Some(Source::Wait(Task::KeepOriginal {
            original,
            out,
            reset: b > bits,
        }))
    }

    /// How many empty slots a source takes.
    fn slots_for(&self, source: Source, bits: u8) -> usize {
        match source {
            Source::Whole(_) | Source::Wait(_) => 0,
            Source::Carve(_) => 1,
            Source::Original(o) if self.originals[o.0].bits == bits => 1,
            Source::Original(_) => 2,
        }
    }

    /// Whether the row's job may have a piece from this source, as far as
    /// regions go ([`REGIONS_KEPT`]).
    fn may_open(&self, row: usize, source: Source, bits: u8) -> bool {
        // The rows that have something of each slot, a bit for each, and how
        // many regions each row has something of.
        let mut rows = Table([0u32; SLOTS]);
        let mut of = Table::<usize, ROWS>([0; ROWS]);
        for (s, n) in self.slots() {
            let Some(h) = n.state.holder() else { continue };
            for a in self.up(s).skip(1) {
                if rows[a.0] & 1 << h.row != 0 {
                    // All above it are counted too.
                    break;
                }
                rows[a.0] |= 1 << h.row;
                of[h.row as u16] += 1;
            }
        }
        let is_new = |s: &Slot| rows[s.0] & 1 << row == 0;
        let more = match source {
            // The piece itself is no region.
            Source::Whole(s) => self.up(s).skip(1).filter(is_new).count(),
            Source::Carve(s) => self.up(s).filter(is_new).count(),
            Source::Original(o) => usize::from(self.originals[o.0].bits != bits),
            // W's work opens none.
            Source::Wait(_) => return true,
        };
        if more == 0 {
            return true;
        }
        of[row as u16] += more;
        let shares: usize = of.0.iter().map(|&n| n.max(REGIONS_KEPT)).sum();
        // Some that no job has: W is about a piece of a job that has ended.
        let region = |s: Slot, n: &Node| n.state == State::Region && n.had > 0 && rows[s.0] == 0;
        let nobodys = self.slots().filter(|&(s, n)| region(s, n)).count();
        shares + nobodys <= REGIONS
    }

    fn grant(&mut self, source: Source, bits: u8, holder: Holder) -> Grant {
        let mut steps = [None; 3];
        let [first, second, last] = &mut steps;
        let lent = State::Lent(holder);
        let from = match source {
            Source::Whole(s) => {
                self.set(s, lent);
                Err(s)
            }
            Source::Carve(s) => Ok(s),
            Source::Original(original) => {
                let of = self.originals[original.0];
                let used = of.place == Place::Kept { used: true };
                let all = of.bits == bits;
                let state = if all { lent } else { State::Region };
                let to = self.fill(state, Above::Is(original), of.base, of.bits, used);
                self.originals[original.0].place = Place::Out(to);
                *first = Some(Step::Out { original, to });
                if all { Err(to) } else { Ok(to) }
            }
            // `take` has returned.
            Source::Wait(_) => Err(Slot(0)),
        };
        let piece = match from {
            Err(whole) => whole,
            Ok(from) => {
                let region = &mut self.nodes[from.0];
                let at = region.next(bits);
                region.state = State::Region;
                region.carved = at + size(bits);
                region.used = true;
                let base = region.base + at;
                let to = self.fill(lent, Above::Piece(from), base, bits, false);
                *second = Some(Step::Carve { from, bits, to });
                to
            }
        };
        *last = Some(Step::Lend { piece });
        Grant {
            steps,
            piece,
            base: self.nodes[piece.0].base,
            bits,
        }
    }

    /// The row's job didn't get the piece of this number.
    pub fn not_lent(&mut self, row: usize, number: u32, why: NotLent) {
        let Some(s) = self.find(row, number) else {
            return;
        };
        match (why, self.nodes[s.0].above) {
            (NotLent::Refused, _) => self.set(s, State::Free),
            (NotLent::NotMade, Above::Is(o)) => {
                self.set(s, State::Empty);
                self.originals[o.0].place = Place::Stuck;
            }
            (NotLent::NotMade, Above::Piece(from)) => {
                self.set(s, State::Empty);
                self.set(from, State::Stuck);
            }
        }
    }

    /// The job is done with a piece. `empty` says whether it is certainly
    /// empty. If so, W takes it back, and until then the number stays taken.
    pub fn release(&mut self, row: usize, number: u32, empty: bool) -> Result<(), NotReleased> {
        let s = self.find(row, number).ok_or(NotReleased::NoSuchPiece)?;
        match self.nodes[s.0].state {
            State::Lent(_) if !empty => Err(NotReleased::InUse),
            State::Lent(h) => {
                self.set(s, State::Taking(Some(h)));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// S saw that the job's piece at this address is certainly empty, and
    /// takes it back unasked. Says whether the job has such a piece.
    pub fn reclaim(&mut self, row: usize, base: u64) -> bool {
        let mut all = self.slots();
        let piece = all.find_map(|(s, n)| match n.state {
            State::Lent(h) if h.row == row && n.base == base => Some((s, h)),
            _ => None,
        });
        drop(all);
        if let Some((s, h)) = piece {
            self.set(s, State::Taking(Some(h)));
        }
        piece.is_some()
    }

    /// The lowest address, from this one on, of a piece that the row's job
    /// has and that W isn't to take back.
    pub fn next_lent(&self, row: usize, from: u64) -> Option<u64> {
        let lent = |n: &Node| matches!(n.state, State::Lent(h) if h.row == row);
        let all = self.slots().filter(|(_, n)| lent(n) && n.base >= from);
        all.map(|(_, n)| n.base).min()
    }

    /// Whether W is to take back a piece of one of these rows' jobs, a bit
    /// for each row.
    pub fn is_coming_back(&self, rows: u32) -> bool {
        let of = |n: &Node| match n.state {
            State::Taking(Some(h)) => rows & 1 << h.row != 0,
            _ => false,
        };
        self.slots().any(|(_, n)| of(n))
    }

    /// S can't see the row's job any more, though it may not have ended. So
    /// nobody knows when its pieces are free, and they are left as they are
    /// for good. W may still say that it took one back.
    pub fn job_lost(&mut self, row: usize) {
        for s in (0..SLOTS as u16).map(Slot) {
            let holder = self.nodes[s.0].state.holder();
            if holder.is_some_and(|h| h.row == row) {
                self.set(s, State::Stuck);
            }
        }
    }

    /// The row's job has ended, so the kernel has returned all its pieces.
    pub fn job_ended(&mut self, row: usize) {
        for s in (0..SLOTS as u16).map(Slot) {
            let state = self.nodes[s.0].state;
            if state.holder().is_none_or(|h| h.row != row) {
                continue;
            }
            match self.working {
                Some(Task::TakeBack { piece, .. }) if piece == s => {
                    self.set(s, State::Taking(None));
                }
                _ => self.returned(s),
            }
        }
    }

    /// The kernel has returned a lent piece.
    fn returned(&mut self, s: Slot) {
        self.nodes[s.0].used = true;
        self.set(s, State::Free);
    }

    // The store.

    /// The store is this many pages short. S asks again in each round while
    /// it is. The original is the smallest that covers them, or else the
    /// largest. Without `last` it is one that is to spare.
    pub fn for_store(&mut self, pages: u64, last: bool) -> Supply {
        self.store = None;
        let clean = self.for_the_store(last);
        let clean = clean.filter(|&(o, _)| self.is_clean(o));
        if let Some(original) = best_for(pages, clean) {
            self.originals[original.0].place = Place::Going;
            return Supply::Now(original);
        }
        if self.has_for_store(last) {
            self.store = Some((pages, last));
            Supply::Coming
        } else {
            Supply::None
        }
    }

    /// The whole originals that the store may have: all, or without `last`
    /// only those that are to spare.
    fn for_the_store(&self, last: bool) -> impl Iterator<Item = (Original, u8)> + '_ {
        self.whole().filter(move |&(o, _)| last || self.spare(o))
    }

    /// How many pages the store could get if the last original stays: those
    /// of all whole ones but the largest.
    pub fn to_spare(&self) -> u64 {
        let all = self.whole().map(|(_, bits)| pages(bits));
        let (sum, most) = all.fold((0, 0), |(sum, most), n| (sum + n, n.max(most)));
        sum - most
    }

    /// Whether an original is there for the store, or will be once W is done
    /// with what it is about: nobody has anything of it. Without `last` it
    /// must be one that is to spare.
    pub fn has_for_store(&self, last: bool) -> bool {
        let is_top = |n: &Node| matches!(n.above, Above::Is(_));
        let about = matches!(
            self.working,
            Some(Task::Give { .. } | Task::KeepOriginal { .. })
        );
        let kept = |o: &Origin| matches!(o.place, Place::Kept { .. });
        if !last {
            return about || self.for_the_store(false).next().is_some();
        }
        about
            || self.originals.0.iter().any(kept)
            || self.slots().any(|(_, n)| is_top(n) && n.had == 0)
    }

    /// The store has enough again.
    pub fn store_has_enough(&mut self) {
        self.store = None;
    }

    /// S has given the original of [`Supply::Now`] to the store, or the
    /// kernel refused it.
    pub fn given(&mut self, original: Original, ok: bool) {
        let o = &mut self.originals[original.0];
        if o.place == Place::Going {
            o.place = if ok { Place::Gone } else { Place::Stuck };
        }
    }

    // The helper.

    /// What W is at.
    pub fn working(&self) -> Option<Task> {
        self.working
    }

    /// The next task for W, if it has none and there is one. `fixed` is what
    /// it might delete of the rows' capabilities. In this order:
    ///
    /// 1. an original that the store needs now;
    /// 2. the stock: the largest whole original is kept clean;
    /// 3. pieces to take back;
    /// 4. deletions;
    /// 5. what a piece waits for.
    pub fn next_task(&mut self, fixed: Option<Fixed>) -> Option<Task> {
        if self.working.is_some() {
            return None;
        }
        let task = self
            .give()
            .or_else(|| self.stock())
            .or_else(|| self.take_back())
            .or_else(|| fixed.map(Task::Delete))
            .or_else(|| {
                let few = self.empty_slots() < EMPTY_SLOTS;
                few.then(|| self.tidy()).flatten()
            })
            .or_else(|| self.wanted.take().filter(|&t| self.can_do(t)))?;
        match task {
            Task::Give { original, out } | Task::KeepOriginal { original, out, .. } => match out {
                Some(s) => self.set_below(s, true, State::Going),
                None => self.originals[original.0].place = Place::Going,
            },
            Task::Merge { piece, .. } => self.set_below(piece, true, State::Going),
            Task::Drop { piece } => self.set(piece, State::Going),
            Task::TakeBack { piece, .. } => self.turn = piece.0 + 1,
            Task::Delete(_) => {}
        }
        self.working = Some(task);
        Some(task)
    }

    fn give(&self) -> Option<Task> {
        let (pages, last) = self.store?;
        let kept = self.for_the_store(last);
        let kept = kept.filter(|&(o, _)| self.out(o).is_none());
        let original =
            best_for(pages, kept).or_else(|| best_for(pages, self.for_the_store(last)))?;
        let out = self.out(original);
        Some(Task::Give { original, out })
    }

    fn stock(&self) -> Option<Task> {
        // Of the largest, a clean one, then one of the keep node.
        let key = |o: Original, b: u8| (b, self.is_clean(o), self.out(o).is_none());
        let (original, _) = self.whole().min_by_key(|&(o, b)| Reverse(key(o, b)))?;
        let clean = self.is_clean(original);
        (!clean).then_some(Task::KeepOriginal {
            original,
            out: self.out(original),
            reset: true,
        })
    }

    fn take_back(&self) -> Option<Task> {
        let taking = |s: Slot| match self.nodes[s.0].state {
            State::Taking(Some(h)) => Some(Task::TakeBack {
                piece: s,
                row: h.row,
                base: self.nodes[s.0].base,
            }),
            _ => None,
        };
        let mut turns = (0..SLOTS as u16).map(|i| Slot((self.turn + i) % SLOTS as u16));
        turns.find_map(taking)
    }

    /// Empties slots of free memory. First it merges what is all free, the
    /// largest first, since that loses nothing. Then it drops the smallest
    /// free piece of a region of which something is lent: that memory is of
    /// no use until all of the region is back.
    fn tidy(&self) -> Option<Task> {
        let free = |n: &Node| n.state == State::Region && n.is_free();
        let regions = self.slots().filter(|(_, n)| free(n));
        if let Some((s, _)) = regions.max_by_key(|(_, n)| n.bits) {
            return Some(self.merge(s));
        }
        let pieces = self.slots().filter(|(_, n)| n.state == State::Free);
        let inside = |n: &Node| matches!(n.above, Above::Piece(_));
        let (s, n) = pieces.min_by_key(|(_, n)| (!inside(n), n.bits))?;
        Some(if inside(n) {
            Task::Drop { piece: s }
        } else {
            self.merge(s)
        })
    }

    fn merge(&self, piece: Slot) -> Task {
        match self.nodes[piece.0].above {
            Above::Is(original) => Task::KeepOriginal {
                original,
                out: Some(piece),
                reset: false,
            },
            Above::Piece(_) => Task::Merge {
                piece,
                reset: false,
            },
        }
    }

    /// Whether something that a piece waits for can still be done, and is
    /// still to do.
    fn can_do(&self, task: Task) -> bool {
        match task {
            Task::KeepOriginal {
                original,
                out,
                reset,
            } => {
                let as_it_was = self.is_whole(original) && self.out(original) == out;
                as_it_was && !(reset && self.is_clean(original))
            }
            Task::Merge { piece, reset } => {
                let n = &self.nodes[piece.0];
                match n.state {
                    State::Free => reset && n.used,
                    State::Region => n.is_free(),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn bits_of(&self, task: Task) -> u8 {
        match task {
            Task::KeepOriginal { original, .. } => self.originals[original.0].bits,
            Task::Merge { piece, .. } => self.nodes[piece.0].bits,
            _ => 0,
        }
    }

    /// W's task ended. If it was a job's capabilities, the caller tells the
    /// rows ([`crate::rows::Rows::deleted`]), and this returns them.
    pub fn done(&mut self, how: Ended) -> Option<Fixed> {
        let ok = how == Ended::Done;
        match self.working.take()? {
            Task::Give { original, out } => {
                self.left(original, out, ok, Place::Gone);
            }
            Task::KeepOriginal {
                original,
                out,
                reset,
            } => self.left(original, out, ok, Place::Kept { used: !reset }),
            Task::Merge { piece, .. } if !ok => self.set_below(piece, true, State::Stuck),
            Task::Merge { piece, reset } => {
                self.set_below(piece, false, State::Empty);
                let n = &mut self.nodes[piece.0];
                (n.used, n.carved) = (!reset, 0);
                self.set(piece, State::Free);
            }
            Task::Drop { piece } => {
                self.set(piece, if ok { State::Empty } else { State::Stuck });
            }
            Task::TakeBack { piece, .. } => match (self.nodes[piece.0].state, how) {
                (State::Taking(Some(h)), Ended::InUse | Ended::Dying) => {
                    self.set(piece, State::Lent(h));
                }
                (State::Taking(Some(_)), Ended::Failed) => self.set(piece, State::Stuck),
                // Its job is lost ([`Pieces::job_lost`]).
                (State::Stuck, Ended::InUse | Ended::Dying | Ended::Failed) => {}
                // Taken, or returned at its job's end.
                _ => self.returned(piece),
            },
            Task::Delete(fixed) => return Some(fixed),
        }
        None
    }

    /// W is done with an original, which is now at `place`.
    fn left(&mut self, original: Original, out: Option<Slot>, ok: bool, place: Place) {
        if let Some(s) = out {
            let to = if ok { State::Empty } else { State::Stuck };
            self.set_below(s, true, to);
        }
        self.originals[original.0].place = if ok { place } else { Place::Stuck };
    }
}

/// The smallest that covers this many pages, or else the largest.
fn best_for(short: u64, all: impl Iterator<Item = (Original, u8)>) -> Option<Original> {
    let key = |b: u8| {
        let covers = pages(b) >= short;
        (
            !covers,
            if covers {
                b
            } else {
                MAX_BITS - b.min(MAX_BITS)
            },
        )
    };
    all.min_by_key(|&(_, b)| key(b)).map(|(o, _)| o)
}

/// What the tests see of the whole table.
impl Pieces {
    /// Every piece that no smaller one was made from: its address, its size,
    /// and the row of the job that has it. A piece without a job is free,
    /// with W, or left as it is.
    pub fn leaves(&self) -> impl Iterator<Item = (u64, u8, Option<usize>)> + '_ {
        let is_leaf = |n: &Node| n.state != State::Region;
        let leaves = self.slots().filter(move |(_, n)| is_leaf(n));
        leaves.map(|(_, n)| (n.base, n.bits, n.state.holder().map(|h| h.row)))
    }
}
