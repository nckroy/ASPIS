// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.collection/1`: pages of a collection, and its changes feed (ADR
//! 0079, rules 3 to 5; ADR 0066, rules 6 to 8).
//!
//! A collection is a set of rows, each with a key and the position of its
//! last change. A row that was removed stays for a while as a tombstone, so
//! that those who watch are told. The rows are the manager's own, and it
//! gives them to [`Page::fill`] and [`pull`], in any order.
//!
//! - **A manager without an index** gives all rows of the collection,
//!   tombstones too, and each answer costs one pass over them.
//! - **One with an index,** by key or by position (ADR 0079, rule 4), gives
//!   only those that the answer can hold, and one more. [`Page::fill`] and
//!   [`pull`] say which. What it leaves out can't mislead a reader, since the
//!   collection's position comes from its [`History`] and never from the
//!   rows.
//!
//! The rows are borrowed, and an answer keeps up to [`BATCH`] of them, or
//! [`MAX_ROWS`] for a page, until it is written. So a manager that reads its
//! rows from a disk has those in memory at one time. One buffer that each
//! row overwrites isn't enough.
//!
//! # Positions
//!
//! [`Position`] gives each change its position. A collection's [`History`]
//! has the position of its last change, and its floor: the lowest position
//! that a reader may still go on from. All start above 0, since `after` 0
//! means everything.
//!
//! - A manager calls [`History::changed`] with the position of each change.
//! - One that removes a tombstone to make room calls [`History::purge`] with
//!   its position. A reader who was past it has seen it, and one who wasn't
//!   is told `expired`, and reads the collection again.
//! - A collection's floor starts at the position it was made at, or at its
//!   manager's first one. A floor of 0 would let a reader go on from a
//!   position of the time before a restart, and keep rows that are gone.
//! - Which tombstone goes when is the manager's own rule. The defaults of
//!   ADR 0079, rule 4 are its to keep.
//!
//! # A whole collection in one stream
//!
//! A watch from 0 gets the live rows in order, some of them older than the
//! floor. Between two of its pulls it is then below the floor without having
//! missed anything. So its cookie holds how many purges there had been when
//! it opened, and as long as there are no more, it goes on. A purge in the
//! middle ends it `expired`. A client that lost its stream half way opens it
//! again from its last position, and may be told `stream_expired`: it then
//! starts from 0.
//!
//! Once a reader has everything there is, its batch ends with a bookmark at
//! the collection's current position. So a reader who keeps up never falls
//! below the floor, even when the last change was a tombstone that is gone.
//!
//! # Who waits
//!
//! [`Watched`] keeps the readiness eventcounts, one for each collection that
//! is watched now. The program makes them all when it starts, and never
//! deletes one: memory from the pool doesn't come back, so one for each new
//! watch would let whoever may list use it up. A collection gets a slot at
//! its first watch, and gives it back when the last stream on it has ended.
//!
//! **What a former watcher can still see.** Each stream has a copy of its
//! slot's eventcount, which its client may copy again. The runtime deletes
//! its own at the stream's end, not the client's. So a client that once
//! watched can see how often whatever collection has the slot later changes,
//! and nothing else: no name, no position, nor which collection it is. To
//! revoke the copies would cost the server time in proportion to how many
//! the client made.
//!
//! # Collections checked row by row
//!
//! Everyone who may list a directory sees all of it. Other collections check
//! each row for each reader (ADR 0079, rule 5). Nothing here does that yet.
//! The first manager that needs it follows these rules:
//!
//! - A tombstone is shown to those who could have seen its row, and to
//!   nobody else. So it keeps what the check needs: the member's ID and its
//!   parent.
//! - A row that a reader may see no longer gets no message. The next listing
//!   leaves it out. To say that it went would say that it is there.
//! - Rows that were left out are passed with a bookmark, as in ADR 0066,
//!   rule 7.

use aspis_call::{
    session::Limit,
    stream::{BatchWriter, EndReason},
    streams::Pulled,
};
use aspis_interfaces::aspis::collection::v1::{
    META,
    consts::MAX_ROWS,
    methods::{list, watch},
    types,
};
use idl_rt::{
    error::{LocalError, RpcError},
    rpc::v1::errors::detail,
    view::{Bytes, Seq, Unknown},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Opened, Reader, Writer},
};

pub use types::MemberKind;

/// A row of a collection, as its manager holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'r> {
    /// At most 255 octets. No two rows of a collection have the same, a
    /// tombstone's among them: a member that is made again takes its
    /// tombstone's place.
    pub key: &'r [u8],
    pub object: Option<[u8; 32]>,
    pub kind: MemberKind,
    /// The position of its last change, never 0.
    pub position: u64,
    /// It is a tombstone.
    pub gone: bool,
}

/// Gives each change its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position(u64);

impl Position {
    /// Every position from now on is above `count`, and above 1.
    ///
    /// - A collection that is stored gives the highest position it stored.
    /// - One that lives in memory alone gives the node's virtual count when
    ///   its manager starts. The manager's next run then starts above every
    ///   position of this one, as long as there are fewer changes than
    ///   counts. Arm's manual gives 1 MHz as the lowest rate that is usual,
    ///   and most machines count at 24 MHz or more. A change takes a call to
    ///   the manager and back. So there would have to be more than one call
    ///   each microsecond, for as long as the manager ran, on a machine with
    ///   the slowest count there is. A rename takes two positions, which
    ///   halves the room and leaves plenty.
    ///
    /// The count starts again when the node does. No client outlives that.
    pub const fn starting_at(count: u64) -> Position {
        Position(if count == 0 { 1 } else { count })
    }

    /// The last position given, or the one it started at.
    pub const fn current(&self) -> u64 {
        self.0
    }

    /// The next position. None when there is none left, which takes a
    /// manager that was started at a position near the end.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<u64> {
        self.0 = self.0.checked_add(1)?;
        Some(self.0)
    }
}

/// The position of a collection's last change, and how far back its readers
/// may go on from. The manager keeps one for each collection. One that stores
/// its rows stores [`last`](History::last) and [`floor`](History::floor) with
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct History {
    last: u64,
    floor: u64,
    purges: u64,
}

/// The bits of the count of purges that a cookie holds.
const PURGES: u64 = (1 << 48) - 1;

impl History {
    /// That of a collection whose changes are all above `start`: the
    /// position at which it was made, or the one its manager started at.
    pub const fn new(start: u64) -> History {
        let start = if start == 0 { 1 } else { start };
        History {
            last: start,
            floor: start,
            purges: 0,
        }
    }

    /// That of a stored collection, as it was when its manager last stored
    /// it. No stream outlives the manager, so the count of purges starts
    /// again.
    pub const fn stored(last: u64, floor: u64) -> History {
        let mut h = History::new(floor);
        if last > h.last {
            h.last = last;
        }
        h
    }

    /// The position of the collection's last change, or its first one. It
    /// never goes back.
    pub const fn last(&self) -> u64 {
        self.last
    }

    /// The lowest position that a reader may go on from.
    pub const fn floor(&self) -> u64 {
        self.floor
    }

    /// A row of the collection has changed, or is a tombstone now, and has
    /// this position. Every change is told here: a reader that has read up to
    /// [`last`](History::last) is told that there is nothing more.
    pub fn changed(&mut self, position: u64) {
        self.last = self.last.max(position);
    }

    /// The tombstone at this position is gone for good. One that a new row
    /// of the same key took the place of isn't: the reader gets the row.
    pub fn purge(&mut self, position: u64) {
        self.changed(position);
        self.floor = self.floor.max(position);
        self.purges = (self.purges + 1) & PURGES;
    }

    /// Whether a reader who has every change up to `after` can go on. A
    /// position past the last change is one that nobody gave it, and it would
    /// miss what comes next.
    fn keeps(&self, after: u64, whole: Option<u64>) -> bool {
        after <= self.last && (after == 0 || after >= self.floor || whole == Some(self.purges))
    }
}

/// The position a reader named is too old, or never was: it reads the
/// collection again from 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expired {
    /// The lowest position that would do.
    pub oldest: u64,
}

impl Expired {
    pub fn error(self) -> RpcError<'static> {
        RpcError::StreamExpired(detail::StreamExpired {
            oldest: Some(self.oldest),
            unknown_: Unknown::default(),
        })
    }
}

/// Where a stream starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Start {
    position: u64,
    /// The purges there had been, for a stream from 0.
    whole: Option<u64>,
}

impl Start {
    /// The position its first pull continues after.
    pub const fn position(&self) -> u64 {
        self.position
    }
}

/// Checks the `after` that a client opens a watch with, before anything is
/// taken for it: 0 means everything, and none from now on.
pub fn start(history: &History, after: Option<u64>) -> Result<Start, Expired> {
    let start = |position, whole| Ok(Start { position, whole });
    match after {
        None => start(history.last, None),
        Some(0) => start(0, Some(history.purges)),
        Some(a) if history.keeps(a, None) => start(a, None),
        Some(_) => Err(Expired {
            oldest: history.floor,
        }),
    }
}

/// The least `N` of the values it was given, in order.
struct Least<T, const N: usize> {
    kept: [Option<T>; N],
    len: usize,
    /// How many it keeps, at most `N`.
    most: usize,
    /// There was one more than it keeps.
    more: bool,
}

impl<T: Copy, const N: usize> Least<T, N> {
    fn new(most: usize) -> Self {
        Least {
            kept: [None; N],
            len: 0,
            most: most.min(N),
            more: false,
        }
    }

    fn put(&mut self, new: T, less: impl Fn(&T, &T) -> bool) {
        let above = |o: &&T| !less(&new, o);
        let at = self.kept.iter().flatten().take_while(above).count();
        if self.len == self.most {
            self.more = true;
        } else {
            self.len += 1;
        }
        // Everything from its place on moves up by one, and the last falls
        // out.
        if let Some(rest) = self.kept.get_mut(at..self.len)
            && !rest.is_empty()
        {
            rest.rotate_right(1);
            if let Some(first) = rest.first_mut() {
                *first = Some(new);
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.kept.iter().flatten()
    }
}

/// Most entries in one batch. A batch of the shortest rows has room for
/// more, but a longer one costs each pull a longer look at every row.
pub const BATCH: usize = 16;

/// Answers a pull of a stream that [`Watched::watch`] opened: the changes
/// after `after`, as many as fit.
///
/// `rows` has at least the first [`BATCH`] rows after `after`, by position,
/// and one more if there is one. More of them, and rows at or before `after`,
/// do no harm.
///
/// A stream whose collection is gone is the manager's to end, with
/// [`EndReason::CLOSED`].
pub fn pull<'r>(
    rows: impl Iterator<Item = Row<'r>>,
    history: &History,
    cookie: Cookie,
    after: u64,
    out: &mut BatchWriter<'_>,
) -> Pulled {
    if !history.keeps(after, cookie.whole()) {
        return Pulled::End(EndReason::EXPIRED);
    }
    let mut next = Least::<Row<'r>, BATCH>::new(BATCH);
    for r in rows {
        debug_assert!(r.position <= history.last, "a change that wasn't told");
        if r.position > after {
            next.put(r, |a, b| a.position < b.position);
        }
    }
    let mut last = after;
    for r in next.iter() {
        let item = |w: &mut Writer<'_>| {
            types::Change {
                key: Bytes::Borrowed(r.key),
                object: r.object,
                kind: r.kind,
                gone: r.gone,
            }
            .encode(w, &EncodeCx::ANY)
        };
        if out.item(r.position, &mut { item }).is_err() {
            return Pulled::Batch;
        }
        last = r.position;
    }
    if !next.more && last < history.last {
        // Without room for it, the next pull gets it.
        let _ = out.progress(history.last);
    }
    Pulled::Batch
}

/// The octets of the longest page.
const PAGE: usize = match META.methods {
    [list, ..] => match list.reply {
        Some(r) => r.max as usize,
        None => 0,
    },
    _ => 0,
};

/// The answer of `list`, which the server keeps while its reply is written.
/// It holds its own copy of the rows.
#[derive(Debug, Clone)]
pub struct Page {
    /// The rows, encoded.
    rows: [u8; PAGE],
    len: usize,
    position: u64,
    more: bool,
}

impl Page {
    pub const fn new() -> Page {
        Page {
            rows: [0; PAGE],
            len: 0,
            position: 0,
            more: false,
        }
    }

    /// Fills the page with the live rows after `after_key`, at most `limit`
    /// of them. It fails only for a key that is too long for the interface.
    ///
    /// `rows` has at least the first [`MAX_ROWS`] live rows after
    /// `after_key`, by key, and one more if there is one. More of them,
    /// tombstones, and rows at or before `after_key` do no harm.
    pub fn fill<'r>(
        &mut self,
        rows: impl Iterator<Item = Row<'r>>,
        history: &History,
        after_key: Option<&[u8]>,
        limit: Option<u32>,
    ) -> Result<(), EncodeError> {
        let limit = limit.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        let mut next = Least::<Row<'r>, { MAX_ROWS as usize }>::new(limit as usize);
        for r in rows {
            debug_assert!(r.position <= history.last, "a change that wasn't told");
            if !r.gone && after_key.is_none_or(|k| r.key > k) {
                next.put(r, |a, b| a.key < b.key);
            }
        }
        self.len = 0;
        let mut w = Writer::new(&mut self.rows);
        w.u32(next.len as u32)?;
        for r in next.iter() {
            types::Row {
                key: Bytes::Borrowed(r.key),
                object: r.object,
                position: r.position,
                kind: r.kind,
            }
            .encode(&mut w, &EncodeCx::ANY)?;
        }
        (self.len, self.position, self.more) = (w.len(), history.last, next.more);
        Ok(())
    }

    /// The reply, once it is filled.
    pub fn reply(&self) -> list::Reply<'_> {
        let mut r = Reader::new(self.rows.get(..self.len).unwrap_or(&[]));
        let mut cx = DecodeCx::new(u16::MAX, Mode::Tolerant, 0);
        list::Reply {
            position: self.position,
            // These are the octets that `fill` wrote.
            rows: Seq::decode(&mut r, &mut cx, MAX_ROWS, types::Row::decode).unwrap_or_default(),
            more: self.more,
            unknown_: Unknown::default(),
        }
    }
}

impl Default for Page {
    fn default() -> Self {
        Page::new()
    }
}

/// What the feed asks of the kernel, for a readiness eventcount.
pub trait Signal {
    /// A capability address.
    type Cap: Clone;

    /// A copy for one stream, with read and write: the runtime advances it
    /// once more when the stream ends, then deletes it. Its client gets
    /// read.
    fn copy(&self, eventcount: &Self::Cap) -> Result<Self::Cap, LocalError>;

    /// Advances it by one.
    fn advance(&self, eventcount: &Self::Cap);
}

/// What a stream is opened with: its slot, and for a stream from 0 how many
/// purges its collection had seen.
///
/// - Bits 0 to 7: the slot.
/// - Bit 8: it is a stream from 0.
/// - Bits 16 to 63: the purges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cookie(u64);

impl Cookie {
    const WHOLE: u64 = 1 << 8;

    /// The cookie of a stream, as the runtime gives it back.
    pub const fn from_raw(raw: u64) -> Cookie {
        Cookie(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    fn new(slot: usize, start: &Start) -> Cookie {
        let whole = start.whole.map_or(0, |p| Cookie::WHOLE | p << 16);
        Cookie(slot as u64 | whole)
    }

    fn slot(self) -> usize {
        (self.0 & 0xff) as usize
    }

    fn whole(self) -> Option<u64> {
        (self.0 & Cookie::WHOLE != 0).then_some(self.0 >> 16)
    }
}

/// Why a watch didn't open. Nothing was kept for it.
#[derive(Debug, Clone, PartialEq)]
pub enum NotOpened<C> {
    /// Every slot is another collection's. One comes free when the last
    /// stream on its collection ends.
    Full,
    /// The kernel didn't copy the eventcount.
    Copy(LocalError),
    /// The runtime refused the stream. The copy that was made for it is the
    /// server's to delete.
    Refused(Limit, C),
}

impl<C> NotOpened<C> {
    pub fn error(&self) -> RpcError<'static> {
        match self {
            NotOpened::Full => RpcError::Overloaded(detail::Overloaded {
                unknown_: Unknown::default(),
            }),
            NotOpened::Copy(e) => e.error.clone(),
            NotOpened::Refused(l, _) => l.error(),
        }
    }
}

/// One readiness eventcount, and whose it is.
#[derive(Debug)]
struct Slot<C> {
    eventcount: C,
    collection: u64,
    /// Its open streams. The slot is free when there are none.
    streams: u32,
}

/// The collections that are watched now: at most `W`, and at most 256.
///
/// A collection is named by a number of the manager's. A number never means
/// another collection while a stream may still be open on the old one. So a
/// manager that uses its rows again puts a generation in it.
#[derive(Debug)]
pub struct Watched<C, const W: usize> {
    slots: [Slot<C>; W],
}

impl<C: Clone, const W: usize> Watched<C, W> {
    const FITS: () = assert!(W <= 256, "a cookie has 8 bits for the slot");

    /// It keeps these eventcounts for as long as it lasts, each with read
    /// and write.
    pub fn new(eventcounts: [C; W]) -> Self {
        let () = Self::FITS;
        Watched {
            slots: eventcounts.map(|eventcount| Slot {
                eventcount,
                collection: 0,
                streams: 0,
            }),
        }
    }

    /// Opens a stream on a collection, which starts where [`start`] says.
    /// `open` is [`Host::open_stream`](aspis_call::server::Host::open_stream).
    /// What it returns is the answer of `watch`.
    pub fn watch<S: Signal<Cap = C>>(
        &mut self,
        signal: &S,
        collection: u64,
        start: Start,
        open: impl FnOnce(u64, C) -> Result<u32, Limit>,
    ) -> Result<Opened<watch::Reply<'static>>, NotOpened<C>> {
        let slot = self.slot_of(collection);
        let slot = slot.or_else(|| self.slots.iter().position(|s| s.streams == 0));
        let slot = slot.ok_or(NotOpened::Full)?;
        let Some(s) = self.slots.get_mut(slot) else {
            return Err(NotOpened::Full);
        };
        let copy = signal.copy(&s.eventcount).map_err(NotOpened::Copy)?;
        let id = open(Cookie::new(slot, &start).raw(), copy.clone())
            .map_err(|l| NotOpened::Refused(l, copy))?;
        s.collection = collection;
        s.streams += 1;
        Ok(Opened {
            id,
            start: start.position,
            reply: watch::Reply {
                unknown_: Unknown::default(),
            },
        })
    }

    /// The collection that a stream is on.
    pub fn collection(&self, cookie: Cookie) -> Option<u64> {
        let slot = self.slots.get(cookie.slot())?;
        (slot.streams > 0).then_some(slot.collection)
    }

    /// A collection changed, or is gone: wakes those who watch it. Once for
    /// each change.
    pub fn changed<S: Signal<Cap = C>>(&self, signal: &S, collection: u64) {
        if let Some(s) = self.slot_of(collection).and_then(|i| self.slots.get(i)) {
            signal.advance(&s.eventcount);
        }
    }

    /// The runtime said that a stream has ended
    /// ([`Source::ended`](aspis_call::streams::Source::ended)).
    pub fn ended(&mut self, cookie: Cookie) {
        if let Some(s) = self.slots.get_mut(cookie.slot()) {
            s.streams = s.streams.saturating_sub(1);
        }
    }

    /// How many slots are free.
    pub fn free(&self) -> usize {
        self.slots.iter().filter(|s| s.streams == 0).count()
    }

    fn slot_of(&self, collection: u64) -> Option<usize> {
        let of = |s: &Slot<C>| s.streams > 0 && s.collection == collection;
        self.slots.iter().position(of)
    }
}
