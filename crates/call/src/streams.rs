// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Open streams, at both ends (ADR 0066, rules 6 to 10; docs/design/
//! call-language.md, "Local pull with credit", "Stream limits and
//! rundown").
//!
//! - [`StreamTable`]: a server's open streams. Each belongs to a session,
//!   and keeps one slot, for its readiness eventcount. A stream ends when
//!   its client closes it, when its [`Source`] has no more, when nobody
//!   pulls it for a minute, or with its session.
//! - [`Reader`]: the order in which a client pulls a stream and waits for
//!   it, so that no wakeup is lost.

use idl_rt::{error::RpcError, rpc::v1::types::LimitKind};

use crate::{
    accounts::{Accounts, Kind, Payer},
    limits::{Limits, Timing},
    port::Port,
    session::{Limit, SessionId},
    stream::{BatchWriter, EndReason, StreamBatch, StreamEnd},
};

/// What a server answers a pull with, at once. It never waits for an item.
#[derive(Debug, Clone, PartialEq)]
pub enum Pulled {
    /// What the batch holds now, which may be nothing.
    Batch,
    /// The stream is over, and is gone once this is sent.
    End(EndReason),
    /// It is over, with an error.
    Error(RpcError<'static>),
}

/// Where a server's streams get their items.
pub trait Source {
    /// Puts what follows position `after` into `out`, in order, until an
    /// entry doesn't fit. `cookie` is what the stream was opened with.
    ///
    /// It may be asked twice for one pull: a first entry that doesn't fit
    /// one message is written again, to be sent in a memory object. So it
    /// changes nothing.
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled;

    /// A stream has ended, for whatever reason, and its eventcount is
    /// deleted: the server advances it no more.
    fn ended(&mut self, cookie: u64);
}

/// One open stream.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stream<C> {
    session: SessionId,
    id: u32,
    payer: Payer,
    cookie: u64,
    eventcount: C,
    last_pull: u64,
}

/// A stream a client names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named {
    Open {
        cookie: u64,
    },
    /// The session had it, and it ended.
    Ended,
    /// The session never had it.
    Unknown,
}

/// A server's open streams: at most `S` of them, in `N` sessions.
#[derive(Debug)]
pub struct StreamTable<C, const S: usize, const N: usize> {
    rows: [Option<Stream<C>>; S],
    /// The last stream ID each session got. IDs count from 1, so every
    /// lower one was the session's too.
    last: [u32; N],
    /// The cookies of streams that ended, until the [`Source`] is told.
    ended: [Option<u64>; S],
    per_session: u8,
    idle: u64,
    next: usize,
}

impl<C, const S: usize, const N: usize> StreamTable<C, S, N> {
    /// `idle` is how long a stream may go without a pull, in counts.
    pub fn new(l: &Limits, idle: u64) -> Self {
        StreamTable {
            rows: core::array::from_fn(|_| None),
            last: [0; N],
            ended: [None; S],
            per_session: l.streams_per_session,
            idle,
            next: 0,
        }
    }

    /// Opens a stream, and returns its ID. The table owns the eventcount
    /// from then on; when this refuses, it is still the caller's.
    pub fn open<const A: usize>(
        &mut self,
        session: SessionId,
        payer: Payer,
        cookie: u64,
        eventcount: C,
        now: u64,
        accounts: &mut Accounts<A>,
    ) -> Result<u32, Limit> {
        let limit = |maximum| Limit {
            kind: LimitKind::STREAMS_PER_SESSION,
            maximum,
        };
        let of_session = self.rows.iter().flatten();
        let of_session = of_session.filter(|s| s.session == session).count();
        if of_session >= usize::from(self.per_session) {
            return Err(limit(self.per_session.into()));
        }
        // An ID is never used again in its session. A session that used
        // them all opens no more.
        let last = self.last.get_mut(session.index()).ok_or(limit(0))?;
        let id = last.checked_add(1).ok_or(limit(0))?;
        let row = self.rows.iter_mut().find(|r| r.is_none()).ok_or(limit(0))?;
        accounts
            .charge(payer, Kind::Stream, 1)
            .map_err(|e| limit(e.maximum()))?;
        *last = id;
        *row = Some(Stream {
            session,
            id,
            payer,
            cookie,
            eventcount,
            last_pull: now,
        });
        Ok(id)
    }

    /// The stream a client names. A pull (`pulled`) restarts its minute.
    pub fn find(&mut self, session: SessionId, id: u32, pulled: Option<u64>) -> Named {
        let had = (1..=self.last(session)).contains(&id);
        let row = self.row(session, id);
        match row.and_then(|i| self.rows.get_mut(i)) {
            Some(Some(s)) => {
                if let Some(now) = pulled {
                    s.last_pull = now;
                }
                Named::Open { cookie: s.cookie }
            }
            _ if had => Named::Ended,
            _ => Named::Unknown,
        }
    }

    pub fn eventcount(&self, session: SessionId, id: u32) -> Option<&C> {
        let row = self.rows.get(self.row(session, id)?)?;
        row.as_ref().map(|s| &s.eventcount)
    }

    /// Ends a stream. False when it had ended before.
    pub fn close<P: Port<Cap = C>, const A: usize>(
        &mut self,
        session: SessionId,
        id: u32,
        accounts: &mut Accounts<A>,
        port: &P,
    ) -> bool {
        match self.row(session, id) {
            Some(i) => {
                self.end(i, accounts, port);
                true
            }
            None => false,
        }
    }

    /// Ends every stream of a session that ended.
    pub fn end_session<P: Port<Cap = C>, const A: usize>(
        &mut self,
        session: SessionId,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        for i in 0..S {
            if matches!(self.rows.get(i), Some(Some(s)) if s.session == session) {
                self.end(i, accounts, port);
            }
        }
        if let Some(l) = self.last.get_mut(session.index()) {
            *l = 0;
        }
    }

    /// Ends those of the next `budget` streams that nobody pulls.
    pub fn run_down<P: Port<Cap = C>, const A: usize>(
        &mut self,
        budget: u8,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        for _ in 0..usize::from(budget).min(S) {
            let i = self.next;
            self.next = (i + 1) % S;
            self.idle_out(i, now, accounts, port);
        }
    }

    /// Ends a stream a client names, if nobody pulled it in time. A pull
    /// that comes too late finds it ended, whether or not
    /// [`run_down`](StreamTable::run_down) got to it.
    pub fn run_down_one<P: Port<Cap = C>, const A: usize>(
        &mut self,
        session: SessionId,
        id: u32,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        if let Some(i) = self.row(session, id) {
            self.idle_out(i, now, accounts, port);
        }
    }

    /// The cookie of a stream that ended, once each.
    pub fn take_ended(&mut self) -> Option<u64> {
        self.ended.iter_mut().find_map(Option::take)
    }

    /// How many streams are open.
    pub fn len(&self) -> usize {
        self.rows.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn row(&self, session: SessionId, id: u32) -> Option<usize> {
        self.rows
            .iter()
            .position(|r| matches!(r, Some(s) if s.session == session && s.id == id))
    }

    fn last(&self, session: SessionId) -> u32 {
        self.last.get(session.index()).copied().unwrap_or(0)
    }

    fn idle_out<P: Port<Cap = C>, const A: usize>(
        &mut self,
        i: usize,
        now: u64,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        if let Some(Some(s)) = self.rows.get(i)
            && now.saturating_sub(s.last_pull) >= self.idle
        {
            self.end(i, accounts, port);
        }
    }

    /// Ends the stream in a row. Its eventcount is advanced first, so that
    /// a client that waits for it wakes, pulls, and learns that it ended.
    fn end<P: Port<Cap = C>, const A: usize>(
        &mut self,
        i: usize,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        let Some(s) = self.rows.get_mut(i).and_then(Option::take) else {
            return;
        };
        port.advance(&s.eventcount);
        port.delete(s.eventcount);
        accounts.release(s.payer, Kind::Stream, 1);
        // The source is told of each before a new one takes its row, so
        // there is room for as many as there are rows.
        if let Some(e) = self.ended.iter_mut().find(|e| e.is_none()) {
            *e = Some(s.cookie);
        }
    }
}

/// What a client does next with a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// `stream_next` with this position and credit, then
    /// [`Reader::on_batch`] or [`Reader::on_end`].
    Pull { after: u64, max_items: u32 },
    /// `stream_ready`, for the eventcount to wait on, then
    /// [`Reader::on_ready`]. Once for each stream.
    Ready,
    /// Read the eventcount, then [`Reader::on_count`].
    Count,
    /// Wait until the eventcount is past `count`, but for no more than
    /// `at_most` counts of the timer, then [`Reader::woke`]. The server ends
    /// a stream that nobody pulls, so a client that waits longer would lose
    /// a stream that has had nothing to say.
    WaitPast { count: u64, at_most: u64 },
    /// `stream_close`, then [`Reader::closed`]. The server broke the
    /// stream's rules, so nothing more of it is read.
    Close,
    /// Nothing more comes. An error came with its reason.
    Done(EndReason),
}

/// Why a batch isn't one the client asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// Its first position isn't above the one it was to continue after.
    Position,
    /// More entries than the credit.
    Credit,
}

/// How a client reads one stream. It does nothing itself: [`Reader::next`]
/// says what to do, and the others take what came of it.
///
/// The server advances the eventcount once for each item. So the client
/// reads the count v first, pulls, and only when that pull is empty waits
/// for the count to pass v. An item that comes between the two has advanced
/// the count, and the wait returns at once.
///
/// It never waits for more than half the time after which the server ends a
/// stream that nobody pulls ([`Timing::stream_idle`]). A pull restarts that
/// time, so a quiet stream stays open while its client waits. The other half
/// is for a client or a server that is slow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    after: u64,
    credit: u32,
    /// The client has the eventcount.
    ready: bool,
    /// The count read before the pull that comes next.
    seen: Option<u64>,
    /// The longest wait.
    at_most: u64,
    next: Next,
}

impl Reader {
    /// A stream that has just opened, which continues after `start`. It is
    /// pulled `credit` entries at a time, at least one.
    pub fn opened(start: u64, credit: u32, timing: &Timing) -> Reader {
        let mut r = Reader {
            after: start,
            credit: credit.max(1),
            ready: false,
            seen: None,
            at_most: timing.stream_idle / 2,
            next: Next::Done(EndReason::COMPLETE),
        };
        r.pull();
        r
    }

    pub fn next(&self) -> Next {
        self.next
    }

    /// The last position delivered: what reopening the stream names.
    pub fn after(&self) -> u64 {
        self.after
    }

    fn pull(&mut self) {
        self.next = Next::Pull {
            after: self.after,
            max_items: self.credit,
        };
    }

    /// The pull's answer. The caller delivers its entries unless this is an
    /// error.
    pub fn on_batch(&mut self, b: &StreamBatch<'_>) -> Result<(), Broken> {
        // The decoder checked that positions rise within the batch.
        let first = b.iter().next().map(|e| e.position());
        if first.is_some_and(|p| p <= self.after) {
            self.next = Next::Close;
            return Err(Broken::Position);
        }
        if b.len() > self.credit {
            self.next = Next::Close;
            return Err(Broken::Credit);
        }
        match b.last_position() {
            Some(p) => {
                self.after = p;
                self.pull();
            }
            None if !self.ready => self.next = Next::Ready,
            None => {
                self.next = match self.seen.take() {
                    Some(count) => Next::WaitPast {
                        count,
                        at_most: self.at_most,
                    },
                    None => Next::Count,
                }
            }
        }
        Ok(())
    }

    /// The client has the stream's eventcount.
    pub fn on_ready(&mut self) {
        self.ready = true;
        self.next = Next::Count;
    }

    /// The eventcount's value, read just now.
    pub fn on_count(&mut self, v: u64) {
        self.seen = Some(v);
        self.pull();
    }

    /// The wait is over: the count passed, or the wait ended early.
    pub fn woke(&mut self) {
        self.next = Next::Count;
    }

    /// The server ended the stream.
    pub fn on_end(&mut self, e: &StreamEnd<'_>) {
        self.next = Next::Done(e.reason.read());
    }

    /// The stream was closed, or couldn't be.
    pub fn closed(&mut self) {
        self.next = Next::Done(EndReason::CLOSED);
    }
}
