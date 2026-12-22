// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Pull`], a client's end of one stream (docs/design/call-language.md,
//! "Local pull with credit"). `aspis_call::streams::Reader` says what comes
//! next, and this does it: read the stream's count, pull, and wait for the
//! count to pass only if that pull was empty. A count read after the pull
//! would lose the wakeup of an item that came in between.
//!
//! **One limit for each [`Pull::next`]**: its [`Until`], or the deadline of
//! the request that the thread serves if that is earlier, worked out once. It
//! bounds every call and every wait in it, but for the closes, which have
//! their second.
//!
//! **What ends the stream, and what doesn't.**
//!
//! - The limit passes, or the thread is canceled: nothing is lost, and `next`
//!   may be called again. It then pulls first, so a caller with short limits
//!   keeps a quiet stream open, as a wait does.
//! - A pull fails: its error is the caller's, and the stream stays as it is.
//!   So it is with `overloaded`, which the server says when every buffer for a
//!   long item is lent: the same `next` later finds the same items.
//! - The count can't be read, or the wait fails, or the server doesn't know
//!   the stream when it is asked for the eventcount: the server may have
//!   ended the stream. So it pulls once more, and learns of the end from that
//!   if there is one. If that fails too, but for the limit, a cancel or
//!   `overloaded`, or the next read or wait does before an entry has come, it
//!   closes the stream.
//! - The server breaks the stream's rules: it closes the stream.
//!
//! Dropping a `Pull` closes its stream, unless that has ended.

pub use aspis_call::client::Pull as Pulled;
use aspis_call::{
    MAX_INLINE,
    ids::resolve,
    stream::{StreamBatch, StreamEnd},
    streams::{Next, Reader},
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    channel::{CapOps, Deadline},
    error::{LocalError, Outcome, RpcError},
};

use crate::{
    kernel::{Kernel, WaitError, canceled, deadline_passed, internal, malformed},
    session::{Session, Until},
};

/// A client's end of a stream (module docs). Its session makes no other call
/// meanwhile.
#[derive(Debug)]
pub struct Pull<'s, 'a, K: Kernel, const BUF: usize = MAX_INLINE> {
    session: &'s mut Session<'a, K, BUF>,
    stream: u32,
    reader: Reader,
    /// The stream's readiness, once a pull was empty.
    eventcount: Option<CSlot>,
    /// A read of the count or a wait failed, and no entry has come since.
    failed: bool,
    /// The server ended the stream, and the session holds its answer that
    /// says so.
    ended: bool,
}

impl<'s, 'a, K: Kernel, const BUF: usize> Pull<'s, 'a, K, BUF> {
    /// The stream that a method opened on this session, by its ID and its
    /// start, which the opening reply gives. It is pulled `credit` entries at
    /// a time, at most. One that is too long for a message comes alone
    /// whatever the credit, so the session's [`Long::answer`](crate::Long)
    /// needs room for one, and for the 4 octets of a batch's count.
    pub fn new(session: &'s mut Session<'a, K, BUF>, stream: u32, start: u64, credit: u32) -> Self {
        let reader = Reader::opened(start, credit, &session.timing());
        Pull {
            session,
            stream,
            reader,
            eventcount: None,
            failed: false,
            ended: false,
        }
    }

    /// The last position that [`Pull::next`] gave: what to open the stream
    /// after to go on.
    pub fn after(&self) -> u64 {
        self.reader.after()
    }

    /// The next entries, at least one, or the stream's end, for as long as it
    /// takes until the limit. Once the stream has ended it says so each time.
    ///
    /// A stream that this end closed ends with
    /// [`EndReason::CLOSED`](aspis_call::stream::EndReason::CLOSED).
    pub fn next(&mut self, until: Until) -> Result<Pulled<'_>, LocalError> {
        let limit = resolve(until.deadline(), self.session.kernel().served_deadline());
        self.go(limit)?;
        // Read again, since a borrow of the answer can't leave the loop.
        let body = self.session.last_body();
        match self.reader.next() {
            Next::Done(_) if self.ended => StreamEnd::decode(body).map(Pulled::End),
            Next::Done(why) => Ok(Pulled::End(StreamEnd::new(why))),
            _ => StreamBatch::decode(body).map(Pulled::Batch),
        }
        .map_err(|_| malformed(Outcome::Indeterminate))
    }

    /// Goes on until the session holds a batch with entries, or the stream
    /// is over.
    fn go(&mut self, limit: Option<u64>) -> Result<(), LocalError> {
        // The served request's deadline is in it already.
        let d = limit.map_or(Deadline::Detached(None), Deadline::At);
        loop {
            match self.reader.next() {
                Next::Pull { after, max_items } => {
                    match self.session.stream_next(self.stream, after, max_items, d) {
                        Ok(Pulled::Batch(b)) => {
                            let entries = !b.is_empty();
                            if self.reader.on_batch(&b).is_ok() && entries {
                                self.failed = false;
                                return Ok(());
                            }
                        }
                        Ok(Pulled::End(e)) => {
                            self.reader.on_end(&e);
                            self.ended = true;
                            self.let_go();
                            return Ok(());
                        }
                        Err(e) => {
                            if self.failed && !self.held_up(&e, limit) {
                                self.close();
                            }
                            return Err(e);
                        }
                    }
                }
                Next::Ready => match self.session.stream_ready(self.stream, d) {
                    Ok(ec) => {
                        self.eventcount = Some(ec);
                        self.reader.on_ready();
                    }
                    Err(e) if matches!(e.error, RpcError::NoSuchStream(_)) => {
                        self.reader.on_ready();
                        self.fail()?;
                    }
                    Err(e) => return Err(e),
                },
                Next::Count => {
                    let k = self.session.kernel();
                    match self.eventcount.and_then(|ec| k.count(ec)) {
                        Some(v) => self.reader.on_count(v),
                        None => self.fail()?,
                    }
                }
                Next::WaitPast { count, at_most } => {
                    let waited = self.wait(count, at_most, limit);
                    // Whatever came of it, the next thing is to pull.
                    self.reader.woke();
                    match waited {
                        Ok(()) => {}
                        Err(WaitError::TimedOut) => {
                            let now = self.session.kernel().now();
                            if limit.is_some_and(|l| now >= l) {
                                return Err(deadline_passed(Outcome::Unreachable));
                            }
                        }
                        Err(WaitError::Canceled) => return Err(canceled(Outcome::Unreachable)),
                        Err(WaitError::Other) => self.fail()?,
                    }
                }
                Next::Close => {
                    self.close();
                    return Err(malformed(Outcome::Indeterminate));
                }
                Next::Done(_) => return Ok(()),
            }
        }
    }

    /// Waits until the count is past this, for no more than `at_most`.
    fn wait(&self, count: u64, at_most: u64, limit: Option<u64>) -> Result<(), WaitError> {
        let k = self.session.kernel();
        let (Some(ec), Some(target)) = (self.eventcount, count.checked_add(1)) else {
            return Err(WaitError::Other);
        };
        let end = k.now().saturating_add(at_most);
        let end = limit.map_or(end, |l| l.min(end));
        k.wait_count(ec, target, Some(end)).map(|_| ())
    }

    /// Whether a pull failed because the limit passed, the thread was
    /// canceled or the server has no room just now, which says nothing of the
    /// stream. An error that comes as the limit passes counts as that.
    fn held_up(&self, e: &LocalError, limit: Option<u64>) -> bool {
        let passes = matches!(
            e.error,
            RpcError::DeadlinePassed(_) | RpcError::Canceled(_) | RpcError::Overloaded(_)
        );
        passes || limit.is_some_and(|l| self.session.kernel().now() >= l)
    }

    /// The count can't be read, or not be waited for. The first time, a pull
    /// comes next, as if the count were 0. The second time, the stream is
    /// closed.
    fn fail(&mut self) -> Result<(), LocalError> {
        if self.failed {
            self.close();
            return Err(internal(Outcome::Refused));
        }
        self.failed = true;
        self.reader.on_count(0);
        Ok(())
    }

    /// Closes the stream, unless it is over.
    fn close(&mut self) {
        if !matches!(self.reader.next(), Next::Done(_)) {
            self.session.stream_close(self.stream);
            self.reader.closed();
        }
        self.let_go();
    }

    fn let_go(&mut self) {
        if let Some(ec) = self.eventcount.take() {
            self.session.delete(ec);
        }
    }
}

impl<K: Kernel, const BUF: usize> Drop for Pull<'_, '_, K, BUF> {
    fn drop(&mut self) {
        self.close();
    }
}
