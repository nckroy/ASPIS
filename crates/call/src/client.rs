// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's runtime, without its I/O: [`ClientChannel`] is the
//! [`Channel`] that generated stubs call through, over a [`Transport`] that
//! makes the kernel calls (ADR 0064; ADR 0066; ADR 0071; docs/design/
//! call-language.md, "Request IDs", "Kernel results", "Sessions, badges and
//! proxies").
//!
//! It gives each call its request ID and its deadline, sends it again by
//! itself where that is safe ([`auto_retry`]), and turns what comes back
//! into the call's outcome. It owns the capabilities of a call until the
//! call's ID is spent or the call is given up, so a retry sends the same
//! ones ([`Channel::call`]).
//!
//! **A close is a call** with a deadline of its own. One that fails is
//! tried once more, before the next call of the channel, and then given up:
//! the badge or the stream stays until its session ends.

use idl_rt::{
    cap::{MAX_CAPS, Rights},
    channel::{
        CallOptions, CapOps, CapsOut, Channel, Deadline, Outgoing, Received, Sent, Unanswered,
    },
    envelope,
    error::{ErrorKey, LocalError, Outcome, RawError, RpcError},
    meta::{CapType, Identity, Kind},
    rpc::v1::{self as rpc, errors::detail, types as rpct},
    view::Unknown,
    wire::{DecodeCx, EncodeError, Mode, Writer},
};

use crate::{
    MAX_INLINE,
    extension::Extensions,
    header::{self, Answer, Cancel, Info, Message, RequestHead, RequestId, ResponseHead},
    ids::{LastSend, Retry, auto_retry, close_deadline, kernel_deadline, resolve},
    limits::Timing,
    protocol::{ProtocolMethod, ProtocolReply, ProtocolRequest},
    spill::SpillRef,
    stream::{StreamBatch, StreamEnd},
};

/// Why a message got no answer: what the kernel returned ("Kernel
/// results"). "After" says that the server had received it.
#[derive(Debug, Clone, PartialEq)]
pub enum Stopped {
    TimedOutBefore,
    TimedOutAfter,
    CanceledBefore,
    CanceledAfter,
    /// The server's reply object was destroyed after delivery, because the
    /// server exited.
    ServerExited,
    /// Anything else, all of it before delivery, such as a session
    /// capability that was revoked.
    Other(LocalError),
}

/// Capabilities to send, in list order.
pub type Slots<C> = [Option<C>; MAX_CAPS as usize];

/// What a client's runtime asks of the kernel and of its process.
pub trait Transport {
    /// A capability address in the client's capability space.
    type Cap: Clone + 'static;

    /// The node's virtual count.
    fn now(&self) -> u64;
    /// Waits until the count reaches `count`. False when the thread was
    /// canceled first.
    fn wait_until(&mut self, count: u64) -> bool;
    /// A new request ID ([`IdSource::next`](crate::ids::IdSource::next)).
    /// The process has one source for all its channels.
    fn request_id(&mut self) -> Option<RequestId>;
    /// The deadline of the request that this thread serves.
    fn served_deadline(&self) -> Option<u64>;

    /// Calls on a session, and waits for the answer until the count reaches
    /// `deadline`. Returns how many capabilities came with it. The server
    /// gets a copy of each capability of `caps`.
    fn call(
        &mut self,
        on: &Self::Cap,
        message: &[u8],
        caps: &Slots<Self::Cap>,
        deadline: Option<u64>,
    ) -> Result<u8, Stopped>;
    /// Sends one way, and waits until the server has received it.
    fn send(
        &mut self,
        on: &Self::Cap,
        message: &[u8],
        caps: &Slots<Self::Cap>,
        deadline: Option<u64>,
    ) -> Result<(), Stopped>;
    /// Sends one way if the server is waiting, and otherwise not at all.
    fn send_now(&mut self, on: &Self::Cap, message: &[u8]);

    /// The octets of the last answer.
    fn answer(&self) -> &[u8];
    /// Maps the body of a spilled answer, which is in the capability at
    /// this place. False when that isn't an immutable memory object that
    /// holds all of it.
    fn map_spilled(&mut self, index: u8, at: &SpillRef) -> bool;
    /// The body mapped last.
    fn spilled(&self) -> &[u8];

    /// The kernel's identify operation on a capability of the last answer
    /// (L41). None: nothing is there.
    fn identify(&mut self, index: u8) -> Option<Identity<'static>>;
    /// Moves the last answer's capability at this place out of its receive
    /// slot.
    fn take(&mut self, index: u8) -> Option<Self::Cap>;
    /// Deletes what is left in the receive slots, and unmaps a spilled
    /// body.
    fn delete_received(&mut self);

    /// A copy with exactly these rights.
    fn attenuate(&mut self, cap: &Self::Cap, rights: Rights) -> Result<Self::Cap, LocalError>;
    /// Puts a body into a new memory object that nobody can write any more,
    /// from its first octet, and returns a capability to it with read.
    fn spill(&mut self, body: &[u8]) -> Result<Self::Cap, LocalError>;
    /// Deletes a capability, and frees its slot.
    fn delete(&mut self, cap: Self::Cap);
}

/// What the last answer was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Got {
    Nothing,
    Answer {
        answer: Answer,
        /// Its body is mapped, not in the message.
        spilled: bool,
        /// The capabilities that its body names.
        caps: u8,
    },
    Unusable,
}

/// The capabilities of a call, from its first send on.
#[derive(Debug)]
struct Held<C> {
    /// None until the call has an ID.
    id: Option<[u8; 16]>,
    caps: [Option<Outgoing<C>>; MAX_CAPS as usize],
    count: u8,
    /// The memory object of a body that spilled, and where the body is.
    spill: Option<(C, SpillRef)>,
    /// A send of the call may have run.
    ran: bool,
}

/// A close that failed.
#[derive(Debug)]
enum Close<C> {
    Session(C),
    Stream(u32),
}

/// The closes that a channel remembers to try again.
const CLOSES: usize = 4;

/// What answers a pull.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pull<'a> {
    Batch(StreamBatch<'a>),
    End(StreamEnd<'a>),
}

/// A client's session. `BUF` is the longest request it can make, header
/// included when it doesn't spill: at least [`MAX_INLINE`].
#[derive(Debug)]
pub struct ClientChannel<T: Transport, const BUF: usize> {
    transport: T,
    session: T::Cap,
    minor: u16,
    timing: Timing,
    buf: [u8; BUF],
    got: Got,
    held: Option<Held<T::Cap>>,
    closes: [Option<Close<T::Cap>>; CLOSES],
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn local(outcome: Outcome, error: RpcError<'static>) -> LocalError {
    LocalError { outcome, error }
}

fn internal() -> LocalError {
    let e = RpcError::Internal(detail::Internal { unknown_: u() });
    local(Outcome::Refused, e)
}

fn unusable() -> LocalError {
    let e = RpcError::Malformed(detail::Malformed { unknown_: u() });
    local(Outcome::Indeterminate, e)
}

fn deadline_passed(outcome: Outcome) -> LocalError {
    let e = RpcError::DeadlinePassed(detail::DeadlinePassed { unknown_: u() });
    local(outcome, e)
}

fn canceled(outcome: Outcome) -> LocalError {
    local(
        outcome,
        RpcError::Canceled(detail::Canceled { unknown_: u() }),
    )
}

impl Stopped {
    /// The error it is to the caller ("Kernel results").
    fn error(self) -> LocalError {
        match self {
            Stopped::TimedOutBefore => deadline_passed(Outcome::Unreachable),
            Stopped::TimedOutAfter => deadline_passed(Outcome::Indeterminate),
            Stopped::CanceledBefore => canceled(Outcome::Unreachable),
            Stopped::CanceledAfter => canceled(Outcome::Indeterminate),
            Stopped::ServerExited => local(
                Outcome::Indeterminate,
                RpcError::Indeterminate(detail::Indeterminate {
                    cause: rpct::IndeterminateCause::SERVER_EXITED,
                    unknown_: u(),
                }),
            ),
            Stopped::Other(e) => e,
        }
    }
}

/// What one call is sent with.
struct Request {
    method: u16,
    /// Of its octets in the channel's buffer.
    len: usize,
    /// An earlier call of the channel's sent this ID.
    again: bool,
    sent: Sent,
}

impl<T: Transport, const BUF: usize> ClientChannel<T, BUF> {
    /// A channel over a session of an interface at `minor`: the lower of
    /// the bind's and the client's own, or the client's own when no bind
    /// made the session. Its server then speaks the highest minor it serves,
    /// and refuses a newer field with nothing run (ADR 0072, rule 1).
    pub fn new(transport: T, session: T::Cap, minor: u16, timing: Timing) -> Self {
        ClientChannel {
            transport,
            session,
            minor,
            timing,
            buf: [0; BUF],
            got: Got::Nothing,
            held: None,
            closes: [const { None }; CLOSES],
        }
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn session(&self) -> &T::Cap {
        &self.session
    }

    /// Pulls a stream's next entries, at most `max_items` of them
    /// ([`Reader`](crate::streams::Reader) says when).
    pub fn stream_next(
        &mut self,
        stream: u32,
        after: u64,
        max_items: u32,
        deadline: Deadline,
    ) -> Result<Pull<'_>, LocalError> {
        self.before_call();
        let r = ProtocolRequest::StreamNext {
            stream,
            after,
            max_items,
        };
        let session = self.session.clone();
        let answer = self.protocol(&session, r, deadline)?;
        let body = self.body();
        match answer {
            Answer::Item => StreamBatch::decode(body).map(Pull::Batch),
            _ => StreamEnd::decode(body).map(Pull::End),
        }
        .map_err(|_| unusable())
    }

    /// Asks for a stream's readiness eventcount, which is the caller's to
    /// delete.
    pub fn stream_ready(&mut self, stream: u32) -> Result<T::Cap, LocalError> {
        self.before_call();
        let session = self.session.clone();
        let r = ProtocolRequest::StreamReady { stream };
        self.capability(&session, r, Deadline::Inherit, |id| {
            id.is_some_and(|id| {
                id.kind == Kind::Object("aspis.kernel.eventcount")
                    && id.rights.contains(Rights::READ)
            })
        })
    }

    /// Ends a stream, with a deadline of its own.
    pub fn stream_close(&mut self, stream: u32) {
        self.before_call();
        self.close_or_keep(Close::Stream(stream));
    }

    /// Closes the channel's own session, or the one badge of it that the
    /// channel has. Whoever owns the badge calls it, once, at the end.
    pub fn session_close(&mut self) {
        self.before_call();
        let session = self.session.clone();
        self.try_close(&session, ProtocolRequest::SessionClose);
    }

    /// The last answer's body.
    fn body(&self) -> &[u8] {
        match self.got {
            Got::Answer { spilled: true, .. } => self.transport.spilled(),
            Got::Answer { .. } => {
                let octets = self.transport.answer();
                octets.get(ResponseHead::OCTETS..).unwrap_or(&[])
            }
            Got::Nothing | Got::Unusable => &[],
        }
    }

    /// Drops the last answer, and tries again what failed to close.
    fn before_call(&mut self) {
        self.drop_answer();
        for i in 0..CLOSES {
            let Some(c) = self.closes.get_mut(i).and_then(Option::take) else {
                continue;
            };
            self.close_now(&c);
            self.forget(c);
        }
    }

    /// Closes the badges that the last reply brought and nobody took, and
    /// deletes what else it did.
    fn drop_answer(&mut self) {
        let caps = match core::mem::replace(&mut self.got, Got::Nothing) {
            Got::Answer { caps, .. } => caps,
            Got::Nothing | Got::Unusable => 0,
        };
        let mut left: Slots<T::Cap> = [None, None, None];
        for (i, to) in (0..caps).zip(&mut left) {
            if CapType::SESSION.check(self.transport.identify(i)).is_ok() {
                *to = self.transport.take(i);
            }
        }
        self.transport.delete_received();
        for c in left.into_iter().flatten() {
            self.close_or_keep(Close::Session(c));
        }
    }

    /// Closes, or keeps it to try once more.
    fn close_or_keep(&mut self, c: Close<T::Cap>) {
        if self.close_now(&c) {
            self.forget(c);
        } else if let Some(free) = self.closes.iter_mut().find(|c| c.is_none()) {
            *free = Some(c);
        } else {
            self.forget(c);
        }
    }

    fn close_now(&mut self, c: &Close<T::Cap>) -> bool {
        match c {
            Close::Session(cap) => self.try_close(cap, ProtocolRequest::SessionClose),
            Close::Stream(stream) => {
                let session = self.session.clone();
                self.try_close(&session, ProtocolRequest::StreamClose { stream: *stream })
            }
        }
    }

    fn forget(&mut self, c: Close<T::Cap>) {
        if let Close::Session(cap) = c {
            self.transport.delete(cap);
        }
    }

    /// Whether what it names is closed now. It is when the session is gone
    /// too.
    fn try_close(&mut self, on: &T::Cap, r: ProtocolRequest) -> bool {
        let d = close_deadline(self.transport.now(), &self.timing);
        let closed = match self.protocol(on, r, Deadline::Detached(Some(d))) {
            Ok(_) => matches!(
                ProtocolReply::decode(r.method(), self.body(), self.caps()),
                Ok(ProtocolReply::Empty)
            ),
            Err(e) => matches!(e.error, RpcError::SessionEnded(_)),
        };
        self.got = Got::Nothing;
        self.transport.delete_received();
        closed
    }

    fn caps(&self) -> u8 {
        match self.got {
            Got::Answer { caps, .. } => caps,
            Got::Nothing | Got::Unusable => 0,
        }
    }

    /// Calls a protocol method whose reply is one capability.
    fn capability(
        &mut self,
        on: &T::Cap,
        r: ProtocolRequest,
        deadline: Deadline,
        right: impl FnOnce(Option<Identity<'static>>) -> bool,
    ) -> Result<T::Cap, LocalError> {
        let got = self.protocol(on, r, deadline);
        let cap = got.and_then(|_| {
            ProtocolReply::decode(r.method(), self.body(), self.caps()).map_err(|_| unusable())?;
            if !right(self.transport.identify(0)) {
                return Err(unusable());
            }
            self.transport.take(0).ok_or_else(unusable)
        });
        // A badge of the wrong kind that came is left to its session's end.
        self.got = Got::Nothing;
        self.transport.delete_received();
        cap
    }

    /// Calls a protocol method, on this session or on another. The answer
    /// is any but an error.
    fn protocol(
        &mut self,
        on: &T::Cap,
        r: ProtocolRequest,
        deadline: Deadline,
    ) -> Result<Answer, LocalError> {
        let method = r.method().number();
        let sent = self.stamp(deadline)?;
        let head = head(method, &sent);
        let mut w = Writer::new(&mut self.buf);
        head.encode(&mut w, None)
            .and_then(|()| r.encode(&mut w))
            .map_err(|_| internal())?;
        let len = w.len();
        let mut r = Request {
            method,
            len,
            again: false,
            sent,
        };
        self.exchange(on, &mut r, &[None, None, None])?;
        match self.got {
            Got::Answer {
                answer: Answer::Error,
                ..
            } => Err(owned(self.body()).unwrap_or_else(unusable)),
            Got::Answer { answer, .. } => Ok(answer),
            Got::Nothing | Got::Unusable => Err(unusable()),
        }
    }

    /// A new call's ID and deadline.
    fn stamp(&mut self, deadline: Deadline) -> Result<Sent, LocalError> {
        let now = self.transport.now();
        let deadline = resolve(deadline, self.transport.served_deadline());
        // The header writes "none" as 0, so 0 is never sent as a deadline.
        // It has passed.
        if deadline.is_some_and(|d| now >= d) {
            return Err(deadline_passed(Outcome::Unreachable));
        }
        let id = self.transport.request_id().ok_or_else(internal)?;
        Ok(Sent {
            request_id: id.0,
            deadline,
            first_sent: now,
            may_have_run: false,
        })
    }

    /// Sends the request that the buffer holds, again if that is safe, and
    /// reads the answer.
    fn exchange(
        &mut self,
        on: &T::Cap,
        r: &mut Request,
        caps: &Slots<T::Cap>,
    ) -> Result<(), LocalError> {
        let Sent {
            deadline,
            first_sent,
            ..
        } = r.sent;
        let timing = self.timing;
        let until = |resend| kernel_deadline(deadline, first_sent, resend, &timing);
        let mut again = 0;
        loop {
            let limit = until(r.again || again > 0);
            if limit.is_some_and(|l| self.transport.now() >= l) {
                return Err(deadline_passed(Outcome::Unreachable));
            }
            let message = self.buf.get(..r.len).unwrap_or(&[]);
            let (last, end) = match self.transport.call(on, message, caps, limit) {
                Ok(n) => {
                    self.got = self.read(r.method, n);
                    match self.unsent() {
                        None => return Ok(()),
                        Some(last) => (last, Ok(())),
                    }
                }
                Err(s) => {
                    self.got = Got::Nothing;
                    if matches!(s, Stopped::TimedOutAfter | Stopped::CanceledAfter) {
                        self.cancel(on, r);
                    }
                    let exited = s == Stopped::ServerExited;
                    let e = s.error();
                    let last = if exited {
                        LastSend::ServerExited
                    } else {
                        LastSend::Error {
                            outcome: e.outcome,
                            disposition: e.error.disposition(),
                            key: e.error.key(),
                            retry_after: None,
                        }
                    };
                    (last, Err(e))
                }
            };
            let limit = until(true).unwrap_or(u64::MAX);
            match auto_retry(r.method, again, &last, self.transport.now(), limit) {
                Retry::No => return end,
                Retry::Now => {}
                Retry::At(t) => {
                    if !self.transport.wait_until(t) {
                        return end;
                    }
                }
            }
            r.sent.may_have_run |= last == LastSend::ServerExited;
            self.transport.delete_received();
            again += 1;
        }
    }

    /// Tells the server that nobody waits for this request any more. It is
    /// advice, so nothing waits for it either.
    fn cancel(&mut self, on: &T::Cap, r: &Request) {
        let mut octets = [0; Cancel::LEN];
        let c = Cancel {
            info: Info::NONE,
            method: r.method,
            id: RequestId(r.sent.request_id),
        };
        if c.encode(&mut Writer::new(&mut octets)).is_ok() {
            self.transport.send_now(on, &octets);
        }
    }

    /// Reads the answer to `method`, with the capabilities that came.
    fn read(&mut self, method: u16, came: u8) -> Got {
        let pull = method == ProtocolMethod::StreamNext.number();
        let r = match Message::decode(self.transport.answer()) {
            // An answer to another method is another call's.
            Ok(Message::Response(r)) if r.head.method == method => r,
            _ => return Got::Unusable,
        };
        let right = match r.head.answer {
            Answer::Reply { .. } => !pull,
            Answer::Item | Answer::End => pull,
            Answer::Error => true,
        };
        let Ok(caps) = r.own_caps(came) else {
            return Got::Unusable;
        };
        let answer = r.head.answer;
        let spill = r.body.spill().copied();
        if !right || spill.is_some_and(|s| !self.transport.map_spilled(caps, &s)) {
            return Got::Unusable;
        }
        Got::Answer {
            answer,
            spilled: spill.is_some(),
            caps,
        }
    }

    /// The error of an answer that says that this send ran nothing.
    fn unsent(&self) -> Option<LastSend> {
        let e = self.envelope()?;
        matches!(e.outcome, Outcome::Refused | Outcome::Unreachable).then(|| LastSend::Error {
            outcome: e.outcome,
            disposition: e.disposition,
            key: e.key,
            // Rounded up, so that the retry doesn't come too early.
            retry_after: e.retry_after.map(|ns| self.timing.counts(ns)),
        })
    }

    fn envelope(&self) -> Option<RawError<'_>> {
        match self.got {
            Got::Answer {
                answer: Answer::Error,
                ..
            } => envelope::decode(self.body()).ok(),
            _ => None,
        }
    }

    /// Writes a call into the buffer, or into a memory object when it is
    /// too long for a message, and returns the message's length.
    fn write(
        &mut self,
        method: u16,
        sent: &Sent,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<usize, LocalError> {
        let refuse = |e: EncodeError| match e {
            EncodeError::Overflow => local(
                Outcome::Refused,
                RpcError::TooLarge(detail::TooLarge {
                    limit: u32::try_from(BUF).unwrap_or(u32::MAX),
                    unknown_: u(),
                }),
            ),
            _ => local(Outcome::Refused, unusable().error),
        };
        let head = head(method, sent);
        let mut m = Writer::measure();
        body(&mut m).map_err(refuse)?;
        if head.octets() + m.len() <= MAX_INLINE {
            let mut w = Writer::new(&mut self.buf);
            head.encode(&mut w, None).map_err(refuse)?;
            body(&mut w).map_err(refuse)?;
            return Ok(w.len());
        }
        let Some(held) = &mut self.held else {
            return Err(internal());
        };
        if usize::from(held.count) >= held.caps.len() {
            return Err(internal());
        }
        let at = match &held.spill {
            Some((_, at)) => *at,
            None => {
                let mut w = Writer::new(&mut self.buf);
                body(&mut w).map_err(refuse)?;
                let len = w.len();
                let octets = self.buf.get(..len).unwrap_or(&[]);
                let cap = self.transport.spill(octets)?;
                let at = SpillRef {
                    offset: 0,
                    length: len as u64,
                };
                held.spill = Some((cap, at));
                at
            }
        };
        let mut w = Writer::new(&mut self.buf);
        head.encode(&mut w, Some(&at)).map_err(refuse)?;
        Ok(w.len())
    }

    /// Stamps and writes a call, whose capabilities are the channel's from
    /// here.
    fn prepare(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<T::Cap>,
    ) -> Result<(Request, Slots<T::Cap>), Unanswered> {
        self.before_call();
        let count = caps.len();
        let kept = match opts.again {
            // The capabilities of the first send, unless the call has none.
            Some(s) => self
                .held
                .as_ref()
                .is_some_and(|h| h.id == Some(s.request_id)),
            None => false,
        };
        if !kept {
            self.give_up();
            let mut held = Held {
                id: opts.again.map(|s| s.request_id),
                caps: [None, None, None],
                count,
                spill: None,
                ran: opts.again.is_some_and(|s| s.may_have_run),
            };
            for (to, c) in held.caps.iter_mut().zip(caps) {
                *to = Some(c);
            }
            self.held = Some(held);
        }
        let failed = |error, sent| Unanswered { error, sent };
        let sent = match opts.again {
            Some(s) => {
                let has = self.held.as_ref().map(|h| h.caps.iter().flatten().count());
                if has != Some(usize::from(count)) {
                    return Err(failed(internal(), Some(s)));
                }
                s
            }
            None => match self.stamp(opts.deadline) {
                Ok(s) => s,
                Err(e) => {
                    self.give_up();
                    return Err(failed(e, None));
                }
            },
        };
        let len = match self.write(method, &sent, body) {
            Ok(len) => len,
            Err(e) => {
                if opts.again.is_none() {
                    self.give_up();
                }
                return Err(failed(e, opts.again));
            }
        };
        let mut out: Slots<T::Cap> = [None, None, None];
        if let Some(h) = &mut self.held {
            h.id = Some(sent.request_id);
            let own = h.caps.iter().flatten().map(Outgoing::cap);
            let all = own.chain(h.spill.as_ref().map(|(c, _)| c));
            for (to, c) in out.iter_mut().zip(all) {
                *to = Some(c.clone());
            }
        }
        let r = Request {
            method,
            len,
            again: opts.again.is_some(),
            sent,
        };
        Ok((r, out))
    }

    /// The receiver has the call's capabilities. The channel deletes its
    /// own copies, and closes no badge.
    fn spend(&mut self) {
        let Some(h) = self.held.take() else {
            return;
        };
        for o in h.caps.into_iter().flatten() {
            self.transport.delete(into_cap(o));
        }
        if let Some((c, _)) = h.spill {
            self.transport.delete(c);
        }
    }

    /// The call isn't sent again. Unless a send of it may have run, nobody
    /// has the badges that it was to give away.
    fn give_up(&mut self) {
        let Some(h) = self.held.take() else {
            return;
        };
        for o in h.caps.into_iter().flatten() {
            match o {
                Outgoing::Dup(c) if !h.ran => self.close_or_keep(Close::Session(c)),
                // Whoever moved it still has it.
                Outgoing::Moved(_) if !h.ran => {}
                o => self.transport.delete(into_cap(o)),
            }
        }
        if let Some((c, _)) = h.spill {
            self.transport.delete(c);
        }
    }

    /// What became of the call's capabilities, once it has ended for now.
    fn settle(&mut self, end: &Result<(), LocalError>, sent: &Sent) {
        let ran = match end {
            // An answer that isn't "nothing ran" spends the ID.
            Ok(()) if self.unsent().is_none() => return self.spend(),
            Ok(()) => sent.may_have_run,
            Err(e) => sent.may_have_run || e.outcome == Outcome::Indeterminate,
        };
        if let Some(h) = &mut self.held {
            h.ran |= ran;
        }
    }
}

fn head(method: u16, sent: &Sent) -> RequestHead<'static> {
    RequestHead {
        info: Info::NONE,
        method,
        deadline: sent.deadline.unwrap_or(0),
        id: header::RequestId(sent.request_id),
        extensions: Extensions::NONE,
    }
}

fn into_cap<C>(o: Outgoing<C>) -> C {
    match o {
        Outgoing::Moved(c) | Outgoing::Dup(c) | Outgoing::Attenuated(c) => c,
    }
}

/// A protocol method's error, of those that a protocol method answers with.
/// Any other reads as `internal`, with the envelope's outcome. None when
/// the octets are no envelope.
fn owned(octets: &[u8]) -> Option<LocalError> {
    let raw = envelope::decode(octets).ok()?;
    let ErrorKey {
        interface,
        major,
        code,
    } = raw.key;
    let mut cx = DecodeCx::new(rpc::MINOR, Mode::Tolerant, 0);
    let error = match RpcError::decode(code, raw.detail, &mut cx) {
        Ok(e) if interface == rpc::ID && major == rpc::MAJOR => e,
        _ => return Some(local(raw.outcome, internal().error)),
    };
    let error = match error {
        RpcError::SessionEnded(d) => RpcError::SessionEnded(detail::SessionEnded {
            reason: d.reason,
            unknown_: u(),
        }),
        RpcError::ResourceLimit(d) => RpcError::ResourceLimit(detail::ResourceLimit {
            limit: d.limit,
            maximum: d.maximum,
            unknown_: u(),
        }),
        RpcError::StreamExpired(d) => RpcError::StreamExpired(detail::StreamExpired {
            oldest: d.oldest,
            unknown_: u(),
        }),
        RpcError::NoSuchMethod(d) => {
            RpcError::NoSuchMethod(detail::NoSuchMethod { unknown_: u(), ..d })
        }
        RpcError::NoSuchStream(_) => RpcError::NoSuchStream(detail::NoSuchStream { unknown_: u() }),
        RpcError::Overloaded(_) => RpcError::Overloaded(detail::Overloaded { unknown_: u() }),
        RpcError::NoMemory(_) => RpcError::NoMemory(detail::NoMemory { unknown_: u() }),
        RpcError::Malformed(_) => unusable().error,
        _ => internal().error,
    };
    Some(local(raw.outcome, error))
}

impl<T: Transport, const BUF: usize> CapOps for ClientChannel<T, BUF> {
    type Cap = T::Cap;

    fn dup(&mut self, cap: &T::Cap, deadline: Deadline) -> Result<T::Cap, LocalError> {
        self.before_call();
        self.capability(cap, ProtocolRequest::SessionDup, deadline, |id| {
            CapType::SESSION.check(id).is_ok()
        })
    }

    fn attenuate(&mut self, cap: &T::Cap, rights: Rights) -> Result<T::Cap, LocalError> {
        self.transport.attenuate(cap, rights)
    }

    fn close(&mut self, cap: T::Cap) {
        self.before_call();
        self.close_or_keep(Close::Session(cap));
    }

    fn delete(&mut self, cap: T::Cap) {
        self.transport.delete(cap);
    }
}

impl<T: Transport, const BUF: usize> Channel for ClientChannel<T, BUF> {
    fn session_minor(&self) -> u16 {
        self.minor
    }

    fn call(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<T::Cap>,
    ) -> Result<Sent, Unanswered> {
        let (mut r, caps) = self.prepare(method, opts, body, caps)?;
        let session = self.session.clone();
        let end = self.exchange(&session, &mut r, &caps);
        self.settle(&end, &r.sent);
        let sent = r.sent;
        match end {
            Ok(()) => Ok(sent),
            Err(error) => Err(Unanswered {
                error,
                sent: Some(sent),
            }),
        }
    }

    fn received(&self) -> Received<'_> {
        match self.got {
            Got::Answer {
                answer: Answer::Error,
                ..
            } => Received::Error(self.body()),
            Got::Answer {
                answer: Answer::Reply { .. },
                caps,
                ..
            } => Received::Reply {
                body: self.body(),
                caps,
            },
            _ => Received::Unusable,
        }
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        if index < self.caps() {
            self.transport.identify(index)
        } else {
            None
        }
    }

    fn take(&mut self) -> [Option<T::Cap>; MAX_CAPS as usize] {
        let mut out: Slots<T::Cap> = [None, None, None];
        if let Got::Answer { caps, .. } = &mut self.got {
            for (i, to) in (0..*caps).zip(&mut out) {
                *to = self.transport.take(i);
            }
            *caps = 0;
        }
        out
    }

    fn send(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<T::Cap>,
    ) -> Result<(), Unanswered> {
        let (r, caps) = self.prepare(method, opts, body, caps)?;
        let sent = r.sent;
        let limit = kernel_deadline(sent.deadline, sent.first_sent, r.again, &self.timing);
        let end = if limit.is_some_and(|l| self.transport.now() >= l) {
            Err(deadline_passed(Outcome::Unreachable))
        } else {
            let message = self.buf.get(..r.len).unwrap_or(&[]);
            let end = self.transport.send(&self.session, message, &caps, limit);
            end.map_err(Stopped::error)
        };
        self.settle(&end, &sent);
        end.map_err(|error| Unanswered {
            error,
            sent: Some(sent),
        })
    }
}

/// What the last call was to give away is released, and a badge that the
/// last reply brought and nobody took is closed. The session itself is its
/// owner's to close ([`ClientChannel::session_close`]).
impl<T: Transport, const BUF: usize> Drop for ClientChannel<T, BUF> {
    fn drop(&mut self) {
        self.drop_answer();
        self.give_up();
        for i in 0..CLOSES {
            if let Some(c) = self.closes.get_mut(i).and_then(Option::take) {
                self.forget(c);
            }
        }
    }
}
