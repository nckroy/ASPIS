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
//! **A close is a call** with a deadline of its own, and the closes of one
//! operation share one [`Timing::close`] equally: one that has others after
//! it takes no more than its part of what is left, so a server that never
//! answers doesn't use up the time of the others. A close that fails is
//! tried once more, in the next operation, and then given up: the badge or
//! the stream stays until its session ends. One that found no time wasn't
//! sent, and doesn't count as a try. The last operation, a
//! [`session_close`](ClientChannel::session_close) or the channel's drop,
//! has no next one, so it tries each once.
//!
//! **A one-way request goes in its message or not at all.** Its send returns
//! once the server has the message, which is before the server has copied a
//! body that is in memory, and nothing says when it has. The client would
//! take that body back with its next long one, or at its end, and the
//! request would be lost without a word. So one that is too long for a
//! message is refused `too_large`, unsent.

use core::hint::black_box;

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
    ids::{
        LastSend, MAX_AUTO_RETRIES, Retry, auto_retry, close_deadline, close_share,
        kernel_deadline, resolve,
    },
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
    /// Copies the body of a spilled answer, which is in the capability at
    /// this place, to memory that nobody else can write. False when that
    /// capability isn't a readable memory object that holds all of it. The
    /// other capabilities stay in their places either way.
    fn map_spilled(&mut self, index: u8, at: &SpillRef) -> bool;
    /// The body copied last.
    fn spilled(&self) -> &[u8];

    /// The kernel's identify operation on a capability of the last answer
    /// (L41). None: nothing is there.
    fn identify(&mut self, index: u8) -> Option<Identity<'static>>;
    /// Moves the last answer's capability at this place out of its receive
    /// slot.
    fn take(&mut self, index: u8) -> Option<Self::Cap>;
    /// Deletes what is left in the receive slots, and lets go of a spilled
    /// body.
    fn delete_received(&mut self);
    /// Clears the octets of the last answer and of the last message, wherever
    /// it has any. The capabilities stay as they are
    /// ([`ClientChannel::clear_messages`]).
    fn clear_messages(&mut self);

    /// A copy with exactly these rights.
    fn attenuate(&mut self, cap: &Self::Cap, rights: Rights) -> Result<Self::Cap, LocalError>;
    /// Puts a body into a memory object, from its first octet, and returns
    /// a capability to it with read. The client doesn't write that memory
    /// again before it has taken it back from whoever it was sent to.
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
    /// The program can't use it. Its head could be read if there are `caps`
    /// that came with it, and those are the channel's to close or delete.
    Unusable {
        caps: u8,
    },
}

impl Got {
    /// Not even its head can be used, so it says nothing of what came.
    const UNREADABLE: Got = Got::Unusable { caps: 0 };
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

/// What a close closes.
#[derive(Debug)]
enum Close<C> {
    /// The channel's own session, whose capability isn't the channel's.
    Own,
    Session(C),
    Stream(u32),
}

/// A close to make.
#[derive(Debug)]
struct Owed<C> {
    close: Close<C>,
    /// It was sent before, and failed.
    tried: bool,
}

/// What came of a close.
enum Tried {
    Closed,
    Failed,
    /// There was no time for it, or no ID.
    Unsent,
}

/// The closes that a channel keeps for the next operation. One operation
/// can add six: the badges of an answer, and those of a refused call.
const CLOSES: usize = 8;

/// The most closes of one round: those that were kept, the badges of an
/// answer and of a refused call, and the channel's own session.
const ROUND: usize = CLOSES + 2 * MAX_CAPS as usize + 1;

/// The closes that share what is left of an operation's time, in order.
struct Round<C> {
    all: [Option<Owed<C>>; ROUND],
    len: usize,
}

impl<C> Round<C> {
    const NONE: Self = Round {
        all: [const { None }; ROUND],
        len: 0,
    };

    fn one(close: Close<C>) -> Self {
        let mut r = Round::NONE;
        r.add(Owed {
            close,
            tried: false,
        });
        r
    }

    fn add(&mut self, o: Owed<C>) {
        debug_assert!(self.len < ROUND, "more closes than there can be");
        if let Some(to) = self.all.get_mut(self.len) {
            *to = Some(o);
            self.len += 1;
        }
    }
}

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
    closes: [Option<Owed<T::Cap>>; CLOSES],
    /// When the time of this operation's closes is over.
    close_by: u64,
    /// A message has left since this was last cleared.
    went: bool,
    /// Nothing that comes with an answer is looked at.
    takes_nothing: bool,
    /// How often it sends a call again by itself, at most.
    auto_retries: u8,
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
            close_by: 0,
            went: false,
            takes_nothing: false,
            auto_retries: MAX_AUTO_RETRIES,
        }
    }

    /// From here on, whatever capabilities come with an answer are deleted
    /// unread. It is for a caller whose methods give none, and who can't
    /// afford what an unasked one costs: to look at it may wait for another
    /// thread of the process, and a session is closed, which is a call to a
    /// server that whoever sent it chose. Such a badge stays open until its
    /// session ends.
    pub fn take_nothing(&mut self) {
        self.takes_nothing = true;
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Clears what the last request and its answer left in the channel and in
    /// its transport, for a caller whose messages hold secrets. By itself the
    /// channel keeps both until the next call. The answer can't be read any
    /// more. A capability that came with it and that nobody took is closed or
    /// deleted as always, and a retry of the call is as good as before.
    ///
    /// It doesn't reach the stack, where the encoders and decoders leave
    /// copies.
    pub fn clear_messages(&mut self) {
        self.buf.fill(0);
        black_box(&mut self.buf);
        self.transport.clear_messages();
    }

    /// How often a call is sent again without the program, at most
    /// ([`auto_retry`]). It starts at [`MAX_AUTO_RETRIES`], and is never
    /// more. The closes have a rule of their own.
    pub fn set_auto_retries(&mut self, most: u8) {
        self.auto_retries = most.min(MAX_AUTO_RETRIES);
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
        self.before_call(0);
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
    pub fn stream_ready(&mut self, stream: u32, deadline: Deadline) -> Result<T::Cap, LocalError> {
        self.before_call(0);
        let session = self.session.clone();
        let r = ProtocolRequest::StreamReady { stream };
        self.capability(&session, r, deadline, |id| {
            id.is_some_and(|id| {
                id.kind == Kind::Object("aspis.kernel.eventcount")
                    && id.rights.contains(Rights::READ)
            })
        })
    }

    /// Ends a stream, within the time of the operation's closes.
    pub fn stream_close(&mut self, stream: u32) {
        self.close_one(Close::Stream(stream));
    }

    /// Closes the channel's own session, or the one badge of it that the
    /// channel has, and says whether it is closed: the server answered, or
    /// the session was over. Whoever owns the badge calls it at the end, and
    /// again if it isn't. It closes everything else that the channel still
    /// has to close too, and leaves the channel's drop nothing to do.
    pub fn session_close(&mut self) -> bool {
        self.close_all(true)
    }

    /// Tells the session's server that this badge is used from another node
    /// from now on, before it goes there: the network server's part. After an
    /// error it may be so all the same.
    pub fn session_exported(
        &mut self,
        peer: [u8; 32],
        deadline: Deadline,
    ) -> Result<(), LocalError> {
        self.before_call(0);
        let session = self.session.clone();
        let r = ProtocolRequest::SessionExported { peer };
        let end = self.protocol(&session, r, deadline).and_then(|_| {
            ProtocolReply::decode(r.method(), self.body(), self.caps())
                .map(drop)
                .map_err(|_| unusable())
        });
        self.got = Got::Nothing;
        self.transport.delete_received();
        end
    }

    /// The last answer's body, wherever it came: empty when there is none,
    /// or when it can't be used. A stream's pull leaves the item or the end
    /// here that it gave.
    pub fn body(&self) -> &[u8] {
        match self.got {
            Got::Answer { spilled: true, .. } => self.transport.spilled(),
            Got::Answer { .. } => {
                let octets = self.transport.answer();
                octets.get(ResponseHead::OCTETS..).unwrap_or(&[])
            }
            Got::Nothing | Got::Unusable { .. } => &[],
        }
    }

    /// Starts an operation: drops the last answer, and closes the badges
    /// that it brought and nobody took, after those that were kept to close.
    /// `after` more closes are to come, and have their share.
    ///
    /// A close is a call, and a call empties the receive slots. So whatever
    /// came in them is taken out before the first.
    fn before_call(&mut self, after: usize) {
        self.close_by = close_deadline(self.transport.now(), &self.timing);
        let mut round = Round::NONE;
        for o in self.closes.iter_mut().filter_map(Option::take) {
            round.add(o);
        }
        self.empty_answer(&mut round);
        self.make(round, after, false);
    }

    /// An operation that is one close.
    fn close_one(&mut self, close: Close<T::Cap>) {
        self.before_call(1);
        self.make(Round::one(close), 0, false);
    }

    /// The last operation. It closes all that is to be closed, each once,
    /// and what fails is given up: first the streams, which need the session,
    /// then the channel's own session if `own`, then the other badges. Says
    /// whether the channel's own session is closed.
    fn close_all(&mut self, own: bool) -> bool {
        self.close_by = close_deadline(self.transport.now(), &self.timing);
        let mut round = Round::NONE;
        for o in &mut self.closes {
            let stream = |o: &mut Owed<T::Cap>| matches!(o.close, Close::Stream(_));
            if let Some(o) = o.take_if(stream) {
                round.add(o);
            }
        }
        if own {
            round.add(Owed {
                close: Close::Own,
                tried: false,
            });
        }
        for o in self.closes.iter_mut().filter_map(Option::take) {
            round.add(o);
        }
        self.empty_answer(&mut round);
        self.release_held(&mut round);
        self.make(round, 0, true)
    }

    /// Takes the badges that the last answer brought and nobody took out of
    /// the receive slots, to be closed, and deletes what else came. An answer
    /// whose long body couldn't be read may have brought some too, and nobody
    /// else knows of them.
    fn empty_answer(&mut self, round: &mut Round<T::Cap>) {
        let caps = match self.got {
            Got::Answer { caps, .. } | Got::Unusable { caps } => caps,
            Got::Nothing => 0,
        };
        self.got = Got::Nothing;
        let read = if self.takes_nothing { 0 } else { caps };
        for i in 0..read {
            if CapType::SESSION.check(self.transport.identify(i)).is_ok()
                && let Some(c) = self.transport.take(i)
            {
                round.add(Owed {
                    close: Close::Session(c),
                    tried: false,
                });
            }
        }
        self.transport.delete_received();
    }

    /// Makes these closes, in equal shares of what is left of the
    /// operation's time. `after` others are still to come in it. What fails
    /// is kept for the next operation, unless this is the `last`. Says whether
    /// the channel's own session was among them and is closed.
    fn make(&mut self, round: Round<T::Cap>, after: usize, last: bool) -> bool {
        let mut left = round.len + after;
        let mut own = false;
        for o in round.all.into_iter().flatten() {
            let tried = match self.try_close(&o.close, left) {
                Tried::Closed => {
                    own |= matches!(o.close, Close::Own);
                    None
                }
                Tried::Unsent => Some(o.tried),
                Tried::Failed => (!o.tried).then_some(true),
            };
            left -= 1;
            match tried {
                Some(tried) if !last => self.keep(Owed { tried, ..o }),
                _ => self.forget(o.close),
            }
        }
        own
    }

    /// Keeps a close for the next operation. When there is no room, one that
    /// was tried gives way to one that wasn't, and any other is given up.
    fn keep(&mut self, o: Owed<T::Cap>) {
        let free = self.closes.iter().position(Option::is_none);
        let place = free.or_else(|| {
            let gives_way = |k: &Option<Owed<_>>| k.as_ref().is_some_and(|k| k.tried);
            let tried = self.closes.iter().position(gives_way);
            tried.filter(|_| !o.tried)
        });
        let out = match place.and_then(|i| self.closes.get_mut(i)) {
            Some(to) => to.replace(o),
            None => Some(o),
        };
        if let Some(o) = out {
            self.forget(o.close);
        }
    }

    fn forget(&mut self, c: Close<T::Cap>) {
        if let Close::Session(cap) = c {
            self.transport.delete(cap);
        }
    }

    /// Makes a close, which is the first of this many that share what is
    /// left of the operation's time. What it names is closed when the
    /// session is gone too.
    fn try_close(&mut self, c: &Close<T::Cap>, closes: usize) -> Tried {
        let now = self.transport.now();
        let Some(d) = close_share(now, self.close_by, closes) else {
            return Tried::Unsent;
        };
        let own = self.session.clone();
        let (on, r) = match c {
            Close::Own => (&own, ProtocolRequest::SessionClose),
            Close::Session(cap) => (cap, ProtocolRequest::SessionClose),
            Close::Stream(stream) => (&own, ProtocolRequest::StreamClose { stream: *stream }),
        };
        self.went = false;
        let closed = match self.protocol(on, r, Deadline::Detached(Some(d))) {
            Ok(_) => matches!(
                ProtocolReply::decode(r.method(), self.body(), self.caps()),
                Ok(ProtocolReply::Empty)
            ),
            Err(e) => matches!(e.error, RpcError::SessionEnded(_)),
        };
        self.got = Got::Nothing;
        self.transport.delete_received();
        match (closed, self.went) {
            (true, _) => Tried::Closed,
            (false, true) => Tried::Failed,
            (false, false) => Tried::Unsent,
        }
    }

    /// The capabilities of an answer that can be used.
    fn caps(&self) -> u8 {
        match self.got {
            Got::Answer { caps, .. } => caps,
            Got::Nothing | Got::Unusable { .. } => 0,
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
            Got::Nothing | Got::Unusable { .. } => Err(unusable()),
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
            self.went = true;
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
            if again >= self.auto_retries {
                return end;
            }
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
            _ => return Got::UNREADABLE,
        };
        let right = match r.head.answer {
            Answer::Reply { .. } => !pull,
            Answer::Item | Answer::End => pull,
            Answer::Error => true,
        };
        let Ok(caps) = r.own_caps(came) else {
            return Got::UNREADABLE;
        };
        let answer = r.head.answer;
        let spill = r.body.spill().copied();
        if !right {
            return Got::UNREADABLE;
        }
        if spill.is_some_and(|s| !self.transport.map_spilled(caps, &s)) {
            return Got::Unusable { caps };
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
    /// too long for a message, and returns the message's length. A one-way
    /// request is never in memory (module docs).
    fn write(
        &mut self,
        method: u16,
        sent: &Sent,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        one_way: bool,
    ) -> Result<usize, LocalError> {
        let most = if one_way { MAX_INLINE } else { BUF };
        let refuse = |e: EncodeError| match e {
            EncodeError::Overflow => local(
                Outcome::Refused,
                RpcError::TooLarge(detail::TooLarge {
                    limit: u32::try_from(most).unwrap_or(u32::MAX),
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
        if one_way {
            return Err(refuse(EncodeError::Overflow));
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
    // The error is returned by value: there may be no allocator to box it.
    #[allow(clippy::result_large_err)]
    fn prepare(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<T::Cap>,
        one_way: bool,
    ) -> Result<(Request, Slots<T::Cap>), Unanswered> {
        let count = caps.len();
        let kept = match opts.again {
            // The capabilities of the first send, unless the call has none.
            Some(s) => self
                .held
                .as_ref()
                .is_some_and(|h| h.id == Some(s.request_id)),
            None => false,
        };
        // Those that giving up the last call makes have their share.
        self.before_call(if kept { 0 } else { self.unowned() });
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
        let len = match self.write(method, &sent, body, one_way) {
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

    /// How many badges of the held call nobody has, should it not be sent
    /// again: those that it was to give away, unless a send of it may have
    /// run.
    fn unowned(&self) -> usize {
        let held = self.held.as_ref().filter(|h| !h.ran);
        let caps = held.into_iter().flat_map(|h| h.caps.iter().flatten());
        caps.filter(|o| matches!(o, Outgoing::Dup(_))).count()
    }

    /// The call isn't sent again. The badges that nobody has are closed,
    /// with what is left of the operation's time.
    fn give_up(&mut self) {
        let mut round = Round::NONE;
        self.release_held(&mut round);
        self.make(round, 0, false);
    }

    /// Lets go of the held call. The badges that nobody has are to be closed
    /// ([`unowned`](Self::unowned)), and everything else is deleted.
    fn release_held(&mut self, round: &mut Round<T::Cap>) {
        let Some(h) = self.held.take() else {
            return;
        };
        for o in h.caps.into_iter().flatten() {
            match o {
                Outgoing::Dup(c) if !h.ran => round.add(Owed {
                    close: Close::Session(c),
                    tried: false,
                }),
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

/// A protocol method's error, of those that one answers with.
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
        RpcError::LocalOnly(_) => RpcError::LocalOnly(detail::LocalOnly { unknown_: u() }),
        RpcError::NoMemory(_) => RpcError::NoMemory(detail::NoMemory { unknown_: u() }),
        RpcError::Malformed(_) => unusable().error,
        _ => internal().error,
    };
    Some(local(raw.outcome, error))
}

impl<T: Transport, const BUF: usize> CapOps for ClientChannel<T, BUF> {
    type Cap = T::Cap;

    fn dup(&mut self, cap: &T::Cap, deadline: Deadline) -> Result<T::Cap, LocalError> {
        self.before_call(0);
        self.capability(cap, ProtocolRequest::SessionDup, deadline, |id| {
            CapType::SESSION.check(id).is_ok()
        })
    }

    fn attenuate(&mut self, cap: &T::Cap, rights: Rights) -> Result<T::Cap, LocalError> {
        self.transport.attenuate(cap, rights)
    }

    fn close(&mut self, cap: T::Cap) {
        self.close_one(Close::Session(cap));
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
        let (mut r, caps) = self.prepare(method, opts, body, caps, false)?;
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
        let (r, caps) = self.prepare(method, opts, body, caps, true)?;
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

/// What the last call was to give away is released, and all that is left to
/// close is closed, as far as the time of one operation goes: the badges that
/// the last reply brought and nobody took, and what failed to close before.
/// The session itself is its owner's to close
/// ([`ClientChannel::session_close`]), which leaves nothing for this.
impl<T: Transport, const BUF: usize> Drop for ClientChannel<T, BUF> {
    fn drop(&mut self) {
        self.close_all(false);
    }
}
