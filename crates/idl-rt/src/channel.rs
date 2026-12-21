// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seams between generated stubs and dispatchers and the runtime that
//! moves messages: kernel IPC (C18), network proxies (C29), and in-memory
//! loopbacks in tests (docs/design/call-language.md, "Back ends").
//!
//! A [`Channel`] is a client's session. It owns buffers, headers, request
//! IDs, deadlines and spilling, so a stub never sizes a buffer. A
//! [`Responder`] is a server's side of one call. Both do the capability
//! operations of [`CapOps`].
//!
//! The helpers here are what every generated stub and dispatcher shares:
//!
//! - [`call`], [`call_with_caps`] and [`send`]: a stub refuses, without sending, a method
//!   newer than the session's minor (`no_such_method`), a set field newer
//!   than it (`field_too_new`), and a set enum value, flag bit or union
//!   arm newer than it (`value_too_new`), all with outcome refused ("Refusing
//!   what is too new"). It attenuates each kernel object capability to its
//!   declared rights, sends a moved session capability as it is, and dups
//!   a shared one first. It does that once for a request ID: the channel
//!   owns what a call carries, sends it again with a retry, and closes a
//!   dup'd badge that never arrived ([`Channel::call`]). An error says
//!   whether the call may be sent again with its request ID
//!   ([`CallError::sent`]), and its outcome covers every time the ID was
//!   sent.
//! - [`call_with_caps`]: the same for a method whose reply may hold
//!   capabilities. The stub checks each one's kind and rights, and hands
//!   them over with the reply ([`WithCaps`]).
//! - [`accept`]: a dispatcher's checks before dispatch: `no_such_method`,
//!   `local_only` on a remote session, then the request decoded strictly
//!   (`malformed`, `field_too_new`, `value_too_new`), then each received
//!   capability's kind and rights (`capability_rights`). Interfaces the
//!   kernel calls make none of these refusals.
//! - [`reply`] and [`fail`]: a dispatcher's answer. [`resume`] answers a
//!   message the kernel sent, whose server may also leave it unanswered.

// A `CallError` is returned by value: the crate has no allocator to box
// it in, and it keeps the error envelope's fields for the caller.
#![allow(clippy::result_large_err)]

use crate::{
    cap::{CapArg, CapIn, CapRef, CapSink, Collect, MAX_CAPS, Positions, Rights},
    envelope,
    error::{AppError, CallError, Disposition, ErrorKind, LocalError, Outcome, RpcError},
    meta::{CapType, Identity, InterfaceMeta, MethodInfo},
    rpc::v1::{self as rpc, errors::detail, types as rpct},
    view::{Seq, Unknown},
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Reader, Tags, Writer, decode_all},
};

/// How long a call may take (ADR 0071, rule 6; "Deadlines in nested
/// calls"). Deadlines are absolute, in the node's virtual count (ADR 0051,
/// rule 5). The header writes "no deadline" as 0, so no channel sends 0 as
/// a deadline: it has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Deadline {
    /// The deadline of the request the thread is serving; none when it
    /// serves none, or one that has none.
    #[default]
    Inherit,
    /// This deadline, or the served request's if that is earlier.
    At(u64),
    /// For work that rightly outlives the request being served: this
    /// deadline, or an explicit none, and never the served request's.
    Detached(Option<u64>),
}

/// What a call was sent with, which a retry must reuse (ADR 0071, rule 5).
/// The channel makes it, and [`CallOptions::again`] gives it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub request_id: [u8; 16],
    /// The deadline in the header, after inheriting and clamping.
    pub deadline: Option<u64>,
    /// The node's virtual count when the ID was first sent. The server
    /// keeps the answer of a call with no deadline for a fixed window, so
    /// the channel uses this to stop a retry from arriving after it.
    pub first_sent: u64,
    /// A time the ID was sent before this one may have reached the server,
    /// and no answer came back.
    pub may_have_run: bool,
}

/// Per-call options, which generated code passes through untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallOptions {
    pub deadline: Deadline,
    /// Sends an earlier call again, with its request ID and its deadline:
    /// `deadline` above is then ignored. The method and its arguments must
    /// be the same, or the server answers `request_id_conflict`.
    pub again: Option<Sent>,
}

impl CallOptions {
    /// A call with this deadline.
    pub fn new(deadline: Deadline) -> CallOptions {
        CallOptions {
            deadline,
            again: None,
        }
    }

    /// A retry of the call that failed with [`CallError::sent`].
    pub fn again(sent: Sent) -> CallOptions {
        CallOptions {
            again: Some(sent),
            ..CallOptions::default()
        }
    }
}

/// A capability on its way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing<C> {
    /// A session capability the caller gave up: its badge is now the
    /// receiver's.
    Moved(C),
    /// A new badge the stub made with `session_dup`, for a shared session
    /// capability.
    Dup(C),
    /// A kernel object capability's copy with exactly the declared rights,
    /// in a scratch slot that the channel deletes once it is sent.
    Attenuated(C),
}

impl<C> Outgoing<C> {
    pub fn cap(&self) -> &C {
        match self {
            Outgoing::Moved(c) | Outgoing::Dup(c) | Outgoing::Attenuated(c) => c,
        }
    }
}

/// A message's outgoing capabilities, in list order.
///
/// Those of a retry are [`CapsOut::again`]: the channel has them from the
/// first send.
#[derive(Debug)]
pub struct CapsOut<C> {
    items: [Option<Outgoing<C>>; MAX_CAPS as usize],
    len: u8,
}

impl<C> Default for CapsOut<C> {
    fn default() -> Self {
        CapsOut {
            items: [None, None, None],
            len: 0,
        }
    }
}

impl<C> CapsOut<C> {
    /// The capabilities of a retry: only how many the call names. The
    /// channel sends the ones it holds for the request ID.
    pub fn again(count: u8) -> Self {
        CapsOut {
            len: count,
            ..CapsOut::default()
        }
    }

    /// How many capabilities the call names.
    pub fn len(&self) -> u8 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Those to send for the first time.
    pub fn iter(&self) -> impl Iterator<Item = &Outgoing<C>> {
        self.items.iter().flatten()
    }

    fn push(&mut self, o: Outgoing<C>) {
        if let Some(slot) = self.items.get_mut(usize::from(self.len)) {
            *slot = Some(o);
            self.len += 1;
        }
    }
}

impl<C> IntoIterator for CapsOut<C> {
    type Item = Outgoing<C>;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<Outgoing<C>>, 3>>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter().flatten()
    }
}

/// The capability operations a stub or a dispatcher needs.
pub trait CapOps {
    /// A capability address in the caller's capability space. Which
    /// badges the binding owns is the runtime's to track.
    type Cap: Clone + 'static;
    /// `session_dup`: another badge of the same session. It is a call to
    /// that session's server, and takes no longer than `deadline`, the
    /// deadline of the call that the badge is for. A server's reply gives
    /// [`Deadline::Inherit`].
    fn dup(&mut self, cap: &Self::Cap, deadline: Deadline) -> Result<Self::Cap, LocalError>;
    /// A copy with exactly these rights, in a scratch slot.
    fn attenuate(&mut self, cap: &Self::Cap, rights: Rights) -> Result<Self::Cap, LocalError>;
    /// `session_close`: releases a badge the binding owns.
    fn close(&mut self, cap: Self::Cap);
    /// Deletes a scratch copy that was never sent.
    fn delete(&mut self, cap: Self::Cap);
}

/// What came back for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received<'a> {
    /// A reply body (or a stream's opening reply), with the capabilities
    /// in its list.
    Reply { body: &'a [u8], caps: u8 },
    /// An error envelope.
    Error(&'a [u8]),
    /// An answer came that isn't one: its octets are no answer's, or it
    /// answers another method, 0 included, so the replies have crossed. The
    /// method may have run, so the request ID is spent.
    Unusable,
}

/// A call or a one-way send that got no answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Unanswered {
    /// The channel's own error: a kernel result as an `aspis.rpc` error
    /// ("Kernel results").
    pub error: LocalError,
    /// What it was sent with. None when the channel failed before it gave
    /// the call a request ID. For a retry the stub then keeps the retry's
    /// own (`opts.again`), since an earlier send of that ID may have run.
    pub sent: Option<Sent>,
}

/// A client's session with one object, at the minor the client speaks.
pub trait Channel: CapOps {
    /// That minor: a bind's (ADR 0014, rule 4), or the newest known.
    fn session_minor(&self) -> u16;
    /// Makes a call, and reports the request ID and the deadline it used,
    /// whether or not an answer came. `body` writes the request body; it
    /// may be called more than once. Before it sends, the channel closes or
    /// deletes the capabilities of the last reply that
    /// [`take`](Channel::take) didn't hand over.
    ///
    /// **The outgoing capabilities are the channel's from here**, whatever
    /// it returns, and the stub neither closes them nor sends them again.
    /// The channel keeps them until one of these:
    ///
    /// - The request ID is spent: an answer came that isn't refused or
    ///   unreachable, or that is [`Received::Unusable`]. The receiver has
    ///   them. The channel deletes its own copies, and closes no badge.
    /// - The call is given up: the next call isn't its retry, or the channel
    ///   goes. If no send of the ID may have run, nobody else has them: the
    ///   channel closes a dup'd badge, deletes an attenuated copy, and
    ///   leaves a moved capability to whoever moved it. If one may have, it
    ///   deletes its copies, and the badges stay until their session ends
    ///   ("Sessions, badges and proxies").
    ///
    /// For a retry (`opts.again`), it sends the same ID and deadline, with
    /// the capabilities it kept of the first send: `caps` says only how
    /// many they are ([`CapsOut::again`]). When it no longer has them, since
    /// it made another call in between, it refuses the retry. It returns
    /// `may_have_run` as it was given. If it sends the ID several times
    /// itself, it sets `may_have_run` when a time before the last may have
    /// been delivered unanswered. The stub turns both into the call's
    /// outcome.
    fn call(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Self::Cap>,
    ) -> Result<Sent, Unanswered>;
    /// What came back for the last call.
    fn received(&self) -> Received<'_>;
    /// The kernel's identify operation on a capability of the last reply,
    /// by its position in the list (L41). None: nothing is there.
    fn identify(&mut self, index: u8) -> Option<Identity<'static>>;
    /// Hands over the capabilities of the last reply, in list order: the
    /// caller's binding owns them from here. A stub calls this only after
    /// it checked them. A reply's capabilities are never unwrapped, since a
    /// reply travels through no endpoint (ADR 0054, rule 7).
    fn take(&mut self) -> [Option<Self::Cap>; MAX_CAPS as usize];
    /// Sends a one-way request (`[local]` interfaces only). The outgoing
    /// capabilities are the channel's as they are of a
    /// [`call`](Channel::call). Once the message is sent, its ID is spent.
    fn send(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Self::Cap>,
    ) -> Result<(), Unanswered>;
}

/// A reply that may hold capabilities, with those it holds. The caller
/// owns them, and takes each by the index the reply names.
#[derive(Debug, Clone, PartialEq)]
#[must_use = "the capabilities in it are the caller's to close"]
pub struct WithCaps<T, C> {
    pub reply: T,
    pub caps: CapsIn<C>,
}

/// The capabilities a reply brought, each checked against its declared
/// type.
#[derive(Debug, Clone, PartialEq)]
pub struct CapsIn<C> {
    items: [Option<Held<C>>; MAX_CAPS as usize],
}

/// One capability a reply brought.
#[derive(Debug, Clone, PartialEq)]
struct Held<C> {
    cap: C,
    id: Identity<'static>,
    /// Declared `cap<session>`, which only [`CapsIn::take_session`] takes.
    session: bool,
}

/// A session the caller can't use ([`CapsIn::take_session`],
/// [`CapsIn::take_bound`]). The method ran, so the call's outcome is
/// indeterminate, and its request ID is spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Short<C> {
    /// The capability, for the caller to close. None when it was taken
    /// before.
    pub cap: Option<C>,
    /// The rights it lacks. Every right a session needs when the interface
    /// is `[kernel]`, which has no sessions.
    pub missing: Rights,
    /// The minor a bind's reply named, when it is below the minimum the bind
    /// asked for.
    pub below_minimum: Option<u16>,
}

impl<C> CapsIn<C> {
    /// Takes the capability a reply's field names, or None once it is
    /// taken. A `cap<session>`'s type names no interface, so this never
    /// takes one: it stays here, and [`take_session`](CapsIn::take_session)
    /// takes it with the checks its interface needs.
    pub fn take(&mut self, r: CapRef) -> Option<C> {
        let item = self.items.get_mut(usize::from(r.0))?;
        if item.as_ref()?.session {
            return None;
        }
        Some(item.take()?.cap)
    }

    /// Takes a `cap<session>` as a session of `of`, the interface the call
    /// named, at `minor`, the one the call returned, with every right such a
    /// session needs ("Rights a session needs"). A minor newer than `of`'s
    /// is checked at `of`'s, the newest this client speaks.
    pub fn take_session(
        &mut self,
        r: CapRef,
        of: &InterfaceMeta,
        minor: u16,
    ) -> Result<C, Short<C>> {
        let got = self.items.get_mut(usize::from(r.0)).and_then(Option::take);
        let (cap, id) = match got {
            Some(h) => (Some(h.cap), Some(h.id)),
            None => (None, None),
        };
        let minor = minor.min(of.minor);
        match (of.check_session(id, minor), cap) {
            (Ok(()), Some(c)) => Ok(c),
            (Ok(()), None) => Err(Short {
                cap: None,
                missing: of.rights_at(minor),
                below_minimum: None,
            }),
            (Err(missing), cap) => Err(Short {
                cap,
                missing,
                below_minimum: None,
            }),
        }
    }

    /// Takes a bind's session (the reply of `aspis.bind/1`, ADR 0072): refuses
    /// one whose `minor` is below `minimum`, the minimum minor the bind
    /// asked for, then checks it as
    /// [`take_session`](CapsIn::take_session) does. Returns it with the
    /// minor the client then speaks: the lower of the reply's and `of`'s.
    pub fn take_bound(
        &mut self,
        r: CapRef,
        of: &InterfaceMeta,
        minimum: u16,
        minor: u16,
    ) -> Result<(C, u16), Short<C>> {
        if minor < minimum {
            let cap = self
                .items
                .get_mut(usize::from(r.0))
                .and_then(Option::take)
                .map(|h| h.cap);
            return Err(Short {
                cap,
                missing: Rights::NONE,
                below_minimum: Some(minor),
            });
        }
        let cap = self.take_session(r, of, minor)?;
        Ok((cap, minor.min(of.minor)))
    }
}

/// How a stub reads an interface's own errors.
pub struct Errors<'r, E> {
    pub interface: &'static [u8; 32],
    pub major: u16,
    /// Decodes an error's detail struct, by code.
    pub decode: fn(u16, &'r [u8], &mut DecodeCx) -> Result<E, DecodeError>,
}

/// Encodes a message body with its capabilities: called once to collect
/// them, and again to write it.
pub type Encode<'e, 'q, 'c, C> = &'e dyn Fn(
    &mut Writer<'_>,
    &EncodeCx,
    &mut dyn CapSink<'q, CapArg<'c, C>>,
) -> Result<(), EncodeError>;

fn malformed() -> RpcError<'static> {
    RpcError::Malformed(detail::Malformed {
        unknown_: Unknown::default(),
    })
}

/// What a stub refuses for an encoding error.
fn encode_refusal(e: EncodeError) -> RpcError<'static> {
    match e {
        EncodeError::FieldTooNew(tags) => RpcError::FieldTooNew(detail::FieldTooNew {
            tags: Seq::Slice(tags),
            unknown_: Unknown::default(),
        }),
        EncodeError::ValueTooNew(since) => RpcError::ValueTooNew(detail::ValueTooNew {
            since_minor: since,
            unknown_: Unknown::default(),
        }),
        // A value out of its bounds: the server would refuse it.
        _ => malformed(),
    }
}

/// A stub's own refusal: nothing was sent.
fn refused(error: RpcError<'static>) -> LocalError {
    LocalError {
        outcome: Outcome::Refused,
        error,
    }
}

/// Releases outgoing capabilities that the channel never took.
fn release<O: CapOps + ?Sized>(ops: &mut O, caps: CapsOut<O::Cap>) {
    for o in caps {
        match o {
            Outgoing::Moved(_) => {}
            Outgoing::Dup(c) => ops.close(c),
            Outgoing::Attenuated(c) => ops.delete(c),
        }
    }
}

/// Collects a body's capabilities, in encoding order, and converts each:
/// attenuated for a kernel object, moved or dup'd for a session. A dup takes
/// no longer than `deadline`.
fn outgoing<'q, 'c, O: CapOps + ?Sized>(
    ops: &mut O,
    deadline: Deadline,
    cx: &EncodeCx,
    encode: Encode<'_, 'q, 'c, O::Cap>,
) -> Result<CapsOut<O::Cap>, LocalError> {
    let mut col = Collect::new();
    encode(&mut Writer::measure(), cx, &mut col).map_err(|e| refused(encode_refusal(e)))?;
    let mut out = CapsOut::default();
    for (arg, ty) in col.iter() {
        let made = if ty.kernel_object {
            ops.attenuate(arg.cap(), ty.rights)
                .map(Outgoing::Attenuated)
        } else {
            match arg {
                CapArg::Move(c) => Ok(Outgoing::Moved(c.clone())),
                CapArg::Share(c) => ops.dup(c, deadline).map(Outgoing::Dup),
            }
        };
        match made {
            Ok(o) => out.push(o),
            Err(e) => {
                release(ops, out);
                return Err(e);
            }
        }
    }
    Ok(out)
}

/// The stub's side of a call, up to sending: the method's `since`, the
/// request's own checks, and its capabilities. Returns them, and the minor.
/// A retry's are the channel's already, so it only counts them.
///
/// The call isn't sent when this fails. A `session_dup` that got no answer
/// may have run, but the call hasn't: it is unreachable.
fn prepare<'q, 'c, C: Channel>(
    chan: &mut C,
    m: &MethodInfo,
    opts: &CallOptions,
    encode: Encode<'_, 'q, 'c, C::Cap>,
) -> Result<(CapsOut<C::Cap>, u16), LocalError> {
    let minor = chan.session_minor();
    if m.since > minor {
        return Err(refused(RpcError::NoSuchMethod(detail::NoSuchMethod {
            method: m.number,
            session_minor: minor,
            since_minor: Some(m.since),
            unknown_: Unknown::default(),
        })));
    }
    let cx = EncodeCx::at(minor);
    let caps = if opts.again.is_some() {
        let mut col = Collect::new();
        encode(&mut Writer::measure(), &cx, &mut col).map_err(|e| refused(encode_refusal(e)))?;
        CapsOut::again(col.len())
    } else {
        outgoing(chan, opts.deadline, &cx, encode).map_err(|e| LocalError {
            outcome: match e.outcome {
                Outcome::Refused => Outcome::Refused,
                _ => Outcome::Unreachable,
            },
            ..e
        })?
    };
    Ok((caps, minor))
}

/// Sends a call and waits for what comes back, which the channel then
/// holds. Returns what it was sent with, and the session's minor.
fn exchange<'q, 'c, 'r, C: Channel, E>(
    chan: &mut C,
    m: &MethodInfo,
    opts: &CallOptions,
    encode: Encode<'_, 'q, 'c, C::Cap>,
) -> Result<(Sent, u16), CallError<'r, E>> {
    let (caps, minor) =
        prepare(chan, m, opts, encode).map_err(|error| unsent(error, opts.again))?;
    let cx = EncodeCx::at(minor);
    let sent = chan.call(
        m.number,
        opts,
        &mut |w| encode(w, &cx, &mut Positions::new()),
        caps,
    );
    match sent {
        Ok(s) => Ok((s, minor)),
        Err(e) => Err(failed(e, opts.again)),
    }
}

/// The outcome of a call whose last send ended in `o`: "refused" and
/// "unreachable" say that nothing ran, which that send can't promise for
/// an earlier one that may have arrived (ADR 0071, rule 3).
fn overall(o: Outcome, sent: &Sent) -> Outcome {
    match o {
        Outcome::Refused | Outcome::Unreachable if sent.may_have_run => Outcome::Indeterminate,
        o => o,
    }
}

/// The error of a call that this time wasn't sent. A retry keeps its ID,
/// and an earlier send of it may still have run.
fn unsent<'r, E>(error: LocalError, again: Option<Sent>) -> CallError<'r, E> {
    unanswered(Unanswered { error, sent: again })
}

/// The error of a call whose channel failed. A channel that failed before
/// it stamped a retry gives no `Sent`, but the retry's ID is still the one
/// an earlier send may have delivered.
fn failed<'r, E>(e: Unanswered, again: Option<Sent>) -> CallError<'r, E> {
    unanswered(Unanswered {
        sent: e.sent.or(again),
        ..e
    })
}

/// The error of a call that got no answer. Its ID may be used again.
fn unanswered<'r, E>(e: Unanswered) -> CallError<'r, E> {
    let mut out = CallError::local(e.error.outcome, e.error.error);
    if let Some(mut s) = e.sent {
        out.outcome = overall(out.outcome, &s);
        s.may_have_run |= out.outcome == Outcome::Indeterminate;
        out.sent = Some(s);
    }
    out
}

/// The error of a call that an error envelope answered. Its ID may be used
/// again only when the envelope says that this send ran nothing.
fn answered<'r, E>(mut e: CallError<'r, E>, s: Sent) -> CallError<'r, E> {
    if e.raw.is_some() && matches!(e.outcome, Outcome::Refused | Outcome::Unreachable) {
        e.outcome = overall(e.outcome, &s);
        e.sent = Some(s);
    }
    e
}

/// A reply the client can't use: the method may have run, and no usable
/// answer came. Its ID is never used again.
fn unusable<'r, E>(e: RpcError<'static>) -> CallError<'r, E> {
    CallError::local(Outcome::Indeterminate, e)
}

/// Makes a two-way call: `decode` reads the reply body (a stream method's
/// opening reply included) at the session's minor, tolerantly. For a
/// method whose reply holds no capability: any that come make the reply
/// malformed, and stay the channel's.
pub fn call<'r, 'q, 'c, C: Channel, T, E>(
    chan: &'r mut C,
    m: &MethodInfo,
    opts: &CallOptions,
    encode: Encode<'_, 'q, 'c, C::Cap>,
    decode: impl FnOnce(&mut Reader<'r>, &mut DecodeCx) -> Result<T, DecodeError>,
    errors: &Errors<'r, E>,
) -> Result<T, CallError<'r, E>> {
    let (sent, minor) = exchange(chan, m, opts, encode)?;
    read(chan, minor, None, sent, decode, errors)
}

/// Makes a two-way call whose reply may hold capabilities. `scan` decodes
/// the reply once for its capabilities' types. The stub checks each one's
/// kind and rights ("Capability types"), and takes them from the channel
/// only when all are right. Otherwise they stay the channel's, which
/// closes or deletes them.
pub fn call_with_caps<'r, 'q, 'c, C: Channel, T, E>(
    chan: &'r mut C,
    m: &MethodInfo,
    opts: &CallOptions,
    encode: Encode<'_, 'q, 'c, C::Cap>,
    scan: impl FnOnce(&mut Reader<'_>, &mut DecodeCx) -> Result<(), DecodeError>,
    decode: impl FnOnce(&mut Reader<'r>, &mut DecodeCx) -> Result<T, DecodeError>,
    errors: &Errors<'r, E>,
) -> Result<WithCaps<T, C::Cap>, CallError<'r, E>> {
    let (sent, minor) = exchange(chan, m, opts, encode)?;
    let mut ids = [None; MAX_CAPS as usize];
    let scanned = match chan.received() {
        Received::Reply { body, caps } if caps <= MAX_CAPS => {
            let mut cx = DecodeCx::new(minor, Mode::Tolerant, caps);
            decode_all(body, &mut cx, scan).map(|()| Some(cx))
        }
        Received::Reply { .. } | Received::Unusable => Err(DecodeError::Malformed),
        Received::Error(_) => Ok(None),
    };
    let cx = scanned.map_err(|_| unusable(malformed()))?;
    if let Some(cx) = &cx {
        for (i, id) in (0..cx.caps()).zip(&mut ids) {
            *id = chan.identify(i);
            if let Some(ty) = cx.cap_type(i)
                && let Err(missing) = ty.check(*id)
            {
                return Err(unusable(capability_rights(i, missing)));
            }
        }
    }
    let mut taken = match &cx {
        Some(cx) if cx.caps() > 0 => chan.take(),
        _ => [None, None, None],
    };
    let mut caps = CapsIn {
        items: [None, None, None],
    };
    for (i, ((item, cap), id)) in caps.items.iter_mut().zip(&mut taken).zip(ids).enumerate() {
        let session = cx
            .as_ref()
            .and_then(|cx| cx.cap_type(i as u8))
            .is_some_and(|ty| *ty == CapType::SESSION);
        *item = cap
            .take()
            .zip(id)
            .map(|(cap, id)| Held { cap, id, session });
    }
    // The same octets and the same number of capabilities as `scan` read,
    // so this succeeds.
    let count = cx.as_ref().map(DecodeCx::caps);
    let reply = read(chan, minor, count, sent, decode, errors)?;
    Ok(WithCaps { reply, caps })
}

/// Reads what the channel received. `count` is the number of capabilities
/// that came with a reply, once they were taken.
fn read<'r, C: Channel, T, E>(
    chan: &'r C,
    minor: u16,
    count: Option<u8>,
    sent: Sent,
    decode: impl FnOnce(&mut Reader<'r>, &mut DecodeCx) -> Result<T, DecodeError>,
    errors: &Errors<'r, E>,
) -> Result<T, CallError<'r, E>> {
    match chan.received() {
        Received::Reply { body, caps } => {
            let caps = count.unwrap_or(caps);
            // More capabilities than a message carries is a reply no
            // decoder reads.
            if caps > MAX_CAPS {
                return Err(unusable(malformed()));
            }
            let mut cx = DecodeCx::new(minor, Mode::Tolerant, caps);
            decode_all(body, &mut cx, decode).map_err(|_| unusable(malformed()))
        }
        Received::Error(env) => Err(answered(error_of(env, minor, errors), sent)),
        Received::Unusable => Err(unusable(malformed())),
    }
}

/// Sends a one-way request.
pub fn send<'r, 'q, 'c, C: Channel, E>(
    chan: &mut C,
    m: &MethodInfo,
    opts: &CallOptions,
    encode: Encode<'_, 'q, 'c, C::Cap>,
) -> Result<(), CallError<'r, E>> {
    let (caps, minor) =
        prepare(chan, m, opts, encode).map_err(|error| unsent(error, opts.again))?;
    let cx = EncodeCx::at(minor);
    let sent = chan.send(
        m.number,
        opts,
        &mut |w| encode(w, &cx, &mut Positions::new()),
        caps,
    );
    sent.map_err(|e| failed(e, opts.again))
}

/// Reads an error envelope as the interface's own error, a system error,
/// or a foreign one.
fn error_of<'r, E>(env: &'r [u8], minor: u16, errors: &Errors<'r, E>) -> CallError<'r, E> {
    let raw = match envelope::decode(env) {
        Ok(r) => r,
        Err(_) => return unusable(malformed()),
    };
    let key = raw.key;
    let kind = if key.interface == *errors.interface && key.major == errors.major {
        let mut cx = DecodeCx::new(minor, Mode::Tolerant, 0);
        match (errors.decode)(key.code, raw.detail, &mut cx) {
            Ok(e) => ErrorKind::App(e),
            Err(_) => ErrorKind::Foreign(raw.clone()),
        }
    } else if key.interface == rpc::ID && key.major == rpc::MAJOR {
        // aspis.rpc's minor is its own; read at the newest this runtime
        // knows.
        let mut cx = DecodeCx::new(rpc::MINOR, Mode::Tolerant, 0);
        match RpcError::decode(key.code, raw.detail, &mut cx) {
            Ok(e) => ErrorKind::Rpc(e),
            Err(_) => ErrorKind::Foreign(raw.clone()),
        }
    } else {
        ErrorKind::Foreign(raw.clone())
    };
    CallError {
        outcome: raw.outcome,
        disposition: raw.disposition,
        kind,
        raw: Some(raw),
        sent: None,
    }
}

// ---- Servers ---------------------------------------------------------------

/// What a session's server fixed when it made the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    pub minor: u16,
    /// The bind came through a network server.
    pub remote: bool,
}

/// One request, as a dispatcher receives it.
#[derive(Debug)]
pub struct Request<'a, C> {
    pub method: u16,
    pub body: &'a [u8],
    /// The body's capabilities, in list order. The runtime leaves out a
    /// spilled body's memory object. The dispatcher only reads them: after
    /// it returns, the runtime deletes each [`CapIn::Slot`] that the method
    /// didn't keep, a refused request's included, and never touches a
    /// [`CapIn::Own`], which holds no slot.
    pub caps: &'a [CapIn<C>],
    pub session: SessionState,
    /// The badge the request came with, which the runtime reads from the
    /// IPC receive: the session locally, or the faulting thread or memory
    /// object in a message the kernel sends ("Messages the kernel sends").
    /// A runtime with none, such as a proxy's, passes 0.
    pub badge: u64,
    /// The request ID, which only the kernel's requests have as all zeros
    /// (ADR 0071, rule 1).
    pub request_id: [u8; 16],
    /// The request's deadline, in the node's virtual count. None where the
    /// header holds 0.
    pub deadline: Option<u64>,
}

impl<'a, C> Request<'a, C> {
    /// What the method sees of the request besides its parameters.
    pub fn cx(&self) -> Ctx<'a, C> {
        Ctx {
            session: self.session,
            caps: self.caps,
            badge: self.badge,
            request_id: self.request_id,
            deadline: self.deadline,
        }
    }
}

/// What a server's method sees besides its parameters.
#[derive(Debug)]
pub struct Ctx<'a, C> {
    pub session: SessionState,
    pub caps: &'a [CapIn<C>],
    /// The request's badge, as [`Request::badge`].
    pub badge: u64,
    /// As [`Request::request_id`].
    pub request_id: [u8; 16],
    /// As [`Request::deadline`]. A call the method makes takes it by
    /// default ([`Deadline::Inherit`]).
    pub deadline: Option<u64>,
}

impl<'a, C> Ctx<'a, C> {
    /// The received capability a parameter names.
    pub fn cap(&self, r: CapRef) -> Option<&'a CapIn<C>> {
        self.caps.get(usize::from(r.0))
    }
}

/// What a dispatcher, or the runtime around it, refuses before dispatch:
/// nothing ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NoSuchMethod {
        method: u16,
        session_minor: u16,
        since_minor: Option<u16>,
    },
    FieldTooNew(Tags),
    ValueTooNew {
        since: u16,
    },
    LocalOnly,
    CapabilityRights {
        position: u8,
        missing: Rights,
    },
    Malformed,
    /// The runtime's: the header's protocol version isn't one it speaks.
    ProtocolUnsupported {
        highest: u8,
    },
    /// The runtime's: the message is over a size limit.
    TooLarge {
        limit: u32,
    },
    /// The runtime's: the badge is no live session's.
    SessionEnded(rpct::SessionEnd),
    /// The runtime's: the bind didn't grant the method (ADR 0072, rule 3).
    MethodNotGranted,
    /// The runtime's: a duplicate of a running request, or a full reply
    /// cache (ADR 0071, rules 3 and 4). The client may try again with the
    /// same request ID after `retry_after` nanoseconds.
    Overloaded {
        retry_after: Option<u64>,
    },
    /// The runtime's: the request's deadline had passed when it arrived.
    /// It answers `overloaded`, with the advice not to retry, since no
    /// valid retry can arrive after the deadline (ADR 0071, rule 5).
    Late,
    /// The runtime's: the request ID came before with another request (ADR
    /// 0071, rule 2).
    RequestIdConflict,
    /// The runtime's: a per-session or per-server limit.
    ResourceLimit {
        limit: rpct::LimitKind,
        maximum: u32,
    },
    /// The runtime's, to `stream_next`: the position is older than the
    /// server keeps.
    StreamExpired {
        oldest: Option<u64>,
    },
    /// The runtime's, to a protocol method that names a stream the session
    /// doesn't have.
    NoSuchStream,
}

impl Refusal {
    /// Whether and how to retry: the error's own advice, but for
    /// [`Refusal::Late`].
    pub fn disposition(&self) -> Disposition {
        match self {
            Refusal::Late => Disposition::NONE,
            r => r.error().disposition(),
        }
    }

    /// When to try again, in nanoseconds.
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Refusal::Overloaded { retry_after } => *retry_after,
            _ => None,
        }
    }

    /// The refusal as an `aspis.rpc` error.
    pub fn error(&self) -> RpcError<'_> {
        let u = Unknown::default;
        match self {
            Refusal::NoSuchMethod {
                method,
                session_minor,
                since_minor,
            } => RpcError::NoSuchMethod(detail::NoSuchMethod {
                method: *method,
                session_minor: *session_minor,
                since_minor: *since_minor,
                unknown_: u(),
            }),
            Refusal::FieldTooNew(tags) => RpcError::FieldTooNew(detail::FieldTooNew {
                tags: Seq::Slice(tags.as_slice()),
                unknown_: u(),
            }),
            Refusal::ValueTooNew { since } => RpcError::ValueTooNew(detail::ValueTooNew {
                since_minor: *since,
                unknown_: u(),
            }),
            Refusal::LocalOnly => RpcError::LocalOnly(detail::LocalOnly { unknown_: u() }),
            Refusal::CapabilityRights { position, missing } => {
                capability_rights(*position, *missing)
            }
            Refusal::Malformed => malformed(),
            Refusal::ProtocolUnsupported { highest } => {
                RpcError::ProtocolUnsupported(detail::ProtocolUnsupported {
                    highest: *highest,
                    unknown_: u(),
                })
            }
            Refusal::TooLarge { limit } => RpcError::TooLarge(detail::TooLarge {
                limit: *limit,
                unknown_: u(),
            }),
            Refusal::SessionEnded(reason) => RpcError::SessionEnded(detail::SessionEnded {
                reason: *reason,
                unknown_: u(),
            }),
            Refusal::MethodNotGranted => {
                RpcError::MethodNotGranted(detail::MethodNotGranted { unknown_: u() })
            }
            Refusal::Overloaded { .. } | Refusal::Late => {
                RpcError::Overloaded(detail::Overloaded { unknown_: u() })
            }
            Refusal::RequestIdConflict => {
                RpcError::RequestIdConflict(detail::RequestIdConflict { unknown_: u() })
            }
            Refusal::ResourceLimit { limit, maximum } => {
                RpcError::ResourceLimit(detail::ResourceLimit {
                    limit: *limit,
                    maximum: *maximum,
                    unknown_: u(),
                })
            }
            Refusal::StreamExpired { oldest } => RpcError::StreamExpired(detail::StreamExpired {
                oldest: *oldest,
                unknown_: u(),
            }),
            Refusal::NoSuchStream => RpcError::NoSuchStream(detail::NoSuchStream { unknown_: u() }),
        }
    }
}

/// A server's side of one call.
pub trait Responder: CapOps {
    /// The kernel's identify operation on a received capability, by its
    /// position in the list (L41). Never asked of one that came unwrapped
    /// ([`CapIn::Own`]), which is in no slot.
    fn identify(&mut self, index: u8) -> Option<Identity<'static>>;
    /// Checks a received capability that came unwrapped ([`CapIn::Own`])
    /// against its parameter's type. The error is the rights it lacks.
    ///
    /// A runtime with badges of its own looks the badge up, and refuses one
    /// that no live session has, or whose session is of another interface.
    /// By default any badge passes as a session.
    fn check_own(&mut self, index: u8, ty: &CapType) -> Result<(), Rights> {
        let _ = index;
        ty.check(Some(Identity::OWN))
    }
    /// Sends the reply body (a stream method's opening reply included).
    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Self::Cap>,
    );
    /// Sends an error envelope with these fields and this detail
    /// ([`envelope::encode`]). A cause in them is a valid envelope.
    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    );
    /// Sends a refusal, as its `aspis.rpc` error.
    fn refuse(&mut self, r: &Refusal) {
        let e = r.error();
        let fields = envelope::Fields {
            outcome: Outcome::Refused,
            disposition: r.disposition(),
            key: e.key(),
            cause: None,
            retry_after: r.retry_after(),
        };
        self.error(&fields, &mut |w| e.encode_detail(w, &EncodeCx::ANY));
    }
}

/// A server method's error, with what its envelope says besides.
#[derive(Debug, Clone, PartialEq)]
pub struct Fail<'a, E> {
    pub kind: FailKind<'a, E>,
    /// When the client may try again, in nanoseconds.
    pub retry_after: Option<u64>,
    /// The envelope of an error from a call the method made ("Outcomes").
    /// Octets that aren't an envelope are left out.
    pub cause: Option<&'a [u8]>,
}

/// Which error a server method returns.
#[derive(Debug, Clone, PartialEq)]
pub enum FailKind<'a, E> {
    /// The interface's own.
    App(E),
    /// A system error, such as `internal` or `no_memory`.
    Rpc(RpcError<'a>),
}

impl<'a, E> Fail<'a, E> {
    fn new(kind: FailKind<'a, E>) -> Self {
        Fail {
            kind,
            retry_after: None,
            cause: None,
        }
    }

    /// One of the interface's own errors.
    pub fn app(e: E) -> Self {
        Fail::new(FailKind::App(e))
    }

    /// A system error.
    pub fn rpc(e: RpcError<'a>) -> Self {
        Fail::new(FailKind::Rpc(e))
    }

    /// Says when the client may try again, in nanoseconds.
    pub fn after(mut self, nanoseconds: u64) -> Self {
        self.retry_after = Some(nanoseconds);
        self
    }

    /// Names the error of a call the method made as the cause. One that the
    /// method's own runtime made, such as a kernel result, has no envelope
    /// and leaves no cause.
    pub fn because<X>(mut self, e: &CallError<'a, X>) -> Self {
        self.cause = e.raw.as_ref().map(|r| r.octets);
        self
    }
}

fn capability_rights(position: u8, missing: Rights) -> RpcError<'static> {
    RpcError::CapabilityRights(detail::CapabilityRights {
        position,
        missing: missing.bits(),
        unknown_: Unknown::default(),
    })
}

/// A dispatcher's checks before dispatch, and the request decoded.
pub fn accept<'a, C, R: Responder + ?Sized, T>(
    req: &Request<'a, C>,
    resp: &mut R,
    m: &MethodInfo,
    kernel_called: bool,
    decode: impl FnOnce(&mut Reader<'a>, &mut DecodeCx) -> Result<T, DecodeError>,
) -> Result<T, Refusal> {
    let s = req.session;
    if !kernel_called {
        if m.since > s.minor {
            return Err(Refusal::NoSuchMethod {
                method: m.number,
                session_minor: s.minor,
                since_minor: Some(m.since),
            });
        }
        if m.local && s.remote {
            return Err(Refusal::LocalOnly);
        }
    }
    let caps = u8::try_from(req.caps.len())
        .ok()
        .filter(|&n| n <= MAX_CAPS)
        .ok_or(Refusal::Malformed)?;
    let mode = if kernel_called {
        Mode::Tolerant
    } else {
        Mode::Strict
    };
    let mut cx = DecodeCx::new(s.minor, mode, caps);
    let v = decode_all(req.body, &mut cx, decode).map_err(|e| match e {
        DecodeError::Malformed => Refusal::Malformed,
        DecodeError::FieldTooNew(t) => Refusal::FieldTooNew(t),
    })?;
    if kernel_called {
        return Ok(v);
    }
    if let Some(since) = cx.value_too_new() {
        return Err(Refusal::ValueTooNew { since });
    }
    for (i, cap) in (0..caps).zip(req.caps) {
        let Some(ty) = cx.cap_type(i) else {
            continue;
        };
        let checked = match cap {
            CapIn::Slot(_) => ty.check(resp.identify(i)),
            CapIn::Own(_) => resp.check_own(i, ty),
        };
        if let Err(missing) = checked {
            return Err(Refusal::CapabilityRights {
                position: i,
                missing,
            });
        }
    }
    Ok(v)
}

/// Sends a reply with its capabilities. A reply that won't encode, or
/// whose capabilities can't be sent, becomes a failed error, whatever the
/// outcome of what stopped it: the method ran. A capability it couldn't get
/// may come with an error that says "refused, retry later", which is about
/// that capability. It mustn't make the client send the call again.
pub fn reply<'q, 'c, R: Responder + ?Sized>(resp: &mut R, encode: Encode<'_, 'q, 'c, R::Cap>) {
    match outgoing(resp, Deadline::Inherit, &EncodeCx::ANY, encode) {
        Ok(caps) => resp.reply(
            &mut |w| encode(w, &EncodeCx::ANY, &mut Positions::new()),
            caps,
        ),
        Err(e) => {
            let e = match e.error {
                RpcError::Malformed(_) | RpcError::FieldTooNew(_) | RpcError::ValueTooNew(_) => {
                    RpcError::Internal(detail::Internal {
                        unknown_: Unknown::default(),
                    })
                }
                e => e,
            };
            let fields = envelope::Fields {
                outcome: Outcome::Failed,
                disposition: Disposition::NONE,
                key: e.key(),
                cause: None,
                retry_after: None,
            };
            resp.error(&fields, &mut |w| e.encode_detail(w, &EncodeCx::ANY));
        }
    }
}

/// Answers a message the kernel sent, which resumes the thread it is about.
/// No error reply is ever sent, since that would resume it too ("Messages
/// the kernel sends"): a reply that won't encode sends nothing.
pub fn resume<'q, 'c, R: Responder + ?Sized>(resp: &mut R, encode: Encode<'_, 'q, 'c, R::Cap>) {
    if let Ok(caps) = outgoing(resp, Deadline::Inherit, &EncodeCx::ANY, encode) {
        resp.reply(
            &mut |w| encode(w, &EncodeCx::ANY, &mut Positions::new()),
            caps,
        );
    }
}

/// Sends a server method's error. A system error keeps its outcome only
/// when it is refused or failed: a server sends nothing else ("Outcomes").
pub fn fail<R: Responder + ?Sized, E: AppError>(resp: &mut R, f: Fail<'_, E>) {
    let cause = f.cause.filter(|c| envelope::decode(c).is_ok());
    match &f.kind {
        FailKind::App(e) => send_error(resp, e, f.retry_after, cause),
        FailKind::Rpc(e) => send_error(resp, e, f.retry_after, cause),
    }
}

fn send_error<R: Responder + ?Sized, E: AppError>(
    resp: &mut R,
    e: &E,
    retry_after: Option<u64>,
    cause: Option<&[u8]>,
) {
    let fields = envelope::Fields {
        outcome: match e.outcome() {
            Outcome::Refused => Outcome::Refused,
            _ => Outcome::Failed,
        },
        disposition: e.disposition(),
        key: e.key(),
        cause,
        retry_after,
    };
    resp.error(&fields, &mut |w| e.encode_detail(w, &EncodeCx::ANY));
}
