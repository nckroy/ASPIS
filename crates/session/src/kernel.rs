// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel, as this crate uses it: the [`Kernel`] trait, [`Rt`], which
//! makes the calls through `aspis-rt`, and what each result of a call means
//! ([`stopped`]; docs/design/call-language.md, "Kernel results").
//!
//! The trait has one method for each operation, takes and returns plain
//! values, and holds no policy. Tests have a kernel of their own behind it
//! (the `testing` module).

use core::{fmt::Debug, marker::PhantomData};

use aspis_call::{
    MAX_INLINE,
    client::{Slots, Stopped},
};
use aspis_interfaces::aspis::kernel::{
    cnode::v1 as cnode, endpoint::v1 as endpoint, eventcount::v1 as eventcount, reply::v1 as reply,
};
use aspis_rt::{
    buffer::{Page, Serving},
    cspace,
    identify::identify,
    ipc::Delivered,
    kernel::{CNode, Endpoint, Eventcount, Memory, Reply},
    slots::CSlot,
    time,
    window::{self, CopyError},
};
use idl_rt::{
    cap::Rights,
    error::{CallError, ErrorKind, LocalError, Outcome, RpcError},
    kernel::{Bounded, Bytes, Slot},
    meta::Identity,
    rpc::v1::{errors::detail, types::IndeterminateCause},
    view::Unknown,
};

use crate::space::Three;

/// A deadline that has always passed. A send with it goes to a receiver that
/// waits at that moment, or not at all ([`Kernel::send`]).
pub const AT_ONCE: u64 = 1;

/// The capabilities that a message carries, in list order.
pub type Caps = Slots<CSlot>;

/// Why a receive brought nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    /// The deadline came first. Nothing was received, and the reply object
    /// is free.
    TimedOut,
    /// The thread was canceled.
    Canceled,
    /// The endpoint was destroyed while the thread received.
    EndpointGone,
    /// The capability of the endpoint or of the reply object is gone. The
    /// kernel looks before it does anything, so [`Kernel::reply_recv`] sent
    /// no answer.
    NoCapability,
    /// Of [`Kernel::reply_recv`] on a calls-only endpoint: the answer had no
    /// caller, and nothing was received. The reply object is free.
    NoCaller,
    /// The reply object still holds a call.
    Busy,
    /// Anything else, which is a mistake of the server's or of the kernel's.
    Other,
}

/// Why a reply reached nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// The message was a plain send, or its caller stopped waiting. The
    /// reply object is free.
    NoCaller,
    /// Anything else, which is a bug: the reply object still holds the call.
    Other,
}

/// Why a wait for an eventcount ended before the count was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitError {
    TimedOut,
    Canceled,
    /// The eventcount is gone, or was never one that the thread may read.
    Other,
}

/// The kernel operations of one thread.
///
/// Every slot a method names is one of the thread's own process. The kernel
/// makes a long operation that it stopped halfway again by itself, so each of
/// these is done when it returns.
pub trait Kernel: Clone {
    /// The mark that the thread serves a request ([`Kernel::serve`]).
    type Serving;
    /// What copies octets out of memory that somebody else controls.
    type Copier: Debug;
    /// A mapping of the process's own memory, through which it writes.
    type Window: Debug;

    /// The node's virtual count.
    fn now(&self) -> u64;
    /// Waits until the count reaches `count`. False when something ended the
    /// wait before.
    fn sleep_until(&self, count: u64) -> bool;

    /// Calls on an endpoint capability, and waits for the answer.
    ///
    /// An `Err` says what [`Stopped`] does of whether the server had the
    /// message. An answer that came but can't be read is **not** an `Err`:
    /// it is an empty [`Delivered`], after which any of the receive slots may
    /// be full ([`call_result`]).
    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped>;
    /// Sends one way, and waits until a receiver has the message. With a
    /// deadline that has passed, such as [`AT_ONCE`], it goes only to a
    /// receiver that waits now, and otherwise fails with
    /// [`Stopped::TimedOutBefore`].
    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped>;
    /// Sends one way if a receiver waits. Nobody learns whether one did: the
    /// kernel says so of neither case.
    fn nb_send(&self, on: CSlot, message: &[u8]);

    /// Receives on an endpoint, with a reply object for a call. With a
    /// deadline that has passed it takes only what waits already. The kernel
    /// refuses a deadline on an endpoint that is for calls only
    /// (`endpoint/set_calls_only`), as [`RecvError::Other`].
    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError>;
    /// Answers the call that a reply object holds. `Ok` says that the
    /// caller's wait ended with this message, and nothing undoes that.
    fn reply(&self, reply: CSlot, message: &[u8], caps: &Caps) -> Result<(), ReplyError>;
    /// Answers, then receives. On an endpoint that is marked calls-only it
    /// says [`RecvError::NoCaller`] when the answer reached nobody, and doesn't
    /// receive (ADR 0054, rule 2). On any other it doesn't say. A receive that
    /// ends with [`RecvError::Canceled`] or [`RecvError::EndpointGone`] comes
    /// after the answer. After any other error the reply object may still hold
    /// the call. The kernel copies the answer's
    /// capabilities before it receives, so what comes finds them in their
    /// slots still.
    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError>;

    /// Whether an endpoint is marked calls-only (ADR 0054, rule 2). None
    /// when the kernel refused, as it does without the read right.
    fn calls_only(&self, on: CSlot) -> Option<bool>;

    /// Copies the unbadged endpoint capability in `from` into the empty slot
    /// `to`, with this badge and every right that `from` has. Badge 0 is
    /// refused: the kernel would make an unbadged copy of it.
    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError>;
    /// Copies what is in `from` into the empty slot `to`, as its child. The
    /// copy has those of `rights` that `from` has: the kernel leaves out the
    /// others and doesn't say so.
    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError>;
    /// Moves what is in `from` into the empty slot `to`, with its place in
    /// the derivation tree.
    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError>;
    /// Deletes whatever derives from what is in the slot. False when the
    /// kernel refused.
    fn revoke(&self, slot: CSlot) -> bool;
    /// Empties the slot, which may be empty already. False when the kernel
    /// refused.
    fn delete(&self, slot: CSlot) -> bool;
    /// Cancels the sends that are queued under the badge of an endpoint
    /// capability with every right. False when the kernel refused.
    fn cancel_badged_sends(&self, on: CSlot) -> bool;
    /// What is in the slot. None: nothing is.
    fn identify(&self, slot: CSlot) -> Option<Identity<'static>>;

    /// Adds one to an eventcount. False when the kernel refused.
    fn advance(&self, eventcount: CSlot) -> bool;
    /// An eventcount's count. None when the kernel refused.
    fn count(&self, eventcount: CSlot) -> Option<u64>;
    /// Waits until an eventcount reaches `target`, and returns its count.
    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError>;

    /// The deadline of the request that the thread serves.
    fn served_deadline(&self) -> Option<u64>;
    /// Says that the thread serves a request with this deadline, until what
    /// it returns is dropped. Those nest.
    fn serve(&self, deadline: Option<u64>) -> Self::Serving;

    /// Fills `out` with the octets of the memory object in `from`, from octet
    /// `offset`. After an error, `out` is all zeros. `go_on` is asked before
    /// each piece, and ends the copy by returning false. The object's owner
    /// may do anything to it meanwhile, and the thread never faults
    /// ([`window::Copier::copy`]).
    fn copy_out(
        &self,
        copier: &mut Self::Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError>;
    /// The most octets that a copier copies at once, wherever they start. 0
    /// once it has lost its area.
    fn longest(&self, copier: &Self::Copier) -> u64;
    /// Writes octets through a window, from octet `offset` of it. False when
    /// they don't lie inside, and then it wrote nothing. It is no kernel
    /// call: a page that isn't there yet is the job's to give, and a mapping
    /// that is gone faults.
    fn write(&self, window: &Self::Window, offset: u64, data: &[u8]) -> bool;
    /// Reads octets through a window, from octet `offset` of it. False when
    /// they don't lie inside. It is no kernel call either.
    fn read(&self, window: &Self::Window, offset: u64, out: &mut [u8]) -> bool;
    /// A window's length in octets.
    fn window_len(&self, window: &Self::Window) -> u64;
}

pub(crate) fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// `aspis.rpc`'s `internal`, with this outcome.
pub(crate) fn internal(outcome: Outcome) -> LocalError {
    LocalError {
        outcome,
        error: RpcError::Internal(detail::Internal {
            unknown_: unknown(),
        }),
    }
}

/// The server has too much to do for this, and nothing was done.
pub(crate) fn overloaded() -> LocalError {
    let d = detail::Overloaded {
        unknown_: unknown(),
    };
    let error = RpcError::Overloaded(d);
    LocalError {
        outcome: Outcome::Refused,
        error,
    }
}

/// The limit of a wait passed.
pub(crate) fn deadline_passed(outcome: Outcome) -> LocalError {
    let d = detail::DeadlinePassed {
        unknown_: unknown(),
    };
    let error = RpcError::DeadlinePassed(d);
    LocalError { outcome, error }
}

/// The thread was canceled while it waited.
pub(crate) fn canceled(outcome: Outcome) -> LocalError {
    let d = detail::Canceled {
        unknown_: unknown(),
    };
    let error = RpcError::Canceled(d);
    LocalError { outcome, error }
}

/// What came can't be read, or breaks a rule.
pub(crate) fn malformed(outcome: Outcome) -> LocalError {
    let d = detail::Malformed {
        unknown_: unknown(),
    };
    let error = RpcError::Malformed(d);
    LocalError { outcome, error }
}

/// What a body too long for a message gets, when there is no memory to put
/// it in.
pub(crate) fn too_large() -> LocalError {
    longer_than(MAX_INLINE as u64)
}

/// What a body of more octets than this gets.
pub(crate) fn longer_than(limit: u64) -> LocalError {
    LocalError {
        outcome: Outcome::Refused,
        error: RpcError::TooLarge(detail::TooLarge {
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            unknown_: unknown(),
        }),
    }
}

/// An error of the endpoint's calls.
pub type EndpointError = CallError<'static, endpoint::errors::Error<'static>>;

/// What an error of a call on a session means, for `endpoint/call` and
/// `endpoint/send`. None when something came back that can't be read.
///
/// `aspis-rt` says by the **outcome** whether the message was delivered: a
/// timeout before and one after have the same code.
///
/// | Result | [`Stopped`] | The caller's outcome |
/// |---|---|---|
/// | timed out or canceled, not delivered | `TimedOutBefore`, `CanceledBefore` | unreachable |
/// | timed out or canceled, delivered | `TimedOutAfter`, `CanceledAfter` | indeterminate |
/// | object destroyed, delivered | `ServerExited` | indeterminate |
/// | object destroyed, not delivered; the capability is gone | `session_ended` | unreachable |
/// | the endpoint's own errors | `internal` | refused |
/// | a message that the kernel can't carry | `malformed` | refused |
/// | a library without the method | its own error | refused |
/// | a status that the library doesn't know | `internal` | indeterminate |
///
/// The endpoint's own errors, such as a missing right, come before delivery,
/// so nothing ran. Of a status it doesn't know, the library doesn't say
/// whether it came after, so this promises nothing. Nor does it of anything
/// that no library returns today.
pub fn stopped(e: EndpointError) -> Option<Stopped> {
    let after = e.outcome == Outcome::Indeterminate;
    let refused = e.outcome == Outcome::Refused;
    let other = |outcome, error| Stopped::Other(LocalError { outcome, error });
    let lost = Stopped::Other(internal(Outcome::Indeterminate));
    Some(match e.kind {
        ErrorKind::Rpc(RpcError::DeadlinePassed(_)) if after => Stopped::TimedOutAfter,
        ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => Stopped::TimedOutBefore,
        ErrorKind::Rpc(RpcError::Canceled(_)) if after => Stopped::CanceledAfter,
        ErrorKind::Rpc(RpcError::Canceled(_)) => Stopped::CanceledBefore,
        ErrorKind::Rpc(RpcError::Indeterminate(d))
            if d.cause == IndeterminateCause::SERVER_EXITED =>
        {
            Stopped::ServerExited
        }
        ErrorKind::Rpc(error @ RpcError::SessionEnded(_)) if !after => {
            other(Outcome::Unreachable, error)
        }
        // Nothing was sent: too long for a message, or a library that lacks
        // the call.
        ErrorKind::Rpc(
            error @ (RpcError::Malformed(_)
            | RpcError::VersionUnsupported(_)
            | RpcError::NoSuchMethod(_)),
        ) if refused => other(Outcome::Refused, error),
        // `aspis-rt`'s own, about what a call returned.
        ErrorKind::Rpc(RpcError::Internal(_)) if after => return None,
        ErrorKind::App(_) if refused => Stopped::Other(internal(Outcome::Refused)),
        _ => lost,
    })
}

/// What `endpoint/call` came to.
///
/// **An answer that can't be read is an answer**, and here an empty one. The
/// server has forgotten it by now. As an error, it would let the same request
/// ID go again, and the method would run twice. No answer of the protocol is
/// empty, so the channel finds it malformed, and spends the ID.
pub fn call_result(
    r: Result<endpoint::plain::Delivery, EndpointError>,
) -> Result<Delivered, Stopped> {
    match r {
        Ok(d) => Ok(delivered(d)),
        Err(e) => stopped(e).map_or(Ok(Delivered::default()), Err),
    }
}

/// What `endpoint/send` came to. It brings no answer, so a result that can't
/// be read says nothing.
pub fn send_result(r: Result<(), EndpointError>) -> Result<(), Stopped> {
    r.map_err(|e| stopped(e).unwrap_or(Stopped::Other(internal(Outcome::Indeterminate))))
}

/// What a receive on an endpoint came to.
pub fn recv_result(
    r: Result<endpoint::plain::Delivery, EndpointError>,
) -> Result<Delivered, RecvError> {
    use endpoint::errors::Error;
    match r {
        Ok(d) => Ok(delivered(d)),
        Err(e) => Err(match e.kind {
            ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => RecvError::TimedOut,
            ErrorKind::Rpc(RpcError::Canceled(_)) => RecvError::Canceled,
            ErrorKind::App(Error::ObjectDestroyed(_)) => RecvError::EndpointGone,
            ErrorKind::App(Error::InvalidCapability(_)) => RecvError::NoCapability,
            ErrorKind::App(Error::NoCaller(_)) => RecvError::NoCaller,
            ErrorKind::App(Error::Busy(_)) => RecvError::Busy,
            _ => RecvError::Other,
        }),
    }
}

fn delivered(d: endpoint::plain::Delivery) -> Delivered {
    Delivered {
        label: d.label,
        data: d.data,
        transferred: d.transferred,
        unwrapped: d.unwrapped,
        badges: d.badges,
        advance: d.advance,
        badge: d.badge,
    }
}

/// Whether a result shows that the kernel and the library agree on the
/// kernel's statuses. The runtime goes on safely when they don't, and a
/// debug build stops.
fn in_step<T>(r: &Result<T, Stopped>) -> bool {
    !matches!(r, Err(Stopped::Other(e)) if e.outcome == Outcome::Indeterminate)
}

/// The calling thread's kernel, through `aspis-rt`. It isn't `Send`: another
/// thread has another IPC buffer.
#[derive(Debug, Clone, Copy)]
pub struct Rt(PhantomData<*const ()>);

impl Rt {
    /// None on a thread with no IPC buffer, or in a process whose root CNode
    /// isn't recorded: no call could be made. A thread that `aspis-rt`
    /// started has both.
    pub fn new() -> Option<Rt> {
        Page::current()?;
        cspace::root()?;
        Some(Rt(PhantomData))
    }
}

/// The octets and the capability addresses of a message, as `aspis-rt` takes
/// them. None for more octets than a message carries.
fn message(octets: &[u8], caps: &Caps) -> Option<(Bytes<960>, Bounded<u64, 3>)> {
    let mut addresses = Bounded::new();
    for c in caps.iter().flatten() {
        addresses.push(c.address).ok()?;
    }
    Some((Bytes::from_slice(octets)?, addresses))
}

fn endpoint_message(octets: &[u8], caps: &Caps) -> Result<endpoint::plain::Message, Stopped> {
    let too_long = malformed(Outcome::Refused);
    let (data, caps) = message(octets, caps).ok_or(Stopped::Other(too_long))?;
    Ok(endpoint::plain::Message {
        label: 0,
        data,
        caps,
    })
}

fn node(s: CSlot) -> CNode {
    CNode::from(Slot(s.root))
}

fn on_endpoint(s: CSlot) -> Endpoint {
    Endpoint::from(Slot(s.address))
}

fn on_eventcount(s: CSlot) -> Eventcount {
    Eventcount::from(Slot(s.address))
}

/// A CNode operation that failed changed nothing, and says why only to a
/// debugger: the runtime can do nothing about any of the reasons.
fn changed<E>(r: Result<(), CallError<'static, E>>) -> Result<(), LocalError> {
    r.map_err(|_| internal(Outcome::Refused))
}

impl Kernel for Rt {
    type Serving = Option<Serving>;
    type Copier = window::Copier;
    type Window = window::Rw;

    fn now(&self) -> u64 {
        let now = time::now();
        debug_assert!(now.is_ok(), "the library has no clock");
        // Without a clock, every deadline has passed.
        now.unwrap_or(u64::MAX)
    }

    fn sleep_until(&self, count: u64) -> bool {
        time::sleep_until(time::Deadline::at(count)).is_ok()
    }

    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        let m = endpoint_message(message, caps)?;
        let slots = receive.map(|s| endpoint_slot(&s));
        let r = endpoint::Calls::call(&on_endpoint(on), &m, &slots, deadline);
        let r = call_result(r);
        debug_assert!(in_step(&r), "a status that the library doesn't know");
        r
    }

    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        let m = endpoint_message(message, caps)?;
        let r = send_result(endpoint::Calls::send(&on_endpoint(on), &m, deadline));
        debug_assert!(in_step(&r), "a status that the library doesn't know");
        r
    }

    fn nb_send(&self, on: CSlot, message: &[u8]) {
        if let Ok(m) = endpoint_message(message, &[None; 3]) {
            let _ = endpoint::Calls::nb_send(&on_endpoint(on), &m);
        }
    }

    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError> {
        let slots = receive.map(|s| endpoint_slot(&s));
        let r = endpoint::Calls::recv(&on_endpoint(on), Slot(reply.address), &slots, deadline);
        recv_result(r)
    }

    fn reply(&self, reply: CSlot, octets: &[u8], caps: &Caps) -> Result<(), ReplyError> {
        let (data, caps) = message(octets, caps).ok_or(ReplyError::Other)?;
        let m = reply::plain::Message {
            label: 0,
            data,
            caps,
        };
        reply_result(reply::Calls::reply(&Reply::from(Slot(reply.address)), &m))
    }

    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError> {
        let m = endpoint_message(message, caps).map_err(|_| RecvError::Other)?;
        let slots = receive.map(|s| endpoint_slot(&s));
        let on = on_endpoint(on);
        let r = endpoint::Calls::reply_recv(&on, Slot(reply.address), &m, &slots, None);
        recv_result(r)
    }

    fn calls_only(&self, on: CSlot) -> Option<bool> {
        let r = endpoint::Calls::calls_only(&on_endpoint(on));
        r.ok().map(|r| r.marked)
    }

    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        if badge == 0 {
            return Err(internal(Outcome::Refused));
        }
        let all = cnode::types::Rights(aspis_call::port::ALL_RIGHTS.bits());
        let from = from.name();
        changed(cnode::Calls::mint(
            &node(to),
            to.index,
            to.depth,
            from,
            all,
            badge,
        ))
    }

    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        let rights = cnode::types::Rights(rights.bits());
        let from = from.name();
        changed(cnode::Calls::copy(
            &node(to),
            to.index,
            to.depth,
            from,
            rights,
        ))
    }

    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        let from = from.name();
        changed(cnode::Calls::r#move(&node(to), to.index, to.depth, from))
    }

    fn revoke(&self, slot: CSlot) -> bool {
        cnode::Calls::revoke(&node(slot), slot.index, slot.depth).is_ok()
    }

    fn delete(&self, slot: CSlot) -> bool {
        cnode::Calls::delete(&node(slot), slot.index, slot.depth).is_ok()
    }

    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        endpoint::Calls::cancel_badged_sends(&on_endpoint(on)).is_ok()
    }

    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        identify(slot.address).ok().flatten()
    }

    fn advance(&self, eventcount: CSlot) -> bool {
        eventcount::Calls::advance(&on_eventcount(eventcount)).is_ok()
    }

    fn count(&self, eventcount: CSlot) -> Option<u64> {
        eventcount::Calls::read(&on_eventcount(eventcount)).ok()
    }

    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        wait_result(eventcount::Calls::wait(
            &on_eventcount(eventcount),
            target,
            deadline,
        ))
    }

    fn served_deadline(&self) -> Option<u64> {
        Serving::deadline()
    }

    fn serve(&self, deadline: Option<u64>) -> Option<Serving> {
        let s = Serving::new(deadline);
        debug_assert!(s.is_some(), "the thread has lost its IPC buffer");
        s
    }

    fn copy_out(
        &self,
        copier: &mut window::Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        copier.copy(Memory::from(Slot(from.address)), offset, out, go_on)
    }

    fn longest(&self, copier: &window::Copier) -> u64 {
        copier.longest()
    }

    fn write(&self, window: &window::Rw, offset: u64, data: &[u8]) -> bool {
        window.write(offset, data)
    }

    fn read(&self, window: &window::Rw, offset: u64, out: &mut [u8]) -> bool {
        window.read(offset, out)
    }

    fn window_len(&self, window: &window::Rw) -> u64 {
        window.len()
    }
}

fn endpoint_slot(s: &CSlot) -> endpoint::plain::SlotName {
    let n = s.name();
    endpoint::plain::SlotName {
        cnode: n.cnode,
        index: n.index,
        depth: n.depth,
    }
}

/// What `reply/reply` came to.
pub fn reply_result(
    r: Result<(), CallError<'static, reply::errors::Error<'static>>>,
) -> Result<(), ReplyError> {
    r.map_err(|e| match e.kind {
        ErrorKind::App(reply::errors::Error::NoCaller(_)) => ReplyError::NoCaller,
        _ => ReplyError::Other,
    })
}

/// What `eventcount/wait` came to.
pub fn wait_result(
    r: Result<u64, CallError<'static, eventcount::errors::Error<'static>>>,
) -> Result<u64, WaitError> {
    r.map_err(|e| match e.kind {
        ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => WaitError::TimedOut,
        ErrorKind::Rpc(RpcError::Canceled(_)) => WaitError::Canceled,
        _ => WaitError::Other,
    })
}
