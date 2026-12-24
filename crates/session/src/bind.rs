// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Binder`], a client of `aspis.bind/1` (ADR 0072; docs/design/
//! call-language.md, "Binding"): it asks an object's manager for a session.
//!
//! **A bind grant isn't a session.** The binder closes nothing on it, and one
//! grant serves for many binds. Whoever holds the grant keeps it.
//!
//! **A bind says how long it waits.** A server whose thread has died leaves
//! its callers waiting, so [`Binder::bind`] takes an [`Until`], and a caller
//! that would wait for ever has to write that. The deadline of the request
//! that the thread serves bounds it all the same.
//!
//! **A bind that finds no room makes some.** A session that was dropped while
//! its server was slow may still be open there ([`crate::space`]). So when a
//! server refuses with `resource_limit`, the binder closes those of this grant
//! that the thread kept, for [`Timing::close`] at most and no longer than the
//! bind may wait, and asks once more if that ended any. It ends none that a
//! handle still has, and waits for no other grant's server.
//!
//! [`Timing::close`]: aspis_call::limits::Timing::close

use aspis_call::{MAX_INLINE, ids::close_deadline};
use aspis_interfaces::aspis::bind::v1::{self as bind, methods};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, WithCaps},
    error::{CallError, ErrorKind, RpcError},
    meta::InterfaceMeta,
    view::{Seq, Str, Unknown},
    wire::Id,
};

use crate::{
    kernel::Kernel,
    session::{Session, Until, close_kept},
    transport::Caller,
};

/// What a bind asks for.
#[derive(Debug, Clone, Copy)]
pub struct Want<'w> {
    /// The object's ID. None when the grant names the object, or when the
    /// server is the object.
    pub object: Option<Id>,
    /// The interface, at the major to speak, such as a binding's `META`.
    pub interface: &'w InterfaceMeta,
    /// The lowest minor that will do.
    pub minimum_minor: u16,
    /// The action groups to be allowed, at most eight. None asks for every
    /// method.
    pub groups: Option<&'w [Str<'w>]>,
    /// The client's name in the server's logs. It carries no authority.
    pub label: &'w str,
}

impl<'w> Want<'w> {
    /// All of an interface that the server itself is, at any minor.
    pub fn all(interface: &'w InterfaceMeta, label: &'w str) -> Want<'w> {
        Want {
            object: None,
            interface,
            minimum_minor: 0,
            groups: None,
            label,
        }
    }
}

/// Why a bind gave no session.
// By value, as every call's error is (crate docs).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum NotBound<'r> {
    /// The call failed. The server's refusals are `aspis.rpc`'s errors.
    Call(CallError<'r, bind::errors::Error<'r>>),
    /// The server gave a session that won't do, and the binder closed it.
    Short {
        /// The rights it lacks.
        missing: Rights,
        /// The minor that the server speaks, when that is below the minimum.
        below_minimum: Option<u16>,
    },
}

/// A client's end of a bind grant (module docs).
#[derive(Debug)]
pub struct Binder<'a, K: Kernel> {
    caller: Caller<'a, K>,
    client: bind::Client<Session<'a, K>>,
    grant: CSlot,
}

/// What a bind answers.
type Bound<'r> = WithCaps<methods::bind::Reply<'r>, CSlot>;

impl<'a, K: Kernel> Binder<'a, K> {
    /// Over the grant in this slot, which stays the caller's.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Binder {
            caller: caller.clone(),
            client: bind::Client {
                channel: Session::borrowed(caller, grant, bind::MINOR),
            },
            grant,
        }
    }

    /// Asks for a session, which is the caller's. It speaks the lower of the
    /// server's minor and the client's own.
    ///
    /// The session's capability and those of the answer to a call are the
    /// thread's slots, so the bind fails without a free one.
    pub fn bind(&mut self, want: &Want<'_>, until: Until) -> Result<Session<'a, K>, NotBound<'_>> {
        self.bind_with::<MAX_INLINE>(want, until)
    }

    /// The same, for a session whose requests may have `BUF` octets, header
    /// included. Those too long for a message need
    /// [`Session::set_long`] too.
    pub fn bind_with<const BUF: usize>(
        &mut self,
        want: &Want<'_>,
        until: Until,
    ) -> Result<Session<'a, K, BUF>, NotBound<'_>> {
        let req = || methods::bind::Request {
            object: want.object,
            interface: want.interface.id,
            major: want.interface.major,
            minimum_minor: want.minimum_minor,
            groups: want.groups.map(Seq::Slice),
            credentials: None,
            label: Str::Borrowed(want.label),
            unknown_: Unknown::default(),
        };
        let opts = CallOptions::new(until.deadline());
        match self.client.bind(&opts, req()) {
            Ok(b) => made(&self.caller, self.grant, want, b),
            Err(e) => {
                let full = matches!(e.kind, ErrorKind::Rpc(RpcError::ResourceLimit(_)));
                let again = full && make_room(&self.caller, self.grant, until);
                again
                    .then(|| ask_again(&self.caller, self.grant, want, &opts, req()))
                    .flatten()
                    .unwrap_or(Err(NotBound::Call(e)))
            }
        }
    }
}

/// Closes the sessions that the thread kept and that may be in this grant's way,
/// within the time of one operation's closes and of the bind. Says whether any
/// is closed.
fn make_room<K: Kernel>(caller: &Caller<'_, K>, grant: CSlot, until: Until) -> bool {
    let own = match until {
        Until::At(count) => Some(count),
        Until::Never => None,
    };
    let by = close_deadline(caller.kernel.now(), &caller.timing);
    let ends = [own, caller.kernel.served_deadline()];
    close_kept(caller, grant, ends.into_iter().flatten().fold(by, u64::min))
}

/// Binds once more. None when that gives no session either: the first
/// refusal then says why.
#[inline(never)]
fn ask_again<'a, K: Kernel, const BUF: usize>(
    caller: &Caller<'a, K>,
    grant: CSlot,
    want: &Want<'_>,
    opts: &CallOptions,
    req: methods::bind::Request<'_>,
) -> Option<Result<Session<'a, K, BUF>, NotBound<'static>>> {
    let channel: Session<'_, K> = Session::borrowed(caller, grant, bind::MINOR);
    let mut client = bind::Client { channel };
    let b = client.bind(opts, req).ok()?;
    Some(made(caller, grant, want, b))
}

/// The session that a bind gave, if it will do.
fn made<'a, 'r, K: Kernel, const BUF: usize>(
    caller: &Caller<'a, K>,
    grant: CSlot,
    want: &Want<'_>,
    WithCaps { reply, mut caps }: Bound<'_>,
) -> Result<Session<'a, K, BUF>, NotBound<'r>> {
    let minimum = want.minimum_minor;
    match caps.take_bound(reply.session, want.interface, minimum, reply.minor) {
        Ok((cap, minor)) => Ok(Session::new(caller, cap, minor).bound_through(grant)),
        Err(short) => {
            // Nobody else knows of this badge.
            if let Some(cap) = short.cap {
                let s: Session<'_, K> = Session::new(caller, cap, 0);
                drop(s.bound_through(grant));
            }
            Err(NotBound::Short {
                missing: short.missing,
                below_minimum: short.below_minimum,
            })
        }
    }
}
