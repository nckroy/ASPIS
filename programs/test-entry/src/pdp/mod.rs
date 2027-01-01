// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients of the policy decision point (C32; ADR 0092), who are
//! object managers to it. They ask about the realm of `programs/test-tree`, the
//! stand-in for the authorization service, and tell that which of its epochs to
//! serve. `std-programs/pdp-check/tests/stand_in.rs` asks the same on the host.
//!
//! Each behavior is a module, which panics if an answer isn't what
//! [`who::may_look`] says. Each wait has a bound.
//!
//! With the feature `enforce` there are also a manager that checks tokens and
//! its client, `p_shop` and `p_buys`, and people who use a node: its node
//! manager in `p_people`, and its name service in `p_names` (C39a). With
//! `chain` the first two are there for a realm of the real authorization
//! service too, `c_shop` and `c_buys`.

#[cfg(feature = "chain")]
pub mod c_buys;
#[cfg(feature = "chain")]
pub mod c_shop;
#[cfg(feature = "chain")]
pub mod names;
pub mod p_alive;
pub mod p_asks;
#[cfg(feature = "enforce")]
pub mod p_buys;
#[cfg(feature = "enforce")]
pub mod p_names;
#[cfg(feature = "enforce")]
pub mod p_people;
pub mod p_restores;
#[cfg(feature = "enforce")]
pub mod p_shop;
pub mod p_sizes;
pub mod restored;
#[cfg(feature = "enforce")]
pub mod shows;

use core::num::NonZeroU64;

use aspis_authzen::{Channel, Context, Decision, MAX_TEXT, Principal, Resource, Token};
use aspis_call::MAX_INLINE;
use aspis_interfaces::aspis::pdp::v1::{self as pdp, errors::Error, methods as m, types::Fault};
use aspis_object_id::ObjectId;
use aspis_rt::{handoff::InPlace, time, window::Copier};
use aspis_session::{Binder, Buffer, Long, NotBound, Rt, Session, Want};
use idl_rt::{
    channel::CallOptions,
    error::{CallError, RpcError},
    view::Unknown,
};

use crate::{Process, interfaces::org::example::orders::v1 as orders, sleep_ms, until_ms};

#[path = "../../../test-tree/src/largest.rs"]
pub mod largest;
#[path = "../../../test-tree/src/who.rs"]
pub mod who;

use who::{ITEM, LOOK, READ, may_look};

/// How long the clients wait for what the others have to do first: the longest
/// is a new run of the decision point, with all that it reads.
pub const WAIT_MS: u64 = 100_000;
/// The longest that one call may take.
const CALL_MS: u64 = 30_000;

/// The pages of the longest request or answer, with what is around it.
const PAGES: usize = MAX_TEXT / 4_096 + 1;
type Room = [u8; PAGES * 4_096];

/// A long answer, and a request while it is written.
static ANSWER: InPlace<Room> = InPlace::new([0; PAGES * 4_096]);
static REQUEST: InPlace<Room> = InPlace::new([0; PAGES * 4_096]);

/// What a manager says of its caller, from one epoch of the tree on.
fn context(from: u64) -> Context<'static> {
    Context {
        token: Some(Token {
            iss: "https://example.org",
            scopes: &[READ],
            exp: 4_000_000_000,
            acr: None,
            auth_time: None,
        }),
        channel: Channel::Local,
        min_epoch: NonZeroU64::new(from),
    }
}

/// An object, by its type and its ID.
#[derive(Clone, Copy)]
struct Thing(&'static str, ObjectId);

impl Resource for Thing {
    fn kind(&self) -> &str {
        self.0
    }

    fn id(&self) -> ObjectId {
        self.1
    }
}

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    /// The tree is too old, or older than the request asks for.
    Stale,
    /// The policies are being read, or the caller asked too much.
    Overloaded,
    Bad(Fault),
    /// The server gave up in the middle: it has no key any more.
    Internal,
    /// There is no session: its server has ended, or gives none now, or takes
    /// no call.
    Gone,
    /// It gives none to this client.
    Refused,
}

impl No {
    /// The refusal, and how many milliseconds later to try again.
    fn of<E>(e: &CallError<'_, E>, app: impl FnOnce(&E) -> No) -> (No, u64) {
        if let Some(e) = e.app() {
            return (app(e), 0);
        }
        let no = match e.rpc() {
            Some(RpcError::TreeTooStale(_)) => No::Stale,
            Some(RpcError::Overloaded(_)) => No::Overloaded,
            Some(RpcError::Internal(_)) => No::Internal,
            Some(RpcError::BindRefused(_)) => No::Refused,
            Some(
                RpcError::SessionEnded(_)
                | RpcError::Indeterminate(_)
                | RpcError::DeadlinePassed(_)
                // Its new run hasn't got this client's grant yet.
                | RpcError::NoSuchObject(_),
            ) => No::Gone,
            _ => panic!("the call failed: {:?} {:?}", e.outcome, e.rpc()),
        };
        let after = e.raw.as_ref().and_then(|e| e.retry_after);
        (no, after.unwrap_or(0) / 1_000_000)
    }
}

/// The interface's own error.
fn bad(e: &Error<'_>) -> No {
    match e {
        Error::BadRequest(bad) => No::Bad(bad.fault),
        e => panic!("an error that nobody knows: {e:?}"),
    }
}

/// The end of a wait.
pub struct By(u64);

impl By {
    pub fn ms(ms: u64) -> Self {
        match time::Deadline::after(ms * 1_000_000) {
            Ok(end) => Self(end.counts()),
            Err(e) => panic!("no clock: {e:?}"),
        }
    }

    pub fn is_over(&self) -> bool {
        now() >= self.0
    }
}

/// The node's count.
pub fn now() -> u64 {
    match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Which question.
#[derive(Clone, Copy)]
enum Method {
    One,
    Several,
    Subjects,
    Actions,
}

/// The name of a grant on the decision point, and the groups that it asks for.
type Grant = (&'static str, &'static [&'static str]);

/// The longest request of these clients, with its header.
const LONG: usize = 16 << 10;

/// A manager, with a session through one of its grants. Its requests may have
/// `BUF` octets with their header. Only one of a process's may have long ones.
struct Asker<'p, const BUF: usize = MAX_INLINE> {
    grant: Grant,
    session: Option<pdp::Client<Session<'p, Rt, BUF>>>,
    /// What long messages need, while no session has it.
    long: Option<Long<'p, Rt>>,
    /// When the last call came back, by the node's count: before a session
    /// that is gone is let go, which waits for its server's end.
    came_back: u64,
    /// How long a call may take. One to a server that has ended waits for its
    /// next run.
    call_ms: u64,
}

impl<'p, const BUF: usize> Asker<'p, BUF> {
    /// With no session yet.
    fn new(p: &mut Process<'p, '_>, grant: Grant) -> Self {
        let long = (BUF > MAX_INLINE).then(|| {
            let object = p.memory(PAGES as u64);
            let window = p.map(object, PAGES as u64);
            let out = match Buffer::new(&p.caller.kernel, p.caller.space, object, window) {
                Ok(out) => out,
                Err(e) => panic!("no buffer: {e:?}"),
            };
            let Some(answer) = ANSWER.take() else {
                panic!("somebody has the room for long answers");
            };
            Long {
                copier: Copier::new(p.addresses(PAGES as u64 + 1)),
                answer,
                out: Some(out),
            }
        });
        Self {
            grant,
            session: None,
            long,
            came_back: 0,
            call_ms: CALL_MS,
        }
    }

    /// Makes a session, if there is none.
    fn bind(&mut self, p: &Process<'p, '_>) -> Result<(), No> {
        if self.session.is_some() {
            return Ok(());
        }
        let (name, groups) = self.grant;
        let mut binder = Binder::new(p.caller, p.named(name));
        let groups = groups.iter().map(|g| (*g).into());
        let mut all = [const { idl_rt::view::Str::Borrowed("") }; 2];
        let n = groups.zip(&mut all).map(|(g, to)| *to = g).count();
        let want = Want {
            groups: all.get(..n),
            ..Want::all(&pdp::META, p.name)
        };
        let bound = binder.bind_with(&want, until_ms(self.call_ms));
        let mut channel = bound.map_err(|e| match e {
            NotBound::Call(e) => No::of(&e, |_| No::Gone).0,
            NotBound::Short { .. } => panic!("a session that lacks something"),
        })?;
        // A refusal says when to try again, up to 30 s later, and the runtime
        // would wait for that inside the call. These clients see each refusal.
        channel.set_auto_retries(0);
        channel.set_long(self.long.take());
        self.session = Some(pdp::Client { channel });
        Ok(())
    }

    fn forget(&mut self) {
        if let Some(mut session) = self.session.take() {
            self.long = session.channel.set_long(None);
        }
    }

    /// One call, and what `read` makes of its answer. A session that is gone is
    /// forgotten, and the next call makes another.
    fn once<T>(
        &mut self,
        p: &Process<'p, '_>,
        method: Method,
        text: &str,
        read: impl FnOnce(&str) -> T,
    ) -> Result<T, (No, u64)> {
        self.bind(p).map_err(|no| (no, 0))?;
        let Some(session) = &mut self.session else {
            return Err((No::Gone, 0));
        };
        let options = CallOptions::new(until_ms(self.call_ms).deadline());
        let unknown_ = Unknown::default();
        let request = text.into();
        macro_rules! ask {
            ($name:ident) => {
                (session.$name(&options, m::$name::Request { request, unknown_ }))
                    .map(|reply| read(&reply.answer))
                    .map_err(|e| No::of(&e, bad))
            };
        }
        let answer = match method {
            Method::One => ask!(evaluate),
            Method::Several => ask!(evaluations),
            Method::Subjects => ask!(search_subject),
            Method::Actions => ask!(search_action),
        };
        self.came_back = now();
        if let Err((No::Gone | No::Internal, _)) = answer {
            self.forget();
        }
        answer
    }

    /// The same, again and again until there is an answer: while there is no
    /// tree that is new enough, no policies, or no server.
    fn until_answered<T>(
        &mut self,
        p: &Process<'p, '_>,
        method: Method,
        text: &str,
        mut read: impl FnMut(&str) -> T,
    ) -> T {
        let by = By::ms(WAIT_MS);
        let mut last = None;
        while !by.is_over() {
            match self.once(p, method, text, &mut read) {
                Ok(answer) => return answer,
                Err((no @ (No::Bad(_) | No::Refused), _)) => panic!("the question: {no:?}"),
                Err((no, after)) => {
                    last = Some(no);
                    sleep_ms(after.clamp(50, 1_000));
                }
            }
        }
        panic!("no answer in {WAIT_MS} ms: {last:?}");
    }

    /// Whether this principal may look at this thing, by a tree that is at
    /// least as new as `epoch`.
    fn may(&mut self, p: &Process<'p, '_>, who: ObjectId, what: Thing, epoch: u64) -> bool {
        let mut text = [0; 1_024];
        let request = one(&mut text, who, what, epoch);
        self.until_answered(p, Method::One, request, |answer| permits(answer, epoch))
    }

    /// The same, held to what the realm says.
    fn looks(&mut self, p: &Process<'p, '_>, who: ObjectId, what: ObjectId, epoch: u64) -> bool {
        let permit = self.may(p, who, Thing(ITEM, what), epoch);
        assert_eq!(permit, may_look(&who, &what, epoch), "{who} {what} {epoch}");
        permit
    }
}

/// A request whether this principal may look at this thing.
fn one(text: &mut [u8], who: ObjectId, what: Thing, epoch: u64) -> &str {
    let request = aspis_authzen::evaluate(text, Principal(who), &context(epoch), LOOK, &what);
    match request {
        Ok(request) => request,
        Err(e) => panic!("no request: {e}"),
    }
}

/// Whether an answer is a permit.
fn permits(answer: &str, epoch: u64) -> bool {
    match aspis_authzen::decision(answer, &context(epoch).asked()) {
        Ok(decision) => matches!(decision, Decision::Permit(_)),
        Err(e) => panic!("the answer isn't one: {e:?}"),
    }
}

/// The session on which a client tells the stand-in what to serve.
struct Orders<'p>(Option<orders::Client<Session<'p, Rt>>>);

impl<'p> Orders<'p> {
    /// One call. None if the run that the session was with is gone, or no
    /// session can be had now.
    fn call<T>(
        &mut self,
        p: &Process<'p, '_>,
        call: impl FnOnce(&mut orders::Client<Session<'p, Rt>>, &CallOptions) -> Option<T>,
    ) -> Option<T> {
        if self.0.is_none() {
            let mut binder = Binder::new(p.caller, p.named("orders"));
            match binder.bind(&Want::all(&orders::META, p.name), until_ms(CALL_MS)) {
                Ok(channel) => self.0 = Some(orders::Client { channel }),
                Err(NotBound::Call(_)) => return None,
                Err(e) => panic!("no session for orders: {e:?}"),
            }
        }
        let options = CallOptions::new(until_ms(CALL_MS).deadline());
        let said = self.0.as_mut().and_then(|session| call(session, &options));
        if said.is_none() {
            self.0 = None;
        }
        said
    }

    /// Has it serve this epoch, if it can be asked now.
    fn once(&mut self, p: &Process<'p, '_>, epoch: u64) -> bool {
        let unknown_ = Unknown::default();
        let request = orders::methods::serve::Request { epoch, unknown_ };
        let served = self.call(p, |session, options| {
            session.serve(options, request).ok().map(drop)
        });
        served.is_some()
    }

    fn serve(&mut self, p: &Process<'p, '_>, epoch: u64) {
        let by = By::ms(WAIT_MS);
        while !self.once(p, epoch) {
            assert!(!by.is_over(), "nobody takes the order for epoch {epoch}");
            sleep_ms(100);
        }
    }

    /// Has it serve all of this epoch but the last page, and waits until a
    /// reader has the rest.
    fn hold_back(&mut self, p: &Process<'p, '_>, epoch: u64) {
        let unknown_ = Unknown::default();
        let request = orders::methods::hold_back::Request { epoch, unknown_ };
        let held = self.call(p, |session, options| {
            session.hold_back(options, request).ok().map(drop)
        });
        assert!(held.is_some(), "nobody holds epoch {epoch} back");
        let by = By::ms(WAIT_MS);
        loop {
            let unknown_ = Unknown::default();
            let request = orders::methods::is_awaited::Request { unknown_ };
            let ask = |session: &mut orders::Client<_>, options: &CallOptions| {
                session.is_awaited(options, request).ok().map(|r| r.awaited)
            };
            match self.call(p, ask) {
                Some(true) => return,
                Some(false) => {}
                None => panic!("the run that held epoch {epoch} back is gone"),
            }
            assert!(!by.is_over(), "nobody reads epoch {epoch} to its last page");
            sleep_ms(100);
        }
    }
}
