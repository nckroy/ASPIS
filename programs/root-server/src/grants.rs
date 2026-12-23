// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The grants and the offered sessions of an entry (ADR 0072, rules 4 and
//! 5): B's calls to the servers that give them.
//!
//! B calls on what the server handed to S, in the row of the server's entry
//! ([`Place::Minter`], [`Place::Offers`]). S deletes that only when B says
//! that the server's run has ended, so it is there for as long as a call
//! takes.
//!
//! **Each call is made once,** with a deadline that the plan gives. `mint`,
//! `allow` and `session_dup` can't be repeated: the capability of a lost
//! answer is lost, and its number is taken. So a server that doesn't answer
//! in time has failed ([`Outcome::NoAnswer`]), and the plan ends it.
//!
//! **`mint`, `allow` and `end_sessions` are made at the endpoint's own
//! priority** ([`ask::called_at`], and `aspis_boot::plan::Step::Mint` for why).
//! The other calls are made at B's.
//!
//! What a server says of a grant or a session never stops the root server.
//! A failure is the client's: it isn't started.

use core::fmt;

use aspis_boot::badge::grant_number;
use aspis_boot::check::{BOOT_PRIORITY, MAX_GIVEN};
use aspis_boot::manifest::types::{Allowed, Grant};
use aspis_boot::plan::Outcome;
use aspis_call::limits::Timing;
use aspis_interfaces::aspis::bind::grants::v1::{self as minting, errors::Error, methods};
use aspis_random::DRAW;
use aspis_rt::kernel::Thread;
use aspis_rt::slots::{CSlot, Slots as Free};
use aspis_rt::{id, time};
use aspis_session::{Caller, Kernel, Rt, Session, Space, Until};
use idl_rt::channel::{CallOptions, CapOps};
use idl_rt::error::{CallError, RpcError};
use idl_rt::view::{Seq, Unknown};
use idl_rt::wire::Id;

use crate::ask;
use crate::boot::{after_ms, now};
use crate::entry::Starts;
use crate::slots::{Place, delete};

/// One thing that B has for a client: the client's place in the manifest,
/// and the thing's among the client's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Grant(u8, u8),
    /// A duplicate of an offered session, for one run.
    Duplicate(u8, u8),
}

/// The capabilities that B has for the clients, in a CNode of their own.
pub struct Held {
    /// Nothing is ever allocated from it: a slot belongs to what `what` has
    /// at its place.
    node: Free,
    what: [Option<What>; MAX_GIVEN],
}

impl Held {
    pub fn over(node: Free) -> Held {
        Held {
            node,
            what: [None; MAX_GIVEN],
        }
    }

    fn at(&self, n: usize) -> CSlot {
        match self.node.slot(n as u64) {
            Some(s) => s,
            None => panic!("the grants' CNode has no slot {n}"),
        }
    }

    /// The slot of a thing that B has.
    pub fn get(&self, what: What) -> Option<CSlot> {
        let n = self.what.iter().position(|w| *w == Some(what))?;
        Some(self.at(n))
    }

    /// The empty slot for a thing. What an earlier run of its server gave
    /// for the same goes. None when all are taken, which the manifest's
    /// check rules out.
    fn place(&mut self, what: What) -> Option<CSlot> {
        if let Some(s) = self.get(what) {
            delete(&s);
            return Some(s);
        }
        let n = self.what.iter().position(Option::is_none)?;
        *self.what.get_mut(n)? = Some(what);
        Some(self.at(n))
    }

    /// Lets go of a thing.
    fn drop(&mut self, what: What) {
        let Some(n) = self.what.iter().position(|w| *w == Some(what)) else {
            return;
        };
        delete(&self.at(n));
        if let Some(w) = self.what.get_mut(n) {
            *w = None;
        }
    }

    /// Moves what an answer brought, in the slot `from` of `space`, to where
    /// the thing belongs.
    fn keep(&mut self, what: What, space: &Space, from: CSlot) -> Outcome {
        let kernel = kernel();
        let to = self.place(what);
        let moved = to.is_some_and(|to| kernel.move_to(from, to).is_ok());
        // Its slot is empty now, or what is in it is of no use.
        space.discard(&kernel, from);
        if moved {
            return Outcome::Done;
        }
        log!(ERROR, "can't keep {what:?}");
        self.drop(what);
        Outcome::Failed(0)
    }
}

/// A grant of an entry.
pub fn grant(client: usize, grant: usize) -> What {
    What::Grant(client as u8, grant as u8)
}

/// The duplicate behind a route of an entry.
pub fn behind(client: usize, route: usize) -> What {
    What::Duplicate(client as u8, route as u8)
}

pub fn kernel() -> Rt {
    match Rt::new() {
        Some(k) => k,
        None => panic!("the boot thread has no IPC buffer"),
    }
}

/// What B calls servers with. A close takes `within_ms` at the most.
pub fn caller(space: &Space, within_ms: u64) -> Caller<'_, Rt> {
    let (Ok(hz), Ok(close)) = (
        time::frequency(),
        time::to_counts(within_ms.saturating_mul(1_000_000)),
    ) else {
        panic!("no clock");
    };
    Caller {
        kernel: kernel(),
        space,
        prefix: id::request_prefix,
        timing: Timing {
            close,
            ..Timing::at(hz)
        },
    }
}

pub fn opts(within_ms: u64) -> CallOptions {
    CallOptions::new(Until::At(after_ms(within_ms)).deadline())
}

/// Makes a `call` with B at the priority `at`.
fn called_at<R>(me: Thread, at: u8, call: impl FnOnce() -> R) -> R {
    ask::called_at(&me, at, BOOT_PRIORITY, call)
}

/// What a system error of `what` is to the plan.
fn system(what: fmt::Arguments<'_>, e: &RpcError<'_>) -> Outcome {
    if matches!(e, RpcError::DeadlinePassed(_)) {
        return Outcome::NoAnswer;
    }
    let name = e.name().unwrap_or("an unknown error");
    log!(WARNING, "{what}: {name}");
    Outcome::Failed(e.code().into())
}

/// What an error of the grant minter's is. The plan logs its number.
fn failed(what: &str, number: u32, e: &CallError<'_, Error<'_>>) -> Outcome {
    match (e.app(), e.rpc()) {
        (Some(e), _) => Outcome::Failed(e.code().into()),
        (_, Some(e)) => system(format_args!("{what} {number}"), e),
        _ => Outcome::Failed(0),
    }
}

/// The minter of an entry, through what it announced.
type Minter<'s> = minting::Client<Session<'s, Rt>>;

impl Starts<'_> {
    fn minter<'s>(&self, caller: &Caller<'s, Rt>, manager: usize) -> Minter<'s> {
        let cap = self.slots.rows.slot(manager, Place::Minter);
        minting::Client {
            // As with `aspis.manager`, no bind tells the server's minor.
            channel: Session::borrowed(caller, cap, minting::MINOR),
        }
    }

    /// The manifest's row of a grant, and the grant's number.
    fn grant(&self, client: usize, grant: usize) -> (Grant<'static>, u32) {
        let row = self.entry(client).grants.iter().nth(grant);
        match row.zip(grant_number(client, grant)) {
            Some(r) => r,
            None => panic!("the plan names a grant {grant} of the entry {client}"),
        }
    }
}

/// `mint`: the capability of a grant, from its manager.
pub fn mint(
    on: &mut Starts<'_>,
    (client, grant): (usize, usize),
    (manager, at): (usize, u8),
    within_ms: u64,
) -> Outcome {
    let (row, number) = on.grant(client, grant);
    let caller = caller(&on.slots.own, within_ms);
    let mut minter = on.minter(&caller, manager);
    let req = methods::mint::Request {
        number,
        object: row.object,
        role: row.role,
        label: row.label,
        // C29 adds the network server, and with it a mark in the manifest.
        remote: false,
        unknown_: Unknown::default(),
    };
    let began = now();
    let answer = called_at(on.me, at, || minter.mint(&opts(within_ms), req));
    let grant_cap = match answer {
        Ok(mut got) => got.caps.take(got.reply.grant),
        Err(e) => return failed("mint", number, &e),
    };
    if cfg!(aspis_test_build) {
        let took = time::to_nanos(now().saturating_sub(began)).unwrap_or(0);
        log!(INFO, "mint {number} took {} ms", took / 1_000_000);
    }
    match grant_cap {
        Some(from) => on
            .slots
            .grants
            .keep(self::grant(client, grant), &on.slots.own, from),
        None => Outcome::Failed(0),
    }
}

/// `allow`: one interface of the grant.
pub fn allow(
    on: &Starts<'_>,
    (client, grant, allow): (usize, usize, usize),
    (manager, at): (usize, u8),
    within_ms: u64,
) -> Outcome {
    let (row, number) = on.grant(client, grant);
    let Some(Allowed {
        interface,
        major,
        groups,
        ..
    }) = row.allows.iter().nth(allow)
    else {
        return Outcome::Failed(0);
    };
    let caller = caller(&on.slots.own, within_ms);
    let mut minter = on.minter(&caller, manager);
    let req = methods::allow::Request {
        number,
        allows: minting::types::Allowed {
            interface,
            major,
            groups,
            unknown_: Unknown::default(),
        },
        unknown_: Unknown::default(),
    };
    match called_at(on.me, at, || minter.allow(&opts(within_ms), req)) {
        Ok(_) => Outcome::Done,
        // The manifest names each interface and major once.
        Err(e) if matches!(e.app(), Some(Error::AlreadyAllowed(_))) => Outcome::Done,
        Err(e) => failed("allow", number, &e),
    }
}

/// Why the root server has no grant of its own.
pub enum Lost {
    /// The number is taken, or its capability was lost with an answer.
    Number,
    /// The server gives none.
    All,
}

/// `mint` and `allow` for the root server itself, as a client of the entry
/// `manager`: a grant that allows the group `draw` of one interface. The slot
/// of its capability is the caller's.
pub fn mint_own(
    on: &Starts<'_>,
    manager: usize,
    number: u32,
    interface: &Id,
    within_ms: u64,
) -> Result<CSlot, Lost> {
    let caller = caller(&on.slots.own, within_ms);
    let mut minter = on.minter(&caller, manager);
    let opts = opts(within_ms);
    let req = methods::mint::Request {
        number,
        object: None,
        role: None,
        label: "root-server".into(),
        remote: false,
        unknown_: Unknown::default(),
    };
    let cap = match minter.mint(&opts, req) {
        Ok(mut got) => got.caps.take(got.reply.grant).ok_or(Lost::Number)?,
        Err(e) => {
            let lost = match (e.app(), e.rpc()) {
                (Some(Error::NumberInUse(_)), _) => Lost::Number,
                (_, Some(RpcError::DeadlinePassed(_) | RpcError::Indeterminate(_))) => Lost::Number,
                _ => Lost::All,
            };
            failed("mint", number, &e);
            return Err(lost);
        }
    };
    let req = methods::allow::Request {
        number,
        allows: minting::types::Allowed {
            interface: *interface,
            major: 1,
            groups: Some(Seq::Slice(DRAW)),
            unknown_: Unknown::default(),
        },
        unknown_: Unknown::default(),
    };
    if let Err(e) = minter.allow(&opts, req) {
        failed("allow", number, &e);
        on.slots.own.discard(&kernel(), cap);
        return Err(Lost::Number);
    }
    Ok(cap)
}

/// `end_sessions`: ends what the client opened with the grant.
pub fn end_sessions(
    on: &Starts<'_>,
    (client, grant): (usize, usize),
    (manager, at): (usize, u8),
    within_ms: u64,
) -> Outcome {
    let (_, number) = on.grant(client, grant);
    let caller = caller(&on.slots.own, within_ms);
    let mut minter = on.minter(&caller, manager);
    let unknown_ = Unknown::default();
    let req = methods::end_sessions::Request { number, unknown_ };
    match called_at(on.me, at, || minter.end_sessions(&opts(within_ms), req)) {
        Ok(_) => Outcome::Done,
        // Then it has no sessions either.
        Err(e) if matches!(e.app(), Some(Error::NoSuchGrant(_))) => Outcome::Done,
        Err(e) => failed("end_sessions", number, &e),
    }
}

/// `session_dup`: a duplicate of an offered session, for one run. S has the
/// original, for as long as the server's run lasts, and nobody else gets it.
pub fn duplicate(on: &mut Starts<'_>, client: usize, route: usize, within_ms: u64) -> Outcome {
    let Some(original) = on.offered(client, route) else {
        return Outcome::Failed(0);
    };
    let caller = caller(&on.slots.own, within_ms);
    // A protocol method: the session's own interface and minor don't matter.
    let mut session: Session<'_, Rt> = Session::borrowed(&caller, original, 0);
    let deadline = Until::At(after_ms(within_ms)).deadline();
    match session.dup(&original, deadline) {
        Ok(from) => on
            .slots
            .grants
            .keep(behind(client, route), &on.slots.own, from),
        Err(e) => system(format_args!("session_dup"), &e.error),
    }
}

/// `session_close`: gives the duplicate up, which deletes every copy of it.
/// Without an answer B keeps it, to ask once more.
pub fn close(on: &mut Starts<'_>, client: usize, route: usize, within_ms: u64) -> Outcome {
    let what = behind(client, route);
    let Some(duplicate) = on.slots.grants.get(what) else {
        return Outcome::Done;
    };
    let caller = caller(&on.slots.own, within_ms);
    let mut session: Session<'_, Rt> = Session::borrowed(&caller, duplicate, 0);
    if !session.close_now() {
        return Outcome::NoAnswer;
    }
    on.slots.grants.drop(what);
    Outcome::Done
}
