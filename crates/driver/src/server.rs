// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server with a few clients, no streams and no long messages, on the
//! main thread. Clients bind with the grants that the root server mints.

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Authorizer, Bootstrap, Objects};
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::server::{Issue, Service};
use aspis_call::session::Object;
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object as Kind;
use aspis_session::lifecycle::Idle;
use aspis_session::{Parts, Rt, Server, Turn};
use idl_rt::cap::CapArg;
use idl_rt::channel::{Request, Responder};

use crate::{Process, limit};

/// Clients, each with a grant of its own.
pub const GRANTS: usize = 4;
/// One for each, and the server's own.
const ACCOUNTS: usize = GRANTS + 1;
/// The most sessions that one client has at once: a client that lost its
/// answer may bind again before its old session is gone.
const BADGES: usize = 4;
const CELLS: usize = 4 * ACCOUNTS;
const MARKS: usize = ACCOUNTS;

/// The server's limits. Its answers hold no capabilities: [`giving`] is for
/// those that do.
pub const LIMITS: Limits = Limits {
    slots: 48,
    runtime_slots: 16,
    grants: GRANTS as u8,
    issued: 0,
    badges: Bound {
        floor: 2,
        max: BADGES as u8,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: BADGES as u8,
    cells_per_badge: 4,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
pub type Tables<'s> =
    Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, MARKS>;

/// `aspis.lifecycle`, for a server that [`giving::start`] is to give the root
/// server a session of. [`idle`] serves it.
pub const LIFECYCLE: Served = Served {
    meta: &lifecycle::META,
    highest_minor: lifecycle::MINOR,
};

/// Answers a request of [`LIFECYCLE`], for a driver that has nothing to
/// finish.
pub fn idle(req: Request<'_, CSlot>, resp: &mut dyn Responder<Cap = CSlot>) {
    lifecycle::dispatch(&mut Idle, req, resp);
}

/// The server is one object, which has no ID.
pub struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// Has the server `$of` serve no stream.
#[macro_export]
macro_rules! no_streams {
    ($of:ty) => {
        impl ::aspis_call::streams::Source for $of {
            fn pull(
                &mut self,
                _: u64,
                _: u64,
                _: &mut ::aspis_call::stream::BatchWriter<'_>,
            ) -> ::aspis_call::streams::Pulled {
                ::aspis_call::streams::Pulled::Batch
            }

            fn ended(&mut self, _: u64) {}
        }
    };
}

/// For a server whose answers carry capabilities: registers, interrupts,
/// memory or eventcounts.
///
/// The runtime keeps an answer until its call's deadline has passed, with
/// copies of its capabilities. So a client's account has room for those of
/// one whole setup, and for a second one right after it.
pub mod giving {
    use super::*;

    /// Clients, each with a grant of its own.
    pub const GRANTS: usize = 8;
    /// One for each, the root server's, and the server's own.
    const ACCOUNTS: usize = GRANTS + 2;
    const BADGES: usize = 4;
    const CELLS: usize = 40;
    const MARKS: usize = ACCOUNTS;

    /// The server's limits, no larger than a few clients' setups at once
    /// need. The tables take 60 KB, and while the server starts there are
    /// four of them on the stack for a moment, so a program asks for a main
    /// stack of 512 KiB (`programs/pcie/build.rs`).
    pub const LIMITS: Limits = Limits {
        slots: 75,
        runtime_slots: 16,
        grants: GRANTS as u8,
        issued: 1,
        badges: Bound {
            floor: 2,
            max: BADGES as u8,
        },
        held: Bound { floor: 1, max: 8 },
        streams: Bound { floor: 0, max: 0 },
        cells: Table {
            total: CELLS as u16,
            floor: 2,
            max: 12,
        },
        marks: Table {
            total: MARKS as u16,
            floor: 1,
            max: 1,
        },
        // A badge is a session, so a server can tell its sessions apart.
        badges_per_session: 1,
        cells_per_badge: 12,
        marks_per_badge: 1,
        streams_per_session: 0,
        spilled_per_account: 0,
        spare_replies: 0,
        expiry_per_message: 4,
    };

    /// The tables that [`LIMITS`] needs.
    pub type Tables<'s> =
        Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, MARKS>;

    /// Starts serving, as [`start`](super::start) does, but leaves it to the
    /// program to say that it is ready.
    ///
    /// If [`LIFECYCLE`] is among what it serves, the root server gets a session
    /// of that, as the offer that an entry with `lifecycle` makes.
    pub fn start<'s>(
        p: &mut Process<'s, '_>,
        endpoint: &str,
        served: &'static [Served],
    ) -> Tables<'s> {
        let mut server: Tables<'s> = announced(p, endpoint, served, LIMITS);
        if served.iter().any(|s| s.meta.id == LIFECYCLE.meta.id) {
            offer_lifecycle(p, &mut server, served);
        }
        server
    }
}

/// For a server of one interface that may also offer the root server a session
/// of it. The root server has an account of its own, in place of a fourth
/// client's: with one more, the tables no longer fit on the main stack four
/// times.
pub mod offering {
    use super::*;

    /// Clients, each with a grant of its own.
    pub const GRANTS: usize = super::GRANTS - 1;

    /// The server's limits.
    pub const LIMITS: Limits = Limits {
        grants: GRANTS as u8,
        issued: 1,
        ..super::LIMITS
    };

    /// The tables that [`LIMITS`] needs.
    pub type Tables<'s> =
        Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, MARKS>;

    /// Starts serving, as [`start`](super::start) does. If there is a number,
    /// the root server gets a session as its offer of that number, before it
    /// hears that the process is ready.
    pub fn start<'s>(
        p: &mut Process<'s, '_>,
        endpoint: &str,
        served: &'static [Served; 1],
        number: Option<u16>,
    ) -> Tables<'s> {
        let mut server: Tables<'s> = announced(p, endpoint, served, LIMITS);
        if let Some(number) = number {
            offer(p, &mut server, served, 0, number);
        }
        p.ready();
        server
    }
}

/// Gives the root server a session of [`LIFECYCLE`], which is one of `served`,
/// as the offer that an entry with `lifecycle` makes. The server's limits have
/// an account for it (`Limits::issued`).
pub fn offer_lifecycle<
    B: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
>(
    p: &Process<'_, '_>,
    server: &mut Server<'_, Rt, B, G, A, N, S, CELLS, MARKS>,
    served: &[Served],
) {
    let (number, id, _) = LIFECYCLE_OFFER;
    let Some(place) = served.iter().position(|s| s.meta.id == id) else {
        panic!("aspis.lifecycle isn't served");
    };
    offer(p, server, served, place, number);
}

/// Gives the root server a session of what `served` has at `place`, as this
/// process's offer `number`, on an account of its own.
fn offer<
    B: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
>(
    p: &Process<'_, '_>,
    server: &mut Server<'_, Rt, B, G, A, N, S, CELLS, MARKS>,
    served: &[Served],
    place: usize,
    number: u16,
) {
    let (Some(of), Ok(served)) = (served.get(place), u8::try_from(place)) else {
        panic!("nothing is served at the place {place}");
    };
    let (core, port) = server.split();
    let Some(payer) = core.open_account() else {
        panic!("no account for the root server's session");
    };
    let issue = Issue {
        served,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "root server",
    };
    let session: CSlot = match core.issue(payer, issue, port) {
        Ok(s) => s.cap,
        Err(e) => panic!("no session for the root server: {e:?}"),
    };
    let mut manager = p.manager();
    if let Err(e) = manager.offer(number, of.meta, CapArg::Move(session), limit()) {
        panic!("offer {number}: {e:?}");
    }
}

/// Starts serving on the endpoint that CAPS names `endpoint`: hands the root
/// server the session that mints grants, and says that the process is ready.
/// [`serve`] does the rest.
pub fn start<'s>(p: &mut Process<'s, '_>, endpoint: &str, served: &'static [Served]) -> Tables<'s> {
    let server = announced(p, endpoint, served, LIMITS);
    p.ready();
    server
}

/// A server of these limits and tables, whose grant minter the root server
/// has. It leaves it to the program to say that it is ready. [`start`] and
/// [`giving::start`] are for a server that takes the limits here.
pub fn announced<
    's,
    const G: usize,
    const A: usize,
    const N: usize,
    const CELLS: usize,
    const MARKS: usize,
>(
    p: &mut Process<'s, '_>,
    endpoint: &str,
    served: &'static [Served],
    limits: Limits,
) -> Server<'s, Rt, Bootstrap, G, A, N, 0, CELLS, MARKS> {
    let parts = Parts {
        endpoint: p.named(endpoint),
        reply: p.make(Kind::Reply),
        limits,
        epoch: p.run,
        long: None,
        served,
    };
    let mut server = match Server::start(parts, p.caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    server
}

/// Serves for good.
pub fn serve<
    V: Service<CSlot>,
    const G: usize,
    const A: usize,
    const N: usize,
    const CELLS: usize,
    const MARKS: usize,
>(
    server: &mut Server<'_, Rt, Bootstrap, G, A, N, 0, CELLS, MARKS>,
    service: &mut V,
) -> ! {
    serve_and(server, service, |_| None)
}

/// The same for a server that has work of its own too: it calls `work` at first,
/// after each message, and when the count is there that `work` last returned.
pub fn serve_and<
    V: Service<CSlot>,
    const G: usize,
    const A: usize,
    const N: usize,
    const CELLS: usize,
    const MARKS: usize,
>(
    server: &mut Server<'_, Rt, Bootstrap, G, A, N, 0, CELLS, MARKS>,
    service: &mut V,
    mut work: impl FnMut(&mut V) -> Option<u64>,
) -> ! {
    let mut buf = [0; MAX_INLINE];
    loop {
        let until = work(service);
        match server.turn_until(service, &mut buf, until) {
            // No eventcount is bound to the thread.
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}
