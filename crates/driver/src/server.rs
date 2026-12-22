// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server with a few clients, no streams and no long messages, on the
//! main thread. Clients bind with the grants that the root server mints.

use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::server::Service;
use aspis_call::session::Object;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object as Kind;
use aspis_session::{Parts, Rt, Server, Turn};
use idl_rt::cap::CapArg;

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

/// The server's limits. Its answers hold no capabilities.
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

/// Starts serving on the endpoint that CAPS names `endpoint`: hands the root
/// server the session that mints grants, and says that the process is ready.
/// [`serve`] does the rest.
pub fn start<'s>(p: &mut Process<'s, '_>, endpoint: &str, served: &'static [Served]) -> Tables<'s> {
    let parts = Parts {
        endpoint: p.named(endpoint),
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: p.run,
        long: None,
        served,
    };
    let mut server = match Tables::start(parts, p.caller, Bootstrap) {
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
    p.ready();
    server
}

/// Serves for good.
pub fn serve<V: Service<CSlot>>(server: &mut Tables<'_>, service: &mut V) -> ! {
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.turn(service, &mut buf) {
            // No eventcount is bound to the thread.
            Turn::Message | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}
