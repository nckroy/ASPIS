// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the servers of the boot test share: `store`, `offer`, `deaf`, `flood`
//! and `keeper`.

use core::cell::RefCell;

use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Authorizer, Bootstrap, Decision, Denied, Objects};
use aspis_call::grants::{Grant, Groups};
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::server::{Issue, Service};
use aspis_call::session::{Label, Object};
use aspis_interfaces::aspis::bind::v1::methods::bind;
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object as Kind;
use aspis_session::{Parts, Rt, Server, Turn};
use idl_rt::cap::CapArg;
use idl_rt::error::CallError;

use crate::{Process, limit};

/// For four grants, and two sessions that no bind makes.
const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: 16,
    grants: 4,
    issued: 2,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 36,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 8,
        floor: 1,
        max: 4,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 4,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// Who bound: the label that the client gave, and its grant's role and
/// label. The core tells a server the first alone.
pub type Bound3 = (Label, u32, Label);
pub type Known = RefCell<[Option<Bound3>; 4]>;

/// Allows what [`Bootstrap`] does, and notes who it was.
pub struct Notes<'n>(pub &'n Known);

impl Authorizer for Notes<'_> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let d = Bootstrap.authorize(grant, req, served, objects)?;
        let new = (Label::new(&req.label), grant.role.unwrap_or(0), grant.label);
        let mut known = self.0.borrow_mut();
        let same = |k: &Option<Bound3>| k.is_none_or(|(l, _, _)| l.as_str() == &*req.label);
        match known.iter_mut().find(|k| same(k)) {
            Some(to) => *to = Some(new),
            None => panic!("more clients than the test has"),
        }
        Ok(d)
    }
}

/// Has the server `$of` serve no stream.
macro_rules! no_streams {
    ($of:ty) => {
        impl aspis_call::streams::Source for $of {
            fn pull(
                &mut self,
                _: u64,
                _: u64,
                _: &mut aspis_call::stream::BatchWriter<'_>,
            ) -> aspis_call::streams::Pulled {
                aspis_call::streams::Pulled::Batch
            }

            fn ended(&mut self, _: u64) {}
        }
    };
}
pub(crate) use no_streams;

/// The server is one object, which has no ID.
pub struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// The tables that [`LIMITS`] needs.
pub type Tables<'s, 'n> = Server<'s, Rt, Notes<'n>, 4, 7, 56, 4, 36, 8>;

/// Starts serving, on the endpoint that CAPS names `endpoint`.
pub fn start<'s, 'n>(
    p: &mut Process<'s, '_>,
    endpoint: &str,
    served: &'static [Served],
    known: &'n Known,
) -> Tables<'s, 'n> {
    let parts = Parts {
        endpoint: p.named(endpoint),
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: aspis_boot::env::run(p.environment).unwrap_or(0),
        long: None,
        served,
    };
    match Server::start(parts, p.caller, Notes(known)) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    }
}

/// Hands the root server the session that mints grants.
pub fn announce(p: &Process<'_, '_>, server: &mut Tables<'_, '_>) {
    let (core, port) = server.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
}

/// Offers the root server a session of the first interface that the server
/// serves, for the routes that ask for its offer `number`.
pub fn offer(p: &Process<'_, '_>, server: &mut Tables<'_, '_>, of: &Served, number: u16) {
    let (core, port) = server.split();
    let Some(payer) = core.open_account() else {
        panic!("no account for an offered session");
    };
    let issue = Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "offered",
    };
    let session: CSlot = match core.issue(payer, issue, port) {
        Ok(s) => s.cap,
        Err(e) => panic!("no session to offer: {e:?}"),
    };
    let mut manager = p.manager();
    if let Err(e) = manager.offer(number, of.meta, CapArg::Move(session), limit()) {
        panic!("offer {number}: {e:?}");
    }
}

/// Checks that the root server refused what comes at the wrong time.
pub fn refused(what: &str, r: Result<(), CallError<'_, Error<'_>>>) {
    let name = match &r {
        Ok(()) => None,
        Err(e) => e.rpc().and_then(|e| e.name()),
    };
    assert_eq!(name, Some("method_not_granted"), "{what}: {r:?}");
}

/// Serves for good.
pub fn serve<V: Service<CSlot>>(server: &mut Tables<'_, '_>, service: &mut V) -> ! {
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.turn(service, &mut buf) {
            Turn::Message | Turn::Advance(_) => {}
            t => panic!("the server's turn: {t:?}"),
        }
    }
}
