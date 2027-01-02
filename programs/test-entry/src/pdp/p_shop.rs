// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An object's manager that checks its clients' tokens itself (C39a; ADR 0099):
//! it has one thing in a box, and serves `org.example.shelf` of it.
//! `aspis-enforce` asks the policy decision point who may do what, and hears of
//! a new tree. `p_buys` has the client.
//!
//! What `look` says is how many sessions went on so far after the policy
//! decision point was asked about them again. The log says how long that took,
//! and how much of the heap and of the stack is in use at the most.

use alloc::{vec, vec::Vec};

use aspis_authzen::{Entity, Resource};
use aspis_boot::env;
use aspis_call::{
    MAX_INLINE,
    authorize::Objects,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
};
use aspis_enforce::{Bounds, Config, Counts, Enforcer, Node, Things, client};
use aspis_object_id::ObjectId;
use aspis_random::DRAW;
use aspis_rt::{
    heap::{Arenas, Counted, Heap},
    slots::CSlot,
    testing::stack_used,
    untyped::Object as Kind,
    window::Copier,
};
use aspis_session::{Buffer, Long, LongParts, Parts, Rt, Server, Turn, shown::BODY_LEN};
use aspis_test_tree::checked::{NEAR, THING};
use idl_fixtures::org::example::shelf::v1::{
    self as shelf,
    errors::Error,
    methods::{look, shake},
    types::Place,
};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::Unknown,
};

use super::{now, who};
use crate::{Process, limit, server::no_streams};

/// For the tokens, and for what each session rests on.
#[global_allocator]
static HEAP: Counted<Heap<{ HEAP_KIB << 10 }, 4_096>> = Counted::new(Heap::new(Arenas::new()));
#[cfg(not(feature = "chain"))]
const HEAP_KIB: usize = 1_024;
/// Whoever founds the realm has the same program, and so the same heap.
#[cfg(feature = "chain")]
const HEAP_KIB: usize = {
    assert!(crate::keys::HEAP_KIB >= 1_024);
    crate::keys::HEAP_KIB
};

/// How long the entropy service may take for a word.
const WORD_MS: u64 = 5_000;

static SERVED: [Served; 1] = [Served {
    meta: &shelf::META,
    highest_minor: shelf::MINOR,
}];

/// For one client with up to a dozen sessions.
const LIMITS: Limits = Limits {
    slots: 60,
    runtime_slots: 16,
    grants: 1,
    issued: 0,
    badges: Bound { floor: 2, max: 12 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
type Tables<'s, U> = Server<'s, Rt, U, 1, 2, 36, 0, 16, 16>;

struct Thing(ObjectId, [Entity<'static>; 1]);

impl Resource for Thing {
    fn kind(&self) -> &str {
        who::ITEM
    }

    fn id(&self) -> ObjectId {
        self.0
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.1
    }
}

/// What the manager has: one thing, whose box never changes.
#[derive(Clone, Copy)]
pub struct Own {
    pub thing: ObjectId,
    pub near: ObjectId,
}

impl Things for Own {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        let is_there = *object == self.thing;
        if is_there {
            let (kind, id) = (who::CASE, self.near);
            see(&Thing(self.thing, [Entity { kind, id }]));
        }
        is_there
    }

    fn changed(&mut self) -> Option<ObjectId> {
        None
    }
}

struct Desk {
    thing: ObjectId,
    /// How many sessions went on after another question.
    kept: u16,
}

impl shelf::Server for Desk {
    type Cap = CSlot;

    fn look<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: look::Request<'a>,
    ) -> Result<look::Reply<'a>, Fail<'a, Error<'a>>> {
        let result = Place {
            row: self.kept,
            note: None,
            unknown_: Unknown::default(),
        };
        let unknown_ = Unknown::default();
        Ok(look::Reply { result, unknown_ })
    }

    fn shake<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: shake::Request<'a>,
    ) -> Result<shake::Reply<'a>, Fail<'a, Error<'a>>> {
        panic!("nobody may");
    }
}

impl Objects for Desk {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let id = object.filter(|id| ObjectId::from_octets(**id) == self.thing)?;
        Some(Object::Id(*id))
    }
}

no_streams!(Desk);

impl Service<CSlot> for Desk {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        shelf::dispatch(self, req, resp);
    }
}

/// The session of the policy decision point, with what its long messages need.
fn decides<'p>(p: &mut Process<'p, '_>) -> client::Client<'p, Rt> {
    let pages = |octets: usize| octets.div_ceil(4_096) as u64;
    let asks = pages(client::BODY);
    let object = p.memory(asks);
    let window = p.map(object, asks);
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, object, window) {
        Ok(out) => out,
        Err(e) => panic!("no buffer: {e:?}"),
    };
    let long = Long {
        copier: Copier::new(p.addresses(pages(client::ROOM) + 1)),
        answer: vec![0; client::ROOM].leak(),
        out: Some(out),
    };
    client::Client::new(p.caller.clone(), p.named("pdp"), long)
}

/// The count, the date and the words of the check.
fn clock<'p>(p: &Process<'p, '_>) -> impl Node + use<'p> {
    let mut service = aspis_random::Service::new(p.caller, p.named("entropy"), DRAW, p.name, ());
    let random = move || {
        let mut word = [0; 16];
        let by = service.within(WORD_MS);
        service.generate(&mut word, by).ok().map(|()| word)
    };
    client::Clock::new(p.caller.clone(), p.named("time"), random)
}

/// What was asked about again, until nothing is due.
#[derive(Clone, Copy)]
struct Again {
    began: u64,
    before: Counts,
}

/// The most that it took, as of the last line in the log.
#[derive(Default, PartialEq, Eq)]
struct Most {
    heap: usize,
    stack: u64,
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    // It has no identity of its own yet.
    let own = Own {
        thing: THING,
        near: NEAR,
    };
    serve(p, who::person(60), own)
}

/// Serves this thing, as the node `node`.
pub fn serve(p: &mut Process<'_, '_>, node: ObjectId, own: Own) -> ! {
    let config = Config {
        timing: p.caller.timing,
        // It trusts no other node.
        node,
        trusted: Vec::new(),
        bounds: Bounds::DEFAULT,
    };
    let to_pdp = decides(p);
    let Some(check) = Enforcer::new(config, clock(p), to_pdp, own) else {
        panic!("no word from the entropy service");
    };
    let long = LongParts {
        copier: Copier::new(p.addresses(BODY_LEN.div_ceil(4_096) as u64 + 1)),
        room: vec![0; BODY_LEN].leak(),
        buffers: &mut [],
        loans: &mut [],
        shares: Table {
            total: 0,
            floor: 0,
            max: 0,
        },
    };
    let parts = Parts {
        endpoint: p.named("shop"),
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: env::run(p.environment).unwrap_or(0),
        served: &SERVED,
        long: Some(long),
    };
    let mut server: Tables<'_, _> = match Server::start(parts, p.caller, check) {
        Ok(server) => server,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(minter) => minter.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    p.ready();

    let ms = |counts: u64| p.caller.timing.nanoseconds(counts) / 1_000_000;
    let mut desk = Desk {
        thing: own.thing,
        kept: 0,
    };
    let mut buf = [0; MAX_INLINE];
    let mut again: Option<Again> = None;
    let mut most = Most::default();
    loop {
        let began = now();
        let before = server.split().0.authorizer().counts();
        let due = server.tend(&mut desk);
        let counts = server.split().0.authorizer().counts();
        if counts.batches != before.batches && again.is_none() {
            again = Some(Again { began, before });
        }
        desk.kept = u16::try_from(counts.kept).unwrap_or(u16::MAX);
        let is_idle = due.is_none_or(|due| due > now());
        if let Some(Again { began, before }) = again.take_if(|_| is_idle) {
            let asked = counts.batches - before.batches;
            let (kept, denied) = (counts.kept - before.kept, counts.denied - before.denied);
            let took = ms(now() - began);
            say!(
                p,
                "asked again {asked} times in {took} ms: {kept} go on, {denied} don't"
            );
        }
        if is_idle && counts.opened + counts.kept + counts.denied > 0 {
            let stack = stack_used().unwrap_or(0);
            let heap = HEAP.most();
            let is = Most { heap, stack };
            if is != most {
                most = is;
                say!(p, "at most {heap} octets of heap and {stack} of stack");
            }
        }
        match server.turn_until(&mut desk, &mut buf, due) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            turn => panic!("the server's turn: {turn:?}"),
        }
    }
}
