// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Offers a session before it is ready, which `client-a` has from its first
//! run on. In its keep node is an original of the node's memory, which the
//! root server put there once, and in its keep memory it counts its runs.

use aspis_boot::check::{KEEP, KEEP_MEMORY, KEEP_ORIGINAL};
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_rt::interfaces::cnode::v1::{self as cnode, plain::SlotName, types::Kind as Holds};
use aspis_rt::kernel::CNode;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object as Kind;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Request, Responder};
use idl_rt::kernel::Slot;

use crate::interfaces::org::example::counter::v1 as counter;
use crate::server::{self, Itself, Known};
use crate::store::Counter;
use crate::{Process, limit, stay};

static SERVED: [Served; 1] = [Served {
    meta: &counter::META,
    highest_minor: counter::MINOR,
}];

/// The number of its one offer, as the table has it.
const NUMBER: u16 = 1;
/// The size of its keep node, as the table has it.
const KEEP_BITS: u8 = 5;

struct Offers(Counter);

server::no_streams!(Offers);

impl Service<CSlot> for Offers {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        counter::dispatch(&mut self.0, req, resp);
    }
}

/// Moves the original out of the keep node, looks at it, and moves it back.
/// A process can't use a capability inside a CNode of its own. A run that
/// ends in between would take it along: this one isn't ready yet, so nobody
/// ends it.
fn look_at_original(p: &Process<'_, '_>) {
    let kept = p.named(KEEP);
    let place = p.number(KEEP_ORIGINAL);
    let mine = p.slot();
    let root = CNode::from(Slot(mine.root));
    let inside = SlotName {
        cnode: kept.address,
        index: place,
        depth: KEEP_BITS,
    };
    if let Err(e) = cnode::Calls::r#move(&root, mine.index, mine.depth, inside) {
        panic!("the original isn't in the keep node: {e:?}");
    }
    match cnode::Calls::identify(&root, mine.index, mine.depth) {
        Ok(is) => assert_eq!(is.kind, Holds::UNTYPED, "in the keep node"),
        Err(e) => panic!("can't look at the original: {e:?}"),
    }
    let kept = CNode::from(Slot(kept.address));
    if let Err(e) = cnode::Calls::r#move(&kept, place, KEEP_BITS, mine.name()) {
        panic!("can't put the original back: {e:?}");
    }
}

/// Makes an offer that the root server must refuse.
fn refused(p: &mut Process<'_, '_>, number: u16) {
    let session = CapArg::Move(p.make(Kind::Endpoint));
    let mut manager = p.manager();
    let r = manager.offer(number, &counter::META, session, limit());
    server::refused("offer", r);
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let run = aspis_boot::env::run(p.environment).unwrap_or(0);
    look_at_original(p);
    let memory = p.named(KEEP_MEMORY);
    let kept = p.map(memory, 1);
    let runs = kept.read_word(0).unwrap_or(0) + 1;
    assert!(kept.write_word(0, runs), "the keep memory isn't mapped");
    say!(
        p,
        "run {run}: its memory saw {runs}, and its original is there"
    );

    let known = Known::default();
    let mut server = server::start(p, "offer", &SERVED, &known);
    // A route expects the offer, so it can't be ready before this.
    server::refused("ready", p.manager().ready(limit()));
    // No route names another number, and each is taken once in a run.
    refused(p, NUMBER + 1);
    server::offer(p, &mut server, &SERVED[0], NUMBER);
    refused(p, NUMBER);
    p.ready();
    server::serve(&mut server, &mut Offers(Counter { count: 0, run }));
    #[allow(unreachable_code)]
    stay()
}
