// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node manager and the realm's people, of one server ([`StandIn`]), and
//! what the other entry has it say ([`arranges`]).

use alloc::{vec, vec::Vec};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Served, Table},
    loans::Loan,
    server::{Host, Service},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_driver::{Process, limit, say, sleep_ms};
use aspis_interfaces::aspis::node::v1::{self as node, types::State};
use aspis_interfaces::aspis::people::v1 as people;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, LongParts, Parts, Rt, Server, Turn};
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::meta::MethodMeta;
use idl_rt::view::Unknown;

use crate::interfaces::org::example::arranges::v1 as arranges;
use crate::stand_in::{ACCOUNTS, BADGES, CELLS, GRANTS, Instead, LIMITS, SERVED, StandIn};
use crate::{HEAP, SERVES};

const PAGE: u64 = 4_096;
/// How long it answers nobody, after `silent in a call`. Longer than a line that was
/// stopped may go on, and than all that the other entry waits for then.
pub const SILENT_MS: u64 = 4_000;

/// The two interfaces of the stand-in, in its own order, and the test's.
static ALL: [Served; 3] = [
    SERVED[0],
    SERVED[1],
    Served {
        meta: &arranges::META,
        highest_minor: arranges::MINOR,
    },
];
const ARRANGES: u8 = 2;

/// Buffers for long answers. None is that long here, but the interfaces have
/// such.
const ANSWERS: Table = Table {
    total: ACCOUNTS as u16,
    floor: 1,
    max: 1,
};

/// The octets of the longest answer of these methods.
pub const fn longest(mut rest: &[MethodMeta]) -> u64 {
    let mut most = 0;
    while let [method, others @ ..] = rest {
        if let Some(reply) = &method.reply
            && reply.max > most
        {
            most = reply.max;
        }
        rest = others;
    }
    most
}

const LONGEST: u64 = {
    let (a, b) = (longest(node::META.methods), longest(people::META.methods));
    if a > b { a } else { b }
};

/// Memory for long answers, each with a window onto it.
pub fn buffers<'s>(p: &mut Process<'s, '_>, count: u16, octets: u64) -> Vec<Buffer<'s, Rt>> {
    let one = |_| {
        let pages = octets.div_ceil(PAGE);
        let at = p.slot();
        if let Err(e) = p.start.untyped.make_memory(pages, &at) {
            panic!("no memory for an answer: {e:?}");
        }
        let window = match Rw::map_in(p.addresses(pages), Memory::from(Slot(at.address)), 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map an answer: {e:?}"),
        };
        match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer: {e:?}"),
        }
    };
    (0..count).map(one).collect()
}

struct Node {
    stand: StandIn,
    /// The next call of a method gets no answer for a while, and nobody gets one
    /// meanwhile. A session is still given.
    silent_in_a_call: bool,
}

impl Source for Node {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Node {
    fn objects(&self) -> &dyn Objects {
        self.stand.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            ARRANGES => arranges::dispatch(self, req, resp),
            _ => {
                if core::mem::take(&mut self.silent_in_a_call) {
                    sleep_ms(SILENT_MS);
                }
                self.stand.dispatch(host, served, req, resp);
            }
        }
    }
}

impl arranges::Server for Node {
    type Cap = CSlot;

    fn arrange<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: arranges::methods::arrange::Request<'a>,
    ) -> Result<arranges::methods::arrange::Reply<'a>, Fail<'a, arranges::errors::Error<'a>>> {
        let stand = &mut self.stand;
        match &*req.what {
            "new" => {
                *stand = StandIn::new();
                self.silent_in_a_call = false;
            }
            "clock unset" => (stand.state, stand.now) = (State::UNSET, None),
            "clock unsure" => stand.state = State::UNSYNCHRONIZED,
            "clock alone" => stand.state = State::HOLDOVER,
            "lost 3" => stand.lost = 3,
            "under-way" => stand.under_way = true,
            "forbids" => stand.instead = Some(Instead::Forbids),
            "fails" => stand.instead = Some(Instead::Fails),
            "circles" => stand.instead = Some(Instead::Circles),
            "no-answer" => stand.instead = Some(Instead::NoAnswer),
            "silent in a call" => self.silent_in_a_call = true,
            other => {
                let words = other.strip_prefix("fonts ");
                let is_known = words.is_some_and(|words| stand.fonts.arrange(words));
                assert!(is_known, "nothing is arranged as {other}");
            }
        }
        Ok(arranges::methods::arrange::Reply {
            unknown_: Unknown::default(),
        })
    }
}

type Sessions<'s> = Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, BADGES, 0, CELLS, 0>;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    assert!(HEAP.inner().claim(SERVES), "no heap");
    let mut buffers = buffers(p, ANSWERS.total, LONGEST);
    let mut loans = vec![Loan::Free; buffers.len()];
    let parts = Parts {
        endpoint: p.named("main"),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &ALL,
        long: Some(LongParts {
            copier: Copier::new(p.addresses(1)),
            room: &mut [],
            buffers: &mut buffers,
            loans: &mut loans,
            shares: ANSWERS,
        }),
    };
    let mut server = match Sessions::start(parts, p.caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let minter: CSlot = {
        let (core, port) = server.split();
        match core.issue_minter(port) {
            Ok(m) => m.cap,
            Err(e) => panic!("no grant minter: {e:?}"),
        }
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    p.ready();
    say!(p, "ready");
    let mut node = Node {
        stand: StandIn::new(),
        silent_in_a_call: false,
    };
    let mut buf = vec![0; LONGEST as usize + PAGE as usize];
    loop {
        match server.turn(&mut node, &mut buf) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}
