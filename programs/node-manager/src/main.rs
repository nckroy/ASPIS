// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node manager (C39a): it serves `aspis.node/1`, with which a person asks
//! this node for the time, its network, its servers and its log, sets its clock
//! and shuts it down, each only as far as the realm's policies let that person.
//!
//! **It stands between people and the node's servers.** It holds what no person
//! ever gets: the session that shuts the node down, the group of the time
//! service that sets the clock, and the kernel's log ring. A person's program
//! has a grant on the node manager alone, and shows the person's token with each
//! bind. `aspis-enforce` checks that and asks the policy decision point about
//! each group of methods, and `aspis-node-manager` does what is asked. Both are
//! tested on the host. This program gives them a process with one thread.
//!
//! | Capability | What for |
//! |---|---|
//! | `node` | The endpoint that it serves on |
//! | `pdp` | Grant on the policy decision point: `decide`, `follow` |
//! | `time`, `control`, `network` | Grants on the time service (`read`, `confirm`) and the IP server (`observe`) |
//! | `entropy` | Grant on the entropy service, for the check's words |
//! | `root`, `status` | Sessions of the root server's: a shutdown, and which servers run |
//! | `ring` | The kernel's log ring, to read |
//! | `log` | The same, to write |
//!
//! **One thread serves everybody in turn.** Each call to another server has a
//! limit of a few seconds, so one that hangs costs the others that long.
//!
//! If it ends, it starts again, and people bind anew. It has nothing to keep.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod identity;
mod outside;

use alloc::{rc::Rc, vec, vec::Vec};
use core::cell::Cell;

use aspis_call::loans::Loan;
use aspis_driver::{Process, limit, say, server::offer_lifecycle, with};
use aspis_enforce::{Config, Enforcer, Node, client};
use aspis_interfaces::aspis::{root::v1 as root, status::v1 as status};
use aspis_node_manager::{
    Desk, Given, Others, Own,
    behind::PROGRAMS,
    serve::{BOUNDS, BUFFER, LIFECYCLE, LIMITS, SERVED, SHARES, Sessions},
};
use aspis_object_id::ObjectId;
use aspis_random::DRAW;
use aspis_rt::{
    heap::{Arenas, Heap},
    kernel::{LogRing, Memory},
    slots::CSlot,
    start::Start,
    untyped::Object,
    window::{Copier, Rw},
};
use aspis_session::{Buffer, Long, LongParts, Parts, Rt, Session, Turn, shown::BODY_LEN};
use idl_rt::{cap::CapArg, kernel::Slot};

use outside::{Clock, Rings};

/// For the tokens, what each session rests on, and the longest search of the
/// log. A page of it is taken when it is first touched.
const HEAP_LEN: usize = 1 << 20;
#[cfg(not(aspis_test_build))]
#[global_allocator]
static HEAP: Heap<HEAP_LEN, 0> = Heap::new(Arenas::new());
/// A test build says how much of it was taken.
#[cfg(aspis_test_build)]
#[global_allocator]
static HEAP: aspis_rt::heap::Counted<Heap<HEAP_LEN, 0>> =
    aspis_rt::heap::Counted::new(Heap::new(Arenas::new()));

/// How long the entropy service may take for a word.
const WORD_MS: u64 = 5_000;

const fn pages(octets: usize) -> u64 {
    octets.div_ceil(4_096) as u64
}

/// Memory of its own for a long message.
fn buffer<'p>(p: &mut Process<'p, '_>, pages: u64) -> Buffer<'p, Rt> {
    let at = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &at) {
        panic!("no memory for a buffer: {e:?}");
    }
    let area = p.addresses(pages);
    let window = match Rw::map_in(area, Memory::from(Slot(at.address)), 0) {
        Ok(window) => window,
        Err((_, e)) => panic!("can't map a buffer: {e:?}"),
    };
    match Buffer::new(&p.caller.kernel, p.caller.space, at, window) {
        Ok(buffer) => buffer,
        Err(e) => panic!("no buffer: {e:?}"),
    }
}

/// The session of the policy decision point, with what its long messages need.
fn decides<'p>(p: &mut Process<'p, '_>) -> client::Client<'p, Rt> {
    let out = buffer(p, pages(client::BODY));
    let long = Long {
        copier: Copier::new(p.addresses(pages(client::ROOM) + 1)),
        answer: vec![0; client::ROOM].leak(),
        out: Some(out),
    };
    client::Client::new(p.caller.clone(), p.named("pdp"), long)
}

/// The count, the date and the words of the check.
fn clock<'p>(p: &Process<'p, '_>, is_set: Rc<Cell<bool>>) -> impl Node + use<'p> {
    let mut service = aspis_random::Service::new(p.caller, p.named("entropy"), DRAW, "node", ());
    let random = move || {
        let mut word = [0; 16];
        let by = service.within(WORD_MS);
        service.generate(&mut word, by).ok().map(|()| word)
    };
    let clock = client::Clock::new(p.caller.clone(), p.named("time"), random);
    Clock { clock, is_set }
}

fn others<'p>(p: &Process<'p, '_>) -> Others<'p, Rt> {
    let given = Given {
        time: p.named("time"),
        control: p.named("control"),
        network: p.named("network"),
        // A node on which nobody draws has no font service.
        fonts: p.start.cap("fonts").map(|_| p.named("fonts")),
        status: Session::borrowed(p.caller, p.named("status"), status::MINOR),
        root: Session::borrowed(p.caller, p.named("root"), root::MINOR),
        programs: p.start.cap(PROGRAMS).map(|_| p.named(PROGRAMS)),
    };
    Others::new(p.caller, given)
}

fn serve(p: &mut Process<'_, '_>, node: ObjectId) -> ! {
    let own = Own {
        node,
        who: Default::default(),
    };
    let config = Config {
        timing: p.caller.timing,
        node,
        // Nobody uses a node without a token, and nobody from another node.
        trusted: Vec::new(),
        bounds: BOUNDS,
    };
    let is_set = Rc::new(Cell::new(false));
    let rings = Rings {
        to_read: LogRing::from(Slot(p.named("ring").address)),
        log: p.log(),
        is_set: is_set.clone(),
    };
    let mut desk = Desk::new(&own, others(p), rings);
    let to_pdp = decides(p);
    let Some(mut check) = Enforcer::new(config, clock(p, is_set), to_pdp, own) else {
        panic!("no word from the entropy service");
    };
    check.keep(LIFECYCLE);

    let mut buffers: Vec<_> = (0..SHARES.total)
        .map(|_| buffer(p, pages(BUFFER)))
        .collect();
    let mut loans = vec![Loan::Free; buffers.len()];
    let mut room = vec![0; BODY_LEN];
    let most = pages(BUFFER.max(BODY_LEN));
    let parts = Parts {
        endpoint: p.named("node"),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            copier: Copier::new(p.addresses(most + 1)),
            room: &mut room,
            buffers: &mut buffers,
            loans: &mut loans,
            shares: SHARES,
        }),
    };
    let mut server: Sessions<'_, _> = match Sessions::start(parts, p.caller, check) {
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
    offer_lifecycle(p, &mut server, &SERVED);
    p.ready();

    // Every answer is written here first.
    let mut buf = vec![0; BUFFER];
    let mut meter = meter::Meter::default();
    loop {
        let due = server.tend(&mut desk);
        meter.look(p);
        match server.turn_until(&mut desk, &mut buf, due) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            turn => panic!("the server's turn: {turn:?}"),
        }
    }
}

/// What it has of its heap and its stack at the most, in a test build's log.
/// It looks once a second, since it reads all of the stack.
#[cfg(aspis_test_build)]
mod meter {
    use aspis_driver::{Process, say};
    use aspis_rt::testing::stack_used;
    use aspis_session::Kernel;

    #[derive(Default)]
    pub struct Meter {
        heap: usize,
        stack: u64,
        next: u64,
    }

    impl Meter {
        /// Says it again when it is more by a page.
        pub fn look(&mut self, p: &Process<'_, '_>) {
            let (now, second) = (p.caller.kernel.now(), p.caller.timing.counts(1_000_000_000));
            if now < self.next {
                return;
            }
            let next = now + second;
            self.next = next;
            let (heap, stack) = (crate::HEAP.most(), stack_used().unwrap_or(0));
            if heap >= self.heap + 4_096 || stack >= self.stack + 4_096 {
                *self = Self { heap, stack, next };
                say!(p, "at most {heap} octets of heap and {stack} of stack");
            }
        }
    }
}

#[cfg(not(aspis_test_build))]
mod meter {
    use aspis_driver::Process;

    #[derive(Default)]
    pub struct Meter;

    impl Meter {
        pub const fn look(&mut self, _: &Process<'_, '_>) {}
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "node", |p| match identity::node(p) {
        Some(node) => serve(p, node),
        None => say!(p, "nobody knows yet which node this is"),
    });
    1
}

aspis_rt::entry!(main);
