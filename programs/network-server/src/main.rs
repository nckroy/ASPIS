// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network server: it carries calls between this node and others, over
//! QUIC (ADR 0064, rules 12 and 13; ADR 0093, proposed; C29). It serves
//! `aspis.rpc.peers/1` on the endpoint `peers`. Its engine is `aspis-rpc`'s,
//! and the rest that runs on the host is `aspis-network-server`'s.
//!
//! | Thread | Waits for | Does |
//! |---|---|---|
//! | main | its clients | asks the engine for them |
//! | [`engine`] | its endpoint, until its next timer | everything between nodes. **It calls nobody, and waits for nobody** |
//! | [`net`] | the IP server's eventcount, or datagrams of the engine's | alone calls the IP server |
//! | [`worker`], four | a job | calls this node's managers for other nodes |
//! | [`asker`] | a question | draws random octets ahead, and asks for signatures, dates and what the tree says |
//!
//! **An eventcount of its own wakes each thread** ([`shared::Bells`]).
//! Whoever leaves something for a thread advances it afterwards, so nothing
//! is missed, and nobody waits to tell.
//!
//! **It is ready without an identity, a date, an address or a peer.** No
//! production build has an identity until C36 enrolls nodes ([`identity`]).
//! Then it dials nobody, answers nothing that comes, and reports that it
//! waits. Nothing on the kernel's command line changes that. Only a test
//! build with the feature `test-identity` is a node of a realm.
//!
//! **All of its memory is there before it is ready:** it never borrows, since
//! the servers that lend may need a network one day (ADR 0058, rule 7).
//!
//! A call that can't fail on a node that works ends the run, as in a driver,
//! and the log says why.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod asker;
mod engine;
#[cfg(not(feature = "test-identity"))]
mod identity;
#[cfg(feature = "test-identity")]
#[path = "test_identity.rs"]
mod identity;
#[cfg(feature = "test-identity")]
mod measure;
mod net;
mod record;
mod shared;
mod threads;
mod worker;

use aspis_call::MAX_INLINE;
use aspis_call::limits::Served;
use aspis_driver::{Process, limit, server, with};
use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_log::fixed;
use aspis_network_server::managers::{self, Managers};
use aspis_network_server::serving::{ENDPOINT, ENGINE, LIMITS, NET, Tables, WORKER, WORKERS};
use aspis_rpc::BODY_LIMIT;
use aspis_rpc::calls::limits::PIECE;
use aspis_rpc::threads::{ASKS, Nodes, REPLIES, SLOTS as WORKER_SLOTS};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use aspis_session::{Kernel, Rt, Turn};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use record::{LOG, NAME};
use shared::{Bells, HEAP, IN, MAIN_ARENA, OUT};
use threads::{Kind, PAGE, Threads};

/// How long after the engine gave no answer it is asked again.
const AGAIN_MS: u64 = 1_000;
/// How long the threads may take to start, all together.
const START_MS: u64 = 60_000;

/// The largest body of a long message, in pages.
const BODY_PAGES: u64 = (BODY_LIMIT as u64).div_ceil(PAGE);
/// Buffers for the long answers of local clients, which they share.
const ANSWERS: usize = 2;

/// The most managers that other nodes may call.
const SERVED: usize = 8;

/// Makes the memory of a buffer, and maps it.
fn buffer(p: &mut Process<'_, '_>) -> (CSlot, Rw) {
    let memory = p.slot();
    if let Err(e) = p.start.untyped.make_memory(BODY_PAGES, &memory) {
        panic!("no memory for a buffer: {e:?}");
    }
    let area = p.addresses(BODY_PAGES);
    match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
        Ok(window) => (memory, window),
        Err((_, e)) => panic!("can't map a buffer: {e:?}"),
    }
}

/// Makes the other threads, and lets them run. It returns what the main
/// thread's service needs: how it asks the engine, and the eventcount that
/// says that a peer's state may have changed. The third are the managers that
/// other nodes may call.
fn start(p: &mut Process<'_, '_>) -> (CSlot, CSlot, Managers<SERVED>) {
    let kernel = p.caller.kernel;
    let endpoint = p.make(Object::Endpoint);
    let asks = p.slot();
    if let Err(e) = kernel.mint(endpoint, asks, ASKS) {
        panic!("no badge of the engine's endpoint: {e:?}");
    }
    let (changed, seen) = (p.make(Object::Eventcount), p.slot());
    if let Err(e) = kernel.copy(changed, seen, Rights::READ) {
        panic!("no copy to read: {e:?}");
    }
    let bells = Bells::make(p);
    let restores = p.slot();
    let mut threads = Threads::new();
    let (Some((to_net, from_engine)), Some((to_engine, from_net))) = (OUT.split(), IN.split())
    else {
        panic!("another thread has the rings");
    };

    let served = identity::served(p);
    let managers = Managers::new(served.iter().filter_map(|s| s.grants[0]));
    let given = engine::Given {
        endpoint,
        changed,
        replies: [(); REPLIES].map(|()| p.make(Object::Reply)),
        receive: [(); 3].map(|()| p.slot()),
        answers: [(); ANSWERS].map(|()| buffer(p)),
        requests: [(); WORKERS].map(|()| buffer(p)),
        copier: p.addresses(PIECE.div_ceil(PAGE as usize) as u64 + 1),
        to_net,
        from_net,
        bells,
        place: identity::place(p),
        served,
    };
    let kind = Kind {
        what: "engine",
        stack: engine::STACK,
        slots: engine::SLOTS,
        share: ENGINE,
        entry: engine::thread,
    };
    threads.start(p, &kind, 0, Some(bells.engine), &engine::GIVEN, given);

    let given = net::Given {
        set: p.make(Object::WaitSet(net::SET_BITS)),
        area: p.addresses(net::PAGES),
        grant: p.named("net"),
        to_engine,
        from_engine,
        bells,
    };
    let kind = Kind {
        what: "net",
        stack: net::STACK,
        slots: net::SLOTS,
        share: NET,
        entry: net::thread,
    };
    threads.start(p, &kind, 0, None, &net::GIVEN, given);

    let given = asker::Given {
        page: p.addresses(1),
        entropy: p.named("entropy"),
        time: p.named("time"),
        bells,
        restores,
    };
    let kind = Kind {
        what: "asker",
        stack: identity::STACK,
        slots: asker::SLOTS,
        share: identity::SHARE,
        entry: asker::thread,
    };
    threads.start(p, &kind, 0, None, &asker::GIVEN, given);

    for (i, place) in worker::GIVEN.iter().enumerate() {
        let given = worker::Given {
            copier: p.addresses(PIECE.div_ceil(PAGE as usize) as u64 + 1),
            asks,
            bells,
        };
        let kind = Kind {
            what: "worker",
            stack: worker::STACK,
            slots: WORKER_SLOTS,
            share: WORKER,
            entry: worker::thread,
        };
        threads.start(p, &kind, i as u64, None, place, given);
    }

    let all = threads.started;
    let by = kernel.now().saturating_add(threads::counts(p, START_MS));
    if let Err(e) = kernel.wait_count(bells.ready, all, Some(by)) {
        let so_far = kernel.count(bells.ready);
        panic!("{so_far:?} of {all} threads have started: {e:?}");
    }
    (asks, seen, managers)
}

/// The service has no memory for long messages, and only a node's first call
/// has any. Nobody has a grant for one before C36's program is there.
const NO_FIRST: [Served; 1] = Nodes::<Rt>::WITHOUT_FIRST;

/// Says that it has no identity, which doesn't change before C36.
fn waits(p: &Process<'_, '_>) {
    let identity = Some(WaitingFor::IDENTITY);
    let mut manager = p.manager();
    let said = manager.report(Status::WAITING, 0, identity, limit());
    if said.is_err() {
        fixed!(LOG, WARNING, "the root server didn't take a report");
    }
}

fn run(p: &mut Process<'_, '_>) -> ! {
    record::start(p);
    let heap = HEAP.inner();
    assert!(heap.claim(MAIN_ARENA), "no heap for the main thread");
    let mut server: Tables<'_, Rt> = server::announced(p, ENDPOINT, &NO_FIRST, LIMITS);
    let (asks, seen, mut managers) = start(p);
    let receive = [(); 3].map(|()| p.slot());
    let mut nodes = Nodes::new(p.caller.clone(), asks, receive, seen, None);
    p.ready();
    let kib = |arena| heap.most(arena).div_ceil(1024);
    fixed!(
        LOG,
        INFO,
        "ready: the engine has taken {} KiB of its {}, and {} slots are free",
        kib(shared::ENGINE_ARENA),
        aspis_rpc::peers::limits::HEAP / 1024,
        p.caller.space.available()
    );
    if !identity::is_there() {
        fixed!(
            LOG,
            NOTICE,
            "waits for an identity: it talks to no other node"
        );
        waits(p);
    }

    let (kernel, pause) = (p.caller.kernel, threads::counts(p, AGAIN_MS));
    let look = threads::counts(p, managers::LOOK_MS);
    #[cfg(feature = "test-identity")]
    let mut says = measure::Says::new(p);
    let mut buf = [0; MAX_INLINE];
    let mut again = None;
    loop {
        match server.turn_until(&mut nodes, &mut buf, again) {
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        // Any message may have ended a session, and nothing else says so.
        let (core, _) = server.split();
        let registry = core.registry();
        let ended = nodes.drop_ended(|client| registry.has_session(client, 0));
        let is_there = |grant| kernel.identify(grant).is_some();
        managers.look(is_there, |i| nodes.manager_ended(i));
        // Without a manager it waits for its clients alone.
        let wait = match ended {
            false => Some(pause),
            true => (!managers.is_empty()).then_some(look),
        };
        again = wait.map(|w| kernel.now().saturating_add(w));
        #[cfg(feature = "test-identity")]
        {
            again = [again, says.look(p)].into_iter().flatten().min();
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, NAME, |p| run(p))
}

aspis_rt::entry!(main);
