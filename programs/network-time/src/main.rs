// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program that asks public time servers for the time, and tells the time
//! service what they agree on (ADR 0088, rule 11, proposed; C34c). What it
//! does is `aspis-network-time`'s, tested on the host. Here is what only a
//! process can do.
//!
//! - [`host`]: the flows' memory, and the log;
//! - [`bell`]: what wakes the worker;
//! - `test_servers`: whom a test build asks, in place of the real servers.
//!
//! **It asks as soon as the node has a network and nobody vouched for the
//! date,** unless its variable `servers` is `none`. The list of servers is code
//! (`aspis_public_cert::servers`), so no setting can name another one.
//!
//! **One worker does everything** ([`aspis_driver::worker`]). Between two turns
//! of the library it receives, so it answers the root server's questions on
//! `aspis.lifecycle/1` (ADR 0082, rule 7), and a worker that hangs doesn't. A
//! question never drives a turn.
//!
//! **It is ready before its first turn:** a node without a network finishes its
//! boot.
//!
//! **Only the worker may use the heap.** The first thread that does so has all
//! of it ([`aspis_rt::heap`]).

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

#[cfg(all(feature = "test-servers", not(aspis_test_build)))]
compile_error!("the test servers are for test builds: xtask gives the feature with their cfg");

mod bell;
mod host;
#[cfg(feature = "test-servers")]
mod test_servers;

use aspis_boot::env;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host as Answering, Service};
use aspis_driver::server::{self, Itself, offering};
use aspis_driver::worker::{self, Budget, Share};
use aspis_driver::{Process, no_streams, say};
use aspis_network_time::{Grants, Parts, Program};
use aspis_random::Mapped;
use aspis_rt::heap::Arenas;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_session::{Rt, Turn};
use aspis_time::Date;
use aspis_time::service::build_date;
use idl_rt::channel::{Request, Responder};

use bell::Bell;
use host::Host;

/// When the image was built: no date is below it (ADR 0088, rule 5).
const BUILD: Date = match build_date(env!("SOURCE_DATE_EPOCH")) {
    Some(date) => date,
    None => panic!("SOURCE_DATE_EPOCH isn't a date after 1970"),
};

/// More than twice what a round of five servers took in the tests on the host
/// (`fuzz/nts-peer/tests/heap.rs`).
const HEAP_OCTETS: usize = 1 << 20;

#[cfg(not(feature = "test-servers"))]
#[global_allocator]
static HEAP: aspis_rt::heap::Heap<HEAP_OCTETS, 0> = aspis_rt::heap::Heap::new(Arenas::new());

/// The same, and it counts.
#[cfg(feature = "test-servers")]
#[global_allocator]
static HEAP: aspis_rt::heap::Clearing<
    aspis_rt::heap::Counted<Arenas<aspis_rt::heap::ThreadPointer, HEAP_OCTETS, 0>>,
> = aspis_rt::heap::Clearing::new(aspis_rt::heap::Counted::new(Arenas::new()));

/// The endpoint that the boot manifest gives it, for the root server alone.
const ENDPOINT: &str = "lifecycle";

/// The entry's share in the boot manifest, for both threads: 2% of core 3,
/// modulo the cores online. **It runs below the servers that it calls** (ADR
/// 0051, rule 3).
const SHARE: Share = Share {
    core: 3,
    whole: Budget {
        budget_us: 2_000,
        period_us: 100_000,
    },
    priority: 100,
};

static SERVED: [Served; 1] = [server::LIFECYCLE];

/// It has nothing to finish.
struct Alive;

no_streams!(Alive);

impl Service<CSlot> for Alive {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Answering<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        server::idle(req, resp);
    }
}

type Asking<'a, 'c, 's> = Program<'c, Rt, Host<'a, 'c, 's>, Mapped>;

/// The program with the servers of this image.
#[cfg(not(feature = "test-servers"))]
fn program<'a, 'c, 's>(parts: Parts<'c, Rt, Host<'a, 'c, 's>, Mapped>) -> Asking<'a, 'c, 's> {
    Program::new(parts)
}

/// The same with the tests' servers.
#[cfg(feature = "test-servers")]
fn program<'a, 'c, 's>(parts: Parts<'c, Rt, Host<'a, 'c, 's>, Mapped>) -> Asking<'a, 'c, 's> {
    Program::with(parts, &test_servers::SERVERS)
}

/// Says how long the longest turn took so far, and how much of the heap was in
/// use at most, for the boot tests: whenever one is a quarter over what it said
/// last. At the end of each round it says how long all of its turns took
/// together, and how many slots are free then: a round that kept one would show.
/// Beside them it says how many hold a session whose close nobody heard, which
/// the runtime keeps for a while (`aspis_session::space`).
#[cfg(feature = "test-servers")]
struct Measured {
    longest_ms: u64,
    heap: usize,
    /// When the round began, and how long its turns took so far.
    round: Option<(u64, u64)>,
    log: aspis_driver::Log,
}

#[cfg(feature = "test-servers")]
impl Measured {
    fn turn(&mut self, ms: u64) {
        let heap = HEAP.inner().most();
        let longer = ms > self.longest_ms.saturating_mul(5) / 4;
        if longer || heap > self.heap.saturating_mul(5) / 4 {
            self.longest_ms = ms.max(self.longest_ms);
            self.heap = heap;
            let ms = self.longest_ms;
            self.log.say(format_args!(
                "the longest turn took {ms} ms, and the heap had {heap} octets in use"
            ));
        }
    }

    /// A turn is over that began at `start`, and a round runs if `asks`.
    fn round(&mut self, start: u64, asks: bool, space: &aspis_session::Space) {
        let now = aspis_driver::now_ms();
        let spent = now.saturating_sub(start);
        if let Some((_, turns)) = &mut self.round {
            *turns += spent;
        } else if asks {
            self.round = Some((start, spent));
        }
        if !asks && let Some((began, turns)) = self.round.take() {
            let all = now.saturating_sub(began);
            let (free, kept) = (space.available(), space.unclosed());
            self.log.say(format_args!(
                "a round took {all} ms, and its turns {turns} ms of them; {free} slots are free, \
                 and {kept} are kept"
            ));
        }
    }
}

/// The worker's.
fn work<'c>(p: &mut Process<'c, '_>, thread: CSlot) -> ! {
    let caller = p.caller;
    let mut server: offering::Tables<'c> =
        server::announced(p, ENDPOINT, &SERVED, offering::LIMITS);
    let grants = Grants {
        datagrams: p.named("datagrams"),
        segments: p.named("segments"),
        time: p.named("time"),
        control: p.named("control"),
        entropy: p.named("entropy"),
    };
    let page = Mapped::new(p.addresses(1));
    let servers = env::get(p.start.environment(), "servers");
    server::offer_lifecycle(p, &mut server, &SERVED);
    p.ready();
    say!(p, "ready");
    #[cfg(feature = "test-servers")]
    say!(p, "{}: it asks nobody else", test_servers::MARKER);
    #[cfg(feature = "test-servers")]
    let mut measured = Measured {
        // What is less isn't worth a line.
        longest_ms: 100,
        heap: 10_000,
        round: None,
        log: p.log(),
    };

    let bell = Bell::new(caller, thread);
    let mut program = program(Parts {
        caller: caller.clone(),
        grants,
        machine: Host::new(p),
        page,
        build: BUILD,
        servers,
    });
    let mut buf = [0; MAX_INLINE];
    loop {
        #[cfg(feature = "test-servers")]
        let start = aspis_driver::now_ms();
        let wait = program.turn();
        #[cfg(feature = "test-servers")]
        {
            measured.turn(aspis_driver::now_ms().saturating_sub(start));
            measured.round(start, program.asks(), caller.space);
        }
        let until = bell.hang(&wait);
        let is_there = |count| wait.on.is_none_or(|(_, target)| count >= target);
        loop {
            match server.turn_until(&mut Alive, &mut buf, Some(until)) {
                Turn::Message => {}
                Turn::Advance(count) if !is_there(count) => {}
                Turn::Advance(_) | Turn::TimedOut => break,
                Turn::Stop(why) => panic!("the server stopped: {why:?}"),
            }
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    worker::run_unbound(start, "network-time", SHARE, work)
}

aspis_rt::entry!(main);
