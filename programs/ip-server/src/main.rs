// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The IP server (ADR 0089, proposed; C75): it owns the node's network card,
//! through the card's driver, and passes UDP datagrams to its clients
//! (`aspis.net.udp/1`). What it does with packets, addresses and slots is
//! `aspis-ip-server`'s and `aspis-net`'s, tested on the host. Here is what
//! only a process can do.
//!
//! - [`host`]: the driver's memory and eventcount, the clients' memory, the
//!   record in the keep memory, and the log;
//! - [`random`]: the random octets, and whether the node was restored since;
//! - [`words`]: what a line of the log says of the network.
//!
//! **One worker does everything** ([`aspis_driver::worker`]). The driver's
//! eventcount is bound to its thread, so the main thread only makes it.
//!
//! **It is ready before there is a network.** A node with no cable starts
//! all the same. Its reports say how it is: `waiting` for the network, or
//! `running` with the detail [`USABLE`].
//!
//! **Its environment** may set `address`, `gateway` and `dns`
//! (`grammars/net-settings.abnf`). One that can't be read is logged and
//! ignored, since a kernel argument could otherwise keep a node off the
//! network.
//!
//! **The root server asks it whether it still takes calls** (ADR 0082, rule
//! 7), on a session of `aspis.lifecycle/1`. The worker answers, so a worker
//! that hangs doesn't.
//!
//! **With the tests' flows** (the feature `test-flows`) the variable `hurry`
//! divides the limits of time that the server gives to the card's driver and to
//! the entropy service. With it the server also gives up a driver that works,
//! once. A production build has no code that reads it.
//!
//! A call that can't fail on a node that works ends the run, as in a driver,
//! and the log says why.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(all(feature = "test-flows", not(aspis_test_build)))]
compile_error!("the test flows are for test builds: xtask gives the feature with their cfg");

mod host;
mod random;
mod words;

use core::cell::Cell;
use core::net::Ipv6Addr;

use aspis_boot::env;
use aspis_call::MAX_INLINE;
use aspis_driver::worker::{self, Budget, Share};
use aspis_driver::{Calls, Process, say, server};
use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_ip_server::link::Limits;
use aspis_ip_server::reports::Reports;
use aspis_ip_server::serving::{
    BUDGET_US, CORE, ENDPOINT, LIMITS, PERIOD_US, PRIORITY, SERVED, Tables,
};
use aspis_ip_server::{Woken, Worker, serve};
use aspis_net::addresses::DNS_SERVERS;
use aspis_net::policy::TEST_FLOWS;
use aspis_net::settings::Setting;
use aspis_net::stack::Config;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel, Manager, Rt, Turn, Until};

use host::Host;
use random::Octets;

/// The detail of the report that the network can be used. Every other report
/// says that it can't.
const USABLE: u32 = 1;

/// How long the root server may take with a report.
const REPORT_MS: u64 = 2_000;

const SHARE: Share = Share {
    core: CORE,
    whole: Budget {
        budget_us: BUDGET_US as u64,
        period_us: PERIOD_US as u64,
    },
    priority: PRIORITY,
};

/// Tells the root server how the network is ([`Reports`]). The worker's
/// machine says it, and a turn passes it on before it waits: not at once,
/// since a client may wait for the call that found out.
struct Teller<'c, 'u> {
    manager: Manager<'c, Rt>,
    caller: &'c Calls<'c>,
    /// How it is.
    usable: &'u Cell<bool>,
    reports: Reports,
}

impl Teller<'_, '_> {
    /// Sends the report that is due. It returns when the next one is.
    fn send(&mut self) -> Option<u64> {
        let now = self.caller.kernel.now();
        self.reports.is(self.usable.get(), now);
        if let Some(usable) = self.reports.take(now) {
            let counts = self.caller.timing.counts(REPORT_MS * 1_000_000);
            let by = Until::At(now.saturating_add(counts));
            let sent = match usable {
                true => self.manager.report(Status::RUNNING, USABLE, None, by),
                false => {
                    let network = Some(WaitingFor::NETWORK);
                    self.manager.report(Status::WAITING, 0, network, by)
                }
            };
            let now = self.caller.kernel.now();
            self.reports.sent(usable, sent.is_ok(), now);
        }
        self.reports.due()
    }
}

/// The operator's name servers.
type Names = [Option<Ipv6Addr>; DNS_SERVERS];

/// What the environment says of the network.
fn config(p: &Process<'_, '_>) -> (Config, Names) {
    let mut config = Config {
        counts: p.caller.timing.hz,
        address: None,
        gateway: None,
    };
    let mut names = [None; DNS_SERVERS];
    for name in ["address", "gateway", "dns"] {
        let Some(value) = env::get(p.start.environment(), name) else {
            continue;
        };
        match Setting::parse(name, value) {
            Some(Ok(Setting::Address { ip, prefix })) => {
                say!(p, "the address {ip} is set");
                config.address = Some((ip, prefix));
            }
            Some(Ok(Setting::Gateway(ip))) => {
                say!(p, "the gateway {ip} is set");
                config.gateway = Some(ip);
            }
            Some(Ok(Setting::Dns(set))) => {
                for ip in set.iter().flatten() {
                    say!(p, "the name server {ip} is set");
                }
                names = set;
            }
            // The value isn't logged: it may be anything.
            _ => say!(p, "the setting {name} can't be read, and is ignored"),
        }
    }
    (config, names)
}

/// By how much a boot test divides the limits of time.
#[cfg(feature = "test-flows")]
fn hurry(p: &Process<'_, '_>) -> u64 {
    match p.text("hurry") {
        "" => 1,
        n => match n.parse() {
            Ok(n @ 1..=10) => n,
            _ => panic!("hurry is a number from 1 to 10"),
        },
    }
}

/// Nothing divides them.
#[cfg(not(feature = "test-flows"))]
fn hurry(_: &Process<'_, '_>) -> u64 {
    1
}

/// The worker's.
fn work(p: &mut Process<'_, '_>, thread: CSlot) -> ! {
    let usable = Cell::new(false);
    run(p, thread, &usable)
}

fn run<'c>(p: &mut Process<'c, '_>, thread: CSlot, usable: &Cell<bool>) -> ! {
    let caller = p.caller;
    let mut server: Tables<'c, Rt> = server::announced(p, ENDPOINT, &SERVED, LIMITS);
    let hurry = hurry(p);
    let (octets, first) = Octets::draw(p, random::Limits::divided_by(hurry));
    let (config, names) = config(p);
    let grant = p.named("net");
    let (kept, keep) = host::kept(p);
    server::offer_lifecycle(p, &mut server, &SERVED);
    p.ready();
    let again = if kept.is_some() { ", again" } else { "" };
    say!(p, "ready{again}");
    if let Some(mark) = TEST_FLOWS {
        say!(p, "{mark}: it has the flows of the tests' clients");
        if hurry > 1 {
            say!(p, "{mark}: its limits of time are divided by {hurry}");
        }
    }

    let mut teller = Teller {
        manager: p.manager(),
        caller,
        usable,
        reports: Reports::new(&caller.timing),
    };
    let own = (hurry > 1).then(|| p.make(Object::Eventcount));
    let mut host = Host::new(p, thread, keep, octets, usable);
    host.own = own;
    let mut worker = Worker::new(caller, grant, config, kept, &first, host);
    worker.name_servers(names);
    let limits = Limits::default().divided_by(hurry);
    worker.limits(limits);
    // A boot test that hurries also takes all time away from the driver once,
    // when the network works, and gives it back when the driver was given up.
    // So the server leaves a driver that lives, and takes it up again.
    let (mut takes, mut taken) = (hurry > 1, false);
    let mut buf = [0; MAX_INLINE];
    serve(&mut worker, |worker, due| {
        if takes && usable.get() != taken {
            taken = !taken;
            takes = taken;
            worker.limits(if taken { Limits::NONE } else { limits });
        }
        let due = teller.send().map_or(due, |at| at.min(due));
        match server.turn_until(worker, &mut buf, Some(due)) {
            Turn::Message => {
                // Any message may have ended a session, and nothing else says
                // so.
                let (core, _) = server.split();
                worker.drop_ended(|badge| core.knows(badge));
                Woken::Message
            }
            Turn::Advance(_) => Woken::Advance,
            Turn::TimedOut => Woken::TimedOut,
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    });
    panic!("the worker stopped");
}

fn main(start: &mut Start<'_>) -> u64 {
    worker::run_unbound(start, "ip-server", SHARE, work)
}

aspis_rt::entry!(main);
