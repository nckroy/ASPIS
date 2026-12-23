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
use aspis_session::{Kernel, Manager, Rt, Turn, Until};

use host::Host;
use random::Octets;

/// The detail of the report that the network can be used. Every other report
/// says that it can't.
const USABLE: u32 = 1;

/// How long the root server may take with a report, and how long until the
/// next try when it took longer.
const REPORT_MS: u64 = 2_000;

const SHARE: Share = Share {
    core: CORE,
    whole: Budget {
        budget_us: BUDGET_US as u64,
        period_us: PERIOD_US as u64,
    },
    priority: PRIORITY,
};

/// What the root server has heard of the network. The worker's machine says
/// how it is, and a turn passes it on before it waits: not at once, since a
/// report takes the time of a call to the driver.
struct Reports<'c, 'u> {
    manager: Manager<'c, Rt>,
    caller: &'c Calls<'c>,
    /// How it is.
    usable: &'u Cell<bool>,
    /// What was reported last.
    told: Option<bool>,
    /// When to try again.
    again: u64,
}

impl Reports<'_, '_> {
    fn within(&self, ms: u64) -> u64 {
        let counts = self.caller.timing.counts(ms * 1_000_000);
        self.caller.kernel.now().saturating_add(counts)
    }

    /// Reports a change. It returns when to look again, if the root server
    /// didn't take it.
    fn send(&mut self) -> Option<u64> {
        let usable = self.usable.get();
        if self.told == Some(usable) {
            return None;
        }
        if self.caller.kernel.now() >= self.again {
            let by = Until::At(self.within(REPORT_MS));
            let sent = match usable {
                true => self.manager.report(Status::RUNNING, USABLE, None, by),
                false => {
                    let network = Some(WaitingFor::NETWORK);
                    self.manager.report(Status::WAITING, 0, network, by)
                }
            };
            if sent.is_ok() {
                self.told = Some(usable);
                return None;
            }
            self.again = self.within(REPORT_MS);
        }
        Some(self.again)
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

/// The worker's.
fn work(p: &mut Process<'_, '_>, thread: CSlot) -> ! {
    let usable = Cell::new(false);
    run(p, thread, &usable)
}

fn run<'c>(p: &mut Process<'c, '_>, thread: CSlot, usable: &Cell<bool>) -> ! {
    let caller = p.caller;
    let mut server: Tables<'c, Rt> = server::announced(p, ENDPOINT, &SERVED, LIMITS);
    let (octets, first) = Octets::draw(p);
    let (config, names) = config(p);
    let grant = p.named("net");
    let (kept, keep) = host::kept(p);
    p.ready();
    let again = if kept.is_some() { ", again" } else { "" };
    say!(p, "ready{again}");
    if let Some(mark) = TEST_FLOWS {
        say!(p, "{mark}: it has the flows of the tests' clients");
    }

    let mut reports = Reports {
        manager: p.manager(),
        caller,
        usable,
        told: None,
        again: 0,
    };
    let host = Host::new(p, thread, keep, octets, usable);
    let mut worker = Worker::new(caller, grant, config, kept, &first, host);
    worker.name_servers(names);
    let mut buf = [0; MAX_INLINE];
    serve(&mut worker, |worker, due| {
        let due = reports.send().map_or(due, |at| at.min(due));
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
