// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R41 to R47 and R49: a passive server with its guardian (C21; ADR 0051, rule 3;
//! ADR 0054, rule 2). Its clients check nearly all of it themselves
//! (`programs/test-call/src/passive.rs`).
//!
//! A step's count of children includes the server's spare context, which
//! takes less of the core than a child. R47's is one more, since its client
//! has twice the share of another child for a while.
//!
//! And R48, which has no server: how long the entropy service's requests take
//! (`programs/test-call/src/times.rs`).

use aspis_rt::untyped::Object as Obj;

use super::{ALONE, As, Calls, Child, MANAGED, Minter, Said, Status, Step, mode};
use crate::note;

pub const STEPS: [Step; 9] = [
    (41, 3, holds),
    (42, 4, runs_out),
    (43, 3, long),
    (44, 4, crowd),
    (45, 1, refuses),
    (46, 3, first),
    (47, 4, hundred),
    (48, 1, times),
    (49, 4, spends),
];

/// The interface that the passive server serves, `org.example.passive`: its
/// object ID (`programs/test-call`).
const PASSIVE: [u8; 32] = [
    0x0e, 0x8a, 0x3c, 0x1f, 0x5b, 0x7d, 0x8e, 0x2a, 0x9c, 0x4f, 0x6d, 0x1b, 0x3a, 0x5e, 0x7c, 0x90,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0c, 0xa2, 0x01, 0x00, 0x06, 0xca, 0x11, 0xca, 0x11, 0xca,
];

impl<'a> Calls<'_, '_, 'a> {
    /// Spawns a passive server whose worker first works for `burn` ms.
    fn passive(&mut self, burn: u8) -> (Child, Minter<'a>) {
        self.passive = true;
        let server = self.spawn(mode::PASSIVE, As { burn, ..MANAGED }, &[]);
        // Its spare.
        assert_eq!(self.hears(&server, &[&server]), Said::Configured);
        let minter = self.starts(&server);
        (server, minter)
    }

    /// Runs one client of a passive server, which has no manager session.
    fn one_passive(&mut self, client: u8, burn: u8) {
        let (server, mut minter) = self.passive(burn);
        let grant = self.grant_of(PASSIVE, (&server, &mut minter), 1, &[(1, None)]);
        let client = self.spawn(client, ALONE, &[("grant", grant.address)]);
        let reply = self.ends(&[&client, &server]);
        self.end(client, Some(reply));
        self.forget(grant);
        drop(minter);
        self.end(server, None);
    }

    /// Waits until two clients have ended, in any order.
    fn both_end(&mut self, clients: [Child; 2], server: &Child) {
        let [a, b] = clients;
        let (i, reply) = self.one_ends(&[&a, &b, server]);
        let (ended, last) = match i {
            0 => (a, b),
            1 => (b, a),
            _ => panic!("the server ended"),
        };
        self.end(ended, Some(reply));
        let reply = self.ends(&[&last, server]);
        self.end(last, Some(reply));
    }

    /// Has a client's context configured `times` times, and takes the number
    /// that it then reports for the log.
    fn squeezes(&mut self, step: u64, times: u32, client: &Child, all: &[&Child]) {
        for _ in 0..times {
            assert_eq!(self.hears(client, all), Said::Configured);
        }
        match self.hears(client, all) {
            Said::Report(Status::RUNNING, n) => note(step, n.into()),
            s => panic!("not its report: {s:?}"),
        }
    }
}

/// R41, plan P2.
fn holds(c: &mut Calls<'_, '_, '_>) {
    c.one_passive(mode::HOLDS, 0);
}

/// R42, plan P3.
fn runs_out(c: &mut Calls<'_, '_, '_>) {
    two(c, 42, mode::RUNS_OUT, mode::MEANWHILE);
}

/// R49: a client whose budget ends just as its call arrives (ADR 0051, rule
/// 3).
fn spends(c: &mut Calls<'_, '_, '_>) {
    two(c, 49, mode::SPENDS, mode::BESIDE);
}

/// A client that has little, and one that is served meanwhile, on another
/// core when there is one.
fn two(c: &mut Calls<'_, '_, '_>, step: u64, little: u8, beside: u8) {
    let events = ["here", "go", "served"].map(|name| (name, c.l.make(Obj::Eventcount)));
    let (server, mut minter) = c.passive(0);
    let grant = c.grant_of(PASSIVE, (&server, &mut minter), 1, &[(1, None)]);
    let [here, go, served] = events.map(|(name, e)| (name, e.address));
    let caps = [("grant", grant.address), here, go, served];
    let client = c.spawn(little, MANAGED, &caps);
    let away = As {
        core: usize::from(c.l.cores > 1),
        ..ALONE
    };
    let other = c.spawn(beside, away, &caps);
    c.squeezes(step, 2, &client, &[&client, &other, &server]);
    c.both_end([client, other], &server);
    c.forget(grant);
    drop(minter);
    c.end(server, None);
    for (_, e) in events {
        c.l.remove(e);
    }
}

/// R43, plan P4.
fn long(c: &mut Calls<'_, '_, '_>) {
    c.one_passive(mode::LONG, 0);
}

/// R44, plan P5. With one core or more, so on two when there are.
fn crowd(c: &mut Calls<'_, '_, '_>) {
    let here = c.l.make(Obj::Eventcount);
    let (server, mut minter) = c.passive(0);
    let grant = c.grant_of(PASSIVE, (&server, &mut minter), 1, &[(1, None)]);
    let caps = [("grant", grant.address), ("here", here.address)];
    let away = As {
        core: usize::from(c.l.cores > 1),
        ..ALONE
    };
    let clients = [ALONE, away].map(|on| c.spawn(mode::CROWD, on, &caps));
    c.both_end(clients, &server);
    c.forget(grant);
    drop(minter);
    c.end(server, None);
    c.l.remove(here);
}

/// R45, plan P6.
fn refuses(c: &mut Calls<'_, '_, '_>) {
    let child = c.spawn(mode::REFUSES, ALONE, &[]);
    let reply = c.ends(&[&child]);
    c.end(child, Some(reply));
}

/// R46, plan P7.
fn first(c: &mut Calls<'_, '_, '_>) {
    c.one_passive(mode::FIRST, 10);
}

/// R47, plan P8.
fn hundred(c: &mut Calls<'_, '_, '_>) {
    let (server, mut minter) = c.passive(0);
    let grant = c.grant_of(PASSIVE, (&server, &mut minter), 1, &[(1, None)]);
    let client = c.spawn(mode::HUNDRED, MANAGED, &[("grant", grant.address)]);
    let all = [&client, &server];
    c.squeezes(47, 3, &client, &all);
    let reply = c.ends(&all);
    c.end(client, Some(reply));
    c.forget(grant);
    drop(minter);
    c.end(server, None);
}

/// R48: plan section 8. The child reports the longest and the median of each
/// request's times, and the log gets those of the first run.
fn times(c: &mut Calls<'_, '_, '_>) {
    let child = c.spawn(mode::TIMES, MANAGED, &[]);
    for _ in 0..7 {
        match c.hears(&child, &[&child]) {
            Said::Report(Status::RUNNING, n) if c.first => {
                note(48, (n >> 16).into());
                note(48, (n & 0xffff).into());
            }
            Said::Report(Status::RUNNING, _) => {}
            s => panic!("not its times: {s:?}"),
        }
    }
    let reply = c.ends(&[&child]);
    c.end(child, Some(reply));
}
