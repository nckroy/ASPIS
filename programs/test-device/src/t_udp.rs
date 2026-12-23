// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the IP server, with the network server's reach (C75). It
//! talks to `xtask`, which sends each datagram back: over QEMU's user
//! network, or as a node of the link peer's, whose address is then in the
//! variable `host`. The port there is in the variable `port`.
//!
//! 1. A session opens the flow and ends. What it was given must be gone soon
//!    after, though nobody else opens the flow.
//! 2. In its first round it sends 20 datagrams of rising lengths and gets
//!    each back. Another round, of 5, follows whenever the network has
//!    changed: after a restore of the node, or after the IP server or the
//!    card's driver was started again.
//! 3. The node's address is the same in every round. A new run of the IP
//!    server has it from its keep memory.

use core::net::Ipv6Addr;

use aspis_driver::{Process, now_ms, say};
use aspis_interfaces::aspis::net::udp::v1::types::SendResult;
use aspis_session::Binder;

use crate::disk::until;
use crate::udp::{Gone, Udp, read};

/// The host, on QEMU's user network.
const HOST: Ipv6Addr = Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 2);
/// The datagrams of the first round, and of each later one. The server's
/// share of the processor lets it answer about 4 a second under QEMU.
const ECHOES: u32 = 20;
const FEWER: u32 = 5;
/// Each datagram is longer than the last by so much. The longest is 1,140
/// octets.
const LONGER: usize = 60;
/// A datagram that doesn't come back is sent again, for so long in all.
const TRY_MS: u64 = 1_000;
const TRIES: u32 = 30;

/// Whom this run's `t-udp` talks to. The kernel's command line may say it.
pub fn host(p: &Process<'_, '_>) -> Ipv6Addr {
    match p.text("host") {
        "" => HOST,
        ip => ip.parse().unwrap_or_else(|_| panic!("{ip} is no address")),
    }
}

/// What it has to say after all rounds so far.
#[derive(Default)]
struct Rounds {
    done: u32,
    address: Option<Ipv6Addr>,
}

/// Sends datagram number `n` to `to` until it is back, and gives the tries.
pub fn echo(u: &mut Udp<'_>, to: (Ipv6Addr, u16), round: u32, n: u32) -> Result<u32, Gone> {
    let mut data = [n as u8; (ECHOES as usize - 1) * LONGER];
    let data = &mut data[..(n as usize * LONGER).max(8)];
    data[..4].copy_from_slice(&round.to_be_bytes());
    data[4..8].copy_from_slice(&n.to_be_bytes());
    for n in 1..=TRIES {
        let start = now_ms();
        let mut count = u.count();
        let result = u.send(to.0, to.1, data)?;
        let accepted = result == SendResult::ACCEPTED;
        let mut back = false;
        while let Some(ms) = TRY_MS.checked_sub(now_ms() - start) {
            u.receive(|ip, from, octets| {
                // An earlier one may come twice, or late.
                back |= (ip, from) == to && octets == data;
            })?;
            if back {
                break;
            }
            u.wait(count, ms)?;
            count = u.count();
        }
        if accepted {
            u.sent()?;
        }
        if back {
            return Ok(n);
        }
    }
    panic!("datagram {n} never came back");
}

fn rounds(p: &Process<'_, '_>, u: &mut Udp<'_>, r: &mut Rounds, port: u16) -> Result<(), Gone> {
    let to = (host(p), port);
    loop {
        let network = |n: &crate::udp::Network| n.address.map(|ip| (n.generation, ip));
        let (generation, ip) = u.until("an address", network)?;
        assert!(r.address.is_none_or(|had| had == ip), "{ip} is another");
        r.address = Some(ip);
        let (round, start) = (r.done + 1, now_ms());
        let echoes = if round == 1 { ECHOES } else { FEWER };
        let mut again = 0;
        for n in 0..echoes {
            again += echo(u, to, round, n)? - 1;
        }
        r.done = round;
        let ms = now_ms() - start;
        say!(
            p,
            "round {round}: {echoes} echoes in {ms} ms, {again} sent again, and the node has {ip}"
        );
        // Nothing says when that will be.
        loop {
            let count = u.count();
            if u.network()?.generation != generation {
                break;
            }
            u.wait(count, 10_000)?;
        }
    }
}

/// A session that ends takes its flow with it.
fn ends_a_session(p: &mut Process<'_, '_>, b: &mut Binder<'_, aspis_session::Rt>) {
    let mut first = until("the IP server", || Udp::bind(b));
    let there = Udp::room(p);
    assert_eq!(first.open(there), Ok(()));
    assert_eq!(first.port(), 51516);
    let Some(events) = first.end() else {
        panic!("no eventcount");
    };
    let mut second = until("the IP server", || Udp::bind(b));
    until("the end of what a session had", || {
        // Any request has the server look.
        assert!(second.network().is_ok(), "the IP server is gone");
        read(events).is_none().then_some(())
    });
    p.caller.space.discard(&p.caller.kernel, events);
    say!(p, "the flow of a session that ended is gone");
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let Ok(port) = p.text("port").parse::<u16>() else {
        panic!("no port: xtask says it");
    };
    p.ready();
    let mut b = Binder::new(p.caller, p.named("udp"));
    ends_a_session(p, &mut b);
    let mut r = Rounds::default();
    loop {
        let mut u = until("the IP server", || Udp::bind(&mut b));
        let there = Udp::room(p);
        let gone = u.open(there).and_then(|()| rounds(p, &mut u, &mut r, port));
        assert_eq!(gone, Err(Gone));
        say!(p, "the IP server is gone");
        if let Some(events) = u.end() {
            p.caller.space.discard(&p.caller.kernel, events);
        }
    }
}
