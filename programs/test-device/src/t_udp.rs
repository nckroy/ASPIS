// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the IP server, with the network server's reach (C75). It
//! talks to `xtask`, which sends each datagram back: over QEMU's user
//! network, or as a node of the link peer's, whose address is then in the
//! variable `host`. The port there is in the variable `port`.
//!
//! What it does at first is the same in each mode: a session opens the flow
//! and ends. What it was given must be gone soon after, though nobody else
//! opens the flow. Then the variable `mode` counts.
//!
//! **`rounds`, or no `mode`:**
//!
//! 1. In its first round it sends 20 datagrams of rising lengths and gets
//!    each back. Another round, of 5, follows whenever the network has
//!    changed: after a restore of the node, or after the IP server or the
//!    card's driver was started again.
//! 2. The node's address is the same in every round. A new run of the IP
//!    server has it from its keep memory.
//!
//! **`steady`,** for a network that changes and lies: groups of 5 echoes
//! without end, and a line for each group, with the address that the node had
//! in it.
//!
//! 1. They go to `host` and to `far` in turn, or while the node has only its
//!    link-local address to `near`. A variable that isn't there is left out.
//! 2. With the variable `dead`, one datagram for that address goes out before
//!    each group, from a slot of its own. A line says how many echoes came back
//!    while it still waited for its card.
//! 3. Any address of the node will do, and a new one too.
//! 4. A datagram that it didn't ask for ends it with a panic: one from
//!    elsewhere, or with other octets than one that it sent there.
//!
//! **`load`** measures, for the network server that is still to come (C29):
//! how many echoes come back in a second, and how long each takes, with one
//! under way at a time, with 16, and in bursts of 18, which is about a
//! handshake's. Then it only waits. **Nobody judges the numbers,** and they
//! are the machine's that runs it.

use core::cell::Cell;
use core::net::Ipv6Addr;

use aspis_driver::{Process, now_ms, say};
use aspis_interfaces::aspis::net::udp::v1::types::SendResult;
use aspis_session::Binder;

use crate::disk::until;
use crate::udp::{Came, Gone, Network, Udp, read};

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
/// The same in a steady group: a router that dies is found out in 38 s, and a
/// made-up one keeps the honest one away for up to 60 s.
const TRIES_STEADY: u32 = 120;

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

/// Datagram number `n` of a round.
fn made(room: &mut [u8; LONGEST], round: u32, n: u32) -> &[u8] {
    room.fill(n as u8);
    let data = &mut room[..(n as usize * LONGER).max(8)];
    data[..4].copy_from_slice(&round.to_be_bytes());
    data[4..8].copy_from_slice(&n.to_be_bytes());
    data
}
const LONGEST: usize = (ECHOES as usize - 1) * LONGER;

/// Sends datagram number `n` to `to` until it is back, and gives the tries.
pub fn echo(u: &mut Udp<'_>, to: (Ipv6Addr, u16), round: u32, n: u32) -> Result<u32, Gone> {
    for tries in 1..=TRIES {
        // An earlier one may come twice, or late.
        if is_back(u, to, round, n, |_| ())? {
            return Ok(tries);
        }
    }
    panic!("datagram {n} never came back");
}

/// Sends it once, and says whether it is back in time. `look` sees each
/// datagram that comes.
fn is_back(
    u: &mut Udp<'_>,
    to: (Ipv6Addr, u16),
    round: u32,
    n: u32,
    mut look: impl FnMut(&Came<'_>),
) -> Result<bool, Gone> {
    let mut room = [0; LONGEST];
    let data = made(&mut room, round, n);
    let start = now_ms();
    let mut count = u.count();
    let accepted = u.send(to.0, to.1, data)? == SendResult::ACCEPTED;
    let mut back = false;
    while let Some(ms) = TRY_MS.checked_sub(now_ms() - start) {
        u.receive(|came| {
            look(came);
            back |= came.from == to && came.data == data;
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
    Ok(back)
}

fn rounds(p: &Process<'_, '_>, u: &mut Udp<'_>, r: &mut Rounds, port: u16) -> Result<(), Gone> {
    let to = (host(p), port);
    loop {
        let network = |n: &Network| n.address.map(|ip| (n.generation, ip));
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

/// The steady mode: whom it talks to, and what it has seen so far.
#[derive(Default)]
struct Steady {
    host: Option<Ipv6Addr>,
    far: Option<Ipv6Addr>,
    near: Option<Ipv6Addr>,
    dead: Option<Ipv6Addr>,
    groups: u32,
    name_server: Option<Ipv6Addr>,
}

/// What a steady run sends to in a group.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Wide,
    Near,
}

impl Steady {
    fn new(p: &Process<'_, '_>) -> Steady {
        let ip = |name| match p.text(name) {
            "" => None,
            ip => match ip.parse() {
                Ok(ip) => Some(ip),
                Err(_) => panic!("{name}: {ip} is no address"),
            },
        };
        Steady {
            host: ip("host"),
            far: ip("far"),
            near: ip("near"),
            dead: ip("dead"),
            ..Steady::default()
        }
    }

    /// Whom echo `n` of a group is for.
    fn to(&self, n: u32, reach: Reach) -> Ipv6Addr {
        let to = match (reach, n % 2) {
            (Reach::Near, _) => self.near,
            (Reach::Wide, 0) => self.host.or(self.far),
            (Reach::Wide, _) => self.far.or(self.host),
        };
        match to {
            Some(to) => to,
            None => panic!("nobody to talk to"),
        }
    }

    /// Whether this is a datagram that it sent, on its way back.
    fn asked_for(&self, came: &Came<'_>, port: u16) -> bool {
        let peers = [self.host, self.far, self.near];
        let word = |at: usize| match came.data.get(at..at + 4) {
            Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
            _ => u32::MAX,
        };
        let (group, n) = (word(0), word(4));
        let mut room = [0; LONGEST];
        peers.contains(&Some(came.from.0))
            && came.from.1 == port
            && (1..=self.groups + 1).contains(&group)
            && n < FEWER
            && came.data == made(&mut room, group, n)
    }

    /// Waits for an address that will do, and says what is new.
    fn reach(&mut self, p: &Process<'_, '_>, u: &mut Udp<'_>) -> Result<Reach, Gone> {
        let reach = |s: &Steady, n: &Network| match n {
            Network { wide: true, .. } if s.host.or(s.far).is_some() => Some(Reach::Wide),
            Network { near: true, .. } if s.near.is_some() => Some(Reach::Near),
            _ => None,
        };
        let without = Cell::new(false);
        let (reach, name_server) = u.until("an address that will do", |n| {
            let reach = reach(self, n);
            if reach.is_none() && !without.replace(true) {
                say!(p, "no address will do for now");
            }
            Some((reach?, n.name_server))
        })?;
        if name_server != self.name_server {
            self.name_server = name_server;
            match name_server {
                Some(ip) => say!(p, "the name server is {ip}"),
                None => say!(p, "there is no name server"),
            }
        }
        Ok(reach)
    }

    fn run(&mut self, p: &Process<'_, '_>, u: &mut Udp<'_>, port: u16) -> Result<(), Gone> {
        loop {
            if let (Some(dead), Reach::Wide) = (self.dead, self.reach(p, u)?) {
                u.send_aside(dead, port, b"dead")?;
            }
            let (group, start) = (self.groups + 1, now_ms());
            let (mut again, mut beside) = (0, 0);
            let mut node = Ipv6Addr::UNSPECIFIED;
            for n in 0..FEWER {
                // Another may do by the next try.
                let mut tries = 0;
                while !{
                    let reach = self.reach(p, u)?;
                    let to = (self.to(n, reach), port);
                    is_back(u, to, group, n, |came| {
                        assert!(self.asked_for(came, port), "not asked for: {came:?}");
                        node = came.to;
                    })?
                } {
                    tries += 1;
                    assert!(tries < TRIES_STEADY, "echo {n} of group {group} never came");
                }
                again += tries;
                beside += u32::from(u.is_waiting_aside()?);
            }
            self.groups = group;
            let ms = now_ms() - start;
            say!(
                p,
                "group {group}: {FEWER} echoes in {ms} ms, {again} sent again, to {node}"
            );
            if let Some(dead) = self.dead.filter(|_| beside > 0) {
                say!(p, "{beside} of them while a datagram for {dead} waited");
            }
        }
    }
}

/// How a series of `load` sends.
#[derive(Clone, Copy)]
enum Way {
    /// So many are under way all the time.
    Steady(usize),
    /// So many at once, and the next as many when all are back.
    Bursts(usize),
}

/// The most datagrams in a series.
const SERIES: usize = 90;
/// Each way, and how many datagrams there are.
const WAYS: [(Way, usize); 3] = [
    (Way::Steady(1), 40),
    (Way::Steady(16), 80),
    (Way::Bursts(18), SERIES),
];
/// The octets in each.
const LENGTHS: [usize; 2] = [100, 1_200];
/// One that isn't back by then is lost.
const LOST_MS: u64 = 10_000;

/// Sends one series, and says what it saw.
fn series(
    p: &Process<'_, '_>,
    u: &mut Udp<'_>,
    to: (Ipv6Addr, u16),
    number: u32,
    (way, count, length): (Way, usize, usize),
) -> Result<(), Gone> {
    // When each went out, while it is under way.
    let mut out = [None::<u64>; SERIES];
    let mut times = [0; SERIES];
    let (mut sent, mut back, mut lost) = (0, 0, 0);
    let start = now_ms();
    while back + lost < count {
        let events = u.count();
        let done = back + lost;
        let under = sent - done;
        let mut wanted = match way {
            Way::Steady(n) => n - under,
            Way::Bursts(n) if under == 0 => n,
            Way::Bursts(_) => 0,
        };
        wanted = wanted.min(count - sent);
        while wanted > 0 {
            let first = sent;
            // From before the call, which waits for the server's share too.
            let at = now_ms();
            let mut n = first as u32;
            let taken = u.send_many(to, (wanted.min(16), length), |data| {
                data.fill(n as u8);
                data[..4].copy_from_slice(&number.to_be_bytes());
                data[4..8].copy_from_slice(&n.to_be_bytes());
                n += 1;
            })?;
            if taken == 0 {
                // No slot is free yet.
                break;
            }
            out[first..first + taken].fill(Some(at));
            (sent, wanted) = (sent + taken, wanted - taken);
        }
        u.receive(|came| {
            let word = |at: usize| match came.data.get(at..at + 4) {
                Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
                _ => u32::MAX,
            };
            assert!(came.from == to && word(0) <= number, "{:?}", came.from);
            let one = out.get_mut(word(4) as usize).filter(|_| word(0) == number);
            // One that was given up may come after all.
            let Some(at) = one.and_then(Option::take) else {
                return;
            };
            assert_eq!(came.data.len(), length);
            times[back] = now_ms() - at;
            back += 1;
        })?;
        let now = now_ms();
        for one in &mut out {
            if one.take_if(|at| now - *at > LOST_MS).is_some() {
                lost += 1;
            }
        }
        // With one that came, the next goes out at once.
        if back + lost == done && u.count() == events {
            u.wait(events, 1_000)?;
        }
    }
    let ms = (now_ms() - start).max(1);
    let times = &mut times[..back];
    times.sort_unstable();
    let middle = times.get(back / 2).copied().unwrap_or(0);
    let longest = times.last().copied().unwrap_or(0);
    let tenths = back as u64 * 10_000 / ms;
    let (how, n) = match way {
        Way::Steady(n) => ("under way", n),
        Way::Bursts(n) => ("in a burst", n),
    };
    say!(
        p,
        "load: {n} {how}, {length} octets: {}.{} a second, {middle} ms there and back in the middle, {longest} at the longest; {back} in {ms} ms, {lost} lost",
        tenths / 10,
        tenths % 10
    );
    Ok(())
}

fn load(p: &Process<'_, '_>, u: &mut Udp<'_>, port: u16) -> Result<(), Gone> {
    let to = (host(p), port);
    u.until("an address", |n| n.address)?;
    // The neighbor's card is known after these.
    for n in 0..FEWER {
        echo(u, to, 0, n)?;
    }
    let mut number = 0;
    for (way, count) in WAYS {
        for length in LENGTHS {
            number += 1;
            series(p, u, to, number, (way, count, length))?;
        }
    }
    say!(p, "load: all is measured");
    loop {
        u.wait(u.count(), 10_000)?;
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
    let mut steady = Steady::new(p);
    let mode = p.text("mode");
    loop {
        let mut u = until("the IP server", || Udp::bind(&mut b));
        let there = Udp::room(p);
        let gone = u.open(there).and_then(|()| match mode {
            "" | "rounds" => rounds(p, &mut u, &mut r, port),
            "steady" => steady.run(p, &mut u, port),
            "load" => load(p, &mut u, port),
            mode => panic!("{mode} is no mode"),
        });
        assert_eq!(gone, Err(Gone));
        say!(p, "the IP server is gone");
        if let Some(events) = u.end() {
            p.caller.space.discard(&p.caller.kernel, events);
        }
    }
}
