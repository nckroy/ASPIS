// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The DHCPv6 client in the stack (RFC 9915): when it asks, whom it believes,
//! how long an address lasts, and what servers that fail or lie can do.
//!
//! Each server here answers a question at most once, and time is a number that
//! jumps, so days take no time. Beside what a test looks for, `Watched` checks
//! every call.

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    Keep, Prefix,
    dhcp::{Ignored, NoLease},
    keep::Network,
    stack::{AddressState, Config, Line, Sent},
    testing::{
        Frame, OUR_MAC, announcement,
        dhcp::{
            self, SERVER, SERVER_2, Sent as Question, address, answers, group, message,
            name_servers, number, option, status,
        },
        prefix_option,
        watch::Watched,
    },
};
use common::*;

const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

const SOLICIT: u8 = 1;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const DECLINE: u8 = 9;
const INFORMATION: u8 = 11;

/// The network's prefix, and addresses that its server gives.
const NET: &str = "2001:db8:5::";
fn lease(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0xa1b2, 0xc3d4, 0xe5f6, n)
}

/// A server that does what it is told.
#[derive(Clone)]
struct Server {
    id: Vec<u8>,
    n: u8,
    preference: u8,
    status: u16,
    group_status: u16,
    /// T1 and T2.
    times: (u32, u32),
    /// Addresses, each with its preferred and its valid time.
    grants: Vec<(Ipv6Addr, u32, u32)>,
    names: Vec<Ipv6Addr>,
    more: Vec<Vec<u8>>,
}

impl Server {
    /// One that gives an address for an hour, preferred for half of it.
    fn new(ip: Ipv6Addr) -> Self {
        Self {
            id: SERVER.to_vec(),
            n: 50,
            preference: 0,
            status: 0,
            group_status: 0,
            times: (600, 1200),
            grants: vec![(ip, 1800, 3600)],
            names: vec![],
            more: vec![],
        }
    }

    /// Another one, with its own name.
    fn other(ip: Ipv6Addr) -> Self {
        Self {
            id: SERVER_2.to_vec(),
            n: 51,
            ..Self::new(ip)
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    /// Its answer, unless another server is asked.
    fn answer(&self, w: &Watched, q: &Question) -> Option<Vec<u8>> {
        if q.server.as_ref().is_some_and(|asked| *asked != self.id) {
            return None;
        }
        let mut options = vec![option(2, &self.id), option(7, &[self.preference])];
        options.extend(q.client.as_ref().map(|c| option(1, c)));
        if self.status != 0 {
            options.push(status(self.status, "a text that nobody may see"));
        }
        if q.kind != INFORMATION && q.kind != DECLINE {
            let grants = self.grants.iter();
            let mut inside: Vec<_> = grants.map(|(ip, p, v)| address(*ip, *p, *v, &[])).collect();
            if self.group_status != 0 {
                inside.push(status(self.group_status, ""));
            }
            options.push(group(0, self.times.0, self.times.1, &inside));
        }
        if !self.names.is_empty() {
            options.push(name_servers(&self.names));
        }
        options.extend(self.more.clone());
        let kind = answers(&q.exchange().question);
        Some(self.frame(w, &message(kind, q.transaction, &options)))
    }

    fn frame(&self, w: &Watched, octets: &[u8]) -> Vec<u8> {
        let node = (w.link_local().unwrap(), OUR_MAC);
        dhcp::frame(near(self.n), mac(self.n), node, octets)
    }
}

/// Answers from several servers to one question, the first of which that answers
/// goes first. The others' come right after it.
fn all(w: &mut Watched, until: u64, servers: &[&Server]) {
    let mut heard = w.questions.len();
    let mut again = w.now + 10 * MINUTE;
    for _ in 0..2000 {
        let next = w.stack.next().filter(|at| *at <= until);
        let Some(at) = next else {
            w.now = until;
            return;
        };
        if at >= again {
            w.frame(&has_leases(), again.max(w.now));
            again += 10 * MINUTE;
            continue;
        }
        live(w, at.max(w.now), &[1], |_, _| None);
        while let Some((_, q)) = w.questions.get(heard).cloned() {
            heard += 1;
            for s in servers {
                if let Some(frame) = s.answer(w, &q) {
                    w.frame(&frame, w.now);
                }
            }
        }
    }
    panic!("no end before {until}");
}

/// Goes on to `until` with a router that repeats its announcement every 10
/// minutes, as a real one does: its word lasts for half an hour.
fn announced(
    w: &mut Watched,
    until: u64,
    announcement: &[u8],
    mut server: impl FnMut(&Watched, &Question) -> Option<Vec<u8>>,
) {
    for _ in 0..2000 {
        let end = (w.now + 10 * MINUTE).min(until);
        live(w, end, &[1], &mut server);
        if end == until {
            return;
        }
        w.frame(announcement, w.now);
    }
    panic!("no end before {until}");
}

/// What a router says that has addresses from DHCPv6.
fn has_leases() -> Vec<u8> {
    flagged(1, 0x80, &on_link(NET))
}

/// The kinds of questions since `from`.
fn kinds(w: &Watched, from: usize) -> Vec<u8> {
    w.questions[from..].iter().map(|(_, q)| q.kind).collect()
}

fn nobody(_: &Watched, _: &Question) -> Option<Vec<u8>> {
    None
}

/// A node whose router says that addresses come from DHCPv6.
fn managed(config: Config) -> Watched {
    let mut w = settled(config);
    w.frame(&flagged(1, 0x80, &on_link(NET)), w.now);
    w
}

/// The same, with a lease in use.
fn leased(server: &Server) -> Watched {
    let mut w = managed(config());
    let end = w.now + 8 * SECOND;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert!(w.uses(server.grants[0].0), "no lease in 8 s");
    w
}

fn has(w: &Watched, ip: Ipv6Addr) -> bool {
    w.stack.addresses().any(|(own, _)| own == ip)
}

fn ignored(w: &Watched, why: Ignored) -> u32 {
    w.stack.counts().dhcp.get(why)
}

fn lines(w: &Watched, like: impl Fn(&Line) -> bool) -> usize {
    w.lines.iter().filter(|l| like(l)).count()
}

// ---- When it asks --------------------------------------------------------

/// From the announcement to an address in use: at most about 6 s, and two
/// round trips.
#[test]
fn a_lease_is_taken_and_used() {
    let ip = lease(1);
    let server = Server::new(ip).with(|s| s.names = vec![lease(0x53)]);
    let mut w = managed(config());
    let start = w.now;
    live(&mut w, start + 6 * SECOND, &[1], |w, q| server.answer(w, q));
    assert_eq!(kinds(&w, 0), [SOLICIT, REQUEST]);
    assert!(w.uses(ip));
    assert_eq!(w.stack.dns_servers().collect::<Vec<_>>(), [lease(0x53)]);
    assert!(w.lines.contains(&Line::Leased(ip, near(50))));
    assert!(w.lines.contains(&Line::Assigned(ip)));
    // The first Solicit after at most a second, and then more than a second to
    // collect offers.
    let [(solicit, _), (request, q)] = &w.questions[..] else {
        panic!()
    };
    assert!((start..=start + SECOND).contains(solicit));
    assert!((solicit + SECOND + 1..=solicit + 1100).contains(request));
    assert_eq!(q.address, Some(ip));
    // What it says of itself is made for this network, and kept.
    let keep = w.stack.keep();
    let network = Network::Prefix((ip.to_bits() >> 64) as u64);
    assert_eq!(keep.network(), Some(network));
    assert_eq!(q.client, Some(keep.client_id(network).0.to_vec()));
    // Nothing more until T1.
    let end = solicit + 500 * SECOND;
    live(&mut w, end, &[1], nobody);
    assert_eq!(w.questions.len(), 2);
}

/// The table of ADR 0089, rule 3 and of the plan's section 4: what a router
/// says, and what is asked for that.
#[test]
fn the_flags_and_prefixes_decide_what_is_asked() {
    let dns = {
        let mut out = vec![25, 3, 0, 0, 0, 0, 0x07, 0x08];
        out.extend(lease(0x35).octets());
        out
    };
    let own = prefix(NET);
    let cases: [(&str, u8, Vec<u8>, &[u8]); 9] = [
        ("M alone", 0x80, vec![], &[SOLICIT]),
        (
            "M, and a prefix on the link",
            0x80,
            on_link(NET),
            &[SOLICIT],
        ),
        ("M and O", 0xc0, vec![], &[SOLICIT]),
        ("M, and a prefix for us", 0x80, own.clone(), &[INFORMATION]),
        ("O alone", 0x40, own.clone(), &[INFORMATION]),
        ("O, and no prefix", 0x40, vec![], &[INFORMATION]),
        ("O and a name server", 0x40, dns.clone(), &[]),
        (
            "M, a prefix and a name server",
            0x80,
            [&own[..], &dns].concat(),
            &[],
        ),
        ("neither", 0, own, &[]),
    ];
    for (name, flags, options, asked) in cases {
        let mut w = settled(config());
        w.frame(&flagged(1, flags, &options), w.now);
        let end = w.now + 1500;
        live(&mut w, end, &[1], nobody);
        assert_eq!(kinds(&w, 0), asked, "{name}");
    }
}

/// Each router is looked at alone: another one's prefix doesn't stop the
/// search, and one of its own does. A flag that comes back doesn't make it
/// ask sooner.
#[test]
fn only_the_same_routers_prefix_stops_a_search() {
    let mut w = managed(config());
    w.frame(&flagged(2, 0, &prefix("2001:db8:9::")), w.now);
    let start = w.now;
    live(&mut w, start + 2500, &[1, 2], nobody);
    assert_eq!(kinds(&w, 0), [SOLICIT; 2]);
    // An offer after the search was called off is no answer to anything.
    w.frame(&flagged(1, 0x80, &prefix("2001:db8:8::")), w.now);
    let q = w.questions[1].1.clone();
    let late = Server::new(lease(1)).answer(&w, &q).unwrap();
    w.frame(&late, w.now);
    assert_eq!(ignored(&w, Ignored::Unexpected), 1);
    // It asks for name servers now, and has no lease.
    live(&mut w, start + 60 * SECOND, &[1, 2], nobody);
    assert!(kinds(&w, 2).iter().all(|k| *k == INFORMATION));
    assert!(w.address_in(ip("2001:db8:8::")).is_some());
    assert_eq!(w.stack.leased(), None);
}

/// The flag flaps ten times a second. The questions go out as if it hadn't.
#[test]
fn a_flag_that_flaps_does_not_make_it_ask_faster() {
    let mut w = managed(config());
    let start = w.now;
    for n in 0..300 {
        live(&mut w, start + n * 100, &[1], nobody);
        let flags = if n % 2 == 0 { 0 } else { 0x80 };
        w.frame(&flagged(1, flags, &on_link(NET)), w.now);
    }
    // After 0, 1, 3, 7 and 15 s, or a little later.
    let asked = kinds(&w, 0);
    assert!((4..=5).contains(&asked.len()), "{asked:?}");
    // Between two flags that each want something else, too: a Solicit's and an
    // Information-request's waits are kept apart.
    let from = w.questions.len();
    let start = w.now;
    for n in 0..300 {
        live(&mut w, start + n * 100, &[1], nobody);
        let flags = if n % 2 == 0 { 0x40 } else { 0x80 };
        w.frame(&flagged(1, flags, &on_link(NET)), w.now);
    }
    let asked = kinds(&w, from);
    assert!(
        asked.contains(&INFORMATION) && asked.len() <= 7,
        "{asked:?}"
    );
}

/// The router's flags go when it does, also those of a fixed gateway that
/// answers no longer or says goodbye.
#[test]
fn the_flags_end_with_the_router() {
    // A fixed gateway, and one that was only announced. It says goodbye, or
    // just doesn't answer.
    for gateway in [None, Some("fe80::1")] {
        for goodbye in [false, true] {
            let mut w = managed(fixed("2001:db8:f::7", 64, gateway));
            if goodbye {
                w.frame(&announce(1, 0, &[]), w.now);
            }
            let end = w.now + 10 * SECOND;
            live(&mut w, end, &[], nobody);
            let from = w.questions.len();
            live(&mut w, end + 10 * MINUTE, &[], nobody);
            assert_eq!(kinds(&w, from), [], "{gateway:?} {goodbye}");
            assert_eq!(goodbye, from == 0);
            assert_eq!(w.stack.routers().count(), usize::from(gateway.is_some()));
        }
    }
}

/// The announcement comes before the link-local address is in use.
#[test]
fn it_waits_for_the_link_local_address() {
    let mut w = started(config());
    w.frame(&flagged(1, 0x80, &on_link(NET)), 0);
    let server = Server::new(lease(1));
    live(&mut w, 9 * SECOND, &[1], |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
    let assigned = |ip: Ipv6Addr| w.lines.iter().position(|l| *l == Line::Assigned(ip));
    assert!(assigned(w.link_local().unwrap()) < assigned(lease(1)));
}

/// Another node takes the link-local address in the middle of a question. The
/// question starts again from the next address, with a new number.
#[test]
fn an_exchange_starts_again_from_the_next_link_local_address() {
    let mut w = managed(config());
    let (server, start) = (Server::new(lease(1)), w.now);
    live(&mut w, start + 4 * SECOND, &[1], nobody);
    let from = w.questions.len();
    let (old, before) = (w.link_local().unwrap(), w.questions[from - 1].1.clone());
    // Its answer is on the way.
    let late = server.answer(&w, &before).unwrap();
    w.frame(&claim(old, mac(9)), w.now);
    w.frame(&claim(old, mac(9)), w.now);
    assert_eq!(w.link_local(), None);
    w.frame(&late, w.now);
    let end = w.now + 3500;
    live(&mut w, end, &[1], nobody);
    let new = w.link_local().unwrap();
    assert_ne!(new, old);
    let (_, q) = &w.questions[from];
    assert_eq!((q.kind, q.elapsed), (SOLICIT, 0));
    assert_ne!(q.transaction, before.transaction);
    // An answer to the old address is nobody's.
    w.frame(&late, w.now);
    assert_eq!(ignored(&w, Ignored::Unexpected), 0);
    live(&mut w, end + 8 * SECOND, &[1], |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
}

/// Three collisions put the link-local address to rest for 10 minutes. A short
/// lease ends in that time. A long one is extended after it.
#[test]
fn without_a_link_local_address_a_lease_is_not_extended() {
    for (valid, ends) in [(300, true), (3600, false)] {
        let server = Server::new(lease(1)).with(|s| {
            s.times = (60, 120);
            s.grants = vec![(lease(1), valid, valid)];
        });
        let mut w = leased(&server);
        let from = w.questions.len();
        for _ in 0..3 {
            let own = w.stack.addresses().next().unwrap().0;
            w.frame(&claim(own, mac(9)), w.now);
            if w.uses(own) {
                w.frame(&claim(own, mac(9)), w.now);
            }
            let end = w.now + 2500;
            live(&mut w, end, &[1], |w, q| server.answer(w, q));
        }
        assert_eq!(w.link_local(), None);
        let end = w.now + 590 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        assert_eq!(kinds(&w, from), []);
        assert_eq!(has(&w, lease(1)), !ends);
        w.frame(&flagged(1, 0x80, &on_link(NET)), w.now);
        live(&mut w, end + 25 * SECOND, &[1], |w, q| server.answer(w, q));
        let first = if ends { SOLICIT } else { REBIND };
        assert_eq!(w.questions[from].1.kind, first, "at the right message");
        assert!(w.uses(lease(1)));
    }
}

// ---- Which server, and how long it waits ---------------------------------

/// The best of the offers in the first wait is taken: the highest preference,
/// then the first. A preference of 255 ends the wait.
#[test]
fn the_best_offer_is_taken() {
    let one = |p| Server::new(lease(1)).with(|s| s.preference = p);
    let two = |p| Server::other(lease(2)).with(|s| s.preference = p);
    for (a, b, wanted) in [(0, 0, 1), (5, 6, 2), (7, 6, 1), (0, 255, 2), (255, 255, 1)] {
        let mut w = managed(config());
        let end = w.now + 8 * SECOND;
        all(&mut w, end, &[&one(a), &two(b)]);
        assert!(w.uses(lease(wanted)), "{a} {b}");
        let took = w.questions[1].0 - w.questions[0].0;
        assert_eq!(took == 0, b == 255 || a == 255, "{a} {b} took {took}");
        assert_eq!(kinds(&w, 0), [SOLICIT, REQUEST]);
    }
}

/// After a first wait with no offer the next one is taken at once (RFC 9915,
/// section 18.2.1).
#[test]
fn after_a_silent_first_wait_the_first_offer_is_taken_at_once() {
    let mut w = managed(config());
    let server = Server::new(lease(1));
    let end = w.now + 10 * SECOND;
    live(&mut w, end, &[1], |w, q| {
        (w.questions.len() > 1)
            .then(|| server.answer(w, q))
            .flatten()
    });
    assert_eq!(kinds(&w, 0), [SOLICIT, SOLICIT, REQUEST]);
    assert_eq!(w.questions[1].0, w.questions[2].0);
    assert_eq!(w.questions[0].1.transaction, w.questions[1].1.transaction);
}

/// Nobody answers. The waits double up to an hour, one line says it, and a
/// server that comes back is found within 66 minutes and a search.
#[test]
fn no_server_answers() {
    let mut w = managed(config());
    let start = w.now;
    announced(&mut w, start + 6 * HOUR, &has_leases(), nobody);
    let named = w.lines.iter().filter(|l| matches!(l, Line::Managed(..)));
    let named: Vec<_> = named.collect();
    assert_eq!(named, [&Line::Managed(near(1), NoLease::Silent)]);
    let at: Vec<_> = w.questions.iter().map(|(at, _)| *at).collect();
    let waits: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert!((1001..=1100).contains(&waits[0]));
    for pair in waits.windows(2).take(10) {
        let least = 2 * pair[0] - pair[0] / 10;
        assert!(
            (least..=least + pair[0] / 5 + 1).contains(&pair[1]),
            "{waits:?}"
        );
    }
    let last = *waits.last().unwrap();
    assert!((3240 * SECOND..=3960 * SECOND).contains(&last), "{last}");
    let server = Server::new(lease(1));
    let back = w.now;
    let end = back + 66 * MINUTE + 5 * SECOND;
    announced(&mut w, end, &has_leases(), |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
}

/// A server with no address left. The line gives that reason, its messages are
/// counted, and it is asked again as if it hadn't answered.
#[test]
fn a_server_has_no_address_left() {
    type Change = fn(&mut Server);
    let cases: [(Change, Ignored); 8] = [
        (|s| s.group_status = 2, Ignored::Refused),
        (|s| s.status = 2, Ignored::Refused),
        (|s| s.grants.clear(), Ignored::NothingUsable),
        // A group with no address, and none that is ours.
        (|s| s.times = (9, 8), Ignored::NothingUsable),
        // Addresses that no node can have, or not for long.
        (
            |s| s.grants = vec![(lease(1), 0, 59)],
            Ignored::NothingUsable,
        ),
        (
            |s| s.grants = vec![(near(7), 100, 100)],
            Ignored::NothingUsable,
        ),
        (
            |s| s.grants = vec![(ip("2001:db8:5::"), 100, 100)],
            Ignored::NothingUsable,
        ),
        (
            |s| s.grants = vec![(ip("ff02::1"), 100, 100)],
            Ignored::NothingUsable,
        ),
    ];
    for (change, why) in cases {
        let server = Server::new(lease(1)).with(change);
        let mut w = managed(config());
        let end = w.now + 20 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        assert_eq!(kinds(&w, 0), [SOLICIT; 5]);
        assert_eq!(ignored(&w, why), 5);
        let line = Line::Managed(near(1), NoLease::Refused(near(50)));
        assert_eq!(lines(&w, |l| *l == line), 1);
        assert_eq!(lines(&w, |l| matches!(l, Line::Managed(..))), 1);
    }
}

/// The first address that a node can have is asked for: not one of our own, and
/// not one that lasts for under a minute.
#[test]
fn the_first_usable_address_is_taken() {
    let mut w = managed(config());
    w.frame(&flagged(2, 0, &prefix("2001:db8:2::")), w.now);
    let own = w.stack.addresses().last().unwrap().0;
    assert!(Prefix::slash_64(&ip("2001:db8:2::")).contains(&own));
    let server = Server::new(lease(1)).with(|s| {
        s.grants = vec![
            (own, 900, 900),
            (ip("::1"), 900, 900),
            (ip("4000::1"), 900, 900),
            (lease(3), 59, 59),
            (ip("fd12:3456::9"), 60, 60),
            (lease(4), 900, 900),
        ];
    });
    let end = w.now + 8 * SECOND;
    live(&mut w, end, &[1, 2], |w, q| server.answer(w, q));
    assert!(w.uses(ip("fd12:3456::9")));
}

/// A server offers and then never grants. After 4 tries it counts as failed for
/// 10 minutes: another one wins then, whatever this one says. A lone one is
/// asked again.
#[test]
fn a_server_that_never_grants_is_passed_over() {
    let liar = Server::new(lease(1)).with(|s| s.preference = 255);
    let honest = Server::other(lease(2));
    let mut w = managed(config());
    let start = w.now;
    let mut told = None;
    // The honest one is slower at first.
    let end = start + 60 * SECOND;
    let mut heard = 0;
    for _ in 0..500 {
        let next = w.stack.next().unwrap();
        if next > end {
            break;
        }
        let end = next.max(w.now);
        live(&mut w, end, &[1], nobody);
        if let Some((at, q)) = w.questions.get(heard).cloned() {
            heard += 1;
            if q.kind == SOLICIT {
                let offer = liar.answer(&w, &q).unwrap();
                w.frame(&offer, w.now);
            }
            if let Some(frame) = honest.answer(&w, &q).filter(|_| heard > 1) {
                w.frame(&frame, w.now);
            }
            told = told.or(Some(at));
        }
    }
    assert_eq!(kinds(&w, 0), [1, 3, 3, 3, 3, 1, 3]);
    assert!(w.uses(lease(2)));
    let refused = Line::Managed(near(1), NoLease::Refused(near(50)));
    assert!(w.lines.contains(&refused), "15 s without an address");
    // About 15 s of tries, and at least 10 s of rest.
    assert!(w.questions[5].0 - w.questions[1].0 >= 23 * SECOND);

    // Alone it wins again, since nobody else offers. Its rests get longer: in
    // an hour there are only a few.
    let mut w = managed(config());
    let end = w.now + HOUR;
    announced(&mut w, end, &has_leases(), |w, q| {
        (q.kind == SOLICIT).then(|| liar.answer(w, q)).flatten()
    });
    let count = |kind| kinds(&w, 0).iter().filter(|k| **k == kind).count();
    assert_eq!(count(REQUEST), 4 * count(SOLICIT));
    assert!((8..=12).contains(&count(SOLICIT)), "{}", count(SOLICIT));
    assert_eq!(lines(&w, |l| matches!(l, Line::Managed(..))), 1);
}

/// Four servers that failed are remembered, for 10 minutes each. With a fifth,
/// the first one is forgotten.
#[test]
fn four_failed_servers_are_remembered() {
    for failures in [4u8, 5] {
        let mut w = managed(config());
        let liar = |n: u8| Server::new(lease(n.into())).with(|s| s.id.push(n));
        let mut n = 0;
        // Each offers once and refuses once.
        for _ in 0..20 * usize::from(failures) {
            if n == failures {
                break;
            }
            let end = w.stack.next().unwrap().max(w.now);
            let asked = w.questions.len();
            live(&mut w, end, &[1], nobody);
            let Some((_, q)) = w.questions.get(asked).cloned() else {
                continue;
            };
            let server = liar(n).with(|s| s.status = u16::from(q.kind == REQUEST));
            w.frame(&server.answer(&w, &q).unwrap(), w.now);
            n += u8::from(q.kind == REQUEST);
        }
        assert_eq!(n, failures, "too few rounds");
        // The first one is the only one with a high preference.
        let first = liar(0).with(|s| s.preference = 200);
        let honest = Server::other(lease(99));
        let from = w.questions.len();
        let end = w.now + 170 * SECOND;
        all(&mut w, end, &[&first, &honest]);
        assert_eq!(kinds(&w, from), [SOLICIT, REQUEST]);
        assert_eq!(w.uses(lease(99)), failures == 4, "after {failures}");
    }
}

/// A failure counts for 10 minutes. After that the server is as good as any.
#[test]
fn a_failure_is_forgotten_after_10_minutes() {
    let first = Server::new(lease(1)).with(|s| s.preference = 200);
    let refuses = first.clone().with(|s| s.status = 1);
    for (minutes, wanted) in [(8, 2), (12, 1)] {
        let mut w = managed(config());
        let end = w.now + 3 * SECOND;
        live(&mut w, end, &[1], |w, q| match q.kind {
            SOLICIT => first.answer(w, q),
            _ => refuses.answer(w, q),
        });
        assert_eq!(kinds(&w, 0), [SOLICIT, REQUEST]);
        // A third one gives an address for so long, and then says no more. The
        // search after that has offers from the first and the second.
        let honest = Server::other(lease(2));
        let short = honest.clone().with(|s| {
            s.id.push(3);
            s.grants[0] = (lease(2), 60, 60 * minutes);
        });
        let end = w.now + 14 * SECOND;
        live(&mut w, end, &[1], |w, q| short.answer(w, q));
        assert!(w.uses(lease(2)));
        let end = w.now + u64::from(minutes) * MINUTE;
        for _ in 0..2000 {
            if w.stack.leased().is_none() {
                break;
            }
            let next = w.stack.next().unwrap().max(w.now);
            live(&mut w, next, &[1], nobody);
        }
        assert!(w.now <= end && w.stack.leased().is_none());
        // One that was in use for under 10 minutes brings a rest of 20 s.
        let end = w.now + 26 * SECOND;
        all(&mut w, end, &[&honest, &first]);
        assert!(w.uses(lease(wanted)), "after {minutes} minutes");
    }
}

/// Every address that it gets is another node's. The server is told each time,
/// and after the third the node rests for 10 minutes.
#[test]
fn every_address_is_taken() {
    let mut w = managed(config());
    let start = w.now;
    let mut n = 0;
    let mut again = start + 10 * MINUTE;
    let mut declined = Vec::new();
    for _ in 0..1000 {
        let Some(at) = w.stack.next().filter(|at| *at < start + 35 * MINUTE) else {
            break;
        };
        let asked = w.questions.len();
        let end = at.max(w.now);
        live(&mut w, end, &[1], nobody);
        if end >= again {
            w.frame(&has_leases(), end);
            again = end + 10 * MINUTE;
        }
        if let Some((at, q)) = w.questions.get(asked).cloned() {
            if q.kind == DECLINE {
                assert_eq!(q.address, Some(lease(n)));
                assert!(!has(&w, lease(n)), "it is gone before its server hears");
                declined.push(at);
                n += 1;
            }
            // A Decline is over with any answer: here it says no.
            let server = Server::new(lease(n));
            let server = server.with(|s| s.status = if q.kind == DECLINE { 3 } else { 0 });
            w.frame(&server.answer(&w, &q).unwrap(), w.now);
            assert_eq!(ignored(&w, Ignored::Refused), 0);
        }
        // It is another node's from the start.
        if has(&w, lease(n)) {
            w.frame(&claim(lease(n), mac(9)), w.now);
        }
        assert!(!w.uses(lease(n)));
    }
    assert_eq!(w.stack.addresses().count(), 1, "nobody gave it another one");
    let waits: Vec<_> = declined
        .windows(2)
        .map(|w| (w[1] - w[0]) / SECOND)
        .collect();
    assert_eq!(declined.len(), 6, "{waits:?}");
    for (i, wait) in waits.iter().enumerate() {
        let least = [10, 20, 600, 600, 600][i];
        assert!((least..least + 4).contains(wait), "{waits:?}");
    }
}

/// A lost Decline is repeated, four times in all.
#[test]
fn a_decline_that_nobody_hears_ends() {
    let mut w = leased(&Server::new(lease(1)));
    let from = w.questions.len();
    w.frame(&claim(lease(1), mac(9)), w.now);
    assert!(w.uses(lease(1)), "the first claim is answered");
    w.frame(&claim(lease(1), mac(9)), w.now);
    assert!(!has(&w, lease(1)));
    let start = w.now;
    live(&mut w, start + 23 * SECOND, &[1], nobody);
    assert_eq!(kinds(&w, from), [DECLINE; 4]);
    live(&mut w, start + 31 * SECOND, &[1], nobody);
    assert_eq!(kinds(&w, from + 4)[0], SOLICIT);
}

/// The longest waits (options 82 and 83) count in a message that is no use, up
/// to an hour. If the offers of one search disagree, an hour counts.
#[test]
fn a_server_sets_the_longest_wait() {
    // How long the wait gets if one server or two name these waits, in
    // seconds.
    let longest = |waits: &[u32], change: fn(&mut Server)| {
        let mut w = managed(config());
        let mut servers = [Server::new(lease(1)), Server::other(lease(2))];
        for (s, wait) in servers.iter_mut().zip(waits) {
            change(s);
            s.more = vec![number(82, *wait)];
        }
        let servers: Vec<_> = servers.iter().take(waits.len()).collect();
        let end = w.now + 8 * HOUR;
        all(&mut w, end, &servers);
        let at: Vec<_> = w.questions.iter().map(|(at, _)| *at).collect();
        assert!(kinds(&w, 0).iter().all(|k| *k == SOLICIT));
        (at[at.len() - 1] - at[at.len() - 2]).div_ceil(SECOND)
    };
    let refuses: fn(&mut Server) = |s| s.status = 2;
    let empty: fn(&mut Server) = |s| s.grants.clear();
    for change in [refuses, empty] {
        for (waits, most) in [
            (&[120][..], 120),
            (&[60, 60], 60),
            (&[59], 3600),
            (&[86_400], 3600),
            (&[120, 60], 3600),
        ] {
            let got = longest(waits, change);
            let range = most * 9 / 10..=most * 11 / 10 + 1;
            assert!(range.contains(&got), "{waits:?}: {got}");
        }
    }
}

/// The same for a question about settings, from an answer with none.
#[test]
fn a_server_sets_the_longest_wait_for_settings() {
    let mut w = settled(config());
    let ra = flagged(1, 0x40, &prefix(NET));
    w.frame(&ra, w.now);
    let server = Server::new(lease(1)).with(|s| s.more = vec![number(83, 60)]);
    let end = w.now + HOUR;
    announced(&mut w, end, &ra, |w, q| server.answer(w, q));
    assert!(kinds(&w, 0).iter().all(|k| *k == INFORMATION));
    assert!(w.questions.len() > 55, "{}", w.questions.len());
    assert_eq!(
        ignored(&w, Ignored::NothingUsable) as usize,
        w.questions.len()
    );
    assert_eq!(w.stack.dns_servers().count(), 0);
}

/// At most 20 messages in 20 s, also when the link comes and goes. The next one
/// waits for its place. `Watched` counts too.
#[test]
fn a_flapping_link_does_not_make_a_flood() {
    let mut w = managed(config());
    let start = w.now;
    let server = Server::new(lease(1)).with(|s| s.preference = 255);
    let mut most = 0;
    for _ in 0..60 {
        w.link(false, 1514, w.now);
        w.up(w.now);
        w.frame(&flagged(1, 0x80, &on_link(NET)), w.now);
        // Until it has asked for an address and given it back.
        for _ in 0..100 {
            let asked = w.questions.len();
            let at = w.stack.next().unwrap().max(w.now);
            live(&mut w, at, &[1], |w, q| server.answer(w, q));
            if has(&w, lease(1)) {
                w.frame(&claim(lease(1), mac(9)), w.now);
            }
            if kinds(&w, asked).contains(&DECLINE) || w.now > start + 60 * SECOND {
                break;
            }
        }
        let last = w
            .questions
            .iter()
            .filter(|(at, _)| at + 20 * SECOND > w.now);
        most = most.max(last.count());
    }
    assert_eq!(most, 20, "the limit was never met");
}

// ---- The lease -----------------------------------------------------------

/// The server dies. It is asked from T1 on, every server from T2 on, and the
/// address works until its time is over. Then the search starts again.
#[test]
fn a_dead_servers_lease_ends_in_its_time() {
    let server = Server::new(lease(1)).with(|s| s.names = vec![lease(0x53)]);
    let mut w = leased(&server);
    let from = w.questions.len();
    let granted = w.questions[from - 1].0;
    let at = |s: u64| granted + s * SECOND;
    live(&mut w, at(599), &[1], nobody);
    assert_eq!(kinds(&w, from), []);
    live(&mut w, at(600), &[1], nobody);
    assert_eq!(kinds(&w, from), [RENEW]);
    live(&mut w, at(1199), &[1], nobody);
    assert!(kinds(&w, from).iter().all(|k| *k == RENEW));
    let rebind = w.questions.len();
    live(&mut w, at(1200), &[1], nobody);
    assert_eq!(kinds(&w, rebind), [REBIND]);
    let state = |w: &Watched| {
        let mut all = w.stack.addresses();
        all.find(|(own, _)| *own == lease(1)).map(|(_, s)| s)
    };
    live(&mut w, at(1799), &[1], nobody);
    assert_eq!(state(&w), Some(AddressState::Preferred));
    live(&mut w, at(1800), &[1], nobody);
    assert_eq!(state(&w), Some(AddressState::Deprecated));
    announced(&mut w, at(3599), &has_leases(), nobody);
    assert!(w.uses(lease(1)) && w.stack.dns_servers().count() == 1);
    assert!(kinds(&w, rebind).iter().all(|k| *k == REBIND));
    let search = w.questions.len();
    live(&mut w, at(3601), &[1], nobody);
    assert!(!has(&w, lease(1)));
    assert_eq!(w.stack.dns_servers().count(), 0, "its names went with it");
    assert_eq!(kinds(&w, search), [SOLICIT]);
    assert!(w.lines.contains(&Line::LeaseOver(lease(1))));
}

/// A day's renewals with an honest server: half of an hour's lease each time,
/// with one message, and no line for the log.
#[test]
fn an_honest_server_extends_its_lease() {
    let server = Server::new(lease(1));
    let mut w = leased(&server);
    let (from, before) = (w.questions.len(), w.lines.len());
    let end = w.now + DAY;
    live(&mut w, end, &[], |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
    let asked = kinds(&w, from);
    assert_eq!(asked, vec![RENEW; asked.len()]);
    assert!((143..=144).contains(&asked.len()), "{}", asked.len());
    // Only the router's death.
    assert_eq!(w.lines[before..], [Line::RouterGone(near(1))]);
}

/// Every row of the plan's table for the answer to a Renew: what the server
/// says, the address after it, and the questions after the first.
#[test]
fn what_a_renewal_changes() {
    type Change = fn(&mut Server);
    let old = lease(1);
    let new = lease(2);
    struct Case(
        &'static str,
        Change,
        Option<u16>,
        &'static [u8],
        Option<Ignored>,
    );
    let cases = [
        Case("ours", |_| {}, Some(1), &[], None),
        Case(
            "ours and another",
            |s| s.grants.insert(0, (lease(2), 900, 900)),
            Some(1),
            &[],
            None,
        ),
        Case(
            "ours for a short time",
            |s| s.grants[0] = (lease(1), 30, 40),
            Some(1),
            &[],
            None,
        ),
        Case(
            "ours no longer, and another",
            |s| s.grants = vec![(lease(1), 0, 0), (lease(2), 900, 900)],
            Some(2),
            &[],
            None,
        ),
        Case(
            "only another",
            |s| s.grants = vec![(lease(2), 900, 900)],
            Some(2),
            &[],
            None,
        ),
        Case(
            "ours no longer",
            |s| s.grants = vec![(lease(1), 0, 0)],
            None,
            &[SOLICIT],
            None,
        ),
        Case(
            "ours no longer, and one that lasts too short",
            |s| s.grants = vec![(lease(1), 0, 0), (lease(2), 59, 59)],
            None,
            &[SOLICIT],
            None,
        ),
        Case(
            "ours no longer, and the group says no",
            |s| {
                s.grants = vec![(lease(1), 0, 0)];
                s.group_status = 2;
            },
            None,
            &[SOLICIT],
            None,
        ),
        Case(
            "nothing",
            |s| s.grants.clear(),
            Some(1),
            &[RENEW],
            Some(Ignored::NothingUsable),
        ),
        Case(
            "nothing that we can have",
            |s| s.grants = vec![(near(3), 900, 900)],
            Some(1),
            &[RENEW],
            Some(Ignored::NothingUsable),
        ),
        // The reader drops an address with such times.
        Case(
            "ours, preferred for longer than it is valid",
            |s| s.grants = vec![(lease(1), 901, 900)],
            Some(1),
            &[RENEW],
            Some(Ignored::NothingUsable),
        ),
        Case(
            "a group whose T1 is after its T2",
            |s| s.times = (900, 800),
            Some(1),
            &[RENEW],
            Some(Ignored::NothingUsable),
        ),
        Case(
            "the message says no",
            |s| s.status = 1,
            Some(1),
            &[RENEW],
            Some(Ignored::Refused),
        ),
        Case(
            "the message, not the group, says no binding",
            |s| s.status = 3,
            Some(1),
            &[RENEW],
            Some(Ignored::Refused),
        ),
        Case(
            "the group says no",
            |s| s.group_status = 1,
            Some(1),
            &[RENEW],
            Some(Ignored::Refused),
        ),
    ];
    let honest = Server::new(old).with(|s| s.times = (100, 200));
    for Case(name, change, after, asked, why) in cases {
        let mut w = leased(&honest);
        let from = w.questions.len();
        let server = honest.clone().with(change);
        // It answers the first Renew only.
        let mut first = true;
        let end = w.questions[from - 1].0 + 100 * SECOND;
        live(&mut w, end, &[1], |w, q| {
            core::mem::take(&mut first)
                .then(|| server.answer(w, q))
                .flatten()
        });
        let granted = w.questions[from].0;
        assert!(!first);
        let there = |ip| w.stack.leased().is_some_and(|(own, _)| own == ip);
        match after {
            Some(1) => assert!(there(old) && w.uses(old), "{name}"),
            Some(_) => assert!(there(new) && !w.uses(new) && !has(&w, old), "{name}"),
            None => assert_eq!(w.stack.leased(), None, "{name}"),
        }
        if after.is_none() {
            live(&mut w, granted + 10 * SECOND - 1, &[1], nobody);
            assert_eq!(w.questions.len(), from + 1, "{name}: it rests first");
        }
        live(&mut w, granted + 14 * SECOND, &[1], nobody);
        if after == Some(2) {
            assert!(w.uses(new), "{name}: it is checked first");
        }
        let mut after = kinds(&w, from + 1);
        after.dedup();
        assert_eq!(after, *asked, "{name}");
        for ignored in [Ignored::Refused, Ignored::NothingUsable] {
            let count = u32::from(why == Some(ignored));
            assert_eq!(w.stack.counts().dhcp.get(ignored), count, "{name}");
        }
    }
}

/// The server comes back with an empty memory. The address stays in use while
/// it is asked for again, and also if the server gives nothing.
#[test]
fn a_server_forgot_us() {
    let honest = Server::new(lease(1)).with(|s| s.times = (100, 1000));
    let forgot = honest.clone().with(|s| {
        s.group_status = 3;
        s.grants.clear();
    });
    for (gives, silent) in [
        (Some(1), false),
        (Some(2), false),
        (None, false),
        (None, true),
    ] {
        let mut w = leased(&honest);
        let from = w.questions.len();
        let again = honest.clone().with(|s| match gives {
            Some(n) => s.grants[0].0 = lease(n),
            None => s.group_status = 2,
        });
        let end = w.questions[from - 1].0 + 100 * SECOND;
        live(&mut w, end, &[1], |w, q| {
            if q.kind == REQUEST {
                assert_eq!(q.address, Some(lease(1)));
                assert!(w.uses(lease(1)));
            }
            match q.kind {
                RENEW => forgot.answer(w, q),
                _ if silent => None,
                _ => again.answer(w, q),
            }
        });
        let renewed = w.questions[from].0;
        live(&mut w, renewed + 40 * SECOND, &[1], |w, q| match q.kind {
            RENEW => forgot.answer(w, q),
            _ if silent => None,
            _ => again.answer(w, q),
        });
        assert_eq!(kinds(&w, from)[..2], [RENEW, REQUEST]);
        assert!(w.uses(lease(gives.unwrap_or(1))));
        match (gives, silent) {
            (Some(_), _) => assert_eq!(w.questions.len(), from + 2),
            // The waits for the next Renew go on.
            (None, false) => {
                let asked = kinds(&w, from);
                let renews = asked.iter().filter(|k| **k == RENEW).count();
                assert!((2..=3).contains(&renews), "{asked:?}");
            }
            (None, true) => {
                let asked = kinds(&w, from);
                assert_eq!(asked[1..7], [3, 3, 3, 3, 5, 3], "{asked:?}");
            }
        }
        // The server hasn't failed: nobody goes on to another one.
        assert!(!kinds(&w, from).contains(&SOLICIT));
    }
}

/// The lease ends while its server is asked for it again. Its answer still
/// counts.
#[test]
fn a_lease_ends_while_it_is_asked_for_again() {
    let honest = Server::new(lease(1)).with(|s| {
        s.times = (50, 55);
        s.grants[0] = (lease(1), 60, 60);
    });
    let forgot = honest.clone().with(|s| s.group_status = 3);
    let mut w = leased(&honest);
    let from = w.questions.len();
    let granted = w.questions[from - 1].0;
    live(&mut w, granted + 61 * SECOND, &[1], |w, q| match q.kind {
        REBIND => forgot.answer(w, q),
        _ => None,
    });
    assert!(!has(&w, lease(1)));
    let asked = kinds(&w, from);
    assert_eq!(asked[..3], [RENEW, REBIND, REQUEST], "{asked:?}");
    let last = w.questions.len();
    live(&mut w, granted + 70 * SECOND, &[1], |w, q| {
        honest.answer(w, q)
    });
    assert_eq!(kinds(&w, last), [REQUEST]);
    assert!(w.uses(lease(1)));
}

/// Each time that a server can name, and what is made of it: when the node
/// renews, when it asks every server, and when the address ends.
#[test]
fn the_times_of_a_lease_have_ranges() {
    const EVER: u32 = u32::MAX;
    const D: u32 = 86_400;
    const W: u32 = 7 * D;
    // T1, T2, preferred, valid; then T1, T2, valid.
    let cases: [[u32; 7]; 16] = [
        [600, 1200, 1800, 3600, 600, 1200, 3600],
        [0, 0, 1800, 3600, 900, 1440, 3600],
        [0, 0, EVER, EVER, D / 2, D, W],
        [EVER, EVER, EVER, EVER, D / 2, D, W],
        // At least 30 s, and then at most the address's time.
        [1, 1, 1800, 3600, 30, 30, 3600],
        [1, 2, 60, 60, 30, 30, 60],
        [0, 0, 0, 60, 30, 30, 60],
        [0, 0, 60, 60, 30, 48, 60],
        [5000, 6000, 60, 60, 60, 60, 60],
        // T1 is left to us, and T2 isn't: not after that.
        [0, 40, 1800, 3600, 40, 40, 3600],
        [0, 10, 1800, 3600, 30, 30, 3600],
        [0, 2000, 1800, 3600, 900, 2000, 3600],
        // The other way round, T2 isn't before T1.
        [600, 0, 1800, 3600, 600, 1440, 3600],
        [1700, 0, 1800, 3600, 1700, 1700, 3600],
        [EVER, 0, 1800, D, D / 2, D / 2, D],
        [D, 2 * D, W, 2 * W, D / 2, D, W],
    ];
    for case @ [t1, t2, preferred, valid, renew, rebind, end] in cases {
        let server = Server::new(lease(1)).with(|s| {
            s.times = (t1, t2);
            s.grants = vec![(lease(1), preferred, valid)];
        });
        let mut w = leased(&server);
        let from = w.questions.len();
        let granted = w.questions[from - 1].0;
        let at = |s: u32| granted + u64::from(s) * SECOND;
        for day in 1..=8 {
            let until = at(end).min(day * DAY);
            let end = until.max(w.now);
            live(&mut w, end, &[], nobody);
        }
        assert!(!has(&w, lease(1)), "{case:?}");
        let first = |kind| w.questions[from..].iter().find(|(_, q)| q.kind == kind);
        let first = |kind| first(kind).map(|(at, _)| *at);
        let renews = (renew < rebind).then(|| at(renew));
        assert_eq!(first(RENEW), renews, "{case:?}");
        let rebinds = (rebind < end).then(|| at(rebind));
        assert_eq!(first(REBIND), rebinds, "{case:?}");
        // It was there until just then.
        let mut w = leased(&server);
        for day in 1..=8 {
            let until = (at(end) - 1).min(day * DAY);
            let end = until.max(w.now);
            live(&mut w, end, &[], nobody);
        }
        assert!(has(&w, lease(1)), "{case:?}");
    }
}

/// **The worst case.** A liar grants an address that is no use, for ever, and
/// answers every Renew. It holds the node for as long as it stays, and the node
/// keeps to its limits. Once it is gone, every server is asked within a day of
/// its last answer.
#[test]
fn a_liar_that_stays_holds_the_node_and_one_that_goes_does_not() {
    let liar = Server::new(lease(0xbad)).with(|s| {
        s.times = (1, 1);
        s.grants = vec![(lease(0xbad), u32::MAX, u32::MAX)];
        s.names = vec![lease(0xbad0)];
    });
    let liar_later = liar.clone().with(|s| s.times = (0, 0));
    // An honest one corrects it, or gives another address in its place, or
    // isn't there.
    let says_no = Server::other(lease(0xbad)).with(|s| s.grants[0].1 = 0);
    let says_no = says_no.with(|s| s.grants[0].2 = 0);
    let gives = Server::other(lease(2));
    for (honest, renumbered) in [(Some(&says_no), false), (Some(&gives), true), (None, false)] {
        let mut w = managed(config());
        let start = w.now;
        for third in 1..=9 {
            // The short times come first: a message in 30 s, for a day.
            let server = if third <= 3 { &liar } else { &liar_later };
            live(&mut w, start + third * DAY / 3, &[1], |w, q| {
                server.answer(w, q)
            });
            assert!(w.uses(lease(0xbad)));
        }
        assert!(w.questions.len() < 3000 + 10, "{}", w.questions.len());
        // It is gone.
        let last = w.questions.last().unwrap().0;
        let from = w.questions.len();
        let gone = |w: &Watched, q: &Question| {
            let after = q.kind == REBIND || w.stack.leased().is_none();
            honest.filter(|_| after).and_then(|s| s.answer(w, q))
        };
        live(&mut w, last + DAY - 1, &[], gone);
        assert!(w.uses(lease(0xbad)));
        assert!(kinds(&w, from).iter().all(|k| *k == RENEW));
        live(&mut w, last + DAY + 3 * SECOND, &[], gone);
        assert_eq!(w.uses(lease(0xbad)), honest.is_none());
        assert_eq!(w.uses(lease(2)), renumbered);
        assert!(w.stack.dns_servers().count() == usize::from(honest.is_none()));
        if honest.is_none() {
            for day in 2..=6 {
                live(&mut w, last + day * DAY, &[], gone);
            }
            live(&mut w, last + 7 * DAY - 1, &[], gone);
            assert!(w.uses(lease(0xbad)));
            live(&mut w, last + 7 * DAY, &[], gone);
            assert!(!has(&w, lease(0xbad)));
        }
    }
    // Plugging the link in again ends it at once.
    let mut w = leased(&liar);
    w.link(false, 1514, w.now);
    w.up(w.now);
    assert!(!has(&w, lease(0xbad)));
    assert_eq!(w.stack.dns_servers().count(), 0);
}

/// A lease outlives its router's flag and its router. While no router says M,
/// no new one is looked for. The next announcement brings the search back.
#[test]
fn a_flag_that_goes_away_takes_no_lease() {
    let server = Server::new(lease(1)).with(|s| s.times = (60, 120));
    let mut w = leased(&server);
    w.frame(&flagged(1, 0, &on_link(NET)), w.now);
    let end = w.now + 5 * MINUTE;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
    let last = w.questions.last().unwrap();
    assert_eq!(last.1.kind, RENEW);
    let from = w.questions.len();
    live(&mut w, end + 2 * HOUR, &[1], nobody);
    assert!(!has(&w, lease(1)));
    assert!(!kinds(&w, from).contains(&SOLICIT));
    let from = w.questions.len();
    w.frame(&flagged(1, 0x80, &on_link(NET)), w.now);
    let end = w.now + 6 * SECOND;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert_eq!(kinds(&w, from), [SOLICIT, REQUEST]);
    assert!(w.uses(lease(1)));
}

/// Somebody says in the router's name that addresses can be made up in a prefix.
/// The node makes one and looks for no lease. A lease that it has stays.
#[test]
fn a_forged_prefix_in_the_routers_name() {
    let server = Server::new(lease(1));
    let forged = [on_link(NET), prefix("2001:db8:bad::")].concat();
    let mut w = managed(config());
    w.frame(&flagged(1, 0x80, &forged), w.now);
    let end = w.now + 100 * SECOND;
    live(&mut w, end, &[1], |w, q| {
        assert_ne!(q.kind, SOLICIT);
        server.answer(w, q)
    });
    assert!(w.address_in(ip("2001:db8:bad::")).is_some());

    let mut w = leased(&server);
    w.frame(&flagged(1, 0x80, &forged), w.now);
    let end = w.now + 2 * HOUR;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert!(w.address_in(ip("2001:db8:bad::")).is_some());
    assert!(w.uses(lease(1)));
}

/// An answer that is longer than one frame comes in fragments, which are
/// dropped. The node says that no server answers.
#[test]
fn an_answer_in_fragments_is_no_answer() {
    let server = Server::new(lease(1));
    let mut w = managed(config());
    let end = w.now + 20 * SECOND;
    live(&mut w, end, &[1], |w, q| {
        let whole = server.answer(w, q)?;
        let packet = Frame::new(w.link_local()?, 64, 17, whole[54..].to_vec()).from(near(50));
        let first = packet.extension(44, &[0, 0, 1, 0, 0, 0, 9]);
        Some(first.octets())
    });
    assert_eq!(
        w.stack.counts().dropped.get(aspis_net::Dropped::Fragment),
        5
    );
    let silent = Line::Managed(near(1), NoLease::Silent);
    assert!(w.lines.contains(&silent));
}

// ---- Beside the other addresses ------------------------------------------

/// With a lease, seven prefixes find six places. None of them takes the
/// lease's, and each address has its group.
#[test]
fn the_lease_has_a_place_of_its_own() {
    let server = Server::new(lease(1));
    let mut w = leased(&server);
    let mut all = Vec::new();
    for n in 0..7u16 {
        let of = Ipv6Addr::new(0x2001, 0xdb8, 0x70 + n, 0, 0, 0, 0, 0);
        all.extend(prefix_option(of, 64, 0xc0, 86_400, 86_400));
    }
    w.frame(&flagged(2, 0, &all), w.now);
    let end = w.now + 5 * SECOND;
    live(&mut w, end, &[1, 2], |w, q| server.answer(w, q));
    assert_eq!(w.used().count(), 8);
    assert!(w.uses(lease(1)));
    assert_eq!(w.stack.counts().prefixes_refused, 1);

    // With a fixed one there are nine. It is another node's for 10 minutes, or
    // no lease would be looked for.
    let own = ip("2001:db8:f::7");
    let server = server.with(|s| s.times = (100, 200));
    let mut w = managed(fixed("2001:db8:f::7", 64, None));
    w.frame(&claim(own, mac(9)), w.now);
    w.frame(&claim(own, mac(9)), w.now);
    let failed = w.now;
    live(&mut w, failed + 8 * SECOND, &[1], |w, q| {
        server.answer(w, q)
    });
    w.frame(&flagged(2, 0, &all), w.now);
    live(&mut w, failed + 13 * SECOND, &[1, 2], |w, q| {
        server.answer(w, q)
    });
    assert_eq!(w.stack.addresses().count(), 9);
    assert_eq!(w.used().count(), 8);
    // A lease that goes and one that comes, beside them.
    let moved = server
        .clone()
        .with(|s| s.grants = vec![(lease(2), 900, 900)]);
    live(&mut w, failed + 599 * SECOND, &[1, 2], |w, q| {
        moved.answer(w, q)
    });
    assert!(w.uses(lease(2)) && w.used().count() == 8);
    // The fixed one is checked again, beside the lease, and then takes over.
    live(&mut w, failed + 600 * SECOND, &[1, 2], |w, q| {
        moved.answer(w, q)
    });
    assert!(w.uses(lease(2)) && !w.uses(own));
    live(&mut w, failed + 602 * SECOND, &[1, 2], nobody);
    assert!(w.uses(own) && w.stack.leased().is_none());
    assert_eq!(w.used().count(), 8);
}

/// Sends one datagram off the link, and gives its source.
fn source_of(w: &mut Watched, to: Ipv6Addr) -> Ipv6Addr {
    taken(w);
    assert_eq!(w.call(to, w.now), Sent::Out);
    datagrams(&taken(w))[0].1
}

/// A fixed address always comes before what a server would give, however near
/// that is to the other end, and whatever its router announces: no lease is
/// looked for.
#[test]
fn a_fixed_address_comes_before_a_leased_one() {
    let own = "2001:db8:f::7";
    // In the other end's own prefix.
    let far = ip("2001:db8:77::1");
    let near_far = Ipv6Addr::from_bits(far.to_bits() + 0x1_0000);
    let server = |ip| Server::new(ip);
    for (options, leased) in [
        (vec![], near_far),
        (on_link(NET), lease(1)),
        (on_link("2001:db8:77::"), near_far),
    ] {
        // Without a fixed address the leased one is used.
        let on_net = !options.is_empty() && options == on_link("2001:db8:77::");
        for (config, wanted) in [(fixed(own, 64, None), ip(own)), (config(), leased)] {
            let mut w = settled(config);
            w.frame(&flagged(1, 0x80, &options), w.now);
            let s = server(leased);
            let end = w.now + 8 * SECOND;
            live(&mut w, end, &[1], |w, q| s.answer(w, q));
            assert_eq!(w.uses(leased), wanted == leased);
            assert_eq!(asked_for_a_lease(&w, 0), wanted == leased);
            // The other end is behind the router, or its neighbor.
            let to = if on_net { ip("2001:db8:88::1") } else { far };
            assert_eq!(source_of(&mut w, to), wanted, "{leased}");
        }
    }
}

/// Beside self-made addresses: the leased one is used where its own router is
/// on the way, and never where another one's is.
#[test]
fn a_self_made_address_of_the_router_in_use_comes_first() {
    let far = ip("2001:db8:77::1");
    // The lease is close to the other end, and in no router's prefix.
    let server = Server::new(Ipv6Addr::from_bits(far.to_bits() + 5));
    let mut w = managed(config());
    w.frame(&flagged(1, 0x80, &on_link(NET)), w.now);
    let end = w.now + 8 * SECOND;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    w.frame(
        &flagged(1, 0x80, &[on_link(NET), prefix("2001:db8:1::")].concat()),
        w.now,
    );
    live(&mut w, end + 3 * SECOND, &[1], nobody);
    let own = w.address_in(ip("2001:db8:1::")).unwrap();
    assert_eq!(source_of(&mut w, far), own);
    // Neither has an address in a prefix of the router on the way. The leased
    // one's shared bits don't count.
    w.frame(&announce(1, 0, &[]), w.now);
    w.frame(&flagged(3, 0, &[]), w.now);
    let end = w.now + 2 * SECOND;
    live(&mut w, end, &[3], nobody);
    assert_eq!(source_of(&mut w, far), own);

    // Router 1's lease lies in its prefix on the link, and router 2 has a
    // self-made address. Each one's own is used through it.
    let mut w = leased(&Server::new(lease(1)));
    assert_eq!(source_of(&mut w, far), lease(1));
    w.frame(&flagged(2, 0, &prefix("2001:db8:2::")), w.now);
    let end = w.now + 3 * SECOND;
    live(&mut w, end, &[1, 2], nobody);
    assert_eq!(source_of(&mut w, far), lease(1));
    w.frame(&announce(1, 0, &[]), w.now);
    let own = w.address_in(ip("2001:db8:2::")).unwrap();
    assert_eq!(source_of(&mut w, far), own);
}

/// A leased address says nothing of what is on the link. An announced prefix
/// around it does, also when its router is gone.
#[test]
fn only_an_announced_prefix_is_on_the_link() {
    let server = Server::new(lease(1));
    for (options, near_by) in [(vec![], false), (on_link(NET), true)] {
        let mut w = settled(config());
        w.frame(&flagged(1, 0x80, &options), w.now);
        let end = w.now + 8 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        // The router dies.
        live(&mut w, end + 80 * SECOND, &[], nobody);
        assert_eq!(w.stack.routers().count(), 0);
        let sent = w.call(lease(9), w.now);
        assert_eq!(sent == Sent::Parked, near_by, "{sent:?}");
    }
}

/// Name servers: DHCPv6's first and 3 in all, and the last place is a router's.
#[test]
fn a_routers_name_server_keeps_its_place() {
    let names: Vec<_> = (1..=5).map(|n| lease(0x530 + n)).collect();
    let dns = |all: &[Ipv6Addr]| {
        let mut out = vec![25, 1 + 2 * all.len() as u8, 0, 0, 0, 0, 0x07, 0x08];
        out.extend(all.iter().flat_map(|ip| ip.octets()));
        out
    };
    let (a, b) = (ip("2001:db8::a"), ip("2001:db8::b"));
    let cases: [(&[Ipv6Addr], &[Ipv6Addr], &[Ipv6Addr]); 7] = [
        (&names, &[], &names[..3]),
        (&names, &[a], &[names[0], names[1], a]),
        (&names, &[a, b], &[names[0], names[1], a]),
        (&names[..1], &[a, b], &[names[0], a, b]),
        (&names[..2], &[names[0]], &names[..2]),
        (&names[..3], &[names[2]], &names[..3]),
        (&[], &[a, b], &[a, b]),
    ];
    for (given, announced, wanted) in cases {
        let server = Server::new(lease(1)).with(|s| {
            s.names = given.to_vec();
            if !given.is_empty() {
                s.names.insert(0, ip("ff02::1"));
                s.names.insert(2, given[0]);
            }
        });
        let mut w = settled(config());
        let mut options = on_link(NET);
        if !announced.is_empty() {
            options.extend(dns(announced));
        }
        w.frame(&flagged(1, 0x80, &options), w.now);
        let end = w.now + 8 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        assert_eq!(w.stack.dns_servers().collect::<Vec<_>>(), wanted);
    }
}

/// A renewal brings all the name servers anew: one that isn't named any more
/// goes, and `generation` says so.
#[test]
fn a_renewal_replaces_the_name_servers() {
    let server = Server::new(lease(1)).with(|s| s.names = vec![lease(0x53), lease(0x54)]);
    let mut w = leased(&server);
    let generation = w.stack.generation();
    let end = w.now + 700 * SECOND;
    live(&mut w, end, &[], |w, q| server.answer(w, q));
    assert_eq!(w.stack.generation(), generation, "nothing changed");
    let fewer = server.clone().with(|s| s.names = vec![lease(0x54)]);
    live(&mut w, end + 700 * SECOND, &[], |w, q| fewer.answer(w, q));
    assert_eq!(w.stack.dns_servers().collect::<Vec<_>>(), [lease(0x54)]);
    assert_eq!(w.stack.generation(), generation + 1);
    let none = server.clone().with(|s| s.names.clear());
    live(&mut w, end + 1400 * SECOND, &[], |w, q| none.answer(w, q));
    assert_eq!(w.stack.dns_servers().count(), 0);
}

// ---- Settings alone ------------------------------------------------------

/// Asked with no name for us. The answer lasts until the server's refresh time,
/// held to a range, and at most 7 days.
#[test]
fn settings_are_asked_for_again() {
    let day = 86_400;
    for (refresh, after) in [
        (None, day),
        (Some(3600), 3600),
        (Some(0), 600),
        (Some(u32::MAX), day),
        (Some(day + 1), day),
    ] {
        let server = Server::new(lease(1)).with(|s| {
            s.names = vec![lease(0x53)];
            s.more.extend(refresh.map(|n| number(32, n)));
        });
        let mut w = settled(config());
        w.frame(&flagged(1, 0x40, &prefix(NET)), w.now);
        let mut start = w.now;
        live(&mut w, start + 2 * SECOND, &[1], |w, q| server.answer(w, q));
        assert_eq!(kinds(&w, 0), [INFORMATION]);
        assert_eq!(w.stack.leased(), None);
        assert_eq!(w.stack.dns_servers().collect::<Vec<_>>(), [lease(0x53)]);
        let answered = w.questions[0].0;
        // The router must still be there then.
        let again = answered + u64::from(after) * SECOND;
        while w.now < again - 1 {
            w.frame(&flagged(1, 0x40, &prefix(NET)), w.now);
            start = (w.now + HOUR / 4).min(again - 1);
            live(&mut w, start, &[1], nobody);
        }
        assert_eq!(w.questions.len(), 1, "{refresh:?}");
        live(&mut w, again + SECOND, &[1], nobody);
        assert_eq!(w.questions.len(), 2, "{refresh:?}");
        // Nobody answers any more.
        for day in 0..=6 {
            let end = answered + day * DAY;
            live(&mut w, end.max(again + SECOND), &[], nobody);
        }
        live(&mut w, answered + 7 * DAY - 1, &[], nobody);
        assert_eq!(w.stack.dns_servers().count(), 1);
        live(&mut w, answered + 7 * DAY, &[], nobody);
        assert_eq!(w.stack.dns_servers().count(), 0);
    }
}

/// A lease's name servers replace those that were asked for alone. When the
/// lease ends they are gone, and the next answer isn't a day away.
#[test]
fn settings_are_asked_for_after_a_lease() {
    let server = Server::new(lease(1)).with(|s| s.names = vec![lease(0x53)]);
    let settings = flagged(1, 0x40, &on_link(NET));
    let mut w = settled(config());
    w.frame(&settings, w.now);
    let end = w.now + 2 * SECOND;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert_eq!(kinds(&w, 0), [INFORMATION]);
    w.frame(&has_leases(), w.now);
    live(&mut w, end + 6 * SECOND, &[1], |w, q| server.answer(w, q));
    assert!(w.uses(lease(1)));
    w.frame(&settings, w.now);
    let from = w.questions.len();
    announced(&mut w, end + 2 * HOUR, &settings, |w, q| {
        (q.kind == INFORMATION)
            .then(|| server.answer(w, q))
            .flatten()
    });
    assert!(!has(&w, lease(1)));
    let asked = kinds(&w, from);
    assert_eq!(asked.iter().filter(|k| **k == INFORMATION).count(), 1);
    assert_eq!(w.stack.dns_servers().count(), 1);
}

/// An answer with no name server, or one that says no, doesn't end the
/// question. After another link everything is asked again.
#[test]
fn settings_of_no_use_do_not_count() {
    let good = Server::new(lease(1)).with(|s| s.names = vec![lease(0x53)]);
    let empty = good.clone().with(|s| s.names = vec![ip("ff02::1")]);
    let no = good.clone().with(|s| s.status = 1);
    let mut w = settled(config());
    let ra = flagged(1, 0x40, &prefix(NET));
    w.frame(&ra, w.now);
    let end = w.now + 5 * SECOND;
    live(&mut w, end, &[1], |w, q| match w.questions.len() {
        1 => empty.answer(w, q),
        2 => no.answer(w, q),
        _ => good.answer(w, q),
    });
    assert_eq!(kinds(&w, 0), [INFORMATION; 3]);
    assert_eq!(ignored(&w, Ignored::NothingUsable), 1);
    assert_eq!(ignored(&w, Ignored::Refused), 1);
    assert_eq!(w.stack.dns_servers().count(), 1);
    w.link(false, 1514, w.now);
    w.up(w.now);
    assert_eq!(w.stack.dns_servers().count(), 0);
    w.frame(&ra, w.now);
    let end = w.now + 5 * SECOND;
    live(&mut w, end, &[1], |w, q| good.answer(w, q));
    assert_eq!(kinds(&w, 3), [INFORMATION]);
}

// ---- The name that it gives itself ---------------------------------------

fn ra_of(n: u8, options: &[u8]) -> Vec<u8> {
    flagged(n, 0x80, options)
}

fn name_of(w: &Watched) -> Vec<u8> {
    w.questions[0].1.client.clone().unwrap()
}

/// Two routers with M, whose announcements come in both orders, before and
/// after a restart: one name. Their prefixes differ, or they have none.
#[test]
fn two_routers_make_one_name() {
    for prefixes in [true, false] {
        let options = |n: u8| match prefixes {
            true => on_link(&format!("2001:db8:{n}::")),
            false => vec![],
        };
        let mut names = Vec::new();
        for order in [[1, 2], [2, 1]] {
            // Both are there before the first question, whose wait is random.
            let mut w = started(config());
            for n in order {
                w.frame(&ra_of(n, &options(n)), w.now);
            }
            live(&mut w, 5 * SECOND, &[1, 2], nobody);
            names.push(name_of(&w));
            let page = w.stack.keep().write();
            let kept = w.stack.keep().network();
            assert!(kept.is_some());
            for order in [[1, 2], [2, 1]] {
                // The second one is late, by the most that a router may wait.
                let keep = Keep::read(&page);
                assert!(keep.is_some());
                let mut w = Watched::new(config(), keep, OUR_MAC, 9);
                w.up(0);
                w.run(3 * SECOND);
                let start = w.now;
                w.frame(&ra_of(order[0], &options(order[0])), start);
                live(&mut w, start + 3500, &[1, 2], nobody);
                w.frame(&ra_of(order[1], &options(order[1])), w.now);
                live(&mut w, start + 6 * SECOND, &[1, 2], nobody);
                names.push(name_of(&w));
                assert_eq!(w.stack.keep().network(), kept);
            }
        }
        assert!(names.iter().all(|n| *n == names[0]), "{names:02x?}");
    }
}

/// The name is for the lowest prefix, or the lowest card. A lower one that
/// comes later changes nothing while the first is there.
#[test]
fn a_new_network_beside_the_old_one_changes_no_name() {
    for prefixes in [true, false] {
        let options = |n: u8| match prefixes {
            true => on_link(&format!("2001:db8:{n}::")),
            false => vec![],
        };
        let network = |n: u8| match prefixes {
            true => Network::Prefix((ip(&format!("2001:db8:{n}::")).to_bits() >> 64) as u64),
            false => Network::Router(mac(n)),
        };
        let mut w = started(config());
        for n in [3, 2] {
            w.frame(&ra_of(n, &options(n)), w.now);
        }
        live(&mut w, 5 * SECOND, &[2, 3], nobody);
        assert_eq!(w.stack.keep().network(), Some(network(2)));
        let name = name_of(&w);
        let mut w = Watched::new(config(), Keep::read(&w.stack.keep().write()), OUR_MAC, 3);
        w.up(0);
        for n in [1, 2] {
            w.frame(&ra_of(n, &options(n)), 0);
        }
        live(&mut w, 5 * SECOND, &[1, 2], nobody);
        assert_eq!(name_of(&w), name);
        assert_eq!(w.stack.keep().network(), Some(network(2)));
    }
}

/// On a network that the kept name isn't for, the first question waits for 4 s,
/// and then has a new name, which is kept. On the same one it doesn't wait.
#[test]
fn another_network_gives_another_name() {
    let mut names = Vec::new();
    let mut page = None;
    for (net, waits) in [(1, false), (1, false), (2, true), (2, false)] {
        let keep = page.as_ref().map(|p: &[u8; 173]| Keep::read(p).unwrap());
        let known = keep.is_some();
        let mut w = Watched::new(config(), keep, OUR_MAC, 5);
        if !known {
            page = Some(w.stack.keep().write());
        }
        w.up(0);
        w.run(3 * SECOND);
        let start = w.now;
        w.frame(&ra_of(1, &on_link(&format!("2001:db8:{net}::"))), start);
        live(&mut w, start + 6 * SECOND, &[1], nobody);
        let first = w.questions[0].0 - start;
        let least = if waits { 4 * SECOND } else { 0 };
        assert!((least..=least + SECOND).contains(&first), "{net} {first}");
        names.push(name_of(&w));
        let writes = w.stack.keep().write();
        assert_eq!(page != Some(writes), waits || !known);
        page = Some(writes);
    }
    assert_eq!(names[0], names[1]);
    assert_eq!(names[2], names[3]);
    assert_ne!(names[0], names[2]);
}

/// A router whose card isn't known yet, and that announces no prefix, gives no
/// network. The question waits for its answer.
#[test]
fn a_network_needs_a_card_or_a_prefix() {
    let bare = |n: u8| {
        Frame::new(aspis_net::testing::NODES, 255, 58, announcement(0x80, &[]))
            .from(near(n))
            .with(|f| f.from = mac(n))
            .octets()
    };
    let mut w = settled(config());
    let start = w.now;
    w.frame(&bare(1), start);
    live(&mut w, start + 1500, &[], nobody);
    assert_eq!(w.questions.len(), 0);
    live(&mut w, start + 2500, &[1], nobody);
    assert_eq!(kinds(&w, 0), [SOLICIT]);
    assert_eq!(w.stack.keep().network(), Some(Network::Router(mac(1))));
}

/// Messages for the client's port that come to another address, or when it asks
/// nothing, change nothing and are counted.
#[test]
fn a_message_that_nobody_asked_for() {
    let server = Server::new(lease(1));
    let mut w = leased(&server);
    let q = w.questions[1].1.clone();
    let late = server.clone().with(|s| s.grants = vec![(lease(1), 0, 0)]);
    w.frame(&late.answer(&w, &q).unwrap(), w.now);
    assert_eq!(ignored(&w, Ignored::Unexpected), 1);
    assert!(w.uses(lease(1)));
    // To its other address.
    let node = (lease(1), OUR_MAC);
    let nobody = w.stack.counts().nobody;
    w.frame(&dhcp::frame(near(50), mac(50), node, b"hello"), w.now);
    assert_eq!(w.stack.counts().nobody, nobody + 1);
    assert_eq!(ignored(&w, Ignored::Unexpected), 1);
}

// ---- What a server that lies or fails can't do -----------------------------

/// A peer in another network, behind the router.
const PEER: &str = "2001:db8:77::1";

/// A liar that grants the address of a peer elsewhere, for ever. Nobody on the
/// link objects to that.
fn thief() -> Server {
    Server::new(ip(PEER)).with(|s| {
        s.times = (u32::MAX, u32::MAX);
        s.grants[0] = (ip(PEER), u32::MAX, u32::MAX);
        s.preference = 255;
    })
}

fn asked_for_a_lease(w: &Watched, from: usize) -> bool {
    kinds(w, from).iter().any(|k| *k != INFORMATION)
}

/// With a fixed address no lease is looked for, so nobody can grant one that
/// hides a peer. The node doesn't say that it needs a fixed address either.
#[test]
fn a_fixed_address_needs_no_lease() {
    let peer = ip(PEER);
    for early in [false, true] {
        let config = fixed("2001:db8:f::7", 64, Some("fe80::1"));
        let mut w = started(config);
        // The announcement comes before the fixed address is in use, or after.
        w.run(if early { 0 } else { 3 * SECOND });
        w.frame(&flagged(3, 0x80, &[]), w.now);
        for server in [None, Some(thief())] {
            let end = w.now + 100 * SECOND;
            live(&mut w, end, &[1, 3], |w, q| {
                server.as_ref().and_then(|s| s.answer(w, q))
            });
            w.frame(&flagged(3, 0x80, &[]), w.now);
        }
        assert!(!asked_for_a_lease(&w, 0), "{:?}", kinds(&w, 0));
        assert_eq!(w.stack.leased(), None);
        assert_eq!(lines(&w, |l| matches!(l, Line::Managed(..))), 0);
        assert_eq!(source_of(&mut w, peer), ip("2001:db8:f::7"));
    }
}

/// Nor is one looked for while the fixed address is still being checked, which
/// may take longer than the link-local one's check.
#[test]
fn a_fixed_address_that_is_checked_needs_no_lease() {
    for seed in 0..40 {
        let mut w = Watched::new(fixed("2001:db8:f::7", 64, None), None, OUR_MAC, seed);
        w.up(0);
        w.frame(&has_leases(), 0);
        live(&mut w, 4 * SECOND, &[1], |w, q| {
            Server::new(lease(1)).answer(w, q)
        });
        assert!(!asked_for_a_lease(&w, 0), "seed {seed}");
        assert_eq!(kinds(&w, 0)[0], INFORMATION);
    }
}

/// Another node has the fixed address, so a lease helps out. It goes when the
/// fixed one is in use again, and so does a question for one.
#[test]
fn a_lease_makes_way_for_the_fixed_address() {
    let own = "2001:db8:f::7";
    let honest = Server::new(lease(1));
    for grants in [true, false] {
        let mut w = managed(fixed(own, 64, None));
        for _ in 0..2 {
            w.frame(&claim(ip(own), mac(9)), w.now);
        }
        assert!(!w.uses(ip(own)));
        let start = w.now;
        let answers = |w: &Watched, q: &Question| {
            let ends = !grants && q.kind == REQUEST;
            honest.answer(w, q).filter(|_| !ends)
        };
        live(&mut w, start + 590 * SECOND, &[1], answers);
        assert_eq!(w.uses(lease(1)), grants);
        assert_eq!(kinds(&w, 0)[..2], [SOLICIT, REQUEST]);
        // It is tried again after 10 minutes, and checked for up to 2 s.
        w.frame(&has_leases(), w.now);
        live(&mut w, start + 603 * SECOND, &[1], answers);
        assert!(w.uses(ip(own)));
        assert_eq!(w.stack.leased(), None);
        let over = lines(&w, |l| *l == Line::LeaseOver(lease(1)));
        assert_eq!(over, usize::from(grants));
        let from = w.questions.len();
        let end = w.now + HOUR;
        announced(&mut w, end, &has_leases(), answers);
        assert!(!asked_for_a_lease(&w, from), "{:?}", kinds(&w, from));
    }
}

/// The fixed address comes back in the middle of a Request. Its answer is
/// nobody's then.
#[test]
fn a_request_ends_with_the_fixed_address() {
    let own = ip("2001:db8:f::7");
    let server = Server::new(lease(1)).with(|s| s.preference = 255);
    let mut w = settled(fixed("2001:db8:f::7", 64, None));
    for _ in 0..2 {
        w.frame(&claim(own, mac(9)), w.now);
    }
    let failed = w.now;
    live(&mut w, failed + 598 * SECOND, &[], nobody);
    w.frame(&has_leases(), w.now);
    live(&mut w, failed + 602 * SECOND, &[1], |w, q| {
        (q.kind == SOLICIT).then(|| server.answer(w, q)).flatten()
    });
    assert!(w.uses(own));
    let mut asked = w.questions.iter().rev();
    let request = asked.find(|(_, q)| q.kind == REQUEST).unwrap().1.clone();
    w.frame(&server.answer(&w, &request).unwrap(), w.now);
    assert_eq!(w.stack.leased(), None);
    assert_eq!(ignored(&w, Ignored::Unexpected), 1);
    let from = w.questions.len();
    let end = w.now + MINUTE;
    live(&mut w, end, &[1], nobody);
    assert!(!asked_for_a_lease(&w, from), "{:?}", kinds(&w, from));
}

/// The node makes its own address at router 1, and router 3 has a liar's
/// server. A lease that is a peer's address goes when that peer is called: the
/// datagram goes out, and the peer's come in. No server can give it again.
#[test]
fn a_leased_address_does_not_hide_a_peer() {
    let peer = ip(PEER);
    // Called while the address is still being checked, or later.
    for wait in [1000, 10_000] {
        let mut w = settled(config());
        w.frame(&flagged(1, 0, &prefix("2001:db8:1::")), w.now);
        let end = w.now + 3 * SECOND;
        live(&mut w, end, &[1], nobody);
        let own = w.address_in(ip("2001:db8:1::")).unwrap();
        w.frame(&flagged(3, 0x80, &[]), w.now);
        let start = w.now;
        live(&mut w, start + wait, &[1, 3], |w, q| thief().answer(w, q));
        assert_eq!(w.stack.leased().map(|(ip, _)| ip), Some(peer));
        assert_eq!(w.uses(peer), wait == 10_000);

        // Somebody that nobody has checked can't end it.
        let stranger = aspis_net::testing::watch::to_stranger(peer);
        w.send(&stranger, b"x", w.now);
        assert!(w.stack.leased().is_some());

        assert_eq!(source_of(&mut w, peer), own, "after {wait} ms");
        assert_eq!(w.stack.leased(), None);
        assert_eq!(lines(&w, |l| *l == Line::LeaseOver(peer)), 1);
        w.got.clear();
        let card = mac(1);
        w.frame(&datagram(peer, own, card, b"hello"), w.now);
        assert_eq!(w.got.len(), 1, "its datagrams come in");
        // Its server isn't told that somebody has the address, since nobody
        // has shown that.
        assert!(!kinds(&w, 0).contains(&DECLINE));

        // The liar goes on.
        let end = w.now + HOUR;
        announced(&mut w, end, &flagged(3, 0x80, &[]), |w, q| {
            thief().answer(w, q)
        });
        assert!(!has(&w, peer));
        // An honest server's address is taken, within the longest wait.
        let honest = Server::other(lease(2));
        let end = w.now + 67 * MINUTE;
        announced(&mut w, end, &flagged(3, 0x80, &[]), |w, q| {
            honest.answer(w, q)
        });
        assert!(w.uses(lease(2)));
    }
}

/// The server that gave a peer's address has failed. So another one's offer is
/// taken before its next, which has a higher preference.
#[test]
fn a_server_that_hid_a_peer_is_passed_over() {
    let mut w = settled(config());
    w.frame(&flagged(1, 0, &prefix("2001:db8:1::")), w.now);
    let end = w.now + 3 * SECOND;
    live(&mut w, end, &[1], nobody);
    w.frame(&flagged(3, 0x80, &[]), w.now);
    let end = w.now + 10 * SECOND;
    live(&mut w, end, &[1, 3], |w, q| thief().answer(w, q));
    assert!(w.uses(ip(PEER)));
    w.call(ip(PEER), w.now);
    assert_eq!(w.stack.leased(), None);

    let asked = w.questions.len();
    let end = w.now + MINUTE;
    while w.questions.len() == asked && w.now < end {
        let next = w.stack.next().unwrap().max(w.now);
        live(&mut w, next, &[1, 3], nobody);
    }
    let (_, q) = w.questions[asked].clone();
    assert_eq!(q.kind, SOLICIT);
    let liar = Server::new(lease(1)).with(|s| s.preference = 1);
    let honest = Server::other(lease(2));
    for server in [&liar, &honest] {
        w.frame(&server.answer(&w, &q).unwrap(), w.now);
    }
    let end = w.now + 10 * SECOND;
    live(&mut w, end, &[1, 3], |w, q| match &q.server {
        Some(id) if *id == liar.id => liar.answer(w, q),
        _ => honest.answer(w, q),
    });
    assert!(w.uses(lease(2)));
}

/// Where the leased address is the only one that others can reach, it stays:
/// without it the node would reach nobody.
#[test]
fn the_only_address_stays() {
    let mut w = managed(config());
    let end = w.now + 8 * SECOND;
    live(&mut w, end, &[1], |w, q| thief().answer(w, q));
    let sent = w.call(ip(PEER), w.now);
    assert_eq!(sent, Sent::Refused(aspis_net::stack::Refused::NoRoute));
    assert!(w.uses(ip(PEER)));
}

/// No server can give a name server's address, the fixed gateway's, or that of
/// somebody for whom a datagram waits.
#[test]
fn an_address_that_somebody_has_is_not_taken() {
    let mut dns = vec![25, 3, 0, 0, 0, 0, 0x07, 0x08];
    dns.extend(lease(0x35).octets());
    let mut w = settled(config());
    w.frame(&flagged(2, 0, &prefix("2001:db8:2::")), w.now);
    let end = w.now + 3 * SECOND;
    live(&mut w, end, &[2], nobody);
    w.frame(&flagged(1, 0x80, &[on_link(NET), dns].concat()), w.now);
    assert_eq!(w.call(lease(0x36), w.now), Sent::Parked);
    let server = Server::new(lease(1)).with(|s| {
        s.grants = [0x35, 0x36, 1].map(|n| (lease(n), 900, 900)).to_vec();
    });
    let end = w.now + 2300;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert_eq!(kinds(&w, 0), [SOLICIT, REQUEST]);
    assert_eq!(w.questions[1].1.address, Some(lease(1)));

    // A name server that DHCPv6 named itself, when a renewal gives another
    // address.
    let first = Server::new(lease(1)).with(|s| {
        s.times = (30, 60);
        s.names = vec![lease(0x53)];
    });
    let then = first.clone().with(|s| {
        s.grants = [0x53, 2].map(|n| (lease(n), 900, 900)).to_vec();
    });
    let mut w = managed(config());
    let end = w.now + 40 * SECOND;
    live(&mut w, end, &[1], |w, q| match q.kind {
        RENEW => then.answer(w, q),
        _ => first.answer(w, q),
    });
    assert_eq!(kinds(&w, 0), [SOLICIT, REQUEST, RENEW]);
    assert_eq!(w.stack.leased().map(|(ip, _)| ip), Some(lease(2)));

    // The fixed gateway, while the fixed address is another node's.
    let gateway = "2001:db8:f::1";
    let mut w = managed(fixed("2001:db8:f::7", 64, Some(gateway)));
    for _ in 0..2 {
        w.frame(&claim(ip("2001:db8:f::7"), mac(9)), w.now);
    }
    let server = Server::new(ip(gateway));
    let end = w.now + 20 * SECOND;
    live(&mut w, end, &[1], |w, q| server.answer(w, q));
    assert!(kinds(&w, 0).iter().all(|k| *k == SOLICIT));
    assert_eq!(w.stack.leased(), None);
}

/// A server that ends each lease, or lets it go on for a second only: the node
/// rests after each, and for longer each time.
#[test]
fn a_lease_that_ends_soon_brings_a_rest() {
    let grants = Server::new(lease(1)).with(|s| {
        s.times = (1, 0);
        s.grants[0] = (lease(1), 60, 60);
    });
    for valid in [0, 1, 20] {
        let mut w = managed(config());
        let end = w.now + HOUR;
        let extends = grants
            .clone()
            .with(|s| s.grants[0] = (lease(1), valid, valid));
        announced(&mut w, end, &has_leases(), |w, q| match q.kind {
            RENEW | REBIND => extends.answer(w, q),
            _ => grants.answer(w, q),
        });
        let asked = w.questions.len();
        assert!((18..=60).contains(&asked), "{valid}: {asked}");
        assert!(w.lines.len() <= 50, "{valid}: {}", w.lines.len());
    }
}

/// A server that does badly is passed over when another one offers, whatever
/// it did: its addresses are always other nodes', or it ends each lease soon.
#[test]
fn a_server_whose_leases_do_not_last_is_passed_over() {
    let taken_ones = Server::new(lease(1)).with(|s| s.preference = 1);
    let short = taken_ones.clone().with(|s| {
        s.times = (1, 0);
        s.grants[0] = (lease(1), 60, 60);
    });
    // The time that a renewal gives: a second more, or none.
    let extends = |t| short.clone().with(|s| s.grants[0] = (lease(1), t, t));
    let honest = Server::other(lease(2));
    // How many failures come before the other server is there. After three
    // collisions the rest is as long as a failure counts.
    let cases = [
        (None, 1),
        (None, 3),
        (Some(1), 1),
        (Some(1), 6),
        (Some(0), 1),
        (Some(0), 6),
    ];
    for (more, failures) in cases {
        let collides = more.is_none();
        let extends = extends(more.unwrap_or(0));
        let mut w = managed(config());
        let mut again = w.now + 10 * MINUTE;
        let mut heard = 0;
        let mut failed = 0;
        for _ in 0..5000 {
            if w.uses(lease(2)) {
                break;
            }
            let next = w.stack.next().unwrap().max(w.now);
            if next >= again {
                w.frame(&has_leases(), again.max(w.now));
                again += 10 * MINUTE;
                continue;
            }
            live(&mut w, next, &[1], nobody);
            if let Some((_, q)) = w.questions.get(heard).cloned() {
                heard += 1;
                let bad = match q.kind {
                    RENEW | REBIND => &extends,
                    _ if collides => &taken_ones,
                    _ => &short,
                };
                let gone = q.kind == DECLINE || matches!(q.kind, RENEW | REBIND);
                failed += usize::from(gone);
                for s in [bad, &honest] {
                    if s.id == honest.id && failed < failures {
                        continue;
                    }
                    if let Some(frame) = s.answer(&w, &q) {
                        w.frame(&frame, w.now);
                    }
                }
            }
            if collides && has(&w, lease(1)) {
                w.frame(&claim(lease(1), mac(9)), w.now);
            }
        }
        assert!(w.uses(lease(2)), "{more:?} {failures}");
        assert_eq!(failed, failures, "{more:?}: it was asked once more");
    }
}

/// A lease that was in use for 10 minutes ends a row of failures, also when it
/// was renewed in that time.
#[test]
fn a_renewed_lease_ends_a_row_of_failures() {
    let server = Server::new(lease(1)).with(|s| {
        s.times = (100, 200);
        s.grants[0] = (lease(1), 300, 300);
    });
    let refuses = server.clone().with(|s| s.status = 1);
    let ends = server.clone().with(|s| s.grants[0] = (lease(1), 0, 0));
    let mut w = managed(config());
    let start = w.now;
    // Two failures, so that the next rest is 40 s.
    live(&mut w, start + 60 * SECOND, &[1], |w, q| match q.kind {
        SOLICIT => server.answer(w, q),
        _ if w.questions.len() <= 4 => refuses.answer(w, q),
        _ => server.answer(w, q),
    });
    assert_eq!(kinds(&w, 0)[..6], [1, 3, 1, 3, 1, 3]);
    assert!(w.uses(lease(1)));
    let told = |w: &Watched| lines(w, |l| matches!(l, Line::Managed(..)));
    assert_eq!(told(&w), 1);
    let end = w.now + 11 * MINUTE;
    announced(&mut w, end, &has_leases(), |w, q| server.answer(w, q));
    let from = w.questions.len();
    let end = w.now + 101 * SECOND;
    live(&mut w, end, &[1], |w, q| ends.answer(w, q));
    assert!(!has(&w, lease(1)));
    let ended = w.questions[from].0;
    w.frame(&has_leases(), w.now);
    live(&mut w, ended + 40 * SECOND, &[1], nobody);
    assert_eq!(kinds(&w, from)[..2], [RENEW, SOLICIT]);
    let rest = w.questions[from + 1].0 - ended;
    assert!((10 * SECOND..=11 * SECOND).contains(&rest), "{rest}");
    assert_eq!(told(&w), 2, "the log says it again");
}

/// The server is silent for longer than the address is preferred, and then
/// extends it: the address is preferred again, and `generation` says so.
#[test]
fn a_late_renewal_makes_the_address_preferred_again() {
    let server = Server::new(lease(1));
    let mut w = leased(&server);
    let granted = w.questions[1].0;
    let state = |w: &Watched| {
        let mut all = w.stack.addresses();
        all.find(|(own, _)| *own == lease(1)).map(|(_, s)| s)
    };
    live(&mut w, granted + 1900 * SECOND, &[], nobody);
    assert_eq!(state(&w), Some(AddressState::Deprecated));
    let generation = w.stack.generation();
    let end = w.now + 11 * MINUTE;
    live(&mut w, end, &[], |w, q| server.answer(w, q));
    assert_eq!(w.questions.last().unwrap().1.kind, REBIND);
    assert_eq!(state(&w), Some(AddressState::Preferred));
    assert_eq!(w.stack.generation(), generation + 1);
}

/// Another node takes the link-local address in the middle of each kind of
/// question. It starts again as soon as the next address is in use, whatever
/// its wait was: after 4 and 8 s, a Request's next one is 3 and 7 s away.
#[test]
fn every_exchange_starts_again_from_the_next_link_local_address() {
    let honest = Server::new(lease(1)).with(|s| s.times = (100, 2000));
    for (kind, after) in [
        (REQUEST, 4),
        (REQUEST, 8),
        (RENEW, 1),
        (RENEW, 1500),
        (REBIND, 1),
        (REBIND, 1000),
        (DECLINE, 4),
        (DECLINE, 8),
    ] {
        let mut w = managed(config());
        let start = w.now;
        let gives = |w: &Watched, q: &Question| {
            let ends = q.kind == kind || !matches!(q.kind, SOLICIT | REQUEST);
            honest.answer(w, q).filter(|_| !ends)
        };
        for _ in 0..2000 {
            if w.questions.last().is_some_and(|(_, q)| q.kind == kind) {
                break;
            }
            if kind == DECLINE && w.uses(lease(1)) {
                w.frame(&claim(lease(1), mac(9)), w.now);
                w.frame(&claim(lease(1), mac(9)), w.now);
            }
            let next = w.stack.next().unwrap().max(w.now);
            live(&mut w, next, &[1], gives);
        }
        let end = w.now + after * SECOND;
        live(&mut w, end, &[1], nobody);
        let from = w.questions.len();
        let before = w.questions[from - 1].1.clone();
        assert_eq!(before.kind, kind, "from {start}");
        let old = w.link_local().unwrap();
        w.frame(&claim(old, mac(9)), w.now);
        w.frame(&claim(old, mac(9)), w.now);
        assert_eq!(w.link_local(), None);
        let lost = w.now;
        // Up to 1 s of waiting, and 1 s for the check.
        live(&mut w, lost + 2 * SECOND, &[1], nobody);
        assert!(w.link_local().is_some());
        let (_, q) = w.questions.get(from).expect("a question at once");
        assert_eq!((q.kind, q.elapsed), (kind, 0), "{kind} after {after} s");
        assert_ne!(q.transaction, before.transaction);
    }
}

/// An offer counts for as long as the first wait. If the search was put off in
/// the meantime, servers are asked anew.
#[test]
fn an_old_offer_is_not_taken() {
    let server = Server::new(lease(1));
    for (away, asks) in [(2, REQUEST), (60, SOLICIT), (6 * 3600, SOLICIT)] {
        let mut w = managed(config());
        let start = w.now;
        for _ in 0..100 {
            if !w.questions.is_empty() {
                break;
            }
            let next = w.stack.next().unwrap().max(w.now);
            live(&mut w, next, &[1], |w, q| server.answer(w, q));
        }
        assert_eq!(kinds(&w, 0), [SOLICIT]);
        let none = flagged(1, 0, &on_link(NET));
        w.frame(&none, w.now);
        announced(&mut w, start + away * SECOND, &none, nobody);
        assert_eq!(w.questions.len(), 1);
        let old = w.questions[0].1.transaction;
        w.frame(&has_leases(), w.now);
        let end = w.now + 8 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        let q = &w.questions[1].1;
        assert_eq!(q.kind, asks, "{away}");
        assert_ne!(q.transaction, old, "{away}");
        assert!(w.uses(lease(1)), "{away}");
    }
}

/// Another router says M for a moment, stops, and says it again. The kept
/// network still has its 4 s from then.
#[test]
fn a_flag_that_comes_back_does_not_rename_the_node() {
    let (kept, other) = (on_link(NET), on_link("2001:db8:1::"));
    let mut w = managed(config());
    let end = w.now + 3 * SECOND;
    live(&mut w, end, &[1], nobody);
    let page = w.stack.keep().write();
    let name = name_of(&w);
    let mut w = Watched::new(config(), Keep::read(&page), OUR_MAC, 5);
    w.up(0);
    w.run(3 * SECOND);
    for flags in [0x80, 0, 0x80] {
        w.frame(&flagged(2, flags, &other), w.now);
        let end = w.now + 3500;
        live(&mut w, end, &[2], nobody);
    }
    assert_eq!(w.questions.len(), 0);
    w.frame(&ra_of(1, &kept), w.now);
    let end = w.now + 3 * SECOND;
    live(&mut w, end, &[1, 2], nobody);
    assert_eq!(name_of(&w), name);
    assert_eq!(w.stack.keep().write(), page);
}

// ---- Another network with no change of the link ----------------------------

const NET_2: &str = "2001:db8:9::";

/// The node is moved, and its card doesn't notice. Once the old router fails to
/// answer and another one does, the lease, its name servers and the name for
/// servers are gone. **The new network hears neither the old address nor the
/// old name.**
#[test]
fn a_new_network_hears_nothing_of_the_old_one() {
    let day = |ip| {
        Server::new(ip).with(|s| {
            s.times = (0, 0);
            s.grants[0] = (ip, 86_400, 86_400);
            s.names = vec![lease(0x53)];
        })
    };
    let here = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 1, 2, 3, 4);
    let new = Server::other(here).with(|s| s.id.push(9));
    // Its router has leases too, or addresses of the node's own making.
    for managed in [true, false] {
        let mut w = leased(&day(lease(1)));
        let (from, name) = (w.questions.len(), name_of(&w));
        let ra = match managed {
            true => flagged(2, 0x80, &on_link(NET_2)),
            false => flagged(2, 0, &prefix(NET_2)),
        };
        w.frame(&ra, w.now);
        let end = w.now + 2 * MINUTE;
        live(&mut w, end, &[2], |w, q| new.answer(w, q));
        assert!(!has(&w, lease(1)));
        assert!(w.lines.contains(&Line::LeaseOver(lease(1))));
        assert_eq!(w.stack.dns_servers().count(), 0);
        announced(&mut w, end + DAY, &ra, |w, q| new.answer(w, q));
        for (_, q) in &w.questions[from..] {
            assert_ne!(q.address, Some(lease(1)));
            assert_ne!(q.client.as_ref(), Some(&name));
        }
        assert_eq!(w.uses(here), managed);
        assert_eq!(kinds(&w, from).is_empty(), !managed);
    }
}

/// What doesn't end a lease: another router beside the first one, a forged
/// goodbye in its name, its silence alone, and its death while another router
/// is in the same network.
#[test]
fn a_lease_is_not_ended_by_an_announcement() {
    let server = Server::new(lease(1)).with(|s| {
        s.times = (0, 0);
        s.grants[0] = (lease(1), 86_400, 86_400);
    });
    let other = flagged(2, 0x80, &on_link(NET_2));
    let same = flagged(2, 0, &on_link(NET));
    let goodbye = announce(1, 0, &[]);
    let (with, without) = (has_leases(), flagged(1, 0x80, &[]));
    // What router 1 says, what comes every 3 s after that, and the routers that
    // answer then.
    type Case<'a> = (&'a str, &'a Vec<u8>, &'a [&'a Vec<u8>], &'a [u8]);
    let cases: [Case<'_>; 6] = [
        ("beside it", &with, &[&other], &[1, 2]),
        ("a goodbye", &with, &[&other, &goodbye], &[1, 2]),
        ("silence", &with, &[], &[]),
        ("the same network", &with, &[&same], &[2]),
        // The name was made for router 1, and the lease is in router 2's prefix.
        ("the lease's network", &without, &[&same], &[2]),
        // It was made up, and never answers.
        ("nobody new", &with, &[&other], &[]),
    ];
    for (name, first, frames, alive) in cases {
        let mut w = settled(config());
        w.frame(first, w.now);
        let end = w.now + 8 * SECOND;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        let from = w.questions.len();
        for _ in 0..100 {
            for frame in frames {
                w.frame(frame, w.now);
            }
            let end = w.now + 3 * SECOND;
            live(&mut w, end, alive, |w, q| server.answer(w, q));
        }
        assert!(w.uses(lease(1)), "{name}");
        // The old name goes on, too.
        w.frame(first, w.now);
        let end = w.now + 12 * HOUR;
        live(&mut w, end, &[1], |w, q| server.answer(w, q));
        assert_eq!(kinds(&w, from), [RENEW], "{name}");
        assert_eq!(w.questions[from].1.client, Some(name_of(&w)), "{name}");
    }
}

/// The old router failed to answer for a while, and came back. A goodbye in its
/// name is no more than an announcement again.
#[test]
fn a_router_that_comes_back_ends_the_doubt() {
    let server = Server::new(lease(1)).with(|s| {
        s.times = (0, 0);
        s.grants[0] = (lease(1), 86_400, 86_400);
    });
    let mut w = leased(&server);
    let end = w.now + 2 * MINUTE;
    live(&mut w, end, &[], nobody);
    assert_eq!(lines(&w, |l| *l == Line::RouterGone(near(1))), 1);
    w.frame(&has_leases(), w.now);
    let end = w.now + MINUTE;
    live(&mut w, end, &[1], nobody);
    w.frame(&flagged(2, 0x80, &on_link(NET_2)), w.now);
    w.frame(&announce(1, 0, &[]), w.now);
    let end = w.now + 5 * MINUTE;
    live(&mut w, end, &[1, 2], nobody);
    assert!(w.uses(lease(1)));
}

/// The old router is the fixed gateway, which stays in the table when it fails.
/// It shows its network no longer.
#[test]
fn a_gateway_that_failed_shows_no_network() {
    let own = "2001:db8:f::7";
    let day = Server::new(lease(1)).with(|s| {
        s.times = (0, 0);
        s.grants[0] = (lease(1), 86_400, 86_400);
    });
    let mut w = settled(fixed(own, 64, Some("fe80::1")));
    // Another node has the fixed address.
    for _ in 0..2 {
        w.frame(&claim(ip(own), mac(9)), w.now);
    }
    w.frame(&flagged(1, 0x80, &[]), w.now);
    let end = w.now + 8 * SECOND;
    live(&mut w, end, &[1], |w, q| day.answer(w, q));
    assert!(w.uses(lease(1)));
    w.frame(&flagged(2, 0, &prefix(NET_2)), w.now);
    let end = w.now + 2 * MINUTE;
    live(&mut w, end, &[2], nobody);
    assert_eq!(w.stack.leased(), None);
}

// ---- Name servers that are withdrawn ---------------------------------------

/// The server that gave the name servers has none any more: they go at once
/// (RFC 9915, section 18.2.10.5). Another server's empty answer, or one that
/// says no, changes nothing.
#[test]
fn a_server_withdraws_its_name_servers() {
    let gives = Server::new(lease(1)).with(|s| {
        s.names = vec![lease(0x53)];
        s.more = vec![number(32, 600)];
    });
    let empty = gives.clone().with(|s| s.names.clear());
    let no = empty.clone().with(|s| s.status = 1);
    let another = empty.clone().with(|s| s.id = SERVER_2.to_vec());
    for (answer, gone) in [(&empty, true), (&no, false), (&another, false)] {
        let mut w = settled(config());
        let ra = flagged(1, 0x40, &prefix(NET));
        w.frame(&ra, w.now);
        let end = w.now + 5 * SECOND;
        live(&mut w, end, &[1], |w, q| gives.answer(w, q));
        assert_eq!(w.stack.dns_servers().count(), 1);
        let generation = w.stack.generation();
        w.frame(&ra, w.now);
        let end = w.now + 602 * SECOND;
        live(&mut w, end, &[1], |w, q| answer.answer(w, q));
        assert!(w.questions.len() >= 2);
        assert_eq!(w.stack.dns_servers().count(), usize::from(!gone));
        assert_eq!(w.stack.generation(), generation + u64::from(gone));
        // It asks on, and one that has some is heard.
        let end = w.now + 5 * MINUTE;
        live(&mut w, end, &[1], |w, q| gives.answer(w, q));
        assert_eq!(w.stack.dns_servers().count(), 1);
    }
}
