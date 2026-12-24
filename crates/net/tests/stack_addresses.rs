// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's own addresses: checks for duplicates, claims and loops, what
//! routers announce, and the groups that we report.

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    Keep, Mac,
    dhcp::NoLease,
    stack::{AddressState, Line, Sent, Stack},
    testing::{
        Frame, OUR_MAC, PEER_MAC, group_of, link_option, neighbor, prefix_option, query,
        query_frame,
        watch::{Seen, Watched, to_stranger},
    },
};
use common::*;

/// Runs until its link-local address is being checked, and gives that.
fn probing(w: &mut Watched) -> Ipv6Addr {
    for _ in 0..20 {
        let now = w.stack.next().unwrap();
        w.tick(now);
        if let Some(ip) = w
            .frames
            .iter()
            .map(|f| Seen::new(f))
            .find(|s| s.is_probe() && s.target().is_unicast_link_local())
            .map(|s| s.target())
        {
            return ip;
        }
    }
    panic!("no probe");
}

fn state(w: &Watched, ip: Ipv6Addr) -> Option<AddressState> {
    let mut all = w.stack.addresses();
    all.find(|(own, _)| *own == ip).map(|(_, s)| s)
}

#[test]
fn it_takes_under_32_kib() {
    let size = size_of::<Stack>();
    println!("Stack: {size} octets");
    assert!(size < 32 * 1024, "{size}");
}

/// The report, the probe, a second, and then the address is in use. Routers
/// are looked for beside it.
#[test]
fn a_link_local_address_is_checked_first() {
    let mut w = started(config());
    let ip = probing(&mut w);
    let start = w.now;
    assert!(start <= SECOND, "the random wait is up to 1 s");
    assert_eq!(state(&w, ip), Some(AddressState::Tentative));
    let frames = taken(&mut w);
    let kinds: Vec<_> = frames.iter().filter_map(|f| Seen::new(f).kind).collect();
    let report = kinds.iter().position(|k| *k == 143).unwrap();
    assert_eq!(kinds[report + 1], 135, "the report comes before the probe");
    // It isn't ours yet: nobody hears of it.
    w.frame(&look(ip, near(9), mac(9)), w.now);
    assert_eq!(taken(&mut w).len(), 0);

    w.run(start + SECOND - 1);
    assert_eq!(state(&w, ip), Some(AddressState::Tentative));
    w.run(start + SECOND);
    assert_eq!(state(&w, ip), Some(AddressState::Preferred));
    assert!(w.lines.contains(&Line::Assigned(ip)));
    // The reports come again, now from the address (RFC 3590).
    let again = taken(&mut w);
    let reports = again.iter().map(|f| Seen::new(f));
    let mut reports = reports.filter(|s| s.kind == Some(143) && s.source == ip);
    let report = reports.next().expect("a report from the address");
    assert_eq!(report.packet[8..12], [4, 0, 0, 0]);
    assert_eq!(report.packet[12..28], group_of(ip).octets());
}

/// Every message by which another node says that a tentative address is its
/// own.
#[test]
fn a_claim_on_a_tentative_address_is_a_collision() {
    let claims: [fn(Ipv6Addr) -> Vec<u8>; 5] = [
        // Its source and target are both our address.
        |ip| claim(ip, PEER_MAC),
        |ip| probe(ip, PEER_MAC, 9),
        // A probe with no nonce is another's, even from our card.
        |ip| {
            let f = Frame::new(group_of(ip), 255, 58, neighbor(135, 0, ip, &[]));
            f.from(Ipv6Addr::UNSPECIFIED)
                .with(|f| f.from = OUR_MAC)
                .octets()
        },
        // It comes from our card, and names another.
        |ip| {
            let packet = neighbor(136, 0x20, ip, &link_option(2, PEER_MAC));
            let f = Frame::new(aspis_net::testing::NODES, 255, 58, packet).from(ip);
            f.with(|f| f.from = OUR_MAC).octets()
        },
        // It names our card, and comes from another.
        |ip| {
            let packet = neighbor(136, 0x20, ip, &link_option(2, OUR_MAC));
            let f = Frame::new(aspis_net::testing::NODES, 255, 58, packet).from(ip);
            f.octets()
        },
    ];
    for (i, claim) in claims.iter().enumerate() {
        let mut w = started(config());
        let ip = probing(&mut w);
        w.frame(&claim(ip), w.now + 1);
        assert_eq!(state(&w, ip), None, "claim {i}");
        w.run(5 * SECOND);
        let next = w.link_local().expect("another address");
        assert_ne!(next, ip);
        assert_eq!(
            next,
            w.stack
                .keep()
                .address(&aspis_net::Prefix::slash_64(&ip), 1)
                .0
        );
    }
}

/// Our own frames may come back, from a loop in the network.
#[test]
fn our_own_frames_are_no_claim() {
    let mut w = started(config());
    let ip = probing(&mut w);
    let own = |f: &&Vec<u8>| Seen::new(f).is_probe();
    let back = w.frames.iter().find(own).unwrap().clone();
    w.frame(&back, w.now + 1);
    w.frame(&claim(ip, OUR_MAC), w.now + 1);
    let bare = Frame::new(
        aspis_net::testing::NODES,
        255,
        58,
        neighbor(136, 0, ip, &[]),
    )
    .from(ip)
    .with(|f| f.from = OUR_MAC)
    .octets();
    w.frame(&bare, w.now + 1);
    w.run(3 * SECOND);
    assert_eq!(w.link_local(), Some(ip));
    // Late ones too, while the address is in use.
    taken(&mut w);
    for frame in [&back, &claim(ip, OUR_MAC), &bare, &back] {
        w.frame(frame, w.now + 1);
    }
    assert_eq!(w.stack.counts().loops, 7);
    assert_eq!(w.link_local(), Some(ip));
    assert_eq!(taken(&mut w).len(), 0);
}

#[test]
fn an_address_in_use_is_defended_once() {
    let mut w = settled(config());
    let ip = w.link_local().unwrap();
    w.frame(&claim(ip, PEER_MAC), w.now);
    let defense = taken(&mut w);
    let seen = Seen::new(&defense[0]);
    assert_eq!((seen.kind, seen.target()), (Some(136), ip));
    assert_eq!(seen.destination, aspis_net::testing::NODES);
    assert_eq!(seen.packet[4], 0x20, "it replaces, and answers nobody");
    assert!(w.lines.contains(&Line::Defended(ip, PEER_MAC)));

    // 10 s later it is defended again.
    w.run(w.now + 10 * SECOND);
    taken(&mut w);
    w.frame(&claim(ip, PEER_MAC), w.now);
    assert_eq!(count_of(&taken(&mut w), 136), 1);
    // And within 10 s it is given up for the next one.
    w.frame(&claim(ip, PEER_MAC), w.now + 10 * SECOND - 1);
    assert_eq!(state(&w, ip), None);
    assert!(w.lines.contains(&Line::Collision(ip, PEER_MAC)));
    w.run(w.now + 3 * SECOND);
    assert!(w.link_local().is_some_and(|next| next != ip));
    // Its group is left, in a report with the record of kind 3.
    let frames = taken(&mut w);
    let left = [&[3, 0, 0, 0][..], &group_of(ip).octets()].concat();
    let left = |f: &Vec<u8>| Seen::new(f).packet.windows(20).any(|r| r == left);
    assert!(frames.iter().any(left));
}

/// A fixed address has no next identifier. The others stay.
#[test]
fn a_fixed_address_fails_after_a_second_claim() {
    let own = ip("2001:db8::7");
    let mut w = settled(fixed("2001:db8::7", 64, None));
    assert_eq!(state(&w, own), Some(AddressState::Preferred));
    let start = w.now;
    w.frame(&claim(own, PEER_MAC), start);
    assert_eq!(state(&w, own), Some(AddressState::Preferred));
    w.frame(&claim(own, PEER_MAC), start + SECOND);
    assert_eq!(state(&w, own), Some(AddressState::Failed));
    assert!(w.lines.contains(&Line::Collision(own, PEER_MAC)));
    assert!(w.lines.contains(&Line::Failed(own)));
    assert!(w.link_local().is_some());
    // Nobody hears that it is ours, and the other node can be called there.
    taken(&mut w);
    w.frame(&look(own, near(9), mac(9)), w.now);
    assert_eq!(taken(&mut w).len(), 0);

    // It is checked again 10 minutes later.
    w.run(start + SECOND + 600 * SECOND - 1);
    assert_eq!(state(&w, own), Some(AddressState::Failed));
    w.run(w.now + 3 * SECOND);
    assert_eq!(state(&w, own), Some(AddressState::Preferred));

    // And when the link comes up, after a claim while it was tentative.
    w.link(false, 1514, w.now);
    assert_eq!(w.stack.addresses().count(), 0);
    w.up(w.now);
    w.frame(&claim(own, PEER_MAC), w.now);
    assert_eq!(state(&w, own), Some(AddressState::Failed));
    w.link(false, 1514, w.now);
    w.up(w.now);
    w.run(w.now + 3 * SECOND);
    assert_eq!(state(&w, own), Some(AddressState::Preferred));
}

/// Somebody objects to every address.
#[test]
fn three_collisions_end_an_address_for_a_while() {
    let mut w = started(config());
    let mut tried = Vec::new();
    for _ in 0..3 {
        let ip = probing(&mut w);
        taken(&mut w);
        assert!(!tried.contains(&ip));
        tried.push(ip);
        w.frame(&probe(ip, PEER_MAC, 1), w.now);
    }
    let last = tried[2];
    assert_eq!(state(&w, last), Some(AddressState::Failed));
    assert!(w.lines.contains(&Line::Failed(last)));
    let failed = w.now;
    w.run(failed + 600 * SECOND - 1);
    assert_eq!(w.stack.addresses().count(), 1);
    assert_eq!(w.link_local(), None);
    // Then a fourth is tried, and it isn't one of those.
    w.run(failed + 603 * SECOND);
    let ip = w.link_local().expect("an address");
    assert!(!tried.contains(&ip));
}

/// Somebody takes every address while a datagram waits for its neighbor's
/// card. Nobody can be asked for that card any more, so the client gets its
/// slot back within a second, and not when the next address is tried.
#[test]
fn a_datagram_does_not_wait_for_an_address() {
    let mut w = settled(config());
    let first = w.link_local().unwrap();
    let there = Ipv6Addr::from_bits(first.to_bits() ^ 1);
    assert_eq!(w.call(there, w.now), Sent::Parked);
    w.frame(&claim(first, PEER_MAC), w.now);
    w.frame(&claim(first, PEER_MAC), w.now);
    assert_eq!(state(&w, first), None);
    // While the next address is checked, the datagram may wait.
    assert_eq!(w.waiting(), 1);
    for _ in 0..2 {
        let ip = w.stack.addresses().next().unwrap().0;
        w.frame(&claim(ip, PEER_MAC), w.now);
    }
    let failed = |(_, state)| state == AddressState::Failed;
    assert!(w.stack.addresses().all(failed));
    w.run(w.now + 2 * SECOND);
    assert_eq!((w.waiting(), w.given_up), (0, 1));
}

/// The next run of the server has the same addresses.
#[test]
fn a_new_run_keeps_the_addresses() {
    let mut w = started(config());
    let ip = probing(&mut w);
    w.frame(&claim(ip, PEER_MAC), w.now);
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    w.run(5 * SECOND);
    let used: Vec<_> = w.used().collect();
    assert_eq!(used.len(), 2);
    let keep = Keep::read(&w.stack.keep().write());
    let mut w = Watched::new(config(), keep, OUR_MAC, 99);
    w.up(0);
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), 0);
    w.run(5 * SECOND);
    assert_eq!(w.used().collect::<Vec<_>>(), used);
    // Without the record they differ.
    let mut w = Watched::new(config(), None, OUR_MAC, 99);
    w.up(0);
    w.run(5 * SECOND);
    assert_ne!(w.link_local(), Some(used[0]));
}

/// A probe for an address in use is a question. It is answered to all, each
/// time, and takes nothing away.
#[test]
fn others_probes_are_answered() {
    let mut w = settled(config());
    let ip = w.link_local().unwrap();
    for n in 0..5 {
        w.frame(&probe(ip, PEER_MAC, n), w.now + 1);
        let frames = taken(&mut w);
        let seen = Seen::new(&frames[0]);
        assert_eq!((seen.kind, seen.target()), (Some(136), ip));
        assert_eq!(seen.destination, aspis_net::testing::NODES);
    }
    assert_eq!(w.link_local(), Some(ip));
}

/// A flood of solicitations with invented sources: 20 answers a second at
/// most, nothing is stored, and a probe is still answered.
#[test]
fn a_flood_of_solicitations_has_a_limit() {
    let mut w = settled(config());
    let ip = w.link_local().unwrap();
    w.frame(&look(ip, near(9), mac(9)), w.now);
    let frames = taken(&mut w);
    let seen = Seen::new(&frames[0]);
    assert_eq!((seen.to, seen.destination), (mac(9), near(9)));
    assert_eq!(seen.packet[4], 0x60);
    for n in 0..200u8 {
        w.frame(&look(ip, near(n), mac(n)), w.now + u64::from(n % 2));
    }
    assert_eq!(count_of(&taken(&mut w), 136), 15);
    assert_eq!(w.stack.neighbors().count(), 0);
    w.frame(&probe(ip, PEER_MAC, 1), w.now);
    assert_eq!(count_of(&taken(&mut w), 136), 1);
    // The defense of an address isn't counted.
    for n in 0..20 {
        w.frame(&probe(ip, PEER_MAC, n), w.now);
    }
    assert_eq!(count_of(&taken(&mut w), 136), 3);
    w.frame(&claim(ip, PEER_MAC), w.now);
    assert_eq!(count_of(&taken(&mut w), 136), 1);
    // A second later the count is full again.
    w.frame(&look(ip, near(9), mac(9)), w.now + SECOND);
    assert_eq!(count_of(&taken(&mut w), 136), 1);
}

/// **A flood of solicitations costs a router and a peer that we know nothing.**
/// Each asks if the node is still there, 3 times, a second apart (RFC 4861,
/// section 7.3.3), and would send it nothing more without an answer.
#[test]
fn a_flood_of_solicitations_hides_the_node_from_nobody_it_knows() {
    let mut w = settled(config());
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    w.tick(w.now);
    let frame = router_answer(&w, near(1), mac(1));
    w.frame(&frame, w.now);
    w.run(w.now + 3 * SECOND);
    let (ours, own) = (w.address_in(ip("2001:db8:1::")).unwrap(), w.link_local());
    let own = own.unwrap();
    let peer = ip("2001:db8:1::5");
    meet(&mut w, peer, mac(5));
    // It answered too, and only a stranger's datagram went there.
    let met = ip("2001:db8:1::6");
    w.send(&to_stranger(met), b"x", w.now);
    w.tick(w.now);
    let frame = answer(&w, met, mac(6));
    w.frame(&frame, w.now);
    let start = w.now + 2 * SECOND;
    // For whom, by address and card, an answer went out.
    let told = |w: &mut Watched, who: Ipv6Addr, card| {
        let frames = taken(w);
        let seen = frames.iter().map(|f| Seen::new(f));
        let to = |s: &Seen<'_>| s.kind == Some(136) && (s.destination, s.to) == (who, card);
        seen.filter(to).count()
    };
    for round in 0..20 {
        let t = start + round * SECOND;
        w.run(t);
        for n in 0..200u8 {
            // Invented ones, and the router's and the peer's names with the
            // liar's card.
            for (of, who) in [(ours, near(n)), (own, near(1)), (ours, peer)] {
                w.frame(&look(of, who, mac(200)), t);
            }
        }
        taken(&mut w);
        for (who, card) in [(near(1), mac(1)), (peer, mac(5))] {
            for of in [ours, own] {
                w.frame(&look(of, who, card), t);
                assert_eq!(told(&mut w, who, card), 1, "{who} asked for {of}");
                // Anybody can write this too, and it is no more than once.
                w.frame(&look(of, who, card), t + 1);
                assert_eq!(told(&mut w, who, card), 0);
            }
        }
        w.frame(&look(ours, met, mac(6)), t + 1);
        assert_eq!(told(&mut w, met, mac(6)), 0, "a stranger that answers");
    }
}

/// Somebody asks in the names of all peers, with their cards. The answers
/// among them stay under their own limit, and half are left for the routers.
#[test]
fn known_peers_leave_a_router_its_answers() {
    let mut w = settled(config());
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    w.tick(w.now);
    let frame = router_answer(&w, near(1), mac(1));
    w.frame(&frame, w.now);
    let ours = w.link_local().unwrap();
    for n in 10..40 {
        w.run(w.now + SECOND);
        meet(&mut w, near(n), mac(n));
    }
    let t = w.now + SECOND;
    w.run(t);
    for n in 0..200u8 {
        w.frame(&look(ours, near(n), mac(200)), t);
    }
    taken(&mut w);
    for n in 10..40 {
        w.frame(&look(ours, near(n), mac(n)), t);
    }
    assert_eq!(count_of(&taken(&mut w), 136), 4);
    w.frame(&look(ours, near(1), mac(1)), t);
    assert_eq!(count_of(&taken(&mut w), 136), 1);
}

#[test]
fn echoes_are_answered_and_have_a_limit() {
    let mut w = settled(config());
    let ip = w.link_local().unwrap();
    w.frame(&echo(near(9), ip, mac(9), b"abc"), w.now);
    let frames = taken(&mut w);
    let seen = Seen::new(&frames[0]);
    assert_eq!((seen.kind, seen.to), (Some(129), mac(9)));
    assert_eq!((seen.source, seen.destination), (ip, near(9)));
    assert_eq!(seen.packet[4..], *b"\x01\x02\x03\x04abc");
    // To all nodes: the answer names one of our addresses.
    let all = aspis_net::testing::NODES;
    w.frame(&echo(near(9), all, mac(9), b""), w.now);
    assert_eq!(Seen::new(&taken(&mut w)[0]).source, ip);
    // No address of ours fits this one.
    w.frame(&echo(ip_far(), all, mac(9), b""), w.now);
    assert_eq!(taken(&mut w).len(), 0);
    for _ in 0..100 {
        w.frame(&echo(near(9), ip, mac(9), &[0; 1452]), w.now);
    }
    assert_eq!(count_of(&taken(&mut w), 129), 8);
    assert_eq!(w.stack.neighbors().count(), 0);
}

fn ip_far() -> Ipv6Addr {
    ip("2001:db8:ffff::1")
}

// ---- What routers announce ---------------------------------------------

#[test]
fn a_prefix_gives_an_address() {
    let mut w = settled(config());
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    let global = w.stack.addresses().nth(1).unwrap();
    assert_eq!(global.1, AddressState::Tentative);
    w.run(w.now + 2 * SECOND);
    assert_eq!(w.address_in(ip("2001:db8:1::")), Some(global.0));
    // The preferred lifetime of 4 hours ends, and the valid one of a day.
    w.run(14_401 * SECOND + w.now);
    assert_eq!(state(&w, global.0), Some(AddressState::Deprecated));
    // It comes back when it is announced again.
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    assert_eq!(state(&w, global.0), Some(AddressState::Preferred));
}

/// A lifetime without end is cut to a day, and a router's to 9,000 s.
#[test]
fn long_lifetimes_are_cut() {
    let mut w = settled(config());
    let start = w.now;
    let forever = prefix_option(ip("2001:db8:1::"), 64, 0xc0, u32::MAX, u32::MAX);
    let server = [&[25, 3, 0, 0, 255, 255, 255, 255][..], &ip_far().octets()].concat();
    let options = [forever, server].concat();
    // Two routers. The second is there to the end, since it answers.
    w.frame(&announce(1, 65_535, &options), start);
    assert_eq!(w.stack.dns_servers().collect::<Vec<_>>(), [ip_far()]);
    let mut routers = Vec::new();
    // A router that answers every solicitation.
    for t in 1..=90_000 {
        let now = start + t * SECOND;
        w.run(now);
        for target in asked(&taken(&mut w)) {
            w.frame(&router_answer(&w, target, mac(1)), now);
        }
        routers.push(w.stack.routers().count());
        if t == 86_399 {
            assert!(w.address_in(ip("2001:db8:1::")).is_some());
            assert_eq!(w.stack.dns_servers().count(), 1);
        }
        if t == 86_401 {
            assert_eq!(w.address_in(ip("2001:db8:1::")), None);
            assert_eq!(w.stack.dns_servers().count(), 0);
            break;
        }
    }
    assert_eq!(routers[8998], 1);
    assert_eq!(routers[9000], 0);
}

/// RFC 4862, section 5.5.3: an announcement can't end an address at once.
#[test]
fn the_two_hour_rule() {
    let mut w = settled(config());
    let start = w.now;
    let own = ip("2001:db8:1::");
    let with =
        |valid, preferred| announce(1, 1800, &prefix_option(own, 64, 0x40, valid, preferred));
    w.frame(&with(86_400, 86_400), start);
    w.run(start + 2 * SECOND);
    let address = w.address_in(own).unwrap();
    // The preferred lifetime follows at once, and the valid one is 2 hours.
    w.frame(&with(0, 0), w.now);
    let cut = w.now;
    assert_eq!(state(&w, address), Some(AddressState::Deprecated));
    // Under 2 hours, only a longer one counts.
    w.run(cut + 100 * SECOND);
    w.frame(&with(60, 0), w.now);
    w.run(cut + 7199 * SECOND);
    assert_eq!(state(&w, address), Some(AddressState::Deprecated));
    w.run(cut + 7200 * SECOND);
    assert_eq!(state(&w, address), None);
    // A prefix that is new with no lifetime gives nothing.
    w.frame(&with(0, 0), w.now);
    // A preferred lifetime that is longer than the valid one neither.
    w.frame(&with(60, 61), w.now);
    assert_eq!(w.stack.addresses().count(), 1);
}

/// A server that slept past the end of an address, with much to do that was
/// due before that, sends nothing from it.
#[test]
fn a_late_server_sends_nothing_from_an_ended_address() {
    let mut w = settled(config());
    let short = prefix_option(ip("2001:db8:1::"), 64, 0xc0, 20, 10);
    w.frame(&announce(1, 1800, &short), w.now);
    w.run(w.now + 2 * SECOND);
    let own = w.address_in(ip("2001:db8:1::")).unwrap();
    // A neighbor in the prefix is looked for, from that address.
    assert_eq!(w.call(ip("2001:db8:1::99"), w.now), Sent::Parked);
    w.tick(w.now);
    let frames = taken(&mut w);
    let asked = Seen::new(frames.last().unwrap());
    assert_eq!((asked.kind, asked.source), (Some(135), own));
    // `Watched` looks at the source of whatever is sent now.
    w.tick(w.now + 60 * SECOND);
    assert!(!taken(&mut w).is_empty());
    assert_eq!(state(&w, own), None);
}

/// Prefixes that give no address: the wrong length, link-local, groups, and
/// one without the flag.
#[test]
fn prefixes_that_give_no_address() {
    let mut w = settled(config());
    for (text, length, flags) in [
        ("2001:db8:1::", 63, 0xc0),
        ("2001:db8:1::", 65, 0xc0),
        ("2001:db8:1::", 128, 0xc0),
        ("fe80::", 64, 0xc0),
        ("ff02::", 64, 0xc0),
        ("2001:db8:1::", 64, 0x80),
    ] {
        let option = prefix_option(ip(text), length, flags, 600, 600);
        w.frame(&announce(1, 1800, &option), w.now);
        assert_eq!(w.stack.addresses().count(), 1, "{text}/{length}");
    }
}

#[test]
fn an_mtu_or_a_hop_limit_that_is_too_small_is_ignored() {
    let mut w = settled(config());
    assert_eq!(w.stack.max_payload(), 1452);
    let mtu = |mtu: u32| [&[5, 1, 0, 0][..], &mtu.to_be_bytes()].concat();
    let mut generation = w.stack.generation();
    for (value, payload) in [
        (100, 1452),
        (1279, 1452),
        (1501, 1452),
        (u32::MAX, 1452),
        (1280, 1232),
        (1500, 1452),
        (100, 1452),
    ] {
        w.frame(&announce(1, 1800, &mtu(value)), w.now);
        assert_eq!(w.stack.max_payload(), payload, "MTU {value}");
        let changed = value == 1280 || value == 1500 && payload == 1452;
        assert_eq!(w.stack.generation() != generation, changed);
        generation = w.stack.generation();
    }
    // The announcement of `testing` has hop limit 64. One of 1 is ignored,
    // and one of 255 counts.
    for (limit, used) in [(1, 64), (255, 255)] {
        let frame = aspis_net::testing::announcement_frame(&[])
            .with(|f| {
                f.packet[4] = limit;
                f.source = near(1);
                f.from = mac(1);
            })
            .octets();
        w.frame(&frame, w.now);
        let ours = w.link_local().unwrap();
        w.frame(&echo(near(9), ours, mac(9), b""), w.now);
        assert_eq!(taken(&mut w).last().unwrap()[21], used);
    }
}

/// An MTU goes with the router that named it: with its next announcement that
/// names none, or with the router. So a lie in a router's name lasts until that
/// router's next word. One that isn't in the table sets none.
#[test]
fn an_mtu_goes_with_its_router() {
    let mtu = |mtu: u32| [&[5, 1, 0, 0][..], &mtu.to_be_bytes()].concat();
    let mut w = settled(config());
    let start = w.now;
    let says = |w: &mut Watched, n, lifetime, options: &[u8]| {
        w.frame(&announce(n, lifetime, options), w.now);
        w.stack.max_payload()
    };
    // No default router, and none that there is a place for.
    assert_eq!(says(&mut w, 9, 0, &mtu(1280)), 1452);
    for n in 1..=4 {
        assert_eq!(says(&mut w, n, 1800, &[]), 1452);
    }
    assert_eq!(says(&mut w, 5, 1800, &mtu(1280)), 1452);
    // In the first one's name, whose next word mends it. Another's doesn't.
    assert_eq!(says(&mut w, 1, 1800, &mtu(1280)), 1232);
    assert_eq!(says(&mut w, 2, 1800, &[]), 1232);
    assert_eq!(says(&mut w, 1, 1800, &[]), 1452);
    // Of two that name one the last counts, and only its own end takes it away.
    assert_eq!(says(&mut w, 1, 1800, &mtu(1280)), 1232);
    assert_eq!(says(&mut w, 2, 1800, &mtu(1400)), 1352);
    assert_eq!(says(&mut w, 1, 0, &[]), 1352);
    assert_eq!(says(&mut w, 2, 0, &[]), 1452);
    // Nobody answers, so the third is gone in time.
    assert_eq!(says(&mut w, 3, 1800, &mtu(1300)), 1252);
    w.run(start + 10 * SECOND);
    assert_eq!(
        (w.stack.routers().count(), w.stack.max_payload()),
        (0, 1452)
    );
}

/// 1,000 announcements with different prefixes: 6 addresses, and the rest is
/// counted. The lines for the log have their limit too.
#[test]
fn a_thousand_prefixes_give_six_addresses() {
    let mut w = settled(config());
    for n in 0..1000u16 {
        let of = Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0);
        let option = prefix_option(of, 64, 0xc0, 86_400, 86_400);
        // From 200 routers.
        let router = 1 + (n % 200) as u8;
        w.frame(&announce(router, 1800, &option), w.now);
    }
    assert_eq!(w.stack.addresses().count(), 7);
    assert_eq!(w.stack.routers().count(), 4);
    let counts = w.stack.counts();
    assert!(counts.routers_refused > 900 && counts.prefixes_refused > 0);
    assert!(counts.lines_held > 900);
    w.run(w.now + 60 * SECOND);
    assert_eq!(w.lines.len(), 10);
}

/// A network that hands out addresses with DHCPv6, and on which no server
/// answers, is named once, after about 15 s. One where the node can make its
/// own address isn't.
#[test]
fn a_managed_network_gives_one_line() {
    let mut w = settled(config());
    w.frame(&flagged(1, 0x80, &prefix("2001:db8:1::")), w.now);
    live(&mut w, 100 * SECOND, &[1], |_, _| None);
    let managed = |w: &Watched| {
        let named = w.lines.iter();
        let named = named.filter(|l| matches!(l, Line::Managed(..)));
        named.copied().collect::<Vec<_>>()
    };
    assert_eq!(managed(&w), []);

    let mut w = settled(config());
    w.frame(&flagged(1, 0x80, &[]), w.now);
    w.frame(&flagged(1, 0x80, &[]), w.now);
    let start = w.now;
    live(&mut w, start + 13 * SECOND, &[1], |_, _| None);
    assert_eq!(managed(&w), []);
    live(&mut w, start + 20 * SECOND, &[1], |_, _| None);
    let one = [Line::Managed(near(1), NoLease::Silent)];
    assert_eq!(managed(&w), one);
    w.frame(&flagged(1, 0x80, &[]), w.now);
    live(&mut w, start + 1000 * SECOND, &[1], |_, _| None);
    assert_eq!(managed(&w), one);
}

// ---- Groups --------------------------------------------------------------

#[test]
fn a_query_is_answered_within_its_time() {
    let mut w = settled(config());
    let own = group_of(w.link_local().unwrap());
    w.run(w.now + 5 * SECOND);
    taken(&mut w);
    let ask = |of, w: &mut Watched| {
        let start = w.now;
        w.frame(&query_frame(query(2000, of, &[])).octets(), start);
        w.run(start + 2 * SECOND);
        let frames = taken(w);
        let reports = frames.iter().map(|f| Seen::new(f));
        let mut reports = reports.filter(|s| s.kind == Some(143));
        let report = reports.next().map(|s| s.packet[4..].to_vec());
        assert!(reports.next().is_none());
        report
    };
    let one = [&[0, 0, 0, 1, 2, 0, 0, 0][..], &own.octets()].concat();
    assert_eq!(ask(Ipv6Addr::UNSPECIFIED, &mut w), Some(one.clone()));
    assert_eq!(ask(own, &mut w), Some(one));
    assert_eq!(ask(group_of(ip("::1234")), &mut w), None);

    // A flood of queries that want an answer at once: one a second.
    let start = w.now;
    for n in 0..100 {
        let now = start + n * 20;
        w.frame(&query_frame(query(0, own, &[])).octets(), now);
        w.tick(now);
    }
    assert_eq!(count_of(&taken(&mut w), 143), 2);
}

/// When the next report goes out, in ms from now. A second in advance the
/// stack may have answered already.
fn answered_after(w: &mut Watched, most: u64) -> Option<u64> {
    let start = w.now;
    taken(w);
    while let Some(at) = w.stack.next().filter(|at| *at <= start + most) {
        w.tick(at.max(w.now));
        if count_of(&taken(w), 143) > 0 {
            return Some(w.now - start);
        }
    }
    w.run(start + most);
    None
}

/// RFC 9777, section 6.2, rules 1, 2 and 4: an answer that is on its way does
/// for the next query only if it comes in time for that. And no query can
/// put the answer off for longer than 10 s.
#[test]
fn an_answer_is_never_held_back_by_an_earlier_query() {
    let mut w = settled(config());
    let own = group_of(w.link_local().unwrap());
    w.run(w.now + 5 * SECOND);
    let ask = |w: &mut Watched, code, of| {
        w.frame(&query_frame(query(code, of, &[])).octets(), w.now);
    };
    let all = Ipv6Addr::UNSPECIFIED;
    for round in 0..40 {
        // The longest code there is: 2.3 hours.
        ask(&mut w, 0xffff, all);
        let after = answered_after(&mut w, 10 * SECOND);
        assert!(after.is_some(), "round {round}: no answer in 10 s");
        w.run(w.now + 2 * SECOND);
        // One that has waited for up to 10 s, and then one for our group that
        // must be answered in a second. The first may be answered before.
        for code in [0xffff, 10_000] {
            ask(&mut w, code, all);
            w.run(w.now + 10);
            if count_of(&taken(&mut w), 143) == 0 {
                ask(&mut w, 1000, own);
                let after = answered_after(&mut w, SECOND);
                assert!(after.is_some(), "round {round}: code {code} held it back");
            }
            // One answer was enough for both.
            assert_eq!(answered_after(&mut w, 12 * SECOND), None);
        }
        // An answer went out just now. The next one waits until a second is
        // over, and not for a random time after that.
        ask(&mut w, 0, own);
        assert!(answered_after(&mut w, SECOND).is_some());
        ask(&mut w, 1000, own);
        assert!(answered_after(&mut w, SECOND).is_some(), "round {round}");
        w.run(w.now + 2 * SECOND);
    }
}

/// A server that slept past the time for an answer sends it at once.
#[test]
fn a_late_server_answers_a_query_at_once() {
    let mut w = settled(config());
    w.run(w.now + 5 * SECOND);
    taken(&mut w);
    let all = Ipv6Addr::UNSPECIFIED;
    w.frame(&query_frame(query(10_000, all, &[])).octets(), w.now);
    w.tick(w.now + 10 * SECOND);
    assert_eq!(count_of(&taken(&mut w), 143), 1);
}

// ---- The link ------------------------------------------------------------

#[test]
fn a_link_that_cannot_carry_ipv6_is_refused() {
    let mut w = Watched::new(config(), None, OUR_MAC, 1);
    w.link(true, 1293, 0);
    assert!(!w.stack.is_up());
    assert_eq!(w.stack.next(), None);
    w.link(true, 1294, 0);
    assert!(w.stack.is_up());
    assert_eq!(w.stack.max_payload(), 1232);
    // A longer frame than Ethernet's is no use.
    w.link(true, 9000, 0);
    assert_eq!(w.stack.max_payload(), 1452);
    w.link(false, 9000, 0);
    w.mac = Mac([1, 0, 0, 0, 0, 1]);
    w.link(true, 1514, 0);
    assert!(!w.stack.is_up());
    let unfit = w.lines.iter().filter(|l| matches!(l, Line::LinkUnfit(_)));
    assert_eq!(unfit.count(), 2);
}

/// The same news again changes nothing. Another card starts everything over.
#[test]
fn only_a_change_starts_the_addresses_over() {
    let mut w = settled(config());
    let ip = w.link_local().unwrap();
    let generation = w.stack.generation();
    struct Nothing;
    impl aspis_net::stack::Out for Nothing {
        fn frame(&mut self, _: &[u8]) {}
        fn datagram(&mut self, _: u64, _: u16, _: &aspis_net::stack::Headers) {}
        fn given_up(&mut self, _: u64, _: u16) {}
        fn deliver(&mut self, _: u64, _: &aspis_net::stack::Inbound<'_>) {}
        fn keep(&mut self, _: &Keep) {}
        fn log(&mut self, _: Line) {}
    }
    w.stack.link(true, OUR_MAC, 1514, w.now, &mut Nothing);
    assert_eq!(w.stack.generation(), generation);
    assert_eq!(w.link_local(), Some(ip));
    // A datagram that waits is given up with the link.
    let (slot, sent) = w.send(&aspis_net::testing::watch::to(near(5)), b"x", w.now);
    assert_eq!(sent, Sent::Parked);
    w.mac = PEER_MAC;
    w.up(w.now);
    assert!(!w.waits(slot));
    assert_eq!(state(&w, ip), Some(AddressState::Tentative));
    w.run(w.now + 3 * SECOND);
    assert_eq!(w.link_local(), Some(ip), "the identifier isn't the card's");
}

/// Whatever the clock's rate is, times keep their order. A clock that
/// stands still doesn't make a loop.
#[test]
fn any_clock_works() {
    for counts in [1, 7, 999, 24_000_000, 62_500_000, 1_000_000_000] {
        let mut w = Watched::new(
            aspis_net::stack::Config { counts, ..config() },
            None,
            OUR_MAC,
            1,
        );
        w.up(0);
        w.run(4 * counts);
        assert!(w.link_local().is_some(), "{counts}");
    }
    let mut stack = Stack::new(
        aspis_net::stack::Config {
            counts: 0,
            ..config()
        },
        None,
        &[0; 32],
    );
    assert_eq!(stack.max_payload(), 1452);
    assert_eq!(stack.next(), None);
    assert!(stack.close(1).is_none());
}
