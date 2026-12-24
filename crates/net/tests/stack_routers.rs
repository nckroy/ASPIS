// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Routers: which one a datagram goes to, from which address, how a dead one
//! is found out, and how a full table lets an honest one in.

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    stack::{Line, Refused, Sent},
    testing::{
        prefix_option,
        watch::{Seen, UNREACHABLE, Watched, to},
    },
};
use common::*;

fn far() -> Ipv6Addr {
    ip("2001:db8:ffff::1")
}

/// Goes on to `until`, with the routers `alive` answering, and gives what it
/// sent.
fn go(w: &mut Watched, until: u64, alive: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for _ in 0..2000 {
        let frames = taken(w);
        for target in asked(&frames) {
            for n in alive.iter().filter(|n| near(**n) == target) {
                let now = w.now;
                w.frame(&router_answer(w, target, mac(*n)), now);
            }
        }
        all.extend(frames);
        if !w.frames.is_empty() {
            continue;
        }
        match w.stack.next() {
            Some(at) if at <= until => w.tick(at.max(w.now)),
            _ => {
                w.now = until;
                return all;
            }
        }
    }
    panic!("no end before {until}");
}

/// [`go`], for so many ms.
fn wait(w: &mut Watched, ms: u64, alive: &[u8]) -> Vec<Vec<u8>> {
    let until = w.now + ms;
    go(w, until, alive)
}

/// A node with routers 1 and 2, each with a prefix of its own.
fn two_routers() -> Watched {
    let mut w = settled(config());
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    w.frame(&announce(2, 1800, &prefix("2001:db8:2::")), w.now);
    w
}

/// Sends one datagram off the link, and gives the router and the source.
fn sent_far(w: &mut Watched) -> (u8, Ipv6Addr) {
    taken(w);
    assert_eq!(w.call(far(), w.now), Sent::Out);
    let sent = datagrams(&taken(w));
    (sent[0].0.0[5], sent[0].1)
}

/// The first of two routers never answers. Datagrams go there until its tries
/// are over, and then to the other one.
#[test]
fn a_dead_first_router_is_passed_over() {
    let mut w = two_routers();
    let start = w.now;
    go(&mut w, start + 2500, &[2]);
    // Router 2 has answered, so it comes first already.
    assert_eq!(sent_far(&mut w).0, 2);
    go(&mut w, start + 3000, &[2]);
    assert_eq!(w.stack.routers().collect::<Vec<_>>(), [near(2)]);
    assert!(w.lines.contains(&Line::RouterGone(near(1))));
}

/// Datagrams that wait for the card of a dead router go to the next one.
#[test]
fn datagrams_that_wait_for_a_dead_router_move_on() {
    let own = "2001:db8:9::7";
    let mut w = settled(fixed(own, 64, Some("fe80::9")));
    w.run(8 * SECOND);
    taken(&mut w);
    let start = w.now;
    // Without an answer the gateway has failed by now.
    assert_eq!(w.call(far(), start), UNREACHABLE);
    // Its next try is 60 s after that. A router that isn't there comes
    // first, and one that is there second.
    let bare = |n| {
        let mut frame = announce(n, 1800, &[]);
        // No option with a card, so it has to be looked for.
        frame.truncate(14 + 40 + 16);
        let packet = frame[54..].to_vec();
        aspis_net::testing::Frame::new(aspis_net::testing::NODES, 255, 58, packet)
            .from(near(n))
            .with(|f| f.from = mac(n))
            .octets()
    };
    w.frame(&bare(1), start);
    let (one, sent) = w.send(&to(far()), b"one", start);
    assert_eq!(sent, Sent::Parked);
    let (two, _) = w.send(&to(far()), b"two", start);
    w.frame(&bare(2), start);
    let frames = go(&mut w, start + 2999, &[2]);
    assert_eq!(datagrams(&frames).len(), 0);
    assert!(w.waits(one) && w.waits(two));
    let frames = go(&mut w, start + 3000, &[2]);
    assert_eq!(
        datagrams(&frames),
        [
            (mac(2), ip(own), b"one".to_vec()),
            (mac(2), ip(own), b"two".to_vec())
        ]
    );
}

/// The router in use dies. Its traffic goes on for as long as its last answer
/// holds, and then 5 s and 3 tries later the other one takes over.
#[test]
fn a_router_dies_in_use() {
    let mut w = two_routers();
    wait(&mut w, 2000, &[1, 2]);
    let (first, source) = sent_far(&mut w);
    assert_eq!(first, 1);
    assert_eq!(Some(source), w.address_in(ip("2001:db8:1::")));
    let died = w.now;
    let mut over = None;
    for t in 0..60 {
        go(&mut w, died + t * SECOND, &[2]);
        let (router, source) = sent_far(&mut w);
        if router == 2 {
            // Rule 5.5: from the address in that router's prefix.
            assert_eq!(Some(source), w.address_in(ip("2001:db8:2::")));
            over = Some(t);
            break;
        }
    }
    // Its last answer was up to 2 s before.
    let over = over.expect("nobody took over");
    assert!((34..=39).contains(&over), "after {over} s");
    // It stays there when the first one is back.
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    wait(&mut w, 5000, &[1, 2]);
    assert_eq!(sent_far(&mut w).0, 2);
}

/// Every router is asked at least every 60 s, used or not, and one that
/// doesn't answer is gone 3 s later. One solicitation for routers follows.
#[test]
fn an_unused_router_is_proved_every_minute() {
    let mut w = two_routers();
    let start = w.now;
    let frames = go(&mut w, start + 59_000, &[1, 2]);
    assert_eq!(asked(&frames).len(), 2);
    let frames = go(&mut w, start + 60_000, &[2]);
    assert_eq!(asked(&frames).len(), 2);
    assert_eq!(count_of(&frames, 133), 0);
    let frames = go(&mut w, start + 63_000, &[2]);
    assert_eq!(w.stack.routers().collect::<Vec<_>>(), [near(2)]);
    assert_eq!(count_of(&frames, 133), 1);
    let frames = go(&mut w, start + 119_000, &[2]);
    assert_eq!(count_of(&frames, 133), 0, "one is enough");
}

/// A lifetime of 0 removes a router, and so does its answer that it routes no
/// longer.
#[test]
fn a_router_that_stops() {
    let mut w = two_routers();
    w.frame(&announce(1, 0, &[]), w.now);
    assert_eq!(w.stack.routers().collect::<Vec<_>>(), [near(2)]);
    w.tick(w.now);
    w.frame(&answer(&w, near(2), mac(2)), w.now);
    assert_eq!(w.stack.routers().count(), 0);
    assert_eq!(w.call(far(), w.now), Sent::Refused(Refused::NoRoute));
}

/// Unasked advertisements for the router make it doubted. It is asked at
/// once, at most once a second, and the traffic goes on.
#[test]
fn unasked_advertisements_for_the_router() {
    let mut w = two_routers();
    let start = w.now + 5000;
    go(&mut w, start, &[1, 2]);
    let (router, _) = sent_far(&mut w);
    let mut asked_it = 0;
    for t in 0..200 {
        let now = start + t * 25;
        let ours = w.link_local().unwrap();
        w.frame(&advert(near(router), mac(66), ours, 0xe0), now);
        w.tick(now);
        let frames = taken(&mut w);
        asked_it += asked(&frames).len();
        w.frames = frames;
        go(&mut w, now, &[1, 2]);
        assert_eq!(sent_far(&mut w).0, router);
    }
    assert!((4..=6).contains(&asked_it), "{asked_it} in 5 s");
}

/// Forged announcements fill the 4 places for routers and the 6 for prefixes
/// before the honest one. Then the forger is silent.
#[test]
fn forged_routers_lose_their_places() {
    let mut w = settled(config());
    for n in 0..8 {
        let of = Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n.into(), 0, 0, 0, 0);
        let option = prefix_option(of, 64, 0xc0, u32::MAX, u32::MAX);
        w.frame(&announce(100 + n, 65_535, &option), w.now);
    }
    for n in 8..20u16 {
        let of = Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n, 0, 0, 0, 0);
        let option = prefix_option(of, 64, 0xc0, u32::MAX, u32::MAX);
        w.frame(&announce(100, 65_535, &option), w.now);
    }
    assert_eq!(w.stack.addresses().count(), 7);
    let start = w.now;
    let honest = announce(1, 1800, &prefix("2001:db8:1::"));
    w.frame(&honest, start);
    assert!(!w.stack.routers().any(|r| r == near(1)));
    // It announces itself again only when it is asked.
    let mut reached = None;
    for t in 0..60_000 {
        let frames = go(&mut w, start + t, &[1]);
        if count_of(&frames, 133) > 0 {
            w.frame(&honest, w.now);
        }
        // Until then datagrams go to a forged one.
        taken(&mut w);
        w.call(far(), w.now);
        let sent = datagrams(&taken(&mut w));
        if let Some((to, from, _)) = sent.first()
            && *to == mac(1)
            && Some(*from) == w.address_in(ip("2001:db8:1::"))
        {
            reached = Some(t);
            break;
        }
    }
    let reached = reached.expect("the honest router isn't used");
    // 3 s for the tries, up to 10 s after the last search for the next one,
    // and up to 2 s for the address.
    assert!(reached <= 15_000, "after {reached} ms");
}

/// A router that answers keeps its place, whatever else is announced.
#[test]
fn a_flood_cannot_push_an_honest_router_out() {
    let mut w = two_routers();
    let start = w.now;
    for t in 0..600u16 {
        let now = start + u64::from(t) * 200;
        go(&mut w, now, &[1, 2]);
        let of = Ipv6Addr::new(0x2001, 0xdb8, 0xbad, t, 0, 0, 0, 0);
        let option = prefix_option(of, 64, 0xc0, 86_400, 86_400);
        let router = 50 + (t % 150) as u8;
        w.frame(&announce(router, 9000, &option), now);
        let routers: Vec<_> = w.stack.routers().collect();
        assert!(routers.contains(&near(1)) && routers.contains(&near(2)));
        if t > 10 {
            assert!(w.address_in(ip("2001:db8:1::")).is_some());
            assert!(w.address_in(ip("2001:db8:2::")).is_some());
            assert!(sent_far(&mut w).0 <= 2);
        }
    }
}

/// Nobody can say that whole networks are on the link, also in the name of a
/// router that answers and never takes it back. Traffic goes on through the
/// routers.
#[test]
fn a_false_on_link_prefix_is_never_believed() {
    let mut w = two_routers();
    wait(&mut w, 2000, &[1, 2]);
    for (of, length) in [
        ("::", 0),
        ("2000::", 3),
        ("2001:db8::", 32),
        ("2001:db8:ffff::", 63),
    ] {
        let all = prefix_option(ip(of), length, 0x80, u32::MAX, u32::MAX);
        for router in [66, 1, 2] {
            w.frame(&announce(router, 9000, &all), w.now);
            assert!(sent_far(&mut w).0 <= 2, "{of}/{length} from {router}");
        }
    }
    // A single network can be named: that harms only the way there.
    let one = prefix_option(ip("2001:db8:ffff::"), 64, 0x80, 0, 0);
    w.frame(&announce(1, 1800, &one), w.now);
    assert!(sent_far(&mut w).0 <= 2);
    // Neighbors in a prefix of ours find each other without the router.
    w.frame(&announce(1, 0, &[]), w.now);
    assert_eq!(w.call(ip("2001:db8:1::5"), w.now), Sent::Parked);
    w.tick(w.now);
    assert!(asked(&taken(&mut w)).contains(&ip("2001:db8:1::5")));
}

/// The router gets another prefix, and never says that the old one ended. Its
/// third announcement without that is enough: from then on new datagrams come
/// from the new address. The old one still works for who names it.
#[test]
fn a_new_prefix_takes_over_without_a_goodbye() {
    let old = "2001:db8:1::";
    // One is closer to the far node than the old one, and one isn't.
    for new in ["2001:db8:fffe::", "2001:db9::"] {
        let mut w = settled(config());
        w.frame(&announce(1, 1800, &prefix(old)), w.now);
        wait(&mut w, 3000, &[1]);
        let before = w.address_in(ip(old)).unwrap();
        assert_eq!(sent_far(&mut w).1, before);
        let mut from = Vec::new();
        for _ in 0..4 {
            w.frame(&announce(1, 1800, &prefix(new)), w.now);
            wait(&mut w, 10_000, &[1]);
            from.push(sent_far(&mut w).1);
        }
        let now = w.address_in(ip(new)).unwrap();
        assert_eq!(from[2..], [now, now], "{new}");
        assert!(w.uses(before));
        let mut d = to(far());
        d.local = before;
        assert_eq!(w.send(&d, b"x", w.now).1, Sent::Out);
        assert_eq!(datagrams(&taken(&mut w))[0].1, before);
        // It is named again, beside the new one: then the bits count.
        let both = [prefix(new), prefix(old)].concat();
        w.frame(&announce(1, 1800, &both), w.now);
        let best = if new == "2001:db9::" { before } else { now };
        assert_eq!(sent_far(&mut w).1, best);
    }
}

/// A router that spreads its prefixes over two announcements loses neither, and
/// one with a single prefix keeps its address, whatever it leaves out.
#[test]
fn a_prefix_that_is_left_out_at_times_still_counts() {
    let mut w = settled(config());
    let far = ip("2001:db8:1:1::1");
    let mut from = Vec::new();
    for n in 0..20 {
        let of = ["2001:db8:1::", "2001:db8:2::"][n % 2];
        w.frame(&announce(1, 1800, &prefix(of)), w.now);
        wait(&mut w, 3000, &[1]);
        taken(&mut w);
        w.call(far, w.now);
        from.push(datagrams(&taken(&mut w))[0].1);
    }
    let near = w.address_in(ip("2001:db8:1::")).unwrap();
    assert!(from.iter().all(|ip| *ip == near), "{from:?}");
    for _ in 0..20 {
        w.frame(&announce(1, 1800, &[]), w.now);
        assert!([near, w.address_in(ip("2001:db8:2::")).unwrap()].contains(&sent_far(&mut w).1));
    }
}

/// The fixed gateway comes first. When it fails, others take over, and it is
/// tried again every 60 s.
#[test]
fn a_fixed_gateway() {
    let own = ip("2001:db8:9::7");
    let mut w = started(fixed("2001:db8:9::7", 64, Some("fe80::9")));
    w.frame(&announce(1, 9000, &prefix("2001:db8:1::")), 0);
    go(&mut w, 3000, &[1, 9]);
    assert_eq!(sent_far(&mut w), (9, own));
    // It dies, unused, and is found out within 63 s.
    go(&mut w, 70_000, &[1]);
    assert!(w.stack.routers().any(|r| r == near(9)), "it stays");
    let (router, source) = sent_far(&mut w);
    assert_eq!(router, 1);
    assert_eq!(Some(source), w.address_in(ip("2001:db8:1::")));
    // It is tried again, and while it is tried nothing waits for it.
    let frames = go(&mut w, 125_000, &[1]);
    let tries = asked(&frames).iter().filter(|t| **t == near(9)).count();
    assert!((1..=3).contains(&tries), "{tries}");
    assert_eq!(sent_far(&mut w).0, 1);
    go(&mut w, 200_000, &[1, 9]);
    assert_eq!(sent_far(&mut w), (9, own));
    // With no other router it is the only way, and says that it is dead.
    let mut w = started(fixed("2001:db8:9::7", 64, Some("2001:db8:9::1")));
    go(&mut w, 10_000, &[]);
    assert_eq!(w.call(far(), w.now), UNREACHABLE);
}

#[test]
fn a_gateway_that_is_not_on_the_link_is_ignored() {
    for gateway in ["2001:db8:8::1", "2001:db8:9::7"] {
        let w = settled(fixed("2001:db8:9::7", 64, Some(gateway)));
        assert!(w.lines.contains(&Line::GatewayElsewhere(ip(gateway))));
        assert_eq!(w.stack.routers().count(), 0);
    }
}

/// RFC 6724: the scope, then what isn't deprecated, then the router's prefix,
/// then the most bits.
#[test]
fn which_source_address() {
    let mut w = two_routers();
    wait(&mut w, 3000, &[1, 2]);
    let (one, two) = (
        w.address_in(ip("2001:db8:1::")).unwrap(),
        w.address_in(ip("2001:db8:2::")).unwrap(),
    );
    let own = w.link_local().unwrap();
    let source = |w: &mut Watched, remote| {
        taken(w);
        w.call(remote, w.now);
        w.tick(w.now);
        let frames = taken(w);
        // The solicitation has the source that the datagram will have.
        let seen = frames.iter().map(|f| Seen::new(f));
        let mut sources = seen.filter(|s| s.kind == Some(135) && s.target() == remote);
        sources.next().map(|s| s.source)
    };
    assert_eq!(source(&mut w, near(50)), Some(own));
    assert_eq!(source(&mut w, ip("2001:db8:1::50")), Some(one));
    assert_eq!(source(&mut w, ip("2001:db8:2::50")), Some(two));
    assert_eq!(sent_far(&mut w), (1, one));
    // Closer to the second prefix, but the way is through the first router.
    taken(&mut w);
    w.call(ip("2001:db8:2:1::1"), w.now);
    assert_eq!(datagrams(&w.frames)[0].1, one);
    // The client's own choice counts.
    let mut from = to(far());
    from.local = two;
    w.send(&from, b"x", w.now);
    assert_eq!(datagrams(&w.frames).last().unwrap().1, two);
    // A deprecated address comes last.
    let old = prefix_option(ip("2001:db8:1::"), 64, 0xc0, 86_400, 0);
    w.frame(&announce(1, 1800, &old), w.now);
    assert_eq!(sent_far(&mut w), (1, two));
}

/// RFC 4861 and RFC 7559: three times, 4 s apart, then at doubling distances
/// up to an hour, for as long as no router is there.
#[test]
fn the_search_for_routers() {
    let mut w = started(config());
    let mut at = Vec::new();
    while w.now < 20_000 * SECOND {
        let next = w.stack.next().unwrap();
        w.tick(next);
        let frames = taken(&mut w);
        for frame in &frames {
            let seen = Seen::new(frame);
            if seen.kind == Some(133) {
                at.push(next);
                // With no address it can't name its card.
                let bare = seen.source.is_unspecified();
                assert_eq!(seen.packet.len(), if bare { 8 } else { 16 });
            }
        }
        assert_eq!(w.stack.is_alone(), at.len() >= 3);
    }
    assert!(at[0] <= SECOND);
    let gaps: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps[..2], [4000, 4000]);
    let mut wait = 8000;
    for gap in &gaps[2..] {
        assert!(
            (wait * 9 / 10..=wait * 11 / 10).contains(gap),
            "{gap} for {wait}"
        );
        wait = (2 * wait).min(3_600_000);
    }
    assert!(gaps.last().unwrap() > &3_000_000);
    // One announcement ends it.
    w.frame(&announce(1, 9000, &[]), w.now);
    let until = w.now + 8000 * SECOND;
    assert_eq!(count_of(&go(&mut w, until, &[1]), 133), 0);
    assert!(!w.stack.is_alone());
}

/// A router that is no default router may say what is on the link (RFC 4861,
/// section 4.2). That counts for as long as it says so, and half an hour
/// more. A network larger than one link's is believed from nobody.
#[test]
fn an_on_link_prefix_from_a_router_that_is_no_default_router() {
    let mut w = settled(config());
    w.frame(&announce(1, 1800, &prefix("2001:db8:1::")), w.now);
    wait(&mut w, 3000, &[1]);
    let peer = ip("2001:db8:2::5");
    // Until then the way there is through the router.
    assert_eq!(w.call(peer, w.now), Sent::Out);
    let day = |of, length| prefix_option(ip(of), length, 0x80, 86_400, 86_400);
    w.frame(&announce(2, 0, &day("2001:db8:2::", 64)), w.now);
    let heard = w.now;
    assert_eq!(w.call(peer, w.now), Sent::Parked);
    taken(&mut w);
    w.tick(w.now);
    assert_eq!(asked(&taken(&mut w)), [peer]);
    wait(&mut w, 60_000, &[1]);
    assert_eq!(w.call(peer, w.now), Sent::Parked);
    // It announces that again, and then no more.
    go(&mut w, heard + 1700 * SECOND, &[1]);
    w.frame(&announce(1, 1800, &[]), w.now);
    w.frame(&announce(2, 0, &day("2001:db8:2::", 64)), w.now);
    go(&mut w, heard + 3400 * SECOND, &[1]);
    w.frame(&announce(1, 1800, &[]), w.now);
    assert_eq!(w.call(peer, w.now), Sent::Parked);
    go(&mut w, heard + 3500 * SECOND, &[1]);
    assert_eq!(w.call(peer, w.now), Sent::Out);
    // The whole Internet, a large network, and a single address.
    for (of, length, sent) in [
        ("::", 0, Sent::Out),
        ("2001:db8:ffff::", 63, Sent::Out),
        ("2001:db8:ffff::1", 128, Sent::Parked),
    ] {
        w.frame(&announce(2, 0, &day(of, length)), w.now);
        assert_eq!(w.call(far(), w.now), sent, "{of}/{length}");
    }
    // And it can take that back.
    let end = prefix_option(ip("2001:db8:ffff::1"), 128, 0x80, 0, 0);
    w.frame(&announce(2, 0, &end), w.now);
    assert_eq!(w.call(far(), w.now), Sent::Out);
}

/// `n` prefixes that nobody else has, for addresses and on the link.
fn made_up(from: u16, n: u16) -> Vec<u8> {
    let of = |n| Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n, 0, 0, 0, 0);
    let all = (from..from + n).map(|n| prefix_option(of(n), 64, 0xc0, u32::MAX, u32::MAX));
    all.collect::<Vec<_>>().concat()
}

/// An address in use isn't pushed out by prefixes that somebody makes up,
/// whether its router is no default router, or was said to be none any more
/// in a forged announcement.
#[test]
fn made_up_prefixes_push_no_address_out() {
    let own = ip("2001:db8:1::");
    for lifetime in [0, 1800] {
        let mut w = settled(config());
        w.frame(&announce(1, lifetime, &prefix("2001:db8:1::")), w.now);
        wait(&mut w, 3000, &[1]);
        let address = w.address_in(own).unwrap();
        w.frame(&announce(1, 0, &[]), w.now);
        // At once, and then again and again, from many senders.
        for n in 0..100u16 {
            let router = 50 + (n % 100) as u8;
            let lifetime = if n % 3 == 0 { 9000 } else { 0 };
            w.frame(&announce(router, lifetime, &made_up(6 * n, 6)), w.now);
            assert_eq!(w.address_in(own), Some(address), "{lifetime}, {n}");
            // Its neighbors stay on the link too.
            let peer = ip("2001:db8:1::5");
            assert_ne!(w.call(peer, w.now), Sent::Refused(Refused::NoRoute));
            wait(&mut w, 1500, &[1]);
        }
        assert_eq!(w.stack.addresses().count(), 7);
    }
}

/// The addresses that were made up first are in the way of an honest router.
/// They make room for its prefix, and once it has answered, its address stays
/// although somebody says in its name that it stops.
#[test]
fn an_address_whose_router_answered_outlasts_made_up_ones() {
    let own = ip("2001:db8:1::");
    let mut w = settled(config());
    w.frame(&announce(50, 0, &made_up(0, 6)), w.now);
    wait(&mut w, 3000, &[]);
    assert_eq!(w.used().count(), 7);
    let honest = announce(1, 1800, &prefix("2001:db8:1::"));
    w.frame(&honest, w.now);
    wait(&mut w, 3000, &[1]);
    let address = w.address_in(own).expect("no place for an honest prefix");
    w.frame(&announce(1, 0, &[]), w.now);
    for n in 1..50 {
        w.frame(&announce(50, 0, &made_up(6 * n, 6)), w.now);
        wait(&mut w, 2500, &[1]);
        assert_eq!(w.address_in(own), Some(address), "{n}");
    }
}

/// A forger that answers can hold 5 of the 6 places. The last address in use
/// stays then, and the new prefix is turned away.
#[test]
fn the_last_address_in_use_stays() {
    let own = ip("2001:db8:1::");
    let mut w = two_routers();
    w.frame(&announce(66, 9000, &made_up(0, 4)), w.now);
    wait(&mut w, 3000, &[1, 2, 66]);
    let address = w.address_in(own).unwrap();
    w.frame(&announce(1, 0, &[]), w.now);
    let refused = w.stack.counts().prefixes_refused;
    w.frame(&announce(66, 9000, &made_up(9, 1)), w.now);
    assert_eq!(w.address_in(own), Some(address));
    assert!(w.stack.counts().prefixes_refused > refused);
    // Half an hour later nobody has announced it, and it makes room.
    for _ in 0..30 {
        wait(&mut w, 60_000, &[1, 2, 66]);
        w.frame(&announce(2, 1800, &prefix("2001:db8:2::")), w.now);
        w.frame(&announce(66, 9000, &made_up(0, 4)), w.now);
    }
    w.frame(&announce(66, 9000, &made_up(9, 1)), w.now);
    assert_eq!(w.address_in(own), None);
}

/// A forger that never answers can't push an address out whose router did,
/// also when it says in both routers' names that they stop, and fills the
/// other places with a router of its own that seems to be there.
#[test]
fn a_forger_that_never_answers_ends_no_proved_address() {
    let mut w = two_routers();
    wait(&mut w, 3000, &[1, 2]);
    let own: Vec<_> = w.used().collect();
    assert_eq!(own.len(), 3);
    for n in 0..60u16 {
        w.frame(&announce(1, 0, &[]), w.now);
        w.frame(&announce(2, 0, &[]), w.now);
        w.frame(&announce(66, 9000, &made_up(9 * n, 4)), w.now);
        // Its addresses are in use after at most 2 s, and it counts for 3.
        wait(&mut w, 2500, &[1, 2]);
        w.frame(&announce(67, 9000, &made_up(9 * n + 4, 5)), w.now);
        wait(&mut w, 1000, &[1, 2]);
        assert!(own.iter().all(|ip| w.uses(*ip)), "round {n}");
    }
}
