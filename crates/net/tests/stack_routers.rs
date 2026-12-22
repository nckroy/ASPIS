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

/// A lie about the whole Internet being on the link goes with the router that
/// told it.
#[test]
fn a_false_on_link_prefix_ends_with_its_router() {
    let mut w = two_routers();
    wait(&mut w, 2000, &[1, 2]);
    let all = prefix_option(ip("::"), 0, 0x80, u32::MAX, u32::MAX);
    w.frame(&announce(66, 9000, &all), w.now);
    assert_eq!(w.call(far(), w.now), Sent::Parked, "it is looked for");
    wait(&mut w, 7000, &[1, 2]);
    assert!(sent_far(&mut w).0 <= 2);
    // Neighbors in a prefix of ours find each other without the router.
    w.frame(&announce(1, 0, &[]), w.now);
    assert_eq!(w.call(ip("2001:db8:1::5"), w.now), Sent::Parked);
    w.tick(w.now);
    assert!(asked(&taken(&mut w)).contains(&ip("2001:db8:1::5")));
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
