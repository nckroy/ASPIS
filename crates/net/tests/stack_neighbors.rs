// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where neighbors are, who waits for them, and what strangers can't take.

mod common;

use aspis_net::{
    Dropped,
    stack::{Refused, Sent},
    testing::{
        Frame, OUR_MAC, link_option, neighbor,
        watch::{SESSION, Seen, UNREACHABLE, Watched, to, to_stranger},
    },
};
use common::*;

/// The two datagrams of a first QUIC flight both arrive, in order.
#[test]
fn a_cold_dial_of_two_datagrams() {
    let mut w = settled(config());
    let peer = near(5);
    let now = w.now;
    assert_eq!(w.send(&to(peer), b"one", now).1, Sent::Parked);
    assert_eq!(w.send(&to(peer), b"two", now).1, Sent::Parked);
    w.tick(now);
    let frames = taken(&mut w);
    assert_eq!(asked(&frames), [peer], "one solicitation for both");
    let seen = Seen::new(&frames[0]);
    assert_eq!(seen.destination, aspis_net::testing::group_of(peer));
    assert_eq!(seen.packet[24..32], *link_option(1, OUR_MAC));
    w.frame(&answer(&w, peer, mac(5)), now + 1);
    let sent = datagrams(&taken(&mut w));
    let data: Vec<_> = sent.iter().map(|d| (d.0, d.2.as_slice())).collect();
    assert_eq!(data, [(mac(5), &b"one"[..]), (mac(5), b"two")]);
    assert_eq!(w.call(peer, now + 1), Sent::Out);
}

/// A fifth takes the place of the first.
#[test]
fn four_datagrams_wait_for_one_neighbor() {
    let mut w = settled(config());
    let sent: Vec<_> = (0..6u8)
        .map(|n| w.send(&to(near(5)), &[n], w.now).0)
        .collect();
    let waits: Vec<_> = sent.iter().map(|s| w.waits(*s)).collect();
    assert_eq!(waits, [false, false, true, true, true, true]);
}

/// Three solicitations a second apart, then `unreachable` for 3 s, then it is
/// looked for again.
#[test]
fn a_dead_peer_is_unreachable_after_three_tries() {
    let mut w = settled(config());
    let start = w.now;
    let (slot, _) = w.send(&to(near(5)), b"x", start);
    let mut at = Vec::new();
    for t in 0..=3000 {
        w.run(start + t);
        if !asked(&taken(&mut w)).is_empty() {
            at.push(t);
        }
        assert_eq!(w.waits(slot), t < 3000, "at {t}");
    }
    assert_eq!(at, [0, 1000, 2000]);
    assert_eq!(w.call(near(5), w.now), UNREACHABLE);
    w.run(start + 5999);
    assert_eq!(w.call(near(5), w.now), UNREACHABLE);
    w.run(start + 6000);
    assert_eq!(w.call(near(5), w.now), Sent::Parked);
}

/// ADR 0089's first reason not to ship `smoltcp`: with it, everybody would
/// wait for the dead one.
#[test]
fn a_dead_peer_delays_nobody() {
    let mut w = settled(config());
    meet(&mut w, near(5), mac(5));
    for n in 0..4 {
        assert_eq!(w.call(near(6), w.now), Sent::Parked, "{n}");
        assert_eq!(w.call(near(5), w.now), Sent::Out, "{n}");
    }
    // Another new one is found while the dead one is looked for.
    let now = w.now + 500;
    assert_eq!(w.call(near(7), now), Sent::Parked);
    w.tick(now);
    taken(&mut w);
    w.frame(&answer(&w, near(7), mac(7)), now + 1);
    assert_eq!(datagrams(&taken(&mut w)).len(), 1);
}

/// 16 sends at one time: more than 8 timers are due at once, and at most 10
/// solicitations go in a second. 8 peers can be looked for.
#[test]
fn sixteen_sends_in_one_step() {
    let mut w = settled(config());
    let now = w.now;
    for n in 0..16 {
        let to = if n < 8 {
            to(near(10 + n))
        } else {
            to_stranger(near(10 + n))
        };
        assert_eq!(w.send(&to, &[n], now).1, Sent::Parked);
    }
    w.tick(now);
    let first = asked(&taken(&mut w));
    // The peers that we call come first.
    assert_eq!(first.len(), 10);
    assert!((0..8).all(|n| first.contains(&near(10 + n))));
    w.run(now + 999);
    assert_eq!(asked(&taken(&mut w)).len(), 0);
    w.run(now + 1000);
    assert_eq!(asked(&taken(&mut w)).len(), 10);
    // A ninth peer takes the place of the one unused longest.
    assert_eq!(w.call(near(40), w.now), Sent::Parked);
    let known: Vec<_> = w.stack.neighbors().map(|(ip, _)| ip).collect();
    assert!(!known.contains(&near(10)) && known.contains(&near(11)));
    assert_eq!(known.len(), 16);
}

/// Strangers without end. They share their own solicitations and places, and
/// the live peers, the router and a new call keep theirs.
#[test]
fn strangers_take_nothing_from_live_peers() {
    let mut w = settled(config());
    w.frame(&announce(1, 9000, &prefix("2001:db8:1::")), w.now);
    let start = w.now;
    for n in 0..20 {
        let now = start + u64::from(n) * 150;
        w.run(now);
        for target in asked(&taken(&mut w)) {
            w.frame(&router_answer(&w, target, mac(1)), now);
        }
        meet(&mut w, near(100 + n), mac(100 + n));
        taken(&mut w);
    }
    let (mut called, mut new, mut turn) = (0, 0, 0u16);
    for t in 0..2400 {
        let now = start + 4000 + t * 50;
        w.run(now);
        for _ in 0..4 {
            turn += 1;
            let stranger = ip(&format!("2001:db8:1::bad:{turn:x}"));
            let sent = w.send(&to_stranger(stranger), b"x", now).1;
            assert_ne!(sent, Sent::Out);
        }
        // Every live peer is used once a second, and always goes at once.
        let n = (t % 20) as u8;
        assert_eq!(w.call(near(100 + n), now), Sent::Out, "at {now}");
        if t % 140 == 0 {
            // A new peer is looked for in the middle of all that. It is
            // dead, so 7 s later it is new again.
            assert_eq!(w.call(near(200), now), Sent::Parked);
            called += 1;
        }
        w.tick(now);
        for target in asked(&taken(&mut w)) {
            let last = target.octets()[15];
            if target == near(1) {
                w.frame(&router_answer(&w, target, mac(1)), now);
            } else if target == near(200) {
                new += 1;
            } else if target.is_unicast_link_local() {
                w.frame(&answer(&w, target, mac(last)), now);
            }
        }
        assert_eq!(w.stack.routers().count(), 1, "at {now}");
    }
    // Each call but the last, which had one second, had its three tries.
    assert_eq!(called, 18);
    assert!(new >= 3 * (called - 1), "{new} tries for new calls");
}

/// A client that never says who is a stranger harms nobody that answers: only
/// new calls have to try again.
#[test]
fn a_client_that_never_names_strangers() {
    let mut w = settled(config());
    w.frame(&announce(1, 9000, &prefix("2001:db8:1::")), w.now);
    meet(&mut w, near(5), mac(5));
    let start = w.now;
    for t in 0..2400u64 {
        let now = start + t * 50;
        w.run(now);
        for n in 0..4 {
            let stranger = ip(&format!("2001:db8:1::bad:{:x}", 4 * t + n));
            assert_ne!(w.call(stranger, now), Sent::Out);
        }
        assert_eq!(w.call(near(5), now), Sent::Out, "at {now}");
        w.tick(now);
        for target in asked(&taken(&mut w)) {
            if target == near(1) {
                w.frame(&router_answer(&w, target, mac(1)), now);
            } else if target == near(5) {
                w.frame(&answer(&w, target, mac(5)), now);
            }
        }
        assert_eq!(w.stack.routers().count(), 1, "at {now}");
    }
}

/// Strangers' datagrams never push a live peer's out, also behind one
/// router.
#[test]
fn strangers_never_replace_a_live_peers_datagram() {
    let mut w = settled(fixed("2001:db8::7", 64, Some("2001:db8::1")));
    let far = ip("2001:db8:ffff::1");
    let mut slots = Vec::new();
    for _ in 0..4 {
        let (slot, sent) = w.send(&to(far), b"live", w.now);
        assert_eq!(sent, Sent::Parked);
        slots.push(slot);
    }
    for _ in 0..10 {
        assert_eq!(w.send(&to_stranger(far), b"x", w.now).1, UNREACHABLE);
    }
    assert!(slots.iter().all(|s| w.waits(*s)));
    // The other way around, the stranger's goes.
    let mut w = settled(fixed("2001:db8::7", 64, Some("2001:db8::1")));
    let (slot, _) = w.send(&to_stranger(far), b"x", w.now);
    for _ in 0..4 {
        assert_eq!(w.send(&to(far), b"live", w.now).1, Sent::Parked);
    }
    assert!(!w.waits(slot));
}

/// One datagram of a peer that we call takes the mark of a stranger off.
#[test]
fn a_stranger_that_we_call_is_none() {
    let mut w = settled(config());
    let now = w.now;
    for n in 0..8 {
        w.send(&to_stranger(near(10 + n)), b"x", now);
    }
    w.call(near(10), now + 1);
    for n in 0..8 {
        w.send(&to_stranger(near(20 + n)), b"x", now + 2);
    }
    let known: Vec<_> = w.stack.neighbors().map(|(ip, _)| ip).collect();
    assert!(known.contains(&near(10)));
    assert_eq!(known.len(), 9);
}

/// An advertisement that nobody asked for never moves traffic. The neighbor
/// is asked where it was.
#[test]
fn an_unasked_advertisement_only_raises_doubt() {
    let mut w = settled(config());
    meet(&mut w, near(5), mac(5));
    taken(&mut w);
    // With and without S and O, to all and to us.
    for flags in [0x20, 0x60, 0x40, 0] {
        let ours = w.link_local().unwrap();
        w.frame(&advert(near(5), mac(66), ours, flags), w.now);
        w.send(&to(near(5)), b"y", w.now);
        assert_eq!(datagrams(&taken(&mut w))[0].0, mac(5));
    }
    // It is asked 5 s after its next use, at its own card.
    let start = w.now;
    w.run(start + 4999);
    assert_eq!(asked(&taken(&mut w)).len(), 0);
    w.run(start + 5000);
    let frames = taken(&mut w);
    assert_eq!(asked(&frames), [near(5)]);
    assert_eq!(Seen::new(&frames[0]).to, mac(5));
    w.frame(&answer(&w, near(5), mac(5)), w.now);
    w.run(w.now + 20_000);
    assert_eq!(asked(&taken(&mut w)).len(), 0);
    // An advertisement for somebody that we don't know makes no entry.
    w.frame(&claim(near(77), mac(77)), w.now);
    assert_eq!(w.stack.neighbors().count(), 1);
}

/// RFC 4861, section 7.3: reachable for 30 s, then stale, asked 5 s after its
/// next use, and forgotten after 3 tries. Unused, it is never asked.
#[test]
fn a_neighbor_that_goes_silent() {
    let mut w = settled(config());
    meet(&mut w, near(5), mac(5));
    let start = w.now;
    taken(&mut w);
    w.run(start + 29_999);
    assert_eq!(w.call(near(5), w.now), Sent::Out);
    w.run(start + 60_000);
    assert_eq!(asked(&taken(&mut w)).len(), 0);
    assert_eq!(w.call(near(5), w.now), Sent::Out);
    let mut at = Vec::new();
    for t in 0..8000 {
        w.run(start + 60_000 + t);
        assert_eq!(w.call(near(5), w.now), Sent::Out, "still usable");
        at.extend(asked(&taken(&mut w)).iter().map(|_| t));
    }
    assert_eq!(at, [5000, 6000, 7000]);
    // Then it is looked for anew, wherever it is.
    w.run(start + 68_000);
    assert_eq!(w.call(near(5), w.now), Sent::Parked);
    w.tick(w.now);
    w.frame(&answer(&w, near(5), mac(55)), w.now);
    assert_eq!(datagrams(&taken(&mut w))[0].0, mac(55));
}

/// What `send` refuses, and why.
#[test]
fn refusals() {
    let mut w = settled(config());
    let now = w.now;
    let far = ip("2001:db8:ffff::1");
    let mut why = |d, data: &[u8]| match w.send(&d, data, now).1 {
        Sent::Refused(why) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(why(to(far), b""), Refused::NoRoute);
    assert_eq!(why(to(ip("ff02::1")), b""), Refused::NotAllowed);
    let mut zero = to(near(5));
    zero.remote_port = 0;
    assert_eq!(why(zero, b""), Refused::NotAllowed);
    assert_eq!(why(to(near(5)), &[0; 1453]), Refused::TooLong);
    let mut from = to(near(5));
    from.local = near(6);
    assert_eq!(why(from, b""), Refused::NoAddress);
    let own = w.link_local().unwrap();
    assert_eq!(w.call(own, now), Sent::Refused(Refused::NoRoute));
    // The longest datagram goes.
    assert_eq!(w.send(&to(near(5)), &[0; 1452], now).1, Sent::Parked);
    // A router, and no address that it would pass on.
    w.frame(&announce(1, 1800, &[]), now);
    assert_eq!(w.call(far, now), Sent::Refused(Refused::NoAddress));
    let mut from = to(far);
    from.local = own;
    assert_eq!(w.send(&from, b"", now).1, Sent::Refused(Refused::NoAddress));
    w.link(false, 1514, now);
    assert_eq!(w.call(near(5), now), Sent::Refused(Refused::NoRoute));
    assert!(w.stack.close(SESSION).is_some());
    assert_eq!(w.call(near(5), now), Sent::Refused(Refused::NotOpen));
}

/// A session that ends or opens again leaves nothing that waits.
#[test]
fn an_ended_sessions_datagrams_are_forgotten() {
    let mut w = settled(config());
    w.call(near(5), w.now);
    w.stack.open(Some(1), 8).unwrap();
    w.stack.open(Some(1), SESSION).unwrap();
    w.tick(w.now);
    w.frame(&answer(&w, near(5), mac(5)), w.now);
    assert_eq!(datagrams(&taken(&mut w)).len(), 0);
}

#[test]
fn datagrams_are_delivered_to_an_open_flow() {
    let mut w = settled(config());
    let own = w.link_local().unwrap();
    w.frame(&datagram(near(5), own, mac(5), b"hello"), w.now);
    let got = w.got.pop().unwrap();
    assert_eq!((got.remote, got.remote_port), (near(5), 4000));
    assert_eq!((got.local, got.data.as_slice()), (own, &b"hello"[..]));
    w.stack.close(SESSION);
    w.frame(&datagram(near(5), own, mac(5), b"hello"), w.now);
    assert!(w.got.is_empty());
    assert_eq!(w.stack.counts().nobody, 1);
    w.frame(&[0; 13], w.now);
    assert_eq!(w.stack.counts().dropped.get(Dropped::FrameShort), 1);
}

/// An answer with no hardware address, or from somebody else's card, for a
/// neighbor that is looked for.
#[test]
fn answers_that_do_not_say_where() {
    let mut w = settled(config());
    let own = w.link_local().unwrap();
    w.call(near(5), w.now);
    w.tick(w.now);
    let bare = Frame::new(own, 255, 58, neighbor(136, 0x60, near(5), &[])).from(near(5));
    w.frame(&bare.octets(), w.now);
    // Nobody asked for this one.
    w.frame(&claim(near(5), mac(66)), w.now);
    assert_eq!(datagrams(&taken(&mut w)).len(), 0);
    w.frame(&answer(&w, near(5), mac(5)), w.now);
    assert_eq!(datagrams(&taken(&mut w))[0].0, mac(5));
}

/// 60 peers that were called once and have been quiet since hold every
/// place. After a minute they make room for a stranger, so that a new peer
/// on the link can always be answered. Before that a stranger is refused.
#[test]
fn quiet_neighbors_make_room_for_strangers() {
    let mut w = settled(config());
    for n in 0..60 {
        w.run(w.now + 200);
        meet(&mut w, near(100 + n), mac(100 + n));
    }
    let last = w.now;
    assert_eq!(w.stack.neighbors().count(), 60);
    assert_eq!(w.send(&to_stranger(near(7)), b"x", last).1, UNREACHABLE);
    // The first was used last a minute before this.
    w.run(last - 59 * 200 + 60 * SECOND - 1);
    assert_eq!(w.send(&to_stranger(near(7)), b"x", w.now).1, UNREACHABLE);
    // One of them that is used stays.
    assert_eq!(w.call(near(100), w.now), Sent::Out);
    w.run(w.now + 5 * SECOND);
    assert_eq!(asked(&taken(&mut w)).last(), Some(&near(100)));
    w.frame(&answer(&w, near(100), mac(100)), w.now);
    w.run(last + 60 * SECOND);
    for n in 0..8 {
        let sent = w.send(&to_stranger(near(10 + n)), b"x", w.now).1;
        assert_eq!(sent, Sent::Parked, "{n}");
    }
    assert_eq!(w.call(near(100), w.now), Sent::Out);
    // The stranger is looked for, and gets its answer.
    w.tick(w.now);
    let frames = taken(&mut w);
    assert!(asked(&frames).contains(&near(10)));
    w.frame(&answer(&w, near(10), mac(10)), w.now);
    let sent = datagrams(&taken(&mut w));
    assert!(sent.iter().any(|d| d.0 == mac(10)));
    // Calls of our own take quiet ones' places too, and not the stranger's.
    for n in 20..28 {
        assert_eq!(w.call(near(n), w.now), Sent::Parked);
    }
    assert_eq!(
        w.send(&to_stranger(near(10)), b"x", w.now).1,
        Sent::Out,
        "the stranger is forgotten"
    );
    // Another run of strangers takes at most 8 more.
    for n in 0..200u16 {
        w.run(w.now + 50);
        w.send(&to_stranger(ip(&format!("fe80::bad:{n:x}"))), b"x", w.now);
    }
    let left = w.stack.neighbors().filter(|(ip, _)| {
        let o = ip.octets();
        o[..15] == near(0).octets()[..15] && o[15] >= 100
    });
    assert!(left.count() >= 60 - 8 - 8 - 8);
}

/// A flood of routers that don't exist, each of which says that it routes no
/// longer when it is asked. A peer in use dies meanwhile, and that is found
/// out as fast as without the flood. A new call is made too.
#[test]
fn forged_routers_take_no_solicitation_from_a_peer() {
    for (every, also_met) in [(100, false), (50, false), (20, false), (100, true)] {
        let mut w = settled(config());
        meet(&mut w, near(5), mac(5));
        let start = w.now;
        let (mut noticed, mut found) = (None, None);
        // The forger answers with R clear. The other two are dead.
        let mut answers = |w: &mut Watched| {
            w.tick(w.now);
            for target in asked(&taken(w)) {
                match target.octets()[15] {
                    n @ 100.. => w.frame(&answer(w, target, mac(n)), w.now),
                    6 => found = found.or(Some(w.now - start)),
                    _ => {}
                }
            }
        };
        for t in (0..60 * SECOND).step_by(10) {
            let now = start + t;
            w.run(now);
            answers(&mut w);
            if t % every == 0 {
                let router = 100 + (t / every % 100) as u8;
                if also_met {
                    // It called us before, and answered.
                    w.send(&to_stranger(near(router)), b"x", now);
                    answers(&mut w);
                }
                w.frame(&announce(router, 1800, &[]), now);
            }
            if t == 10 * SECOND {
                assert_eq!(w.call(near(6), now), Sent::Parked);
            }
            if t % 50 == 0 && noticed.is_none() && w.call(near(5), now) != Sent::Out {
                noticed = Some(t);
            }
            answers(&mut w);
        }
        let noticed = noticed.unwrap_or_else(|| panic!("never noticed, {every}, {also_met}"));
        assert!(noticed <= 45 * SECOND, "{noticed} ms, {every}, {also_met}");
        let found = found.unwrap_or_else(|| panic!("no call, {every}, {also_met}"));
        assert!(found <= 12 * SECOND, "{found} ms, {every}, {also_met}");
    }
}

/// How long a peer that is used every second is thought to be there, after
/// it died, when `frame` came first.
fn noticed_after(frame: &[u8], routers: &[u8]) -> u64 {
    let mut w = settled(config());
    meet(&mut w, near(5), mac(5));
    let start = w.now;
    w.frame(frame, start);
    // It answers once more, so that the new times count for it.
    w.run(start + SECOND);
    for t in 1..4000 {
        w.run(start + t * SECOND);
        for target in asked(&taken(&mut w)) {
            for n in routers.iter().filter(|n| near(**n) == target) {
                w.frame(&router_answer(&w, target, mac(*n)), w.now);
            }
        }
        if w.call(near(5), w.now) != Sent::Out {
            return t;
        }
    }
    panic!("never");
}

/// An announcement's reachable time and retransmission time have a narrow
/// range. They count while the router that sent them is there, and not from
/// one that is no router.
#[test]
fn a_router_cannot_hide_a_dead_peer() {
    let with = |lifetime: u16, reachable: u32, retransmit: u32| {
        let mut packet = aspis_net::testing::announcement(0, &link_option(1, mac(1)));
        packet[6..8].copy_from_slice(&lifetime.to_be_bytes());
        packet[8..12].copy_from_slice(&reachable.to_be_bytes());
        packet[12..16].copy_from_slice(&retransmit.to_be_bytes());
        Frame::new(aspis_net::testing::NODES, 255, 58, packet)
            .from(near(1))
            .with(|f| f.from = mac(1))
            .octets()
    };
    let usual = noticed_after(&with(1800, 0, 0), &[1]);
    assert!((38..=39).contains(&usual), "{usual}");
    // No router's.
    assert_eq!(noticed_after(&with(0, u32::MAX, u32::MAX), &[]), usual);
    // A router's that never answers.
    assert_eq!(noticed_after(&with(9000, u32::MAX, u32::MAX), &[]), usual);
    // A router's that does: 60 s, 5 s and 3 tries 2 s apart.
    let longest = noticed_after(&with(9000, u32::MAX, u32::MAX), &[1]);
    assert!((71..=72).contains(&longest), "{longest}");
    // The shortest: 10 s, 5 s and 3 s.
    let shortest = noticed_after(&with(9000, 1, 1), &[1]);
    assert!((18..=19).contains(&shortest), "{shortest}");
}
