// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The setting `dns`, and the operator's name servers beside those that the
//! network announces (C34c).

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    settings::{Setting, SettingError},
    testing::{
        OUR_MAC,
        dhcp::{self, SERVER, address, answers, group, message, name_servers, option},
        watch::Watched,
    },
};
use common::*;

fn server(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0x53, 0, 0, 0, 0, n)
}

/// The option of a router's announcement that names servers for half an hour.
fn announced(servers: &[Ipv6Addr]) -> Vec<u8> {
    let mut out = vec![25, 1 + 2 * servers.len() as u8, 0, 0, 0, 0, 0x07, 0x08];
    out.extend(servers.iter().flat_map(|ip| ip.octets()));
    out
}

fn known(w: &Watched) -> Vec<Ipv6Addr> {
    w.stack.dns_servers().collect()
}

#[test]
fn the_setting_means_what_it_says() {
    let [a, b, c] = [ip("2001:db8::53"), ip("fe80::1"), ip("fd00::53")];
    let parse = |value: &str| Setting::parse("dns", value.as_bytes()).expect("a setting's name");
    for (value, servers) in [
        ("[2001:db8::53]", [Some(a), None, None]),
        ("[2001:db8::53],[fe80::1]", [Some(a), Some(b), None]),
        (
            "[2001:db8::53],[fe80::1],[fd00::53]",
            [Some(a), Some(b), Some(c)],
        ),
    ] {
        assert_eq!(parse(value), Ok(Setting::Dns(servers)), "{value}");
    }
    for value in [
        "",
        "x",
        "[fe80::1],",
        "[fe80::1],[fe80::1],[fe80::1],[fe80::1]",
    ] {
        assert_eq!(parse(value), Err(SettingError::Form), "{value}");
    }
    // One that no node has makes the whole setting wrong.
    let wrong = parse("[2001:db8::53],[ff02::fb]");
    assert_eq!(wrong, Err(SettingError::Address));
}

/// The operator's come first, and stay when the network's change and when
/// the link does.
#[test]
fn the_operators_come_first() {
    let mut w = started(config());
    let generation = w.stack.generation();
    let ours = [server(1), server(2)];
    w.stack.name_servers([Some(ours[0]), Some(ours[1]), None]);
    assert!(w.stack.generation() > generation, "a client hears of it");
    assert_eq!(known(&w), ours, "before anything came");
    w.run(3 * SECOND);
    let options = [prefix("2001:db8:5::"), announced(&[server(8), server(9)])].concat();
    w.frame(&announce(1, 1800, &options), w.now);
    assert_eq!(known(&w), [ours[0], ours[1], server(8)]);
    w.link(false, 0, w.now);
    assert_eq!(known(&w), ours);
    w.up(w.now);
    assert_eq!(known(&w), ours);
    // One that both name is there once.
    w.run(w.now + 3 * SECOND);
    let options = announced(&[server(2), server(9)]);
    w.frame(&announce(1, 1800, &options), w.now);
    assert_eq!(known(&w), [ours[0], ours[1], server(9)]);
}

#[test]
fn one_that_is_named_twice_counts_once() {
    let mut w = started(config());
    w.stack.name_servers([Some(server(1)); 3]);
    assert_eq!(known(&w), [server(1)]);
    // The later call counts.
    w.stack
        .name_servers([None, Some(server(2)), Some(server(3))]);
    assert_eq!(known(&w), [server(2), server(3)]);
    w.stack.name_servers([None; 3]);
    assert!(known(&w).is_empty());
}

/// What the operator left is shared as before: a router keeps the last place
/// against a DHCPv6 server.
#[test]
fn a_router_keeps_the_last_place_that_is_left() {
    let given = [server(0x11), server(0x12), server(0x13)];
    let told = [server(0x21), server(0x22)];
    let cases: [(&[Ipv6Addr], &[Ipv6Addr], &[Ipv6Addr]); 8] = [
        (&[], &told, &[given[0], given[1], told[0]]),
        (&[server(1)], &told, &[server(1), given[0], told[0]]),
        (&[server(1)], &[], &[server(1), given[0], given[1]]),
        (
            &[server(1), server(2)],
            &told,
            &[server(1), server(2), told[0]],
        ),
        (
            &[server(1), server(2)],
            &[],
            &[server(1), server(2), given[0]],
        ),
        (
            &[server(1), server(2), server(3)],
            &told,
            &[server(1), server(2), server(3)],
        ),
        // The operator names one of the DHCPv6 server's, and the router's.
        (&[given[0]], &told, &[given[0], given[1], told[0]]),
        (&[told[0]], &told, &[told[0], given[0], told[1]]),
    ];
    for (set, announces, wanted) in cases {
        let mut w = settled(config());
        let mut set = set.iter().copied();
        w.stack.name_servers([set.next(), set.next(), set.next()]);
        let mut options = on_link("2001:db8:5::");
        if !announces.is_empty() {
            options.extend(announced(announces));
        }
        // Addresses come from a DHCPv6 server, and its name servers with them.
        w.frame(&flagged(1, 0x80, &options), w.now);
        let end = w.now + 8 * SECOND;
        live(&mut w, end, &[1], |w, q| {
            let lease = address(ip("2001:db8:5::a1"), 1800, 3600, &[]);
            let mut all = vec![option(2, &SERVER), group(0, 600, 1200, &[lease])];
            all.extend(q.client.as_ref().map(|c| option(1, c)));
            all.push(name_servers(&given));
            let octets = message(answers(&q.exchange().question), q.transaction, &all);
            let node = (w.link_local().unwrap(), OUR_MAC);
            Some(dhcp::frame(near(50), mac(50), node, &octets))
        });
        assert_eq!(known(&w), wanted);
    }
}
