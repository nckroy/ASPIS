// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! DHCPv6's messages (RFC 9915): what we write, what we read, and each
//! reason to ignore an answer.

use std::collections::BTreeSet;

use aspis_net::{
    dhcp::{
        Ignored, IgnoredCounters,
        message::{
            Answer, Exchange, GRANTS_MAX, MESSAGE_MAX, NAME_SERVERS_MAX, OPTIONS_MAX, Question,
            SENT_MAX, ServerId, read, write,
        },
    },
    testing::dhcp::{
        self, CLIENT, LEASED, SERVER, Sent, TRANSACTION, again, answer, bad_answers, bare,
        exchanges, good_answers, group, leased, name_servers, number, option, read_answer,
        read_sent, unknown,
    },
};

fn written(exchange: &Exchange, elapsed: u64) -> Vec<u8> {
    let mut out = [0xee; SENT_MAX];
    let length = write(&mut out, exchange, elapsed).unwrap();
    assert!(out[length..].iter().all(|o| *o == 0xee));
    out[..length].to_vec()
}

fn octets(hex: &str) -> Vec<u8> {
    let digits: Vec<_> = hex.chars().filter(|c| !c.is_whitespace()).collect();
    let pair = |p: &[char]| u8::from_str_radix(&p.iter().collect::<String>(), 16).unwrap();
    digits.chunks(2).map(pair).collect()
}

// ---- What we write -----------------------------------------------------

/// Each of the six messages, put together by hand from the figures of RFC
/// 9915: 2 (the message), 12 to 17 and 19 (its options), and 4 (the names).
#[test]
fn what_we_send_is_the_rfcs() {
    let wanted = [
        // Solicit: us, a group with no address, name servers and the
        // longest wait, no time.
        "01 abcdef
         0001 000e 0001 0001 2f102030 5a1122334455
         0003 000c 00000000 00000000 00000000
         0006 0004 0017 0052
         0008 0002 0000",
        // Request: a server and an address too. Each question's time here
        // is its place in this list.
        "03 abcdef
         0001 000e 0001 0001 2f102030 5a1122334455
         0002 000e 0001 0001 2eaabbcc 02000000fe01
         0003 0028 00000000 00000000 00000000
             0005 0018 20010db8000000050000000000555555 00000000 00000000
         0006 0004 0017 0052
         0008 0002 0001",
        // Renew.
        "05 abcdef
         0001 000e 0001 0001 2f102030 5a1122334455
         0002 000e 0001 0001 2eaabbcc 02000000fe01
         0003 0028 00000000 00000000 00000000
             0005 0018 20010db8000000050000000000555555 00000000 00000000
         0006 0004 0017 0052
         0008 0002 0002",
        // Rebind: to every server.
        "06 abcdef
         0001 000e 0001 0001 2f102030 5a1122334455
         0003 0028 00000000 00000000 00000000
             0005 0018 20010db8000000050000000000555555 00000000 00000000
         0006 0004 0017 0052
         0008 0002 0003",
        // Decline: it asks for nothing.
        "09 abcdef
         0001 000e 0001 0001 2f102030 5a1122334455
         0002 000e 0001 0001 2eaabbcc 02000000fe01
         0003 0028 00000000 00000000 00000000
             0005 0018 20010db8000000050000000000555555 00000000 00000000
         0008 0002 0004",
        // Information-request: nobody's name.
        "0b abcdef
         0006 0006 0017 0020 0053
         0008 0002 0005",
    ];
    for ((exchange, wanted), time) in exchanges().iter().zip(wanted).zip(0..) {
        assert_eq!(written(exchange, time), octets(wanted), "{exchange:?}");
    }
}

#[test]
fn the_second_reader_reads_what_we_send() {
    for (exchange, kind) in exchanges().into_iter().zip([1, 3, 5, 6, 9, 11]) {
        let has_server = [3, 5, 9].contains(&kind);
        let has_address = ![1, 11].contains(&kind);
        for (elapsed, field) in [
            (0, 0),
            (1, 1),
            (65_534, 0xfffe),
            (65_535, 0xffff),
            (65_536, 0xffff),
            (u64::MAX, 0xffff),
        ] {
            assert_eq!(
                read_sent(&written(&exchange, elapsed)),
                Sent {
                    kind,
                    transaction: TRANSACTION,
                    client: (kind != 11).then(|| CLIENT.0.to_vec()),
                    server: has_server.then(|| SERVER.to_vec()),
                    address: has_address.then_some(LEASED),
                    elapsed: field,
                }
            );
        }
    }
}

/// The longest that we send fits with room, and a buffer that is too short
/// gets nothing.
#[test]
fn what_we_send_fits() {
    let longest = Exchange {
        transaction: [0xff; 3],
        question: Question::Request {
            client: CLIENT,
            server: ServerId::new(&[9; ServerId::MAX]).unwrap(),
            address: LEASED,
        },
    };
    let whole = written(&longest, 7);
    assert_eq!(whole.len(), 214);
    assert_eq!(read_sent(&whole).server, Some(vec![9; 130]));
    for exchange in exchanges().iter().chain([&longest]) {
        let length = written(exchange, 0).len();
        let mut out = [0; SENT_MAX];
        assert_eq!(write(&mut out[..length], exchange, 0), Some(length));
        for short in 0..length {
            assert_eq!(write(&mut out[..short], exchange, 0), None, "{short}");
        }
    }
}

// ---- What we read ------------------------------------------------------

/// Both readers must say the same of any message.
fn both(open: Option<&Exchange>, octets: &[u8]) -> Result<Answer, Ignored> {
    let ours = read(open, octets);
    assert_eq!(ours, read_answer(open, octets), "{open:?}: {octets:02x?}");
    ours
}

#[test]
fn good_answers_are_read() {
    let good = good_answers();
    let names: BTreeSet<_> = good.iter().map(|g| g.name).collect();
    assert_eq!(names.len(), good.len());
    let mut kinds = BTreeSet::new();
    for g in &good {
        let got = both(Some(&g.exchange), &g.octets);
        assert_eq!(got.as_ref(), Ok(&g.answer), "{}", g.name);
        // Written again by the server's side, it says the same.
        let copy = again(&g.exchange, &g.answer);
        assert_eq!(both(Some(&g.exchange), &copy), got, "{}", g.name);
        kinds.insert(written(&g.exchange, 0)[0]);
    }
    assert_eq!(kinds, BTreeSet::from([1, 3, 5, 6, 9, 11]));
}

/// Each bad answer raises its own counter and no other, and every reason
/// that the reader has is some answer's.
#[test]
fn each_bad_answer_raises_its_counter() {
    let mut reached = BTreeSet::new();
    let bad = bad_answers();
    let names: BTreeSet<_> = bad.iter().map(|b| b.0).collect();
    assert_eq!(names.len(), bad.len());
    for (name, open, octets, why) in &bad {
        let mut counters = IgnoredCounters::new();
        counters.add(both(open.as_ref(), octets).expect_err(name));
        let raised: Vec<_> = counters.iter().filter(|(_, n)| *n != 0).collect();
        assert_eq!(raised, [(*why, 1)], "{name}");
        assert_eq!(counters.get(*why), 1);
        reached.insert(why.name());
    }
    assert_eq!(reached, Ignored::READER_NAMES.iter().copied().collect());
}

#[test]
fn reasons_have_names_and_an_order() {
    let names: BTreeSet<_> = Ignored::NAMES.iter().collect();
    assert_eq!(names.len(), Ignored::ALL.len());
    for (i, why) in Ignored::ALL.iter().enumerate() {
        assert_eq!(*why as usize, i);
        assert_eq!(why.name(), Ignored::NAMES[i]);
        assert!(why.name().starts_with("dhcp-"), "{}", why.name());
    }
    // The client's two come last.
    let (read, client) = Ignored::NAMES.split_at(Ignored::READER_NAMES.len());
    assert_eq!(read, Ignored::READER_NAMES);
    assert_eq!(client, ["dhcp-refused", "dhcp-nothing-usable"]);
}

/// A good answer that is cut anywhere never panics. It is ignored, unless
/// it was cut between two options: then it is a shorter message.
#[test]
fn a_cut_answer_is_safe() {
    for g in good_answers() {
        for cut in 0..g.octets.len() {
            for exchange in exchanges().iter().chain([&g.exchange]) {
                let _ = both(Some(exchange), &g.octets[..cut]);
            }
            let octets = &g.octets[..cut];
            let got = both(Some(&g.exchange), octets);
            let mut ends = vec![4];
            while let Some(header) = octets.get(ends[ends.len() - 1]..).filter(|r| r.len() >= 4) {
                let data = u16::from_be_bytes([header[2], header[3]]);
                ends.push(ends[ends.len() - 1] + 4 + usize::from(data));
            }
            if cut < 4 {
                assert_eq!(got, Err(Ignored::Unexpected), "{} at {cut}", g.name);
            } else if !ends.contains(&cut) {
                assert_eq!(got, Err(Ignored::OptionCut), "{} at {cut}", g.name);
            }
        }
    }
}

/// Any octet changed, to values that lie near and far, never panics, and the
/// two readers agree.
#[test]
fn a_changed_answer_is_safe() {
    let good = good_answers().into_iter().map(|g| (g.exchange, g.octets));
    let bad = bad_answers()
        .into_iter()
        .filter_map(|b| Some((b.1?, b.2)))
        .filter(|(_, octets)| octets.len() < 1000);
    let (mut taken, mut ignored) = (0, 0);
    for (exchange, octets) in good.chain(bad) {
        for at in 0..octets.len() {
            for by in [1, 0xff, 4, 0x80] {
                let mut changed = octets.clone();
                changed[at] = changed[at].wrapping_add(by);
                match both(Some(&exchange), &changed) {
                    Ok(_) => taken += 1,
                    Err(_) => ignored += 1,
                }
            }
        }
    }
    assert!(taken > 1000 && ignored > 1000, "{taken}, {ignored}");
}

/// Each bound, from both sides.
#[test]
fn bounds_hold() {
    let [_, request, _, _, _, information] = exchanges();
    let read = |more: &[Vec<u8>]| both(Some(&request), &answer(&request, &SERVER, more));

    // Options: our two names, then the group and its address, then more.
    assert_eq!(OPTIONS_MAX, 64);
    let full = read(&[leased(), unknown(60)]).unwrap();
    assert!(full.group.is_some());
    assert_eq!(read(&[leased(), unknown(61)]), Err(Ignored::OptionCount));
    let inside = |n| group(0, 0, 0, &[dhcp::address(LEASED, 1, 1, &[unknown(n)])]);
    assert!(read(&[inside(59), unknown(1)]).is_ok());
    assert_eq!(
        read(&[inside(59), unknown(2)]),
        Err(Ignored::OptionCount),
        "options in an address count for the message"
    );
    // What comes first counts: the 65th option, or the cut one.
    assert_eq!(
        read(&[unknown(63), vec![0]]),
        Err(Ignored::OptionCount),
        "the cut one is the 66th"
    );
    assert_eq!(
        read(&[unknown(62), vec![0]]),
        Err(Ignored::OptionCut),
        "the cut one is the 65th"
    );

    // The message's length, with the longest one that a frame can hold.
    assert_eq!(MESSAGE_MAX, 1514 - 14 - 40 - 8);
    let start = answer(&request, &SERVER, &[leased()]).len();
    let filled = |n: usize| read(&[leased(), option(1000, &vec![0; n - start - 4])]);
    assert!(filled(1452).is_ok());
    assert_eq!(filled(1453), Err(Ignored::Unexpected));

    // A server's name.
    assert_eq!((ServerId::MIN, ServerId::MAX), (3, 130));
    for length in [0, 1, 2, 3, 4, 129, 130, 131, 255, 256, 259, 1000] {
        let name = vec![5; length];
        let got = both(Some(&information), &answer(&information, &name, &[]));
        if (3..=130).contains(&length) {
            assert_eq!(got, Ok(bare(&name)));
            assert_eq!(got.unwrap().server.octets(), name);
        } else {
            assert_eq!(got, Err(Ignored::ServerLength), "{length}");
            assert_eq!(ServerId::new(&name), None);
        }
    }

    // The longest waits, and the time until settings are asked for again.
    for (seconds, may) in [
        (0, false),
        (59, false),
        (60, true),
        (3600, true),
        (86_400, true),
        (86_401, false),
        (u32::MAX, false),
    ] {
        let got = read(&[
            number(82, seconds),
            number(83, seconds),
            number(32, seconds),
        ])
        .unwrap();
        let wait = may.then_some(seconds);
        assert_eq!((got.solicit_wait, got.information_wait), (wait, wait));
        assert_eq!(got.refresh, Some(seconds));
    }

    // A group's times: T1 after T2 is wrong only if both are there.
    for (t1, t2, may) in [
        (0, 0, true),
        (0, 5, true),
        (5, 0, true),
        (5, 5, true),
        (5, 6, true),
        (6, 5, false),
        (u32::MAX, 0, true),
        (u32::MAX, u32::MAX, true),
        (u32::MAX, u32::MAX - 1, false),
    ] {
        let got = read(&[group(0, t1, t2, &[])]).unwrap().group;
        assert_eq!(got.map(|g| (g.t1, g.t2)), may.then_some((t1, t2)));
    }

    // How many addresses and name servers are kept.
    for n in [1, 7, 8, 9, 20] {
        let ips: Vec<_> = (0..n)
            .map(|i| std::net::Ipv6Addr::from_bits(LEASED.to_bits() + i))
            .collect();
        let addresses: Vec<_> = ips.iter().map(|ip| dhcp::address(*ip, 1, 1, &[])).collect();
        let got = read(&[group(0, 0, 0, &addresses), name_servers(&ips)]).unwrap();
        let grants = got.group.unwrap().grants;
        assert!(
            grants
                .iter()
                .flatten()
                .map(|g| g.address)
                .eq(ips.iter().copied().take(GRANTS_MAX))
        );
        let names = got.name_servers.iter().flatten().copied();
        assert!(names.eq(ips.iter().copied().take(NAME_SERVERS_MAX)));
    }
}

/// A server's times and its longest waits are there even when its status
/// says no (sections 18.2.9 and 18.2.10), and the message's status isn't the
/// group's.
#[test]
fn a_refusal_keeps_the_waits() {
    for exchange in exchanges() {
        let got = both(
            Some(&exchange),
            &answer(
                &exchange,
                &SERVER,
                &[
                    dhcp::status(1, "no"),
                    group(0, 0, 0, &[dhcp::status(3, "")]),
                    number(82, 7200),
                    number(83, 7201),
                ],
            ),
        )
        .unwrap();
        assert_eq!(got.status.0, 1);
        assert_eq!(got.group.unwrap().status.0, 3);
        assert_eq!(got.solicit_wait, Some(7200));
        assert_eq!(got.information_wait, Some(7201));
    }
}
