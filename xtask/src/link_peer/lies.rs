// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The frames of a peer that lies. Each has only one thing wrong with it, so
//! that nothing else can be why the node takes no notice.

use std::net::Ipv6Addr;

use super::frames::*;
use super::link::{LIAR, LIAR_CARD, NEIGHBOR_CARD};
use super::{BEYOND, CLIENT, ECHO, NEIGHBOR, PREFIX, ROUTER};

/// The node that is lied to.
#[derive(Clone, Copy, Debug)]
pub struct Victim {
    pub card: Mac,
    pub ip: Ipv6Addr,
}

/// A frame, and what is wrong with it.
pub type Lie = (&'static str, Vec<u8>);

const HOP_BY_HOP_LIKE: [u8; 6] = [1, 4, 0, 0, 0, 0];
const DESTINATION_OPTIONS: u8 = 60;
const FRAGMENT: u8 = 44;
const ROUTING: u8 = 43;
const REDIRECT: u8 = 137;
const TOO_BIG: u8 = 2;
/// The identifier of the liar's echo requests.
const BAD: u16 = 0xbad;

/// Frames that a node must drop without a word.
pub fn bad(v: Victim) -> Vec<Lie> {
    let way = ((LIAR_CARD, v.card), (LIAR, v.ip));
    let ask = |n: u16| echo_request(BAD, n, &[0x55; 32]);
    let asks = |n| packet(way, ICMPV6, 64, ask(n));
    let mut all = Vec::new();

    // From a router that isn't a default router, so that only the prefix
    // could count. If it did, [`BEYOND`] would be on the link.
    let to_all = ((LIAR_CARD, ALL_NODES_CARD), (LIAR, ALL_NODES));
    let says = |lifetime, options: &[Vec<u8>]| {
        let says = Says {
            lifetime,
            ..Says::PLAIN
        };
        packet(to_all, ICMPV6, 255, says.with(options))
    };
    for (what, length) in [
        ("a prefix of 129 bits", 129),
        ("a prefix of 192 bits", 192),
        ("a prefix of 255 bits", 255),
    ] {
        let o = prefix_option(BEYOND, length, ON_LINK | AUTONOMOUS, (86_400, 14_400));
        all.push((what, says(0, &[o])));
    }
    let card = card_option(LIAR_CARD);
    let nothing = vec![14, 0, 0, 0, 0, 0, 0, 0];
    all.push((
        "an option of length 0",
        says(1800, &[card.clone(), nothing]),
    ));
    let many = vec![card; 33];
    all.push(("33 options", says(1800, &many)));

    let header = |next: u8| [&[next, 0][..], &HOP_BY_HOP_LIKE].concat();
    let mut five = header(DESTINATION_OPTIONS).repeat(4);
    five.extend(header(ICMPV6));
    let after = |first, headers: &[u8], n| behind(way, 64, first, headers, ICMPV6, ask(n));
    all.push((
        "five extension headers",
        after(DESTINATION_OPTIONS, &five, 1),
    ));
    all.push((
        "a fragment",
        after(FRAGMENT, &[ICMPV6, 0, 0, 0, 0, 0, 0, 1], 2),
    ));
    all.push((
        "a routing header",
        after(ROUTING, &[ICMPV6, 0, 0, 0, 0, 0, 0, 0], 3),
    ));
    let mut wrong = asks(4);
    wrong[ETHER + IPV6 + 2] ^= 0x55;
    all.push(("an ICMPv6 checksum", wrong));

    // For the client, as if its neighbor had sent it back.
    let not_asked = udp(ECHO, CLIENT, b"not asked for");
    let datagram = |from, to| {
        let way = ((NEIGHBOR_CARD, v.card), (from, to));
        packet(way, UDP, 64, not_asked.clone())
    };
    let sum = ETHER + IPV6 + 6;
    let mut wrong = datagram(NEIGHBOR, v.ip);
    wrong[sum] ^= 0x55;
    all.push(("a UDP checksum", wrong));
    let mut none = datagram(NEIGHBOR, v.ip);
    none[sum..sum + 2].fill(0);
    all.push(("no UDP checksum", none));
    let one = Ipv6Addr::LOCALHOST;
    all.push(("to ::1", datagram(NEIGHBOR, one)));
    all.push(("from ::1", datagram(one, v.ip)));
    all.push(("from the node itself", datagram(v.ip, v.ip)));
    all.push(("from a group", datagram(ALL_NODES, v.ip)));

    let whole = asks(5);
    for (what, n) in [
        ("cut in its Ethernet header", 13),
        ("cut after its Ethernet header", 14),
        ("cut in its IPv6 header", 53),
        ("cut after its IPv6 header", 54),
        ("cut in its message", 70),
        ("cut before its last octet", whole.len() - 1),
    ] {
        all.push((what, whole[..n].to_vec()));
    }
    let long = echo_request(BAD, 6, &[0x55; 1500]);
    all.push(("over 1,514 octets", packet(way, ICMPV6, 64, long)));
    let mut tagged = asks(7);
    tagged.splice(12..12, [0x81, 0, 0, 1]);
    all.push(("a VLAN tag", tagged));
    let mut group = asks(8);
    group[6] |= 1;
    all.push(("from a group's card", group));
    all
}

/// What a router or a neighbor might say, sent by the liar in their names.
/// `sent` is a frame of the node's own, to complain about.
pub fn lies(v: Victim, sent: &[u8]) -> Vec<Lie> {
    let as_router = ((LIAR_CARD, ALL_NODES_CARD), (ROUTER, ALL_NODES));
    let says = |hop_limit, options: &[Vec<u8>]| {
        let says = Says {
            hop_limit,
            ..Says::PLAIN
        };
        packet(as_router, ICMPV6, 255, says.with(options))
    };
    let ended = prefix_option(PREFIX, 64, ON_LINK | AUTONOMOUS, (0, 0));
    // If one counted, [`BEYOND`] would be looked for on the link. The router
    // knows nothing of it, and would never take it back.
    let near = |ip, length| prefix_option(ip, length, ON_LINK, (u32::MAX, u32::MAX));
    let internet = Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0);
    let site = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 0, 0, 0, 0, 0);
    let to_node = |from| ((LIAR_CARD, v.card), (from, v.ip));
    let mut redirect = vec![REDIRECT, 0, 0, 0, 0, 0, 0, 0];
    redirect.extend(LIAR.octets());
    redirect.extend(BEYOND.octets());
    redirect.extend([2, 1]);
    redirect.extend(LIAR_CARD);
    let mut big = vec![TOO_BIG, 0, 0, 0];
    big.extend(100_u32.to_be_bytes());
    big.extend(sent.get(ETHER..).unwrap_or_default());
    let moved = |ip, flags, way| packet(way, ICMPV6, 255, advertisement(flags, ip, LIAR_CARD));
    let to_all = |from| ((LIAR_CARD, ALL_NODES_CARD), (from, ALL_NODES));
    // **No lie may take back what an earlier one said.** So only one names a hop
    // limit, and the MTU that can't be is the last word of the router's, since a
    // router that names none any more has none.
    vec![
        // This may count until the router's own next word.
        ("an MTU of 1,280", says(0, &[mtu_option(1280)])),
        ("a hop limit of 1", says(1, &[])),
        ("a card", says(0, &[card_option(LIAR_CARD)])),
        ("a prefix that ends", says(0, &[ended])),
        (
            "everything on the link",
            says(0, &[near(Ipv6Addr::UNSPECIFIED, 0)]),
        ),
        ("the Internet on the link", says(0, &[near(internet, 3)])),
        ("a site on the link", says(0, &[near(site, 48)])),
        ("an MTU of 100", says(0, &[mtu_option(100)])),
        ("a redirect", packet(to_node(ROUTER), ICMPV6, 255, redirect)),
        ("too big", packet(to_node(ROUTER), ICMPV6, 64, big)),
        (
            "a router that moves",
            moved(ROUTER, IS_ROUTER | REPLACES, to_all(ROUTER)),
        ),
        (
            "a router that is none",
            moved(ROUTER, REPLACES, to_node(ROUTER)),
        ),
        (
            "a neighbor that moves",
            moved(NEIGHBOR, REPLACES, to_all(NEIGHBOR)),
        ),
        (
            "the same to the node alone",
            moved(NEIGHBOR, REPLACES, to_node(NEIGHBOR)),
        ),
    ]
}

/// Router number `n` of those that nobody has: its address and its card.
pub fn made_up(n: u16) -> (Ipv6Addr, Mac) {
    let [a, b] = n.to_be_bytes();
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xbad, n);
    (ip, [2, 0, 0, 0xc6, a, b])
}

/// A made-up router announces the networks with these numbers.
fn announces(router: u16, networks: &[u16]) -> Vec<u8> {
    let (ip, card) = made_up(router);
    let mut options = vec![card_option(card)];
    options.extend(networks.iter().map(|&n| {
        let prefix = Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n, 0, 0, 0, 0);
        prefix_option(prefix, 64, ON_LINK | AUTONOMOUS, (86_400, 14_400))
    }));
    let way = ((card, ALL_NODES_CARD), (ip, ALL_NODES));
    packet(way, ICMPV6, 255, Says::PLAIN.with(&options))
}

/// Four routers with six networks. None of them ever answers.
pub fn strangers() -> Vec<Vec<u8>> {
    let all: [&[u16]; 4] = [&[1, 2], &[3, 4], &[5], &[6]];
    (1..)
        .zip(all)
        .map(|(n, networks)| announces(n, networks))
        .collect()
}

/// What a flood is made of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Full datagrams of a neighbor's for the client, with a wrong checksum.
    BadSums,
    /// Solicitations for the node's address, each from another node.
    Askers,
    /// Announcements, each of another router and another network.
    Routers,
}

pub const KINDS: [Kind; 3] = [Kind::BadSums, Kind::Askers, Kind::Routers];

/// A flood that goes on.
#[derive(Clone, Copy, Debug)]
pub struct Flood {
    pub kind: Kind,
    /// How many QEMU has taken.
    pub taken: u16,
}

impl Flood {
    /// The next frame.
    pub fn next(&self, v: Victim) -> Vec<u8> {
        let n = self.taken;
        match self.kind {
            Kind::BadSums => {
                let way = ((NEIGHBOR_CARD, v.card), (NEIGHBOR, v.ip));
                let mut f = packet(way, UDP, 64, udp(ECHO, CLIENT, &[7; 1452]));
                let last = f.len() - 1;
                f[last] ^= 0x55;
                f
            }
            Kind::Askers => {
                let (ip, card) = made_up(n);
                let way = ((card, v.card), (ip, v.ip));
                packet(way, ICMPV6, 255, solicitation(v.ip, card))
            }
            Kind::Routers => announces(n, &[n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use aspis_net::nd::NdOption;
    use aspis_net::{Address, Dropped, Local, Message, Received, receive};

    use super::super::link::ROUTER_CARD;
    use super::*;

    const NODE: Victim = Victim {
        card: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
        ip: Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0x99),
    };

    fn heard(frame: &[u8]) -> Result<Received<'_>, Dropped> {
        let own = [Address {
            ip: NODE.ip,
            tentative: false,
        }];
        let local = Local {
            mac: aspis_net::Mac(NODE.card),
            max_frame: 1514,
            addresses: &own,
        };
        receive(frame, &local)
    }

    /// Each bad frame is dropped for just the reason that it is made for, but
    /// for the prefixes, whose option alone is skipped.
    #[test]
    fn each_bad_frame_has_one_thing_wrong() {
        use Dropped::*;
        let why = [
            None,
            None,
            None,
            Some(NdOptionZero),
            Some(NdOptionCount),
            Some(ExtensionCount),
            Some(Fragment),
            Some(Routing),
            Some(IcmpChecksum),
            Some(UdpChecksum),
            Some(UdpNoChecksum),
            Some(DestinationLoopback),
            Some(SourceLoopback),
            Some(OwnSource),
            Some(SourceGroup),
            Some(FrameShort),
            Some(Ipv6Short),
            Some(Ipv6Short),
            Some(PayloadLength),
            Some(PayloadLength),
            Some(PayloadLength),
            Some(FrameLong),
            Some(EtherType),
            Some(EtherSource),
        ];
        let all = bad(NODE);
        assert_eq!(all.len(), why.len());
        for ((what, frame), why) in all.iter().zip(why) {
            match (heard(frame), why) {
                (Err(e), Some(why)) => assert_eq!(e, why, "{what}"),
                (Ok(r), None) => {
                    let Message::Router(r) = r.message else {
                        panic!("{what}: {r:?}");
                    };
                    assert_eq!((r.options.malformed(), r.lifetime), (1, 0), "{what}");
                    let mut options = r.options;
                    let prefix = options.find(|o| matches!(o, NdOption::Prefix(_)));
                    assert_eq!(prefix, None, "{what}");
                }
                (r, _) => panic!("{what}: {r:?}"),
            }
        }
    }

    /// The node reads every lie of a router but the redirect and the
    /// complaint, so it is for the stack to see through them.
    #[test]
    fn the_lies_are_well_made() {
        let sent = packet(
            ((NODE.card, ROUTER_CARD), (NODE.ip, BEYOND)),
            UDP,
            64,
            udp(CLIENT, ECHO, b"sent"),
        );
        for (what, frame) in lies(NODE, &sent) {
            match heard(&frame) {
                Ok(r) => {
                    assert_eq!(r.mac.0, LIAR_CARD, "{what}");
                    assert!([ROUTER, NEIGHBOR].contains(&r.source), "{what}");
                    if let Message::Advertisement(a) = r.message {
                        assert!(!a.solicited && a.replaces, "{what}");
                        assert_eq!(a.link.unwrap().0, LIAR_CARD, "{what}");
                    }
                }
                Err(e) => {
                    let one = [
                        ("a redirect", Dropped::Redirect),
                        ("too big", Dropped::IcmpError),
                    ];
                    assert!(one.contains(&(what, e)), "{what}: {e:?}");
                }
            }
        }
    }

    #[test]
    fn the_floods_frames() {
        let next = |kind, taken| Flood { kind, taken }.next(NODE);
        let sums = next(Kind::BadSums, 3);
        assert_eq!(sums.len(), 1514);
        assert_eq!(heard(&sums), Err(Dropped::UdpChecksum));
        let mut sources = Vec::new();
        for n in 0..300 {
            let (asker, router) = (next(Kind::Askers, n), next(Kind::Routers, n));
            let (asker, router) = (heard(&asker).unwrap(), heard(&router).unwrap());
            let Message::Solicitation(s) = asker.message else {
                panic!("{asker:?}");
            };
            assert_eq!((s.target, s.link), (NODE.ip, Some(asker.mac)));
            let Message::Router(r) = router.message else {
                panic!("{router:?}");
            };
            assert_eq!((r.lifetime, r.options.count()), (1800, 2));
            assert_eq!(asker.source, router.source);
            sources.push(asker.source);
        }
        sources.sort();
        sources.dedup();
        assert_eq!(sources.len(), 300);
        assert_eq!(strangers().len(), 4);
        for frame in strangers() {
            assert!(matches!(heard(&frame).unwrap().message, Message::Router(_)));
        }
    }
}
