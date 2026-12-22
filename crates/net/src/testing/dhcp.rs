// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! DHCPv6 from the server's side: a writer of answers, a second reader of
//! both directions, and tables of good and of bad answers.
//!
//! It shares no code with [`message`](crate::dhcp::message), only its types.
//! The second reader takes a message apart into a tree of options first and
//! looks for values after that, where the codec does both in one pass.

extern crate alloc;

use alloc::{vec, vec::Vec};
use core::net::Ipv6Addr;

use super::{FAR, Frame, GLOBAL, TENTATIVE, udp};
use crate::Mac;
use crate::dhcp::{
    Ignored,
    message::{Answer, ClientId, Exchange, Grant, Group, Question, ServerId, Status},
};

/// The name of the node that asks, in the form of one of ours. It is fixed,
/// so nothing here depends on how a name is made.
pub const CLIENT: ClientId = ClientId([
    0, 1, 0, 1, 0x2f, 0x10, 0x20, 0x30, 0x5a, 0x11, 0x22, 0x33, 0x44, 0x55,
]);
/// The server that is asked: a link address and a time, as Kea has it.
pub const SERVER: [u8; 14] = [
    0, 1, 0, 1, 0x2e, 0xaa, 0xbb, 0xcc, 0x02, 0, 0, 0, 0xfe, 0x01,
];
/// Another server, whose name is a UUID (RFC 6355).
pub const SERVER_2: [u8; 18] = [
    0, 4, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
    0x1f,
];
pub const TRANSACTION: [u8; 3] = [0xab, 0xcd, 0xef];
/// The address that is asked for and given.
pub const LEASED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 5, 0, 0, 0x55, 0x5555);
pub const NAMES: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 5, 0, 0, 0, 0x53);

/// Each question, in the order of its messages' numbers.
pub fn questions() -> [Question; 6] {
    let (client, address) = (CLIENT, LEASED);
    let server = ServerId::new(&SERVER).unwrap();
    [
        Question::Solicit { client },
        Question::Request {
            client,
            server,
            address,
        },
        Question::Renew {
            client,
            server,
            address,
        },
        Question::Rebind { client, address },
        Question::Decline {
            client,
            server,
            address,
        },
        Question::Information,
    ]
}

/// The open exchange of each question.
pub fn exchanges() -> [Exchange; 6] {
    questions().map(|question| Exchange {
        transaction: TRANSACTION,
        question,
    })
}

// ---- The writer --------------------------------------------------------

/// An option.
pub fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(code.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

/// A message of any kind.
pub fn message(kind: u8, transaction: [u8; 3], options: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(transaction);
    out.extend(options.concat());
    out
}

/// A group of addresses.
pub fn group(number: u32, t1: u32, t2: u32, inside: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::new();
    for n in [number, t1, t2] {
        data.extend(n.to_be_bytes());
    }
    data.extend(inside.concat());
    option(3, &data)
}

/// An address in a group.
pub fn address(ip: Ipv6Addr, preferred: u32, valid: u32, inside: &[Vec<u8>]) -> Vec<u8> {
    let mut data = ip.octets().to_vec();
    data.extend(preferred.to_be_bytes());
    data.extend(valid.to_be_bytes());
    data.extend(inside.concat());
    option(5, &data)
}

pub fn status(code: u16, text: &str) -> Vec<u8> {
    option(13, &[&code.to_be_bytes()[..], text.as_bytes()].concat())
}

pub fn name_servers(servers: &[Ipv6Addr]) -> Vec<u8> {
    let octets: Vec<_> = servers.iter().flat_map(|s| s.octets()).collect();
    option(23, &octets)
}

/// An option that holds one number of 32 bits.
pub fn number(code: u16, n: u32) -> Vec<u8> {
    option(code, &n.to_be_bytes())
}

/// Whom a server's answer is from, and whom it is for if the question said
/// who asks.
pub fn identifiers(question: &Question, server: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![option(2, server)];
    if let Some(client) = client_of(question) {
        out.insert(0, option(1, &client.0));
    }
    out
}

/// The kind of message that answers a question.
pub fn answers(question: &Question) -> u8 {
    if matches!(question, Question::Solicit { .. }) {
        2
    } else {
        7
    }
}

/// A server's answer: who it is, whom it is for, and more options.
pub fn answer(exchange: &Exchange, server: &[u8], more: &[Vec<u8>]) -> Vec<u8> {
    let mut options = identifiers(&exchange.question, server);
    options.extend_from_slice(more);
    message(answers(&exchange.question), exchange.transaction, &options)
}

/// What was read, as a server would write it.
pub fn again(exchange: &Exchange, read: &Answer) -> Vec<u8> {
    let mut more = vec![
        option(7, &[read.preference]),
        status(read.status.0, "as it was read"),
    ];
    if let Some(g) = &read.group {
        let mut inside = vec![status(g.status.0, "")];
        let grants = g.grants.iter().flatten();
        inside.extend(grants.map(|a| address(a.address, a.preferred, a.valid, &[])));
        more.push(group(0, g.t1, g.t2, &inside));
    }
    let names: Vec<_> = read.name_servers.iter().flatten().copied().collect();
    if !names.is_empty() {
        more.push(name_servers(&names));
    }
    for (code, value) in [
        (32, read.refresh),
        (82, read.solicit_wait),
        (83, read.information_wait),
    ] {
        more.extend(value.map(|n| number(code, n)));
    }
    answer(exchange, read.server.octets(), &more)
}

fn client_of(question: &Question) -> Option<ClientId> {
    match *question {
        Question::Solicit { client }
        | Question::Request { client, .. }
        | Question::Renew { client, .. }
        | Question::Rebind { client, .. }
        | Question::Decline { client, .. } => Some(client),
        Question::Information => None,
    }
}

// ---- The second reader -------------------------------------------------

/// An option taken apart: what comes before the options in it, and those.
struct Node<'a> {
    code: u16,
    data: &'a [u8],
    inside: Vec<Node<'a>>,
}

fn be(octets: &[u8]) -> u32 {
    assert!(octets.len() <= 4);
    octets.iter().fold(0, |n, o| n * 256 + u32::from(*o))
}

fn ip(octets: &[u8]) -> Ipv6Addr {
    let octets: [u8; 16] = octets.try_into().unwrap();
    octets.into()
}

/// Takes a list of options apart. `within` has the codes of the options
/// around it.
fn tree<'a>(
    mut octets: &'a [u8],
    within: &[u16],
    count: &mut usize,
) -> Result<Vec<Node<'a>>, Ignored> {
    let mut out = Vec::new();
    while !octets.is_empty() {
        if octets.len() < 4 || octets.len() - 4 < be(&octets[2..4]) as usize {
            return Err(Ignored::OptionCut);
        }
        *count += 1;
        if *count > 64 {
            return Err(Ignored::OptionCount);
        }
        let code = be(&octets[..2]) as u16;
        let end = 4 + be(&octets[2..4]) as usize;
        let data = &octets[4..end];
        octets = &octets[end..];
        let fixed = match (within, code) {
            ([], 3) => 12,
            ([3], 5) => 24,
            _ => data.len(),
        };
        out.push(if data.len() < fixed {
            Node {
                code,
                data,
                inside: vec![],
            }
        } else {
            let around = [within, &[code]].concat();
            Node {
                code,
                data: &data[..fixed],
                inside: tree(&data[fixed..], &around, count)?,
            }
        });
    }
    Ok(out)
}

/// The data of the options with this code.
fn all<'t, 'a>(nodes: &'t [Node<'a>], code: u16) -> impl Iterator<Item = &'a [u8]> + use<'t, 'a> {
    nodes.iter().filter(move |n| n.code == code).map(|n| n.data)
}

fn status_of(nodes: &[Node<'_>]) -> u16 {
    let found = all(nodes, 13).find(|d| d.len() >= 2);
    found.map_or(0, |d| be(&d[..2]) as u16)
}

/// Reads a server's message as [`read`](crate::dhcp::message::read) must.
pub fn read_answer(open: Option<&Exchange>, octets: &[u8]) -> Result<Answer, Ignored> {
    let Some(open) = open else {
        return Err(Ignored::Unexpected);
    };
    if octets.len() < 4
        || octets.len() > 1452
        || octets[0] != answers(&open.question)
        || octets[1..4] != open.transaction
    {
        return Err(Ignored::Unexpected);
    }
    let top = tree(&octets[4..], &[], &mut 0)?;

    let servers: Vec<_> = all(&top, 2).collect();
    let server = match servers[..] {
        [] => return Err(Ignored::ServerMissing),
        [one] if (3..=130).contains(&one.len()) => one,
        [_] => return Err(Ignored::ServerLength),
        _ => return Err(Ignored::ServerTwice),
    };
    let clients: Vec<_> = all(&top, 1).collect();
    match (client_of(&open.question), &clients[..]) {
        (None, []) => {}
        (None, _) => return Err(Ignored::ClientUnasked),
        (Some(_), []) => return Err(Ignored::ClientMissing),
        (Some(us), [one]) if us.0 == **one => {}
        (Some(_), [_]) => return Err(Ignored::ClientOther),
        (Some(_), _) => return Err(Ignored::ClientTwice),
    }
    if let Question::Request { server: asked, .. }
    | Question::Renew { server: asked, .. }
    | Question::Decline { server: asked, .. } = &open.question
        && asked.octets() != server
    {
        return Err(Ignored::ServerOther);
    }

    let ours = top.iter().find(|n| {
        let t = |at: usize| be(&n.data[at..at + 4]);
        n.code == 3 && n.data.len() == 12 && t(0) == 0 && (t(4) <= t(8) || t(8) == 0)
    });
    let group = ours.map(|g| {
        let mut grants = [None; 8];
        let good = g.inside.iter().filter(|a| {
            a.code == 5
                && a.data.len() == 24
                && be(&a.data[16..20]) <= be(&a.data[20..])
                && status_of(&a.inside) == 0
        });
        for (place, a) in grants.iter_mut().zip(good) {
            *place = Some(Grant {
                address: ip(&a.data[..16]),
                preferred: be(&a.data[16..20]),
                valid: be(&a.data[20..]),
            });
        }
        Group {
            t1: be(&g.data[4..8]),
            t2: be(&g.data[8..]),
            status: Status(status_of(&g.inside)),
            grants,
        }
    });
    let mut names = [None; 8];
    if let Some(list) = all(&top, 23).find(|d| !d.is_empty() && d.len() % 16 == 0) {
        for (place, server) in names.iter_mut().zip(list.chunks(16)) {
            *place = Some(ip(server));
        }
    }
    let time = |code| all(&top, code).filter(|d| d.len() == 4).map(be);
    let wait = |code| time(code).find(|n| (60..=86_400).contains(n));
    Ok(Answer {
        server: ServerId::new(server).unwrap(),
        status: Status(status_of(&top)),
        preference: all(&top, 7).find(|d| d.len() == 1).map_or(0, |d| d[0]),
        group,
        name_servers: names,
        refresh: time(32).next(),
        solicit_wait: wait(82),
        information_wait: wait(83),
    })
}

/// A message of ours.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Sent {
    pub kind: u8,
    pub transaction: [u8; 3],
    pub client: Option<Vec<u8>>,
    pub server: Option<Vec<u8>>,
    pub address: Option<Ipv6Addr>,
    pub elapsed: u16,
}

impl Sent {
    /// The exchange that it opened, for [`read_answer`] and [`answer`].
    pub fn exchange(&self) -> Exchange {
        let client = || ClientId(self.client.as_ref().unwrap()[..].try_into().unwrap());
        let server = || ServerId::new(self.server.as_ref().unwrap()).unwrap();
        let address = || self.address.unwrap();
        let question = match self.kind {
            1 => Question::Solicit { client: client() },
            3 => Question::Request {
                client: client(),
                server: server(),
                address: address(),
            },
            5 => Question::Renew {
                client: client(),
                server: server(),
                address: address(),
            },
            6 => Question::Rebind {
                client: client(),
                address: address(),
            },
            9 => Question::Decline {
                client: client(),
                server: server(),
                address: address(),
            },
            _ => Question::Information,
        };
        Exchange {
            transaction: self.transaction,
            question,
        }
    }
}

/// A server's message in a frame, from `ip` at the card `from`, to a node's
/// link-local address.
pub fn frame(ip: Ipv6Addr, from: Mac, node: (Ipv6Addr, Mac), message: &[u8]) -> Vec<u8> {
    Frame::new(node.0, 64, 17, udp(547, 546, message))
        .from(ip)
        .with(|f| (f.from, f.to) = (from, node.1))
        .octets()
}

/// Reads a message of ours, and panics unless it is just what a node may
/// send: these options in this order, and nothing in them that the RFCs
/// don't ask for.
pub fn read_sent(octets: &[u8]) -> Sent {
    assert!(octets.len() <= 320, "{} octets", octets.len());
    let top = tree(&octets[4..], &[], &mut 0).expect("options that fit");
    let (codes, wanted): (&[u16], &[u8]) = match octets[0] {
        1 | 6 => (&[1, 3, 6, 8], &[0, 23, 0, 82]),
        3 | 5 => (&[1, 2, 3, 6, 8], &[0, 23, 0, 82]),
        9 => (&[1, 2, 3, 8], &[]),
        11 => (&[6, 8], &[0, 23, 0, 32, 0, 83]),
        kind => panic!("a message of kind {kind}"),
    };
    let have: Vec<_> = top.iter().map(|n| n.code).collect();
    assert_eq!(have, codes, "the options of kind {}", octets[0]);
    let find = |code| all(&top, code).next();
    assert_eq!(find(6).unwrap_or(&[]), wanted, "what is asked for");
    let mut address = None;
    if let Some(g) = top.iter().find(|n| n.code == 3) {
        assert_eq!(g.data, [0; 12], "our group's number and times");
        let count = usize::from(octets[0] != 1);
        assert_eq!(g.inside.len(), count, "addresses that are named");
        if let [a] = &g.inside[..] {
            assert!(a.code == 5 && a.data.len() == 24 && a.inside.is_empty());
            assert_eq!(a.data[16..], [0; 8], "lifetimes");
            address = Some(ip(&a.data[..16]));
        }
    }
    let elapsed = find(8).unwrap();
    assert_eq!(elapsed.len(), 2);
    Sent {
        kind: octets[0],
        transaction: octets[1..4].try_into().unwrap(),
        client: find(1).map(<[u8]>::to_vec),
        server: find(2).map(<[u8]>::to_vec),
        address,
        elapsed: be(elapsed) as u16,
    }
}

// ---- The tables --------------------------------------------------------

/// An answer that is taken, and what is read from it.
pub struct Good {
    pub name: &'static str,
    pub exchange: Exchange,
    pub octets: Vec<u8>,
    pub answer: Answer,
}

/// Nothing but the server's name.
pub fn bare(server: &[u8]) -> Answer {
    Answer {
        server: ServerId::new(server).unwrap(),
        status: Status(0),
        preference: 0,
        group: None,
        name_servers: [None; 8],
        refresh: None,
        solicit_wait: None,
        information_wait: None,
    }
}

/// The first of the places, in a table that has more.
fn first<T: Copy, const N: usize>(items: &[T]) -> [Option<T>; N] {
    core::array::from_fn(|i| items.get(i).copied())
}

const fn grant(address: Ipv6Addr, preferred: u32, valid: u32) -> Grant {
    Grant {
        address,
        preferred,
        valid,
    }
}

/// The group with one address that most answers here have.
pub fn leased() -> Vec<u8> {
    group(0, 1800, 2880, &[address(LEASED, 3600, 7200, &[])])
}

pub fn leased_group() -> Group {
    Group {
        t1: 1800,
        t2: 2880,
        status: Status(0),
        grants: first(&[grant(LEASED, 3600, 7200)]),
    }
}

/// Answers that are taken, at least one to each question.
pub fn good_answers() -> Vec<Good> {
    let [solicit, request, renew, rebind, decline, information] = exchanges();
    let most_names: Vec<Ipv6Addr> = (1..=9u128)
        .map(|n| Ipv6Addr::from_bits(NAMES.to_bits() + n))
        .collect();
    let mut out = Vec::new();
    let mut add = |name, exchange: Exchange, server: &[u8], more: &[Vec<u8>], answer| {
        out.push(Good {
            name,
            exchange,
            octets: super::dhcp::answer(&exchange, server, more),
            answer,
        });
    };
    let usual = Answer {
        group: Some(leased_group()),
        ..bare(&SERVER)
    };

    add(
        "an offer",
        solicit,
        &SERVER,
        &[
            leased(),
            option(7, &[200]),
            name_servers(&[NAMES, FAR]),
            number(82, 7200),
        ],
        Answer {
            preference: 200,
            name_servers: first(&[NAMES, FAR]),
            solicit_wait: Some(7200),
            ..usual
        },
    );
    add(
        "an offer of nothing with the longest waits",
        solicit,
        &SERVER_2,
        &[
            group(0, 0, 0, &[status(2, "no addresses left")]),
            status(2, "none"),
            number(82, 60),
            number(83, 86_400),
        ],
        Answer {
            status: Status::NO_ADDRESS,
            group: Some(Group {
                t1: 0,
                t2: 0,
                status: Status::NO_ADDRESS,
                grants: [None; 8],
            }),
            solicit_wait: Some(60),
            information_wait: Some(86_400),
            ..bare(&SERVER_2)
        },
    );
    add(
        "a refusal in the message alone",
        request,
        &SERVER,
        &[status(1, ""), number(82, 86_400)],
        Answer {
            status: Status(1),
            solicit_wait: Some(86_400),
            ..bare(&SERVER)
        },
    );
    add("a grant", request, &SERVER, &[leased()], usual);
    add(
        "a grant for ever",
        request,
        &SERVER,
        &[group(
            0,
            u32::MAX,
            u32::MAX,
            &[address(LEASED, u32::MAX, u32::MAX, &[])],
        )],
        Answer {
            group: Some(Group {
                t1: u32::MAX,
                t2: u32::MAX,
                status: Status(0),
                grants: first(&[grant(LEASED, u32::MAX, u32::MAX)]),
            }),
            ..bare(&SERVER)
        },
    );
    add(
        "a grant that leaves the times to us",
        request,
        &SERVER,
        &[group(0, 900, 0, &[address(LEASED, 3600, 3600, &[])])],
        Answer {
            group: Some(Group {
                t1: 900,
                t2: 0,
                status: Status(0),
                grants: first(&[grant(LEASED, 3600, 3600)]),
            }),
            ..bare(&SERVER)
        },
    );
    // As a server does that moves its pool.
    add(
        "another address in place of ours",
        renew,
        &SERVER,
        &[group(
            0,
            1800,
            1800,
            &[
                address(LEASED, 0, 0, &[]),
                address(GLOBAL, 3600, 7200, &[status(0, "yours")]),
            ],
        )],
        Answer {
            group: Some(Group {
                t1: 1800,
                t2: 1800,
                status: Status(0),
                grants: first(&[grant(LEASED, 0, 0), grant(GLOBAL, 3600, 7200)]),
            }),
            ..bare(&SERVER)
        },
    );
    add(
        "a server that forgot us",
        rebind,
        &SERVER_2,
        &[group(0, 0, 0, &[status(3, "who?")])],
        Answer {
            group: Some(Group {
                t1: 0,
                t2: 0,
                status: Status::NO_BINDING,
                grants: [None; 8],
            }),
            ..bare(&SERVER_2)
        },
    );
    add(
        "a decline that was heard",
        decline,
        &SERVER,
        &[status(0, "")],
        bare(&SERVER),
    );
    add(
        "settings",
        information,
        &SERVER,
        &[name_servers(&[NAMES]), number(32, 86_400), number(83, 3600)],
        Answer {
            name_servers: first(&[NAMES]),
            refresh: Some(86_400),
            information_wait: Some(3600),
            ..bare(&SERVER)
        },
    );
    add(
        "settings with no names",
        information,
        &SERVER,
        &[],
        bare(&SERVER),
    );
    add(
        "nine name servers and the longest server's name",
        information,
        &[7; 130],
        &[name_servers(&most_names)],
        Answer {
            name_servers: first(&most_names),
            ..bare(&[7; 130])
        },
    );
    add(
        "the shortest server's name",
        information,
        &[7; 3],
        &[],
        bare(&[7; 3]),
    );
    let grants: Vec<Grant> = (0..9)
        .map(|n| grant(Ipv6Addr::from_bits(LEASED.to_bits() + n), 3600, 7200))
        .collect();
    let nine: Vec<_> = grants
        .iter()
        .map(|g| address(g.address, g.preferred, g.valid, &[]))
        .collect();
    add(
        "nine addresses",
        request,
        &SERVER,
        &[group(0, 1800, 2880, &nine)],
        Answer {
            group: Some(Group {
                grants: first(&grants),
                ..leased_group()
            }),
            ..bare(&SERVER)
        },
    );

    // What is skipped doesn't count, and doesn't cost the message.
    add(
        "options that nobody knows",
        request,
        &SERVER,
        &[
            option(0, b""),
            option(65_535, b"what is this"),
            // Known, but never here: a temporary group, an address alone, a
            // prefix's group and a relay's message.
            option(4, &[0; 4]),
            address(GLOBAL, 1, 1, &[]),
            option(25, &[0; 12]),
            option(9, &[1, 2, 3]),
            leased(),
        ],
        usual,
    );
    add(
        "options of lengths that they can't have",
        request,
        &SERVER,
        &[
            option(3, &[0; 11]),
            option(7, b""),
            option(7, &[1, 1]),
            option(13, &[1]),
            option(23, &[1; 17]),
            option(23, b""),
            option(32, &[1; 3]),
            option(82, &[0, 0, 0, 0, 60]),
            option(83, b""),
            group(
                0,
                1800,
                2880,
                &[
                    option(5, &[1; 23]),
                    option(13, &[1]),
                    address(LEASED, 3600, 7200, &[option(13, b"")]),
                ],
            ),
        ],
        usual,
    );
    add(
        "right ones after them",
        solicit,
        &SERVER,
        &[
            option(7, &[1, 1]),
            option(7, &[9]),
            option(13, &[1]),
            status(1, "later"),
            option(23, &[1; 15]),
            name_servers(&[NAMES]),
            option(32, b""),
            number(32, 0),
            number(82, 59),
            number(82, 86_401),
            number(82, 600),
            number(83, 0),
            number(83, u32::MAX),
            number(83, 601),
        ],
        Answer {
            status: Status(1),
            preference: 9,
            name_servers: first(&[NAMES]),
            refresh: Some(0),
            solicit_wait: Some(600),
            information_wait: Some(601),
            ..bare(&SERVER)
        },
    );
    add(
        "the first of two",
        solicit,
        &SERVER,
        &[
            option(7, &[1]),
            option(7, &[2]),
            status(0, ""),
            status(1, ""),
            name_servers(&[NAMES]),
            name_servers(&[FAR]),
            number(32, 1),
            number(32, 2),
            number(82, 61),
            number(82, 62),
            number(83, 63),
            number(83, 64),
            leased(),
            group(0, 1, 2, &[address(GLOBAL, 3, 4, &[])]),
        ],
        Answer {
            preference: 1,
            name_servers: first(&[NAMES]),
            refresh: Some(1),
            solicit_wait: Some(61),
            information_wait: Some(63),
            ..usual
        },
    );
    add(
        "groups that aren't ours",
        request,
        &SERVER,
        &[
            group(1, 1, 2, &[address(GLOBAL, 3, 4, &[])]),
            group(0, 2881, 2880, &[address(TENTATIVE, 3, 4, &[])]),
            leased(),
        ],
        usual,
    );
    add(
        "only a group whose times are wrong",
        renew,
        &SERVER,
        &[group(0, 2, 1, &[address(LEASED, 3600, 7200, &[])])],
        bare(&SERVER),
    );
    add(
        "addresses that don't count",
        request,
        &SERVER,
        &[group(
            0,
            1800,
            2880,
            &[
                // Preferred for longer than valid, and one that failed.
                address(GLOBAL, 7201, 7200, &[]),
                address(TENTATIVE, 3600, 7200, &[status(4, "not here")]),
                address(LEASED, 3600, 7200, &[]),
            ],
        )],
        usual,
    );
    // Options in an address's options aren't opened: this one's data would
    // be cut.
    add(
        "options that lie too deep",
        request,
        &SERVER,
        &[group(
            0,
            1800,
            2880,
            &[address(LEASED, 3600, 7200, &[option(3, &[0xff; 20])])],
        )],
        usual,
    );
    out
}

/// A list of `n` options that nobody knows.
pub fn unknown(n: usize) -> Vec<u8> {
    option(1000, b"").repeat(n)
}

/// Answers that are ignored, each with the question that is open and the
/// reason that must be given.
pub fn bad_answers() -> Vec<(&'static str, Option<Exchange>, Vec<u8>, Ignored)> {
    use Ignored as I;
    let [solicit, request, renew, rebind, decline, information] = exchanges();
    let of = |kind, options: &[Vec<u8>]| message(kind, TRANSACTION, options);
    let us = || option(1, &CLIENT.0);
    let them = || option(2, &SERVER);
    let granted = || answer(&request, &SERVER, &[leased()]);
    let mut other_client = CLIENT.0;
    other_client[13] ^= 1;
    let mut other_server = SERVER;
    other_server[13] ^= 1;
    // An option that says that it is one octet longer than it is.
    let too_long = |mut option: Vec<u8>| {
        option[3] += 1;
        option
    };
    let with = |options: &[u8]| [granted(), options.to_vec()].concat();
    let grouped = |inside: Vec<u8>| answer(&request, &SERVER, &[group(0, 0, 0, &[inside])]);
    vec![
        ("no question is open", None, granted(), I::Unexpected),
        ("an empty message", Some(request), vec![], I::Unexpected),
        (
            "three octets",
            Some(request),
            granted()[..3].to_vec(),
            I::Unexpected,
        ),
        (
            "another transaction",
            Some(request),
            message(7, [0xab, 0xcd, 0xee], &[us(), them(), leased()]),
            I::Unexpected,
        ),
        // Only a client that asks for the short exchange takes one.
        (
            "a Reply to a Solicit",
            Some(solicit),
            of(7, &[us(), them(), option(14, b""), leased()]),
            I::Unexpected,
        ),
        (
            "an Advertise to a Request",
            Some(request),
            of(2, &[us(), them(), leased()]),
            I::Unexpected,
        ),
        (
            "a Reconfigure",
            Some(renew),
            of(10, &[us(), them(), option(19, &[5])]),
            I::Unexpected,
        ),
        (
            "our own question",
            Some(rebind),
            of(6, &[us(), group(0, 0, 0, &[])]),
            I::Unexpected,
        ),
        (
            "longer than a frame",
            Some(request),
            with(&option(1000, &vec![0; 1453 - granted().len() - 4])),
            I::Unexpected,
        ),
        // Options.
        (
            "half an option's header",
            Some(request),
            with(&[0, 23, 0]),
            I::OptionCut,
        ),
        (
            "an option after the end",
            Some(request),
            with(&too_long(number(82, 60))),
            I::OptionCut,
        ),
        (
            "an option after its group's end",
            Some(request),
            grouped(too_long(status(0, "ok"))),
            I::OptionCut,
        ),
        (
            "an address after its group's end",
            Some(request),
            grouped(too_long(address(LEASED, 1, 1, &[]))),
            I::OptionCut,
        ),
        (
            "an option after its address's end",
            Some(request),
            grouped(address(LEASED, 1, 1, &[too_long(status(0, ""))])),
            I::OptionCut,
        ),
        (
            "an option cut in a group that isn't ours",
            Some(request),
            answer(
                &request,
                &SERVER,
                &[leased(), group(9, 0, 0, &[vec![0; 3]])],
            ),
            I::OptionCut,
        ),
        // The usual answer has 4 options.
        (
            "65 options",
            Some(request),
            with(&unknown(61)),
            I::OptionCount,
        ),
        (
            "65 options in a group",
            Some(request),
            grouped(unknown(62)),
            I::OptionCount,
        ),
        (
            "65 options in an address",
            Some(request),
            grouped(address(LEASED, 1, 1, &[unknown(61)])),
            I::OptionCount,
        ),
        // Identifiers.
        (
            "no server",
            Some(solicit),
            of(2, &[us(), leased()]),
            I::ServerMissing,
        ),
        (
            "no names at all",
            Some(information),
            of(7, &[]),
            I::ServerMissing,
        ),
        (
            "a server in a group",
            Some(rebind),
            of(7, &[us(), group(0, 0, 0, &[them()])]),
            I::ServerMissing,
        ),
        (
            "the same server twice",
            Some(request),
            of(7, &[us(), them(), leased(), them()]),
            I::ServerTwice,
        ),
        (
            "two servers",
            Some(solicit),
            of(2, &[us(), them(), option(2, &SERVER_2)]),
            I::ServerTwice,
        ),
        (
            "a server's name of 2 octets",
            Some(solicit),
            of(2, &[us(), option(2, &[0, 1]), leased()]),
            I::ServerLength,
        ),
        (
            "a server's name of 131 octets",
            Some(information),
            of(7, &[option(2, &[7; 131])]),
            I::ServerLength,
        ),
        (
            "a server with no name",
            Some(information),
            of(7, &[option(2, b"")]),
            I::ServerLength,
        ),
        (
            "for nobody",
            Some(solicit),
            of(2, &[them(), leased()]),
            I::ClientMissing,
        ),
        (
            "for us twice",
            Some(renew),
            of(7, &[us(), us(), them(), leased()]),
            I::ClientTwice,
        ),
        (
            "for us and another",
            Some(renew),
            of(7, &[us(), them(), leased(), option(1, &other_client)]),
            I::ClientTwice,
        ),
        (
            "for another client",
            Some(rebind),
            of(7, &[option(1, &other_client), them(), leased()]),
            I::ClientOther,
        ),
        (
            "for a client with a longer name",
            Some(decline),
            of(7, &[option(1, &[&CLIENT.0[..], &[0]].concat()), them()]),
            I::ClientOther,
        ),
        (
            "for a client whose name is ours, cut",
            Some(solicit),
            of(2, &[option(1, &CLIENT.0[..13]), them(), leased()]),
            I::ClientOther,
        ),
        (
            "settings for somebody",
            Some(information),
            of(7, &[us(), them(), name_servers(&[NAMES])]),
            I::ClientUnasked,
        ),
        (
            "a grant by another server",
            Some(request),
            of(7, &[us(), option(2, &other_server), leased()]),
            I::ServerOther,
        ),
        (
            "an extension by another server",
            Some(renew),
            of(7, &[us(), option(2, &SERVER_2), leased()]),
            I::ServerOther,
        ),
        (
            "a decline that another server heard",
            Some(decline),
            of(7, &[us(), option(2, &[&SERVER[..], &[0]].concat())]),
            I::ServerOther,
        ),
        // The order: the server's name counts before ours, and what is cut
        // before both.
        (
            "for nobody, from nobody, and cut",
            Some(request),
            of(7, &[vec![0]]),
            I::OptionCut,
        ),
        (
            "for another client, from another server",
            Some(request),
            of(7, &[option(1, &other_client), option(2, &other_server)]),
            I::ClientOther,
        ),
        (
            "for nobody, from two",
            Some(request),
            of(7, &[them(), them()]),
            I::ServerTwice,
        ),
    ]
}
