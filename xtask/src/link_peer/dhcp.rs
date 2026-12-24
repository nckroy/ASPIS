// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The link peer's DHCPv6 servers (RFC 9915), with a reader and a writer of
//! their own. They hear what is sent to [`SERVERS`] at port 547 and nothing
//! else, and answer from that port to port 546.

use std::net::Ipv6Addr;
use std::time::Duration;

use super::frames::{Mac, ip};

/// All servers on the link, and their card.
pub const SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
pub const SERVERS_CARD: Mac = [0x33, 0x33, 0, 1, 0, 2];
pub const SERVER_PORT: u16 = 547;
pub const CLIENT_PORT: u16 = 546;

pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const RENEW: u8 = 5;
pub const REBIND: u8 = 6;
pub const REPLY: u8 = 7;
pub const DECLINE: u8 = 9;
pub const INFORMATION: u8 = 11;

const CLIENT_ID: u16 = 1;
const SERVER_ID: u16 = 2;
const GROUP: u16 = 3;
const ADDRESS: u16 = 5;
const PREFERENCE: u16 = 7;
const STATUS: u16 = 13;
const NAME_SERVERS: u16 = 23;

const NO_ADDRESSES: u16 = 2;
const NO_BINDING: u16 = 3;

/// A lease's times, in seconds: T1, T2, preferred and valid. 30 s is the least
/// T1 that the node takes.
pub const TIMES: [u32; 4] = [30, 48, 60, 120];

/// A message of the node's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub kind: u8,
    pub transaction: [u8; 3],
    /// The name (DUID) of who asks, and of the server that is asked.
    pub client: Option<Vec<u8>>,
    pub server: Option<Vec<u8>>,
    pub address: Option<Ipv6Addr>,
}

/// One that a server heard, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub at: Duration,
    /// The node's address.
    pub from: Ipv6Addr,
    pub asked: Asked,
}

/// What a server did for the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    Offered(Ipv6Addr),
    Granted(Ipv6Addr),
    Extended(Ipv6Addr),
    Refused,
    /// It notes that another node has the address.
    Noted(Ipv6Addr),
    /// It gave name servers alone.
    Told,
}

/// The options in `octets`, or none if one is cut.
fn options(mut octets: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut found = Vec::new();
    while !octets.is_empty() {
        let code = u16::from_be_bytes([*octets.first()?, *octets.get(1)?]);
        let length = u16::from_be_bytes([*octets.get(2)?, *octets.get(3)?]);
        let end = 4 + usize::from(length);
        found.push((code, octets.get(4..end)?));
        octets = &octets[end..];
    }
    Some(found)
}

/// Reads a client's message.
pub fn read(octets: &[u8]) -> Option<Asked> {
    let (head, rest) = octets.split_at_checked(4)?;
    let options = options(rest)?;
    let find = |code| {
        options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, data)| *data)
    };
    let address = match find(GROUP) {
        // Its number and two times come first.
        Some(group) => self::options(group.get(12..)?)?
            .iter()
            .find(|(c, _)| *c == ADDRESS)
            .and_then(|(_, data)| ip(data.get(..16)?)),
        None => None,
    };
    Some(Asked {
        kind: head[0],
        transaction: [head[1], head[2], head[3]],
        client: find(CLIENT_ID).map(<[u8]>::to_vec),
        server: find(SERVER_ID).map(<[u8]>::to_vec),
        address,
    })
}

fn option(code: u16, data: &[u8]) -> Vec<u8> {
    let length = data.len() as u16;
    [&code.to_be_bytes()[..], &length.to_be_bytes(), data].concat()
}

fn group([t1, t2, ..]: [u32; 4], inside: &[u8]) -> Vec<u8> {
    let times = [0, t1, t2].map(u32::to_be_bytes);
    option(GROUP, &[&times.concat()[..], inside].concat())
}

fn address(ip: Ipv6Addr, [.., preferred, valid]: [u32; 4]) -> Vec<u8> {
    let times = [preferred, valid].map(u32::to_be_bytes);
    option(ADDRESS, &[&ip.octets()[..], &times.concat()].concat())
}

fn status(code: u16) -> Vec<u8> {
    option(STATUS, &code.to_be_bytes())
}

/// A server, and what it has given to whom.
pub struct Server {
    pub ip: Ipv6Addr,
    pub card: Mac,
    name: Vec<u8>,
    preference: u8,
    /// It offers addresses, and then gives none.
    is_rogue: bool,
    /// Its addresses are this one and those after it.
    first: Ipv6Addr,
    name_server: Option<Ipv6Addr>,
    leases: Vec<(Vec<u8>, Ipv6Addr)>,
    /// Addresses that other nodes have, as a client said.
    not_free: Vec<Ipv6Addr>,
}

impl Server {
    pub fn new(ip: Ipv6Addr, card: Mac, first: Ipv6Addr) -> Server {
        Server {
            ip,
            card,
            // A name of its card (RFC 9915, section 11.4).
            name: [&[0, 3, 0, 1][..], &card].concat(),
            preference: 0,
            is_rogue: false,
            first,
            name_server: None,
            leases: Vec::new(),
            not_free: Vec::new(),
        }
    }

    /// One that wants to be asked before all others, and never gives an
    /// address.
    pub fn rogue(self) -> Server {
        Server {
            preference: 255,
            is_rogue: true,
            ..self
        }
    }

    pub fn names(self, server: Ipv6Addr) -> Server {
        Server {
            name_server: Some(server),
            ..self
        }
    }

    /// Whose name has which address.
    pub fn leases(&self) -> &[(Vec<u8>, Ipv6Addr)] {
        &self.leases
    }

    /// The address that this client has, or gets.
    fn address_for(&self, client: &[u8]) -> Ipv6Addr {
        if let Some((_, ip)) = self.leases.iter().find(|(c, _)| c == client) {
            return *ip;
        }
        let mut ip = self.first;
        while self.not_free.contains(&ip) || self.leases.iter().any(|(_, had)| *had == ip) {
            ip = Ipv6Addr::from_bits(ip.to_bits() + 1);
        }
        ip
    }

    /// What it says, and what it did. None if the message isn't for it, or
    /// isn't one that it answers.
    pub fn answer(&mut self, asked: &Asked) -> Option<(Vec<u8>, Did)> {
        let to_us = asked.server.as_ref().is_some_and(|s| *s == self.name);
        let to_all = asked.server.is_none();
        let client = asked.client.clone();
        let (kind, options, did) = match asked.kind {
            SOLICIT if to_all => {
                let ip = self.address_for(&client.clone()?);
                let given = group(TIMES, &address(ip, TIMES));
                (ADVERTISE, given, Did::Offered(ip))
            }
            REQUEST if to_us => {
                let name = client.clone()?;
                let ip = self.address_for(&name);
                if self.is_rogue {
                    (REPLY, group([0; 4], &status(NO_ADDRESSES)), Did::Refused)
                } else {
                    if !self.leases.iter().any(|(c, _)| *c == name) {
                        self.leases.push((name, ip));
                    }
                    let given = group(TIMES, &address(ip, TIMES));
                    (REPLY, given, Did::Granted(ip))
                }
            }
            RENEW | REBIND if to_us || (asked.kind == REBIND && to_all) => {
                let (name, ip) = (client.clone()?, asked.address?);
                if self.leases.contains(&(name, ip)) {
                    let given = group(TIMES, &address(ip, TIMES));
                    (REPLY, given, Did::Extended(ip))
                } else {
                    (REPLY, group([0; 4], &status(NO_BINDING)), Did::Refused)
                }
            }
            DECLINE if to_us => {
                let (name, ip) = (client.clone()?, asked.address?);
                self.leases.retain(|l| *l != (name.clone(), ip));
                self.not_free.push(ip);
                (REPLY, status(0), Did::Noted(ip))
            }
            INFORMATION if to_all && !self.is_rogue => (REPLY, Vec::new(), Did::Told),
            _ => return None,
        };
        let mut out = vec![kind];
        out.extend(asked.transaction);
        out.extend(client.iter().flat_map(|c| option(CLIENT_ID, c)));
        out.extend(option(SERVER_ID, &self.name));
        if self.preference > 0 {
            out.extend(option(PREFERENCE, &[self.preference]));
        }
        out.extend(options);
        let names = self.name_server.filter(|_| did != Did::Refused);
        out.extend(
            names
                .iter()
                .flat_map(|ip| option(NAME_SERVERS, &ip.octets())),
        );
        Some((out, did))
    }
}

#[cfg(test)]
mod tests {
    use aspis_net::dhcp::message::{Exchange, Question, SENT_MAX, ServerId, write};
    use aspis_net::testing::dhcp::{self as theirs, CLIENT, TRANSACTION, read_answer, read_sent};

    use super::*;

    const IP: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xc75, 0xd);
    const CARD: Mac = [2, 0, 0, 0xc7, 5, 0xd];
    const FIRST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 5, 1);
    const NAMES: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 1, 0, 0, 0, 0x53);

    fn server() -> Server {
        Server::new(IP, CARD, FIRST).names(NAMES)
    }

    fn sent(question: Question) -> (Exchange, Vec<u8>) {
        let exchange = Exchange {
            transaction: TRANSACTION,
            question,
        };
        let mut data = [0; SENT_MAX];
        let n = write(&mut data, &exchange, 7).unwrap();
        (exchange, data[..n].to_vec())
    }

    /// Our reader and the node's own second reader agree on every message
    /// that the node writes.
    #[test]
    fn it_reads_what_the_node_writes() {
        for question in theirs::questions() {
            let (_, data) = sent(question);
            let (ours, other) = (read(&data).unwrap(), read_sent(&data));
            assert_eq!(
                (ours.kind, ours.transaction),
                (other.kind, other.transaction)
            );
            assert_eq!((ours.client, ours.server), (other.client, other.server));
            assert_eq!(ours.address, other.address);
            for n in 0..data.len() {
                // Cut anywhere, it is read or not, and nothing worse.
                let _ = read(&data[..n]);
            }
        }
        assert_eq!(read(&[1, 0, 0]), None);
        assert_eq!(read(&[1, 0, 0, 0, 0, 1, 0, 2, 0]), None);
    }

    /// A question's answer, as both of the node's readers read it, and what
    /// the server did.
    fn asked(
        s: &mut Server,
        question: Question,
    ) -> Option<(aspis_net::dhcp::message::Answer, Did)> {
        let (exchange, data) = sent(question);
        let (answer, did) = s.answer(&read(&data).unwrap())?;
        let read = aspis_net::dhcp::message::read(Some(&exchange), &answer).unwrap();
        assert_eq!(read_answer(Some(&exchange), &answer), Ok(read));
        Some((read, did))
    }

    #[test]
    fn a_lease_from_the_first_question_to_the_last() {
        let mut s = server();
        let name = ServerId::new(&s.name).unwrap();
        let (client, first, second) = (CLIENT, FIRST, Ipv6Addr::from_bits(FIRST.to_bits() + 1));
        let grant = |a: &aspis_net::dhcp::message::Answer| {
            let g = a.group.unwrap();
            assert_eq!((g.t1, g.t2), (30, 48));
            let one = g.grants[0].unwrap();
            assert_eq!((one.preferred, one.valid), (60, 120));
            one.address
        };
        let (a, did) = asked(&mut s, Question::Solicit { client }).unwrap();
        assert_eq!((grant(&a), did), (first, Did::Offered(first)));
        assert_eq!((a.server, a.preference), (name, 0));
        assert_eq!(a.name_servers[0], Some(NAMES));
        assert!(s.leases().is_empty());

        let request = |address| Question::Request {
            client,
            server: name,
            address,
        };
        let renew = |address| Question::Renew {
            client,
            server: name,
            address,
        };
        for _ in 0..2 {
            let (a, did) = asked(&mut s, request(first)).unwrap();
            assert_eq!((grant(&a), did), (first, Did::Granted(first)));
            assert_eq!(s.leases(), [(client.0.to_vec(), first)]);
        }
        for question in [
            renew(first),
            Question::Rebind {
                client,
                address: first,
            },
        ] {
            let (a, did) = asked(&mut s, question).unwrap();
            assert_eq!((grant(&a), did), (first, Did::Extended(first)));
        }
        // It knows no other address of this client's.
        let (a, did) = asked(&mut s, renew(second)).unwrap();
        assert_eq!((a.group.unwrap().status.0, did), (NO_BINDING, Did::Refused));

        // Another node has it, so the client gets the next one.
        let decline = Question::Decline {
            client,
            server: name,
            address: first,
        };
        let (_, did) = asked(&mut s, decline).unwrap();
        assert_eq!(did, Did::Noted(first));
        let (a, _) = asked(&mut s, request(first)).unwrap();
        assert_eq!(grant(&a), second);
        let (a, did) = asked(&mut s, Question::Information).unwrap();
        assert_eq!(
            (a.name_servers[0], a.group, did),
            (Some(NAMES), None, Did::Told)
        );

        // What is for another server isn't answered.
        let server = ServerId::new(&theirs::SERVER).unwrap();
        let address = second;
        for question in [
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
            Question::Decline {
                client,
                server,
                address,
            },
        ] {
            assert_eq!(asked(&mut s, question), None);
        }
    }

    #[test]
    fn a_rogue_offers_first_and_gives_nothing() {
        let mut s = server().rogue();
        let client = CLIENT;
        let (a, did) = asked(&mut s, Question::Solicit { client }).unwrap();
        assert_eq!((a.preference, did), (255, Did::Offered(FIRST)));
        let question = Question::Request {
            client,
            server: a.server,
            address: FIRST,
        };
        for _ in 0..2 {
            let (a, did) = asked(&mut s, question).unwrap();
            let g = a.group.unwrap();
            assert_eq!((g.status.0, g.grants), (NO_ADDRESSES, [None; 8]));
            assert_eq!(did, Did::Refused);
        }
        assert!(s.leases().is_empty());
        assert_eq!(asked(&mut s, Question::Information), None);
    }
}
