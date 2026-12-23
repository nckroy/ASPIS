// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A whole time server, which takes IPv6 packets and gives them: smoltcp's
//! TCP, [`crate::tls`] on it, NTS-KE inside that, and NTP beside it. The
//! last two are [`crate::halves`], written for the tests of `aspis-nts`.
//!
//! [`Plan`] says what it is and what it does wrong. All times are
//! nanoseconds. Whoever has a server passes it the moment, asks when it has
//! something to do ([`TimeServer::due`]), and moves the packets.

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv6Addr;

use aspis_nts::ke::{self, Aead, Way, context, record};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

use crate::halves::{Asked, Header, ke_answer, ke_record, ntp_answer, ntp_time};
use crate::issue;
use crate::tls::{Server, Settings};

/// How far a server gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stops {
    /// It sends nothing at all.
    Dead,
    /// Nothing listens at its port.
    Refuses,
    /// It takes the connection and says nothing.
    Tls,
    /// It breaks the connection off in the middle of the handshake.
    Handshake,
    /// It says nothing once the handshake is over.
    Keys,
    /// It breaks off in the middle of the keys.
    HalfKeys,
    /// It gives keys, and never answers with the time.
    Time,
    /// It answers once.
    SecondTime,
    Never,
}

pub const STOPS: [Stops; 8] = [
    Stops::Dead,
    Stops::Refuses,
    Stops::Tls,
    Stops::Handshake,
    Stops::Keys,
    Stops::HalfKeys,
    Stops::Time,
    Stops::SecondTime,
];

/// What else is wrong with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trick {
    None,
    /// Its certificate has another name, or comes from another root.
    Name,
    Root,
    /// Its certificate isn't valid yet by its own time.
    Dates,
    /// The NTP answers have no good tag.
    Tag,
    /// It says "go away".
    Deny,
    /// It gives an error in place of the keys.
    Error,
    /// It sends octets without end in place of the keys.
    Flood,
}

pub const TRICKS: [Trick; 7] = [
    Trick::Name,
    Trick::Root,
    Trick::Dates,
    Trick::Tag,
    Trick::Deny,
    Trick::Error,
    Trick::Flood,
];

/// What a server is and does.
#[derive(Clone, Debug)]
pub struct Plan {
    pub name: &'static str,
    /// The name of its root, whose certificate [`issue::root`] makes.
    pub root: &'static str,
    pub address: Ipv6Addr,
    /// How far its time is ahead of the true one.
    pub wrong: i128,
    pub stops: Stops,
    pub trick: Trick,
    pub aead: Aead,
    /// The most octets that it hands to TCP at once, and how long it waits
    /// before each such piece.
    pub piece: usize,
    pub pause: u64,
    /// It gives the time at this address and port, and says so.
    pub elsewhere: Option<(Ipv6Addr, u16)>,
}

impl Plan {
    /// One that is right and quick.
    pub fn honest(name: &'static str, root: &'static str, address: Ipv6Addr) -> Plan {
        Plan {
            name,
            root,
            address,
            wrong: 0,
            stops: Stops::Never,
            trick: Trick::None,
            aead: Aead::Siv256,
            piece: usize::MAX,
            pause: 0,
            elsewhere: None,
        }
    }
}

/// smoltcp's network card.
#[derive(Default)]
struct Card {
    into: VecDeque<Vec<u8>>,
    out: Vec<Vec<u8>>,
}

struct Into(Vec<u8>);
struct Out<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Into {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let got = f(&mut packet);
        self.0.push(packet);
        got
    }
}

impl Device for Card {
    type RxToken<'a> = Into;
    type TxToken<'a> = Out<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Into, Out<'_>)> {
        Some((Into(self.into.pop_front()?), Out(&mut self.out)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Out<'_>> {
        Some(Out(&mut self.out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1_280;
        c
    }
}

/// One connection.
struct Conn {
    socket: SocketHandle,
    tls: Server,
    /// What the client said inside TLS.
    asked: Vec<u8>,
    /// What waits to be sent, and when the next piece may go.
    says: VecDeque<u8>,
    next: u64,
    /// All is said.
    done: bool,
}

/// The keys that a cookie stands for.
struct Keys {
    out: Vec<u8>,
    back: Vec<u8>,
}

/// What a server did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Did {
    /// Connections, those whose handshake was finished, and those whose
    /// client got keys.
    pub connections: u32,
    pub handshakes: u32,
    pub keys: u32,
    /// Good questions for the time.
    pub questions: u32,
}

pub struct TimeServer {
    pub plan: Plan,
    pub did: Did,
    dates: issue::Dates,
    card: Card,
    interface: Interface,
    sockets: SocketSet<'static>,
    /// Sockets that nobody uses.
    spare: Vec<Socket<'static>>,
    listens: Option<SocketHandle>,
    conns: Vec<Conn>,
    /// By their first octets.
    cookies: BTreeMap<[u8; 8], Keys>,
    /// The last cookie's number.
    cookie: u64,
}

/// How many connections a server has at once. Each has room for these octets
/// that came, and for those that go.
const SOCKETS: usize = 4;
const ROOM: (usize, usize) = (2_048, 4_096);
/// Its own TLS connections differ by this. A test may have many.
const MOST: usize = 200;

fn socket() -> Socket<'static> {
    let buffer = |len| SocketBuffer::new(&mut vec![0; len].leak()[..]);
    let mut socket = Socket::new(buffer(ROOM.0), buffer(ROOM.1));
    socket.set_nagle_enabled(false);
    // A client that is gone doesn't stay for ever.
    socket.set_timeout(Some(Duration::from_secs(20)));
    socket
}

fn at(now: u64) -> Instant {
    Instant::from_micros((now / 1_000) as i64)
}

impl TimeServer {
    /// A server whose certificate is valid between `dates`.
    pub fn new(plan: Plan, dates: issue::Dates) -> TimeServer {
        let mut card = Card::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = plan.address.to_bits() as u64;
        let mut interface = Interface::new(config, &mut card, at(0));
        interface.update_ip_addrs(|a| {
            let own = IpCidr::new(IpAddress::Ipv6(plan.address), 64);
            a.push(own).expect("room");
        });
        // The way back to every client.
        let routes = interface.routes_mut();
        let router = Ipv6Addr::from_bits(plan.address.to_bits() ^ 0xffff);
        routes.add_default_ipv6_route(router).expect("room");
        TimeServer {
            plan,
            did: Did::default(),
            dates,
            card,
            interface,
            // Without its feature `alloc`, whose crates aren't here, smoltcp
            // borrows its memory. So these stay for the test's whole run.
            sockets: SocketSet::new(&mut Box::leak(Box::new([SocketStorage::EMPTY; SOCKETS]))[..]),
            spare: (0..SOCKETS).map(|_| socket()).collect(),
            listens: None,
            conns: Vec::new(),
            cookies: BTreeMap::new(),
            cookie: 0,
        }
    }

    /// Whether packets for this address are its own.
    pub fn is_at(&self, to: Ipv6Addr) -> bool {
        to == self.plan.address || self.plan.elsewhere.is_some_and(|e| e.0 == to)
    }

    /// A packet with a TCP segment comes, from its IPv6 header on.
    pub fn segment(&mut self, packet: &[u8]) {
        if self.plan.stops != Stops::Dead {
            self.card.into.push_back(packet.to_vec());
        }
    }

    /// Does what there is to do. The packets that it sends.
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        if self.plan.stops == Stops::Dead {
            return Vec::new();
        }
        self.listen();
        self.interface
            .poll(at(now), &mut self.card, &mut self.sockets);
        self.accept(now);
        for i in 0..self.conns.len() {
            self.serve(i, now);
        }
        self.interface
            .poll(at(now), &mut self.card, &mut self.sockets);
        self.conns.retain(|c| {
            let open = self.sockets.get::<Socket<'_>>(c.socket).is_open();
            if !open {
                let smoltcp::socket::Socket::Tcp(socket) = self.sockets.remove(c.socket);
                self.spare.push(socket);
            }
            open
        });
        std::mem::take(&mut self.card.out)
    }

    /// When it has something to do next, if ever.
    pub fn due(&mut self, now: u64) -> Option<u64> {
        let tcp = self.interface.poll_at(at(now), &self.sockets);
        let tcp = tcp.map(|t| t.total_micros() as u64 * 1_000);
        let mut all: Vec<_> = tcp.into_iter().collect();
        for c in &self.conns {
            let room = self.sockets.get::<Socket<'_>>(c.socket).can_send();
            if !c.says.is_empty() && room {
                all.push(c.next);
            }
        }
        all.into_iter().min().map(|due| due.max(now))
    }

    /// One socket waits for the next client.
    fn listen(&mut self) {
        if self.listens.is_some() || self.plan.stops == Stops::Refuses {
            return;
        }
        // With none left, the next client is refused.
        let Some(mut socket) = self.spare.pop() else {
            return;
        };
        socket.listen(ke::PORT).expect("it listens");
        self.listens = Some(self.sockets.add(socket));
    }

    fn accept(&mut self, now: u64) {
        let Some(socket) = self.listens else { return };
        let state = self.sockets.get::<Socket<'_>>(socket).state();
        if state == State::Listen {
            return;
        }
        self.listens = None;
        self.did.connections += 1;
        assert!((self.did.connections as usize) < MOST);
        let Plan {
            name, root, trick, ..
        } = self.plan;
        let (name, root) = match trick {
            Trick::Name => ("somebody.example.test", root),
            Trick::Root => (name, "Somebody Else's Root"),
            _ => (name, root),
        };
        let (from, to) = self.dates;
        let dates = match trick {
            Trick::Dates => (to - 3_600, to),
            _ => (from, to),
        };
        let chain = vec![issue::server(name, root, dates)];
        self.conns.push(Conn {
            socket,
            tls: Server::new(Settings::good(chain), self.did.connections as u8),
            asked: Vec::new(),
            says: VecDeque::new(),
            next: now,
            done: false,
        });
    }

    /// Reads what one client said, and answers it.
    fn serve(&mut self, i: usize, now: u64) {
        let (stops, trick) = (self.plan.stops, self.plan.trick);
        let conn = &mut self.conns[i];
        let socket = self.sockets.get_mut::<Socket<'_>>(conn.socket);
        let mut came = Vec::new();
        while socket.can_recv() {
            let read = socket.recv(|data| (data.len(), data.to_vec()));
            came.extend(read.expect("octets"));
        }
        if stops == Stops::Tls {
            return;
        }
        if !came.is_empty() && !conn.done {
            let was = conn.tls.is_open();
            let good = conn.tls.receive(&came).is_ok();
            let mut answer = conn.tls.send();
            if stops == Stops::Handshake {
                answer.truncate(answer.len() / 2);
                conn.done = true;
            }
            conn.says.extend(answer);
            if !good {
                conn.done = true;
            } else if conn.tls.is_open() && !was {
                self.did.handshakes += 1;
            }
            conn.asked.extend(conn.tls.read());
        }
        let asks = conn.asked == ke::REQUEST && !conn.done;
        if asks && stops > Stops::Keys {
            self.give_keys(i, stops == Stops::HalfKeys, trick);
        }
        self.speak(i, now);
    }

    fn give_keys(&mut self, i: usize, half: bool, trick: Trick) {
        let aead = self.plan.aead;
        let conn = &mut self.conns[i];
        let key = |way| {
            let context = context(aead, way);
            conn.tls.export(ke::LABEL, &context, aead.key_len())
        };
        let (out, back) = (key(Way::Out), key(Way::Back));
        let mut cookies = Vec::new();
        for _ in 0..ke::MAX_COOKIES {
            self.cookie += 1;
            let first = self.cookie.to_be_bytes();
            let (out, back) = (out.clone(), back.clone());
            self.cookies.insert(first, Keys { out, back });
            cookies.push([&first[..], &[0x5c; 92]].concat());
        }
        let mut more = Vec::new();
        if let Some((address, port)) = self.plan.elsewhere {
            more.push(ke_record(record::SERVER, address.to_string().as_bytes()));
            more.push(ke_record(record::PORT, &port.to_be_bytes()));
        }
        let mut answer = match trick {
            Trick::Error => ke_record(record::CRITICAL | record::ERROR, &[0, 2]),
            // Records that nobody knows, for as long as it goes.
            Trick::Flood => ke_record(0x4000, &[0; 60]).repeat(250),
            _ => ke_answer(aead, &cookies, &more),
        };
        if half {
            answer.truncate(answer.len() / 2);
        } else {
            self.did.keys += 1;
        }
        conn.tls.write(&answer);
        conn.tls.close();
        conn.says.extend(conn.tls.send());
        conn.done = true;
    }

    /// Hands the next piece to TCP.
    fn speak(&mut self, i: usize, now: u64) {
        let conn = &mut self.conns[i];
        let socket = self.sockets.get_mut::<Socket<'_>>(conn.socket);
        // One without pauses says all that fits.
        while !conn.says.is_empty() && conn.next <= now && socket.can_send() {
            let piece = conn.says.len().min(self.plan.piece);
            let piece: Vec<u8> = conn.says.iter().take(piece).copied().collect();
            let sent = socket.send_slice(&piece).expect("it is open");
            conn.says.drain(..sent);
            if self.plan.piece != usize::MAX {
                conn.next = now + self.plan.pause;
                break;
            }
        }
        if conn.says.is_empty() && conn.done {
            socket.close();
        }
    }

    /// A question for the time comes to `to`, which has to be its own.
    /// `truth` is the true time in nanoseconds since 1970. Its answer.
    pub fn datagram(&mut self, to: (Ipv6Addr, u16), data: &[u8], truth: i128) -> Option<Vec<u8>> {
        let plan = &self.plan;
        let own = plan.elsewhere.unwrap_or((plan.address, ke::NTP_PORT));
        assert_eq!(to, own, "it asks where it was told to");
        let asked = Asked::read(data);
        // Each cookie is good once.
        let first = asked.cookie.first_chunk().expect("a cookie");
        let keys = self.cookies.remove(first).expect("one that it gave");
        assert!(asked.authentic(plan.aead, &keys.out, data));
        self.did.questions += 1;
        let silent = match plan.stops {
            Stops::Never => false,
            Stops::SecondTime => self.did.questions.is_multiple_of(2),
            _ => true,
        };
        if silent {
            return None;
        }
        let mut header = Header {
            first: 0x24,
            stratum: 1,
            delay: 0x0040,
            dispersion: 0x0080,
            source: *b"PPS\0",
            origin: asked.transmit,
            transmit: ntp_time(truth + plan.wrong),
        };
        let mut back = keys.back;
        match plan.trick {
            Trick::Tag => back[0] ^= 1,
            Trick::Deny => {
                (header.first, header.stratum) = (0xe4, 0);
                header.source = *b"DENY";
            }
            _ => {}
        }
        Some(ntp_answer(plan.aead, &back, &header, &asked.unique))
    }
}
