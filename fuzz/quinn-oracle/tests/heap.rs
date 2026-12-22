// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap one TLS handshake takes (C29). The network server's heap is
//! set from these numbers. `fuzz/gate`'s `quic_heap` has the connection's.
//!
//! It is its own test binary, with one test, so no other test's allocations
//! are counted. The answers are made while nothing is counted, since other
//! servers make them.

#![expect(clippy::duplicate_mod, reason = "node.rs is for each quinn in turn")]

mod common;

use std::sync::Arc;

use aspis_quic::{Fault, Handshake, Identity, MAX_CERTIFICATES, MAX_HANDSHAKE_OCTETS};
use common::net::{Peer, lock};
use common::ours::glue::ALPN;
use zeroize::Zeroizing;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

const KIB: usize = 1024;

/// One end, and what it has allocated.
struct Meter {
    end: Handshake,
    live: usize,
    peak: usize,
    /// What it wrote, which quinn keeps until the peer has it. `live` and
    /// `peak` count it.
    sent: usize,
}

impl Meter {
    fn new(make: impl FnOnce() -> Handshake) -> Self {
        let before = fuzz_alloc::live();
        fuzz_alloc::reset_peak();
        let end = make();
        Self {
            end,
            live: fuzz_alloc::live() - before,
            peak: fuzz_alloc::peak() - before,
            sent: 0,
        }
    }

    fn call<T>(&mut self, call: impl FnOnce(&mut Handshake) -> T) -> T {
        let before = fuzz_alloc::live();
        fuzz_alloc::reset_peak();
        let result = call(&mut self.end);
        self.peak = self.peak.max(self.live + fuzz_alloc::peak() - before);
        self.live = (self.live + fuzz_alloc::live()) - before;
        result
    }

    /// Reads in pieces as packets have them, and answers what is asked.
    fn read(&mut self, octets: &[u8], me: &Peer, them: &Peer) {
        for piece in octets.chunks(1100) {
            self.call(|end| end.read(piece)).expect("a good message");
        }
        while let Some(question) = self.end.status().question {
            // An answer is this end's from here on.
            let before = fuzz_alloc::live();
            let answer = me.answer(&question, them);
            self.live += fuzz_alloc::live() - before;
            // It shares the chain, which the call is to free.
            drop(question);
            self.call(|end| end.answer(answer)).expect("a good answer");
        }
    }

    fn write(&mut self) -> Vec<Vec<u8>> {
        let mut flight = Vec::new();
        loop {
            let mut octets = Vec::new();
            let keys = self.call(|end| end.write(&mut octets));
            self.sent += octets.capacity();
            flight.push(octets);
            if keys.is_none() {
                return flight;
            }
        }
    }
}

fn seed(end: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Peer::seed(end, 1))
}

/// A peer whose chain has `count` issuers of `more` octets each. Here a leaf
/// is only a public key.
fn peer(name: &str, of: &Peer, count: usize, more: usize) -> Arc<Peer> {
    let mut chain = of.chain.clone();
    chain.truncate(1);
    chain.resize(1 + count, vec![1; more]);
    Arc::new(Peer {
        key: Peer::generate(name),
        chain,
    })
}

/// A handshake message.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u32).to_be_bytes();
    [&[kind], &length[1..], body].concat()
}

/// `Certificate` with these certificates and no extensions.
fn certificates(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for certificate in chain {
        list.extend(&(certificate.len() as u32).to_be_bytes()[1..]);
        list.extend(certificate);
        list.extend([0, 0]);
    }
    let length = (list.len() as u32).to_be_bytes();
    message(11, &[&[0], &length[1..], &list].concat())
}

/// A ClientHello that names as many protocols as fit in `octets`, each of
/// one octet.
fn hello_of_protocols(octets: usize) -> Vec<u8> {
    let names = [1, b'x'].repeat(octets.min(0xfff0) / 2);
    let mut body = [&[3, 3][..], &[7; 32], &[0, 0, 2, 0x13, 3, 1, 0]].concat();
    let length = names.len() as u16;
    body.extend((length + 6).to_be_bytes());
    body.extend([0, 16]);
    body.extend((length + 2).to_be_bytes());
    body.extend(length.to_be_bytes());
    body.extend(names);
    message(1, &body)
}

/// A server that has said its part, and waits for the client's certificate.
fn waiting(peer: &Peer, them: &Peer) -> Meter {
    let identity = Arc::new(Identity::new(peer.chain.clone(), ALPN).expect("an identity"));
    let hello = client(them).write().concat();
    let mut server = Meter::new(|| {
        Handshake::server(identity.clone(), seed("server"), vec![2; 100]).expect("a server")
    });
    server.read(&hello, peer, them);
    server.write();
    server
}

fn client(peer: &Peer) -> Meter {
    let identity = Arc::new(Identity::new(peer.chain.clone(), ALPN).expect("an identity"));
    Meter::new(|| Handshake::client(identity, seed("client"), vec![1; 100]).expect("a client"))
}

/// What a stranger gets with messages of very many small parts, which take
/// far more room apart than on the wire. Each is refused before it is taken
/// apart. Before there were limits, 61 KiB of certificates took 1.2 MiB.
fn many_small_parts(a: &Peer, b: &Peer) {
    let mut ends = Vec::new();
    for more in [MAX_CERTIFICATES, 1000, 4000] {
        let mut chain = a.chain[..1].to_vec();
        chain.resize(1 + more, vec![1]);
        let mut server = waiting(b, a);
        let said = server.sent;
        let flight = certificates(&chain);
        let mut pieces = flight.chunks(1100);
        let result = pieces.try_for_each(|p| server.call(|end| end.read(p)).map(drop));
        eprintln!(
            "server, {} small certificates in {} KiB: at most {} KiB",
            more,
            flight.len() / KIB,
            (server.peak - said) / KIB
        );
        ends.push((format!("{more} certificates"), result, server.peak - said));
    }
    for octets in [4 * KIB, 60 * KIB] {
        let mut server = Meter::new(|| {
            let identity = Arc::new(Identity::new(b.chain.clone(), ALPN).expect("an identity"));
            Handshake::server(identity, seed("server"), vec![2; 100]).expect("a server")
        });
        let hello = hello_of_protocols(octets);
        let mut pieces = hello.chunks(1100);
        let result = pieces.try_for_each(|p| server.call(|end| end.read(p)).map(drop));
        eprintln!(
            "server, a hello of {} KiB of protocols: at most {} KiB",
            hello.len() / KIB,
            server.peak / KIB
        );
        ends.push((format!("{octets} of protocols"), result, server.peak));
    }
    for (name, result, peak) in ends {
        assert!(
            matches!(result, Err(Fault::Alert(..))),
            "{name}: {result:?}"
        );
        // What was measured is 97 KiB. All of it is octets as they came.
        assert!(peak <= 107 * KIB, "{name}: {} KiB", peak / KIB);
    }
}

#[test]
fn a_handshake() {
    let _lock = lock();
    let [a, b] = Peer::pair();
    many_small_parts(&a, &b);
    // The most that each may take: what was measured in December 2026, and
    // about a tenth. The last two chains nearly fill MAX_HANDSHAKE_OCTETS.
    for (count, more, most) in [
        (2, 0, 120),
        (2, 6 * KIB, 263),
        (2, 11 * KIB, 363),
        (MAX_CERTIFICATES - 1, 11 * KIB / 4, 363),
    ] {
        let peers = [
            peer("first", &a, count, more.max(1)),
            peer("second", &b, count, more.max(1)),
        ];
        let identity =
            |peer: &Peer| Arc::new(Identity::new(peer.chain.clone(), ALPN).expect("an identity"));
        // An endpoint keeps its own, so it isn't a handshake's.
        let [client_identity, server_identity] = [identity(&peers[0]), identity(&peers[1])];
        let mut client = Meter::new(|| {
            Handshake::client(client_identity.clone(), seed("client"), vec![1; 100])
                .expect("a client")
        });
        let mut server = Meter::new(|| {
            Handshake::server(server_identity.clone(), seed("server"), vec![2; 100])
                .expect("a server")
        });
        for flight in client.write() {
            server.read(&flight, &peers[1], &peers[0]);
        }
        for flight in server.write() {
            client.read(&flight, &peers[0], &peers[1]);
            // The keys go out before the next flight is read.
            if client.end.is_handshaking() {
                assert!(client.write().concat().is_empty());
            }
        }
        for flight in client.write() {
            server.read(&flight, &peers[1], &peers[0]);
        }
        assert!(!client.end.is_handshaking() && !server.end.is_handshaking());
        for (name, end) in [("client", &client), ("server", &server)] {
            eprintln!(
                "{name}, {count} issuers of {} KiB: at most {} KiB, and {} KiB at the end",
                more / KIB,
                end.peak / KIB,
                (end.live - end.sent) / KIB
            );
            assert!(end.peak <= most * KIB, "{name}: over {most} KiB");
        }
    }

    // The most that a peer can make a handshake hold: all it may send, while
    // a question stands.
    let [us, them] = [&b, &a]
        .map(|peer| Arc::new(Identity::new(peer.chain.clone(), ALPN).expect("an identity")));
    let mut client = Meter::new(|| {
        Handshake::client(them.clone(), seed("client"), vec![1; 100]).expect("a client")
    });
    let mut server = Meter::new(|| {
        Handshake::server(us.clone(), seed("server"), vec![2; 100]).expect("a server")
    });
    let hello = client.write().concat();
    server.call(|end| end.read(&hello)).expect("a hello");
    let rest = vec![0; MAX_HANDSHAKE_OCTETS - hello.len()];
    for piece in rest.chunks(1100) {
        server.call(|end| end.read(piece)).expect("room");
    }
    let question = server.end.status().question.expect("a question");
    let before = fuzz_alloc::live();
    let answer = b.answer(&question, &a);
    server.live += fuzz_alloc::live() - before;
    let full = server.peak;
    let fault = server.call(|end| end.answer(answer));
    assert!(matches!(fault, Err(Fault::Alert(..))));
    eprintln!(
        "server, all that a peer may send: {} KiB, and {} KiB when it is read",
        full / KIB,
        server.peak / KIB
    );
    assert!(server.peak <= 363 * KIB, "over 363 KiB");
}
