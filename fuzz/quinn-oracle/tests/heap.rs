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

use aspis_quic::{Fault, Handshake, Identity, MAX_HANDSHAKE_OCTETS};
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

/// A peer whose chain has two issuers of `more` octets each. Here a leaf is
/// only a public key.
fn peer(name: &str, of: &Peer, more: usize) -> Arc<Peer> {
    let mut chain = of.chain.clone();
    chain.truncate(1);
    chain.extend([vec![1; more], vec![2; more]]);
    Arc::new(Peer {
        key: Peer::generate(name),
        chain,
    })
}

#[test]
fn a_handshake() {
    let _lock = lock();
    let [a, b] = Peer::pair();
    // The most that each may take: what was measured in December 2026, and
    // about a tenth. The last chain nearly fills MAX_HANDSHAKE_OCTETS.
    for (more, most) in [(0, 120), (6 * KIB, 265), (12 * KIB, 385), (28 * KIB, 740)] {
        let peers = [
            peer("first", &a, more.max(1)),
            peer("second", &b, more.max(1)),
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
                "{name}, issuers of {} KiB: at most {} KiB, and {} KiB at the end",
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
}
