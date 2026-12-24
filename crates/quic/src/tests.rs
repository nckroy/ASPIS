// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TLS alone, without quinn: two handshakes whose messages the tests hand
//! over, and change on the way.

use std::sync::Arc;

use rustls::crypto::kx::{
    ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup,
};
use rustls::crypto::{CipherSuite, CryptoProvider};
use rustls::server::CipherSuiteSelector;
use rustls::{Error, Tls12CipherSuite, Tls13CipherSuite};
use zeroize::Zeroizing;

use crate::common::net::{Peer, lock};
use crate::common::ours::glue::{ALONE, ALPN};
use crate::provider::{self, NeverAes128};
use crate::seed;
use crate::{
    Answer, Ask, Fault, Handshake, Identity, MAX_CERTIFICATES, MAX_CHAIN_OCTETS,
    MAX_HANDSHAKE_OCTETS, MAX_MESSAGE_OCTETS, Question,
};

const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;
const ACCESS_DENIED: u8 = 49;
const DECODE_ERROR: u8 = 50;
const INTERNAL_ERROR: u8 = 80;
const CERTIFICATE_REQUIRED: u8 = 116;
const NO_APPLICATION_PROTOCOL: u8 = 120;

fn alert<T: std::fmt::Debug>(result: Result<T, Fault>) -> u8 {
    match result {
        Err(Fault::Alert(number, _)) => number,
        other => panic!("not an alert: {other:?}"),
    }
}

/// An end's messages since the last time, those for Initial packets and
/// those for Handshake packets. Taking them gives this end's keys out too.
fn flight(end: &mut Handshake) -> [Vec<u8>; 2] {
    let level = usize::from(end.keys_given().min(1));
    let mut out = [Vec::new(), Vec::new()];
    let mut at = level;
    loop {
        let keys = end.write(&mut out[at]);
        if keys.is_none() {
            return out;
        }
        at = 1;
    }
}

struct Pair {
    client: Handshake,
    server: Handshake,
    peers: [Arc<Peer>; 2],
    /// What each end has said and wasn't handed over yet, the server's
    /// first.
    said: [[Vec<u8>; 2]; 2],
    /// How many octets come at once.
    piece: usize,
    /// Whether questions are answered only after the whole flight.
    late: bool,
}

fn identity(peer: &Peer) -> Identity {
    Identity::new(peer.chain.clone(), ALPN).unwrap()
}

fn seeds(number: u64) -> [Zeroizing<[u8; 32]>; 2] {
    ["client", "server"].map(|end| Zeroizing::new(Peer::seed(end, number)))
}

/// Transport parameters, which TLS only carries.
fn parameters(end: &str) -> Vec<u8> {
    format!("the {end}'s parameters").into_bytes()
}

impl Pair {
    fn new() -> Self {
        Self::of(|client| client, |server| server)
    }

    fn of(
        client: impl FnOnce(Identity) -> Identity,
        server: impl FnOnce(Identity) -> Identity,
    ) -> Self {
        let peers = Peer::pair();
        let [a, b] = seeds(1);
        let ends = (
            Arc::new(client(identity(&peers[0]))),
            Arc::new(server(identity(&peers[1]))),
        );
        Self {
            client: Handshake::client(ends.0, a, parameters("client")).unwrap(),
            server: Handshake::server(ends.1, b, parameters("server")).unwrap(),
            peers,
            said: Default::default(),
            piece: usize::MAX,
            late: false,
        }
    }

    /// Takes what an end has to say, and gives its keys out, as quinn does
    /// after every read.
    fn listen(&mut self, client: bool) {
        let end = if client {
            &mut self.client
        } else {
            &mut self.server
        };
        for (said, more) in self.said[usize::from(client)].iter_mut().zip(flight(end)) {
            said.extend(more);
        }
    }

    fn answer(&self, of_client: bool, question: &Question) -> Answer {
        let [a, b] = &self.peers;
        let (me, them) = if of_client { (a, b) } else { (b, a) };
        me.answer(question, them)
    }

    /// Everything that an end has said since the last time.
    fn take(&mut self, client: bool) -> [Vec<u8>; 2] {
        self.listen(client);
        std::mem::take(&mut self.said[usize::from(client)])
    }

    /// Answers an end's questions until it has none.
    fn settle(&mut self, client: bool) -> Result<(), Fault> {
        for _ in 0..4 {
            let end = if client { &self.client } else { &self.server };
            let Some(question) = end.status().question else {
                return Ok(());
            };
            let answer = self.answer(client, &question);
            let end = if client {
                &mut self.client
            } else {
                &mut self.server
            };
            end.answer(answer)?;
        }
        panic!("questions without end");
    }

    /// Hands a flight over, one kind of packet after the other.
    fn give(&mut self, to_client: bool, flight: &[Vec<u8>; 2]) -> Result<(), Fault> {
        let piece = self.piece;
        for octets in flight.iter().flat_map(|part| part.chunks(piece)) {
            let end = if to_client {
                &mut self.client
            } else {
                &mut self.server
            };
            end.read(octets)?;
            if !self.late {
                self.settle(to_client)?;
            }
            self.listen(to_client);
        }
        self.settle(to_client)?;
        Ok(())
    }

    /// A whole handshake. `before` may change an end before it gets a flight:
    /// the client, or else the server.
    fn run_with(&mut self, mut before: impl FnMut(&mut Self, bool)) -> Result<(), Fault> {
        for round in 0..6 {
            let from_client = round % 2 == 0;
            let messages = self.take(from_client);
            before(self, !from_client);
            self.give(!from_client, &messages)?;
            if self.complete() {
                return Ok(());
            }
        }
        Err(Fault::Protocol("no end".into()))
    }

    /// A whole handshake. `change` sees each flight on its way: from the
    /// client or not, and the messages.
    fn run(&mut self, mut change: impl FnMut(bool, &mut [Vec<u8>; 2])) -> Result<(), Fault> {
        for round in 0..6 {
            let from_client = round % 2 == 0;
            let mut messages = self.take(from_client);
            change(from_client, &mut messages);
            self.give(!from_client, &messages)?;
            if self.complete() {
                return Ok(());
            }
        }
        Err(Fault::Protocol("no end".into()))
    }

    fn complete(&self) -> bool {
        !self.client.is_handshaking() && !self.server.is_handshaking()
    }
}

/// Replaces `from`, which must be there once, with `to`.
fn replace(octets: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut found = octets.windows(from.len()).enumerate();
    let at = found.find(|(_, w)| *w == from).expect("the octets").0;
    assert!(found.all(|(_, w)| w != from), "the octets are there twice");
    octets[at..at + to.len()].copy_from_slice(to);
}

#[test]
fn a_handshake_completes_and_tells_who_is_there() {
    let _lock = lock();
    let mut pair = Pair::new();
    let mut asked = Vec::new();
    // What each end asks, in order.
    let hello = pair.take(true);
    pair.server.read(&hello[0]).unwrap();
    asked.push(pair.server.status().question.unwrap());
    pair.settle(false).unwrap();
    let answer = pair.take(false);
    pair.client.read(&answer[0]).unwrap();
    assert_eq!(pair.take(true), [vec![], vec![]]);
    pair.client.read(&answer[1]).unwrap();
    asked.push(pair.client.status().question.unwrap());
    let verdict = pair.answer(true, &asked[1]);
    assert_eq!(pair.client.answer(verdict), Ok(true));
    asked.push(pair.client.status().question.unwrap());
    pair.settle(true).unwrap();
    assert!(!pair.client.is_handshaking() && pair.server.is_handshaking());
    let last = pair.take(true);
    pair.server.read(&last[1]).unwrap();
    asked.push(pair.server.status().question.unwrap());
    pair.settle(false).unwrap();
    assert!(pair.complete());

    let kinds = asked.iter().map(|q| match &q.ask {
        Ask::Signature { .. } => None,
        Ask::Verdict { chain } => Some(chain.to_vec()),
    });
    let [a, b] = [&pair.peers[0].chain, &pair.peers[1].chain];
    let expected = [None, Some(b.clone()), None, Some(a.clone())];
    assert_eq!(kinds.collect::<Vec<_>>(), expected);
    // The chain that each approved is the one it talks to.
    assert_eq!(pair.client.peer(), Some(asked[1].id));
    assert_eq!(pair.server.peer(), Some(asked[3].id));
    for end in [&pair.client, &pair.server] {
        assert_eq!(end.status().alpn.as_deref(), Some(ALPN));
        assert_eq!(end.status().question, None);
    }
    let theirs = [&pair.client, &pair.server].map(|e| e.peer_parameters().map(<[u8]>::to_vec));
    let expected = [parameters("server"), parameters("client")].map(Some);
    assert_eq!(theirs, expected);
    // The same exporter, and keys for the next update.
    let mut secrets = [[0; 32], [1; 32]];
    pair.client.export(&mut secrets[0], b"EXPORTER-x", b"y");
    pair.server.export(&mut secrets[1], b"EXPORTER-x", b"y");
    assert_eq!(secrets[0], secrets[1]);
    assert!(pair.client.next_keys().is_some() && pair.server.next_keys().is_some());
    assert!(seed::is_clear());
}

/// Unproven thing (b) of the plan: rustls draws its randomness in a fixed
/// order, so the same seed and the same octets give the same octets.
#[test]
fn the_same_seed_gives_the_same_octets() {
    let _lock = lock();
    let record = |ends: u64| {
        let mut pair = Pair::new();
        let [a, b] = seeds(ends);
        let [first, second] = pair.peers.clone();
        let ends = [Arc::new(identity(&first)), Arc::new(identity(&second))];
        pair.client = Handshake::client(ends[0].clone(), a, parameters("client")).unwrap();
        pair.server = Handshake::server(ends[1].clone(), b, parameters("server")).unwrap();
        let mut wire = Vec::new();
        pair.run(|_, messages| wire.push(messages.clone())).unwrap();
        wire
    };
    let first = record(1);
    assert_eq!(first.iter().flatten().filter(|m| !m.is_empty()).count(), 4);
    assert_eq!(record(1), first);
    let other = record(2);
    assert_ne!(other[0], first[0]);
    assert_ne!(other[1], first[1]);
}

/// QUIC cuts messages where it likes, and more may come while a question
/// stands.
#[test]
fn messages_come_in_pieces_of_any_size() {
    let _lock = lock();
    let mut pair = Pair::new();
    let mut whole = Vec::new();
    pair.run(|_, m| whole.push(m.clone())).unwrap();
    for piece in [1, 5, 700] {
        for late in [false, true] {
            let mut pair = Pair::new();
            (pair.piece, pair.late) = (piece, late);
            let mut wire = Vec::new();
            pair.run(|_, m| wire.push(m.clone())).unwrap();
            assert_eq!(wire, whole, "{piece} {late}");
        }
    }
}

// ---- What is refused ----------------------------------------------------------

/// A server's choice: the first of its own that the client has.
#[derive(Debug)]
struct Picks(CipherSuite);

impl CipherSuiteSelector for Picks {
    fn select_tls12_cipher_suite(
        &self,
        _: &mut dyn Iterator<Item = &'static Tls12CipherSuite>,
        _: &[&'static Tls12CipherSuite],
    ) -> Option<&'static Tls12CipherSuite> {
        None
    }
    fn select_tls13_cipher_suite(
        &self,
        mut client: &mut dyn Iterator<Item = &'static Tls13CipherSuite>,
        _: &[&'static Tls13CipherSuite],
    ) -> Option<&'static Tls13CipherSuite> {
        Iterator::find(&mut client, |suite| suite.common.suite == self.0)
    }
}

/// A peer's list of ciphers.
fn suites(list: &'static [&'static Tls13CipherSuite]) -> CryptoProvider {
    CryptoProvider {
        tls13_cipher_suites: list.into(),
        ..provider::provider()
    }
}

/// AES-128-GCM may be on the list, and no connection uses it: whatever a
/// client lists, and whatever a server picks (ADR 0069, rule 6, as the
/// project owner decided on 2026-12-22).
#[test]
fn no_connection_uses_aes_128_gcm() {
    use provider::{CHACHA20_POLY1305 as CHACHA, INITIAL_ONLY_AES_128_GCM as AES};
    let _lock = lock();

    // It is the last on our list.
    let hello = flight(&mut Pair::new().client);
    let list = [0x00, 0x04, 0x13, 0x03, 0x13, 0x01, 0x01, 0x00];
    assert_eq!(hello[0].windows(8).filter(|w| *w == list).count(), 1);
    const { assert!(provider::LIST_AES_128_GCM) };

    // A client that prefers it gets the other.
    static AES_FIRST: &[&Tls13CipherSuite] = &[&AES, &CHACHA];
    let mut pair = Pair::of(|c| c.with(suites(AES_FIRST), &NeverAes128), |s| s);
    pair.run(|from_client, messages| {
        if !from_client && !messages[0].is_empty() {
            assert_eq!(suite_of(&messages[0]), [0x13, 0x03]);
        }
    })
    .unwrap();

    // One that has nothing else gets no connection.
    static ONLY_AES: &[&Tls13CipherSuite] = &[&AES];
    let mut pair = Pair::of(|c| c.with(suites(ONLY_AES), &NeverAes128), |s| s);
    assert_eq!(alert(pair.run(|_, _| ())), HANDSHAKE_FAILURE);
    assert_eq!(pair.take(false), [vec![], vec![]]);

    // Even if our server picked it, it wouldn't go on.
    static PICKS: Picks = Picks(CipherSuite::TLS13_AES_128_GCM_SHA256);
    let picks = |s: Identity| s.with(provider::provider(), &PICKS);
    let mut pair = Pair::of(|c| c, picks);
    assert_eq!(alert(pair.run(|_, _| ())), HANDSHAKE_FAILURE);
    assert_eq!(pair.take(false), [vec![], vec![]]);

    // And a server that picks it loses our client, which gives out no keys.
    let mut pair = Pair::new();
    let result = pair.run(|from_client, messages| {
        if !from_client {
            let at = suite_at(&messages[0]);
            messages[0][at..at + 2].copy_from_slice(&[0x13, 0x01]);
        }
    });
    assert_eq!(alert(result), HANDSHAKE_FAILURE);
    assert_eq!(pair.client.keys_given(), 0);
    assert_eq!(pair.take(true), [vec![], vec![]]);
    assert!(seed::is_clear());
}

/// Where a ServerHello has its cipher: after the type, the length, the
/// version, the random octets and an empty session ID.
fn suite_at(server_hello: &[u8]) -> usize {
    assert_eq!((server_hello[0], server_hello[38]), (2, 0));
    39
}
fn suite_of(server_hello: &[u8]) -> [u8; 2] {
    let at = suite_at(server_hello);
    [server_hello[at], server_hello[at + 1]]
}

/// Every other number that a peer could pick for the cipher, the group and
/// the signature.
#[test]
fn a_server_can_pick_nothing_that_was_not_offered() {
    let _lock = lock();
    // AES-256-GCM, AES-128-CCM, AES-128-CCM-8, a TLS 1.2 suite, none.
    for suite in [
        [0x13, 0x02],
        [0x13, 0x04],
        [0x13, 0x05],
        [0xcc, 0xa9],
        [0, 0],
    ] {
        let mut pair = Pair::new();
        let result = pair.run(|from_client, messages| {
            if !from_client {
                let at = suite_at(&messages[0]);
                messages[0][at..at + 2].copy_from_slice(&suite);
            }
        });
        assert!(result.is_err(), "{suite:x?}");
        assert!(pair.client.is_handshaking());
    }
    // X25519, P-256, ML-KEM-768, P-256 with ML-KEM-768, P-384 with
    // ML-KEM-1024.
    for group in [0x001d_u16, 0x0017, 0x0201, 0x11eb, 0x11ed] {
        let mut pair = Pair::new();
        let result = pair.run(|from_client, messages| {
            if !from_client {
                let [a, b] = group.to_be_bytes();
                // The key share's extension: its number, and its length.
                let share = [0x00, 0x33, 0x04, 0x64, 0x11, 0xec, 0x04, 0x60];
                let other = [0x00, 0x33, 0x04, 0x64, a, b, 0x04, 0x60];
                replace(&mut messages[0], &share, &other);
            }
        });
        assert_eq!(alert(result), ILLEGAL_PARAMETER, "{group:x}");
    }
    // An older version of TLS.
    let mut pair = Pair::new();
    let result = pair.run(|from_client, messages| {
        if !from_client {
            replace(
                &mut messages[0],
                &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04],
                &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x03],
            );
        }
    });
    assert!(result.is_err());
}

/// Ed25519, RSA-PSS of three kinds, ECDSA, ML-DSA-65 alone, and the next
/// number after ours.
const OTHER_SCHEMES: [u16; 7] = [0x0807, 0x0804, 0x0809, 0x0806, 0x0403, 0x0905, 0xfe11];

/// A signature under another number is refused, in the server's
/// CertificateVerify and in the client's.
#[test]
fn a_signature_of_another_kind_is_refused() {
    let _lock = lock();
    for of_client in [false, true] {
        for scheme in OTHER_SCHEMES {
            let mut pair = Pair::new();
            let result = pair.run(|from_client, messages| {
                if from_client == of_client && !messages[1].is_empty() {
                    let [a, b] = scheme.to_be_bytes();
                    let length = aspis_crypto::composite::SIGNATURE_LEN as u16;
                    let [c, d] = length.to_be_bytes();
                    replace(&mut messages[1], &[0xfe, 0x10, c, d], &[a, b, c, d]);
                }
            });
            assert!(result.is_err(), "{scheme:x} {of_client}");
            assert!(!pair.complete());
        }
    }
    // A client that takes none of ours gets no signature.
    for scheme in OTHER_SCHEMES {
        let mut pair = Pair::new();
        let result = pair.run(|from_client, messages| {
            if from_client && !messages[0].is_empty() {
                let [a, b] = scheme.to_be_bytes();
                let ours = [0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0xfe, 0x10];
                let other = [0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, a, b];
                replace(&mut messages[0], &ours, &other);
            }
        });
        assert_eq!(alert(result), HANDSHAKE_FAILURE, "{scheme:x}");
    }
}

/// A group that only this test has: the number of ML-KEM-768 alone, and no
/// secret.
#[derive(Debug)]
struct Weak;

impl ActiveKeyExchange for Weak {
    fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&[0; 32][..]))
    }
    fn pub_key(&self) -> &[u8] {
        &[9; 32]
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

impl SupportedKxGroup for Weak {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        Ok(StartedKeyExchange::Single(Box::new(Self)))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

/// ML-KEM-768 alone gives no connection. A client that would rather have it,
/// and has ours too, is asked again for ours (HelloRetryRequest), and that
/// handshake is replayed as any other.
#[test]
fn a_client_without_our_group_is_refused() {
    static WEAK: Weak = Weak;
    let _lock = lock();
    static ALONE: [&dyn SupportedKxGroup; 1] = [&WEAK];
    static FIRST: [&dyn SupportedKxGroup; 2] = [&WEAK, &provider::X25519MlKem768];
    let groups = |list: &'static [&'static dyn SupportedKxGroup]| CryptoProvider {
        kx_groups: list.into(),
        ..provider::provider()
    };
    let mut pair = Pair::of(|c| c.with(groups(&ALONE), &NeverAes128), |s| s);
    assert_eq!(alert(pair.run(|_, _| ())), HANDSHAKE_FAILURE);

    let both = groups(&FIRST);
    for piece in [usize::MAX, 5] {
        let both = both.clone();
        let mut pair = Pair::of(|c| c.with(both, &NeverAes128), |s| s);
        (pair.piece, pair.late) = (piece, true);
        let mut flights = 0;
        pair.run(|_, _| flights += 1).unwrap();
        // One more each way than without it.
        assert_eq!(flights, 5);
    }
}

#[test]
fn both_ends_must_name_the_same_protocol() {
    let _lock = lock();
    for of_client in [true, false] {
        let mut pair = Pair::new();
        let result = pair.run(|from_client, messages| {
            let part = usize::from(!from_client);
            if from_client == of_client && !messages[part].is_empty() {
                replace(&mut messages[part], ALPN, b"aspis-rpc/2");
            }
        });
        let number = alert(result);
        if of_client {
            assert_eq!(number, NO_APPLICATION_PROTOCOL);
        }
        assert!(!pair.complete());
    }
}

// ---- A protocol in which the server alone shows certificates ------------------

/// A server that talks both, and a client that shows no certificate.
fn stranger() -> Pair {
    let shows = Peer::three();
    let both = |i: Identity| i.with_server_alone(shows.chain.clone(), ALONE).unwrap();
    let mut pair = Pair::of(|_| Identity::none(ALONE), both);
    pair.peers[1] = shows;
    pair
}

#[test]
fn a_client_without_certificates_sees_the_servers_three() {
    let _lock = lock();
    for piece in [usize::MAX, 700, 1] {
        let mut pair = stranger();
        (pair.piece, pair.late) = (piece, piece == 700);
        let hello = pair.take(true);
        // The ClientHello alone costs one run, in however many pieces.
        let mut asks = Vec::new();
        for octets in hello[0].chunks(piece.min(hello[0].len())) {
            assert_eq!(pair.server.status().question, None);
            assert_eq!(pair.server.status().alpn, None);
            assert_eq!(pair.server.runs(), Some(0));
            pair.server.read(octets).unwrap();
        }
        assert_eq!(pair.server.runs(), Some(1));
        assert_eq!(pair.server.status().alpn.as_deref(), Some(ALONE));
        let sign = pair.server.status().question.unwrap();
        assert!(matches!(sign.ask, Ask::Signature { .. }));
        pair.settle(false).unwrap();
        let answer = pair.take(false);
        for octets in answer.iter().flat_map(|part| part.chunks(piece)) {
            pair.client.read(octets).unwrap();
            pair.listen(true);
            asks.extend(pair.client.status().question);
        }
        asks.dedup();
        let [verdict] = &asks[..] else {
            panic!("{} questions", asks.len());
        };
        let Ask::Verdict { chain } = &verdict.ask else {
            panic!("a client without a key was asked to sign");
        };
        assert_eq!(chain[..], pair.peers[1].chain[..]);
        assert_eq!(chain.len(), 3);
        // The verdict is all that the client is asked.
        pair.client.answer(pair.answer(true, verdict)).unwrap();
        assert!(!pair.client.is_handshaking());
        let last = pair.take(true);
        pair.give(false, &last).unwrap();
        assert!(pair.complete());
        assert_eq!(pair.client.peer(), Some(verdict.id));
        assert_eq!(pair.server.peer(), None);
        for end in [&pair.client, &pair.server] {
            assert_eq!(end.status().alpn.as_deref(), Some(ALONE));
        }
    }
    assert!(seed::is_clear());
}

/// The same server shows its own two in calls between nodes, and wants the
/// client's.
#[test]
fn a_server_of_both_protocols_still_wants_a_nodes_certificates() {
    let _lock = lock();
    let shows = Peer::three();
    let both = |i: Identity| i.with_server_alone(shows.chain.clone(), ALONE).unwrap();
    let mut pair = Pair::of(|c| c, both);
    pair.run(|_, _| ()).unwrap();
    assert!(pair.client.peer().is_some() && pair.server.peer().is_some());

    // One that shows none isn't let in under that name, and one that only
    // talks the first knows no other.
    let mut pair = Pair::of(|_| Identity::none(ALPN), both);
    assert_eq!(alert(pair.run(|_, _| ())), CERTIFICATE_REQUIRED);
    assert!(pair.server.is_handshaking());
    let mut pair = Pair::of(|_| Identity::none(ALONE), |s| s);
    assert_eq!(alert(pair.run(|_, _| ())), NO_APPLICATION_PROTOCOL);
    // Nor can a node without certificates serve anybody.
    let mut pair = Pair::of(|_| Identity::none(ALONE), |_| Identity::none(ALONE));
    assert_eq!(alert(pair.run(|_, _| ())), INTERNAL_ERROR);
}

/// A client with certificates isn't asked for them.
#[test]
fn a_server_alone_asks_for_nothing() {
    let _lock = lock();
    let mut pair = stranger();
    let certified = Identity::new(Peer::pair()[0].chain.clone(), ALONE).unwrap();
    let seed = seeds(1)[0].clone();
    let client = Handshake::client(Arc::new(certified), seed, parameters("client"));
    pair.client = client.unwrap();
    pair.run(|_, _| ()).unwrap();
    assert_eq!(pair.server.peer(), None);
}

/// A ClientHello whose list of protocols is another.
fn offering(hello: &[u8], names: &[&[u8]]) -> Vec<u8> {
    let short = |n: usize| (n as u16).to_be_bytes();
    let extension = |names: &[&[u8]]| {
        let list = names.iter().map(|n| [&[n.len() as u8], *n].concat());
        let list = list.collect::<Vec<_>>().concat();
        let value = [&short(list.len())[..], &list].concat();
        [&[0, 16][..], &short(value.len()), &value].concat()
    };
    let was = extension(&[ALONE]);
    let at = hello.windows(was.len()).position(|w| w == was).unwrap();
    let new = match names {
        [] => Vec::new(),
        names => extension(names),
    };
    let mut out = [&hello[..at], &new, &hello[at + was.len()..]].concat();
    // The lengths of the message and of its extensions. A session ID, one
    // suite list and one compression method come before those.
    let session = usize::from(out[4 + 34]);
    let suites = 4 + 35 + session;
    let len = usize::from(u16::from_be_bytes([out[suites], out[suites + 1]]));
    let extensions = suites + 2 + len + 2;
    let rest = short(out.len() - extensions - 2);
    out[extensions..extensions + 2].copy_from_slice(&rest);
    let whole = (out.len() as u32 - 4).to_be_bytes();
    out[1..4].copy_from_slice(&whole[1..]);
    out
}

#[test]
fn a_client_names_one_protocol() {
    let _lock = lock();
    let cases: [&[&[u8]]; 7] = [
        &[],
        &[b""],
        &[ALONE, ALPN],
        &[ALPN, ALONE],
        &[ALONE, ALONE],
        &[ALONE, b"h3"],
        &[b"aspis-enroll/2"],
    ];
    for names in cases {
        let mut pair = stranger();
        let hello = offering(&pair.take(true)[0], names);
        let result = pair.server.read(&hello).map(drop);
        assert_eq!(alert(result), NO_APPLICATION_PROTOCOL, "{names:?}");
        assert_eq!(pair.take(false), [vec![], vec![]]);
    }
    // The change itself is no reason to refuse it.
    let mut pair = stranger();
    let hello = offering(&pair.take(true)[0], &[ALONE]);
    assert_eq!(pair.server.read(&hello), Ok(true));
    // Whatever isn't a ClientHello ends it as soon as it says so.
    let mut pair = stranger();
    assert_eq!(alert(pair.server.read(&[2, 0, 0, 9])), UNEXPECTED_MESSAGE);
    let mut pair = stranger();
    let short = [&[1, 0, 0, 40][..], &[3; 40]].concat();
    assert_eq!(alert(pair.server.read(&short)), DECODE_ERROR);
}

/// After a HelloRetryRequest the client says it all again. It can't change
/// the protocol then, after which the server has chosen what it asks.
#[test]
fn a_second_client_hello_names_the_same_protocol() {
    static WEAK: Weak = Weak;
    static FIRST: [&dyn SupportedKxGroup; 2] = [&WEAK, &provider::X25519MlKem768];
    let _lock = lock();
    let with = |change: Option<&'static [&'static [u8]]>| {
        let groups = CryptoProvider {
            kx_groups: (&FIRST[..]).into(),
            ..provider::provider()
        };
        let mut pair = stranger();
        let client = Identity::none(ALONE).with(groups, &NeverAes128);
        let seed = seeds(1)[0].clone();
        pair.client = Handshake::client(Arc::new(client), seed, parameters("client")).unwrap();
        let mut hellos = 0;
        let result = pair.run(|from_client, messages| {
            if from_client && !messages[0].is_empty() {
                hellos += 1;
                if let Some(names) = change.filter(|_| hellos == 2) {
                    messages[0] = offering(&messages[0], names);
                }
            }
        });
        assert_eq!(hellos, 2);
        result
    };
    with(None).unwrap();
    for names in [&[ALPN][..], &[ALONE, ALPN], &[]] {
        assert_eq!(alert(with(Some(names))), NO_APPLICATION_PROTOCOL);
    }
}

/// The most that a server shows alone gets through a client's limits, and
/// one octet more is refused where the server is set up.
#[test]
fn the_longest_chain_fits_the_handshake() {
    let _lock = lock();
    let mut pair = stranger();
    let mut chain = pair.peers[1].chain.clone();
    let rest = MAX_CHAIN_OCTETS - chain[0].len() - chain[1].len();
    chain[2] = vec![7; rest];
    let own = Peer::pair()[1].clone();
    let identity = |chain| identity(&own).with_server_alone(chain, ALONE);
    let server = Arc::new(identity(chain.clone()).unwrap());
    pair.server = Handshake::server(server, seeds(1)[1].clone(), parameters("server")).unwrap();
    pair.peers[1] = Arc::new(Peer {
        key: Peer::generate("second"),
        chain: chain.clone(),
    });
    let mut most = 0;
    let sent = |messages: &[Vec<u8>; 2]| messages.iter().map(Vec::len).sum::<usize>();
    pair.run(|_, messages| most = most.max(sent(messages)))
        .unwrap();
    assert!(
        most > MAX_CHAIN_OCTETS && most <= MAX_HANDSHAKE_OCTETS - 1024,
        "{most}"
    );
    chain[2].push(7);
    assert!(identity(chain).is_none());
}

/// Every message is under the handshake's hash, so no change to one of them
/// leads to a connection.
#[test]
fn a_changed_octet_ends_the_handshake() {
    let _lock = lock();
    let mut lengths = Vec::new();
    Pair::new()
        .run(|_, m| lengths.push(m.clone().map(|m| m.len())))
        .unwrap();
    let total: usize = lengths.iter().flatten().sum();
    let mut at = 0;
    let mut changes = 0;
    while at < total {
        let mut left = at;
        let mut pair = Pair::new();
        let result = pair.run(|_, messages| {
            for octet in messages.iter_mut().flatten() {
                if left == 0 {
                    *octet ^= 1;
                }
                left = left.wrapping_sub(1);
            }
        });
        assert!(result.is_err(), "octet {at} of {total}");
        assert!(!pair.complete());
        changes += 1;
        at += 211;
    }
    assert!(changes > 50, "{changes}");
    assert!(seed::is_clear());
}

// ---- RUSTSEC-2026-0285 ----------------------------------------------------------

/// A server's EncryptedExtensions without any, which anyone can write.
const FORGED_EXTENSIONS: [u8; 6] = [8, 0, 0, 2, 0, 0];

/// RUSTSEC-2026-0285: a message in clear, behind the ServerHello, where only
/// one under the Handshake keys may come. It is refused if both come in one
/// piece, which is rustls's check, and in two, which is ours.
#[test]
fn a_message_before_the_change_of_keys_is_refused() {
    let _lock = lock();
    for (cut, forged) in [(false, 6), (true, 6), (false, 3), (true, 3), (true, 1)] {
        let mut pair = Pair::new();
        let hello = pair.take(true);
        pair.server.read(&hello[0]).unwrap();
        pair.settle(false).unwrap();
        let [server_hello, _] = pair.take(false);
        let forged = &FORGED_EXTENSIONS[..forged];
        let result = if cut {
            assert_eq!(pair.client.read(&server_hello), Ok(false));
            // quinn has no new keys yet, so this came in an Initial packet.
            pair.client.read(forged)
        } else {
            pair.client.read(&[&server_hello, forged].concat())
        };
        assert_eq!(alert(result), UNEXPECTED_MESSAGE, "{cut} {forged:?}");
        // It says nothing more, and gives out no keys.
        assert_eq!(pair.take(true), [vec![], vec![]]);
        assert_eq!(pair.client.keys_given(), 0);
        assert!(pair.client.read(&[0]).is_err());
    }
}

/// The same for a message that begins under one key and ends under the next.
#[test]
fn a_message_over_two_keys_is_refused() {
    let _lock = lock();
    // To the client: the genuine EncryptedExtensions, cut.
    let mut pair = Pair::new();
    let hello = pair.take(true);
    pair.server.read(&hello[0]).unwrap();
    pair.settle(false).unwrap();
    let [server_hello, rest] = pair.take(false);
    let first = pair.client.read(&[&server_hello[..], &rest[..2]].concat());
    assert_eq!(alert(first), UNEXPECTED_MESSAGE);

    // To the server: the start of a message behind the ClientHello.
    for cut in [false, true] {
        let mut pair = Pair::new();
        let [hello, _] = pair.take(true);
        let result = if cut {
            pair.server.read(&hello).unwrap();
            pair.settle(false).unwrap();
            pair.server.read(&[11, 0])
        } else {
            let read = pair.server.read(&[&hello[..], &[11, 0]].concat());
            read.and_then(|_| pair.settle(false).map(|()| true))
        };
        assert_eq!(alert(result), UNEXPECTED_MESSAGE, "{cut}");
    }

    // Behind either end's Finished.
    let mut pair = Pair::new();
    let result = pair.run(|from_client, messages| {
        if !from_client {
            messages[1].push(4);
        }
    });
    assert!(result.is_err());
    assert!(pair.client.is_handshaking());
    let mut pair = Pair::new();
    let result = pair.run(|from_client, messages| {
        if from_client && !messages[1].is_empty() {
            messages[1].push(4);
        }
    });
    assert!(result.is_err());
    assert!(pair.server.is_handshaking());

    // And after it, from either end.
    let mut pair = Pair::new();
    pair.run(|_, _| ()).unwrap();
    assert_eq!(alert(pair.server.read(&[4, 0, 0])), UNEXPECTED_MESSAGE);
    // The start of a ticket, which rustls would keep until its end came.
    assert_eq!(alert(pair.client.read(&[4, 0, 0])), UNEXPECTED_MESSAGE);
}

// ---- Questions and answers ------------------------------------------------------

/// A server's handshake that waits for its signature.
fn asking() -> (Pair, Question) {
    let mut pair = Pair::new();
    let hello = pair.take(true);
    assert_eq!(pair.server.read(&hello[0]), Ok(true));
    let status = pair.server.status();
    assert_eq!(status.alpn.as_deref(), Some(ALPN));
    (pair, status.question.unwrap())
}

#[test]
fn an_answer_to_another_question_changes_nothing() {
    let _lock = lock();
    let (mut pair, question) = asking();
    let mut other = question.id;
    other[31] ^= 1;
    assert_eq!(
        pair.server.answer(Answer::Refused { question: other }),
        Ok(false)
    );
    assert_eq!(pair.server.status().question, Some(question.clone()));
    let answer = || pair_answer(&question);
    // It has nothing to tell but that nothing is asked any more.
    assert_eq!(pair.server.answer(answer()), Ok(false));
    assert_eq!(pair.server.status().question, None);
    assert_eq!(pair.server.runs(), Some(2));
    // Twice, and after the end.
    assert_eq!(pair.server.answer(answer()), Ok(false));
    let messages = pair.take(false);
    pair.give(true, &messages).unwrap();
    let last = pair.take(true);
    pair.give(false, &last).unwrap();
    assert!(pair.complete());
    assert_eq!(pair.server.answer(answer()), Ok(false));
}

fn pair_answer(question: &Question) -> Answer {
    let [a, b] = Peer::pair();
    b.answer(question, &a)
}

#[test]
fn a_refusal_ends_the_handshake() {
    let _lock = lock();
    let (mut pair, question) = asking();
    let refused = Answer::Refused {
        question: question.id,
    };
    assert_eq!(alert(pair.server.answer(refused)), 80);
    assert_eq!(pair.server.answer(pair_answer(&question)), Ok(false));

    let mut pair = Pair::new();
    let hello = pair.take(true);
    pair.give(false, &hello).unwrap();
    let [server_hello, rest] = pair.take(false);
    pair.client.read(&server_hello).unwrap();
    pair.take(true);
    pair.client.read(&rest).unwrap();
    let question = pair.client.status().question.unwrap();
    let refused = Answer::Refused {
        question: question.id,
    };
    assert_eq!(alert(pair.client.answer(refused)), ACCESS_DENIED);
    assert_eq!(pair.take(true), [vec![], vec![]]);
}

#[test]
fn a_wrong_answer_ends_the_handshake() {
    let _lock = lock();
    // A signature of another length.
    let (mut pair, question) = asking();
    let short = Answer::Signature {
        question: question.id,
        signature: vec![0; 64],
    };
    assert_eq!(alert(pair.server.answer(short)), 80);

    // An approval where a signature belongs.
    let (mut pair, question) = asking();
    let approved = Answer::Approved {
        question: question.id,
        key: pair.peers[0].key.verifying_key().clone(),
    };
    assert_eq!(alert(pair.server.answer(approved)), 80);

    // A signature by another key: the peer refuses it.
    let (mut pair, question) = asking();
    let [other, them] = pair.peers.clone();
    pair.server.answer(other.answer(&question, &them)).unwrap();
    let messages = pair.take(false);
    assert_eq!(alert(pair.give(true, &messages)), 51);

    // A chain approved with a key that isn't the peer's.
    let mut pair = Pair::new();
    let hello = pair.take(true);
    pair.give(false, &hello).unwrap();
    let [server_hello, rest] = pair.take(false);
    pair.client.read(&server_hello).unwrap();
    pair.take(true);
    pair.client.read(&rest).unwrap();
    let approved = Answer::Approved {
        question: pair.client.status().question.unwrap().id,
        key: pair.peers[0].key.verifying_key().clone(),
    };
    assert_eq!(alert(pair.client.answer(approved)), 51);
}

/// The verifier takes the chain that was approved, and no other.
#[test]
fn an_approval_is_for_one_chain() {
    use crate::ask::{Asked, Outbox, chain_id};
    use crate::verify::{Approved, Verifier};
    use rustls::client::danger::{ServerIdentity, ServerVerifier};
    use rustls::crypto::Identity as Presented;
    use rustls::pki_types::ServerName;

    let chain = |octets: &[&[u8]]| {
        let certificates = octets.iter().map(|c| c.to_vec().into()).collect();
        Presented::from_cert_chain(certificates).unwrap()
    };
    let good: &[&[u8]] = &[b"leaf", b"issuer"];
    let outbox = Outbox::new();
    let key = Arc::new(Peer::pair()[0].key.verifying_key().clone());
    let verifier = Verifier {
        outbox: outbox.clone(),
        approved: Some(Approved {
            chain: chain_id(good.iter().copied()),
            key: Arc::downgrade(&key),
        }),
        verified: None,
    };
    let now = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::ZERO);
    let verdict = |octets: &[&[u8]]| {
        let presented = chain(octets);
        let name = ServerName::try_from("node.invalid").unwrap();
        let input = ServerIdentity::new(&presented, &name, now);
        verifier.verify_identity(&input).is_ok()
    };
    assert!(verdict(good));
    assert_eq!(outbox.take(), None);
    let others: [&[&[u8]]; 5] = [
        &[b"leaf"],
        &[b"issuer", b"leaf"],
        &[b"leaf", b"issuer", b"root"],
        &[b"leaf", b"issueR"],
        &[b"leafi", b"ssuer"],
    ];
    for other in others {
        assert!(!verdict(other), "{other:?}");
        let id = chain_id(other.iter().copied());
        assert_eq!(outbox.take(), Some(Asked::Verdict(id)));
    }
}

#[test]
fn one_handshake_runs_at_a_time() {
    let _lock = lock();
    let [seed, other] = seeds(1);
    let claim = seed::Claim::take(&seed, 0).unwrap();
    assert!(seed::Claim::take(&other, 0).is_none());
    let mut pair_seed = [0; 32];
    seed::draw(&mut pair_seed).unwrap();
    // A whole handshake can't start, and doesn't touch the other's draws.
    let ours = Arc::new(identity(&Peer::pair()[0]));
    let refused = Handshake::client(ours.clone(), seeds(2)[0].clone(), Vec::new());
    assert!(refused.is_err());
    assert_eq!(claim.end(), 1);
    assert!(seed::is_clear());
    // Outside a run nothing can be drawn.
    assert!(seed::draw(&mut [0; 8]).is_err());
    assert!(Handshake::client(ours, other, Vec::new()).is_ok());
    assert!(seed::is_clear());
}

#[test]
fn a_handshake_that_is_too_long_is_refused() {
    let _lock = lock();
    // A ClientHello that says it is 4 MiB long, and comes slowly.
    let mut pair = Pair::new();
    let mut octets = vec![1, 0x40, 0, 0];
    octets.resize(1000, 0);
    let mut taken = 0;
    let fault = loop {
        match pair.server.read(&octets) {
            Ok(_) => taken += octets.len(),
            Err(fault) => break fault,
        }
        assert!(taken <= MAX_HANDSHAKE_OCTETS);
    };
    // Whichever limit is the first, rustls's or ours.
    assert!(taken < MAX_HANDSHAKE_OCTETS, "{fault:?}");

    // While a question stands, nothing is read, and the octets still count.
    let (mut pair, _) = asking();
    let mut result = Ok(false);
    for _ in 0..=MAX_HANDSHAKE_OCTETS / 1000 {
        result = pair.server.read(&octets);
        if result.is_err() {
            break;
        }
    }
    assert_eq!(result, Err(Fault::TooLong));
}

/// `Certificate` with these certificates, without extensions.
fn certificates(chain: &[Vec<u8>]) -> Vec<u8> {
    let length = |octets: &[u8]| (octets.len() as u32).to_be_bytes()[1..].to_vec();
    let entry = |c: &Vec<u8>| [&length(c), &c[..], &[0, 0]].concat();
    let list = chain.iter().map(entry).collect::<Vec<_>>().concat();
    let body = [&[0], &length(&list)[..], &list].concat();
    [&[11], &length(&body)[..], &body].concat()
}

/// A server that has said its part, and waits for the client's certificate.
fn waiting() -> Pair {
    let mut pair = Pair::new();
    let hello = pair.take(true);
    pair.give(false, &hello).unwrap();
    pair.take(false);
    pair
}

/// Many short parts take far more memory apart than on the wire. So they are
/// refused before rustls takes them apart. `fuzz/quinn-oracle`'s `heap`
/// measures it.
#[test]
fn what_would_cost_too_much_memory_is_refused() {
    let _lock = lock();
    let chain = |n: usize| {
        let mut chain = Peer::pair()[0].chain[..1].to_vec();
        chain.resize(n, vec![1]);
        chain
    };

    // As many certificates as may come ask for a verdict. One more doesn't,
    // however its octets come.
    let mut pair = waiting();
    let most = certificates(&chain(MAX_CERTIFICATES));
    pair.server.read(&most).unwrap();
    let last = [15, 0, 0, 5, 0xfe, 0x10, 0, 1, 7];
    pair.server.read(&last).unwrap();
    match pair.server.status().question.unwrap().ask {
        Ask::Verdict { chain } => assert_eq!(chain.len(), MAX_CERTIFICATES),
        other => panic!("{other:?}"),
    }
    let over = certificates(&chain(MAX_CERTIFICATES + 1));
    for piece in [usize::MAX, 1] {
        let mut pair = waiting();
        let mut pieces = over.chunks(piece);
        let result = pieces.try_for_each(|p| pair.server.read(p).map(drop));
        assert_eq!(alert(result), DECODE_ERROR);
        assert_eq!(pair.take(false), [vec![], vec![]]);
    }

    // The same behind messages that wait for the verdict: they are looked at
    // before they are read.
    let mut pair = waiting();
    let honest = certificates(&pair.peers[0].chain);
    pair.server.read(&[&honest[..], &last].concat()).unwrap();
    assert_eq!(pair.server.read(&over), Ok(false));
    assert_eq!(alert(pair.settle(false)), DECODE_ERROR);

    // Any other message is refused as soon as it says that it is too long.
    let [a, b] = (MAX_MESSAGE_OCTETS as u16 + 1).to_be_bytes();
    for (kind, initial) in [(1, true), (11, true), (15, false), (8, false)] {
        let mut pair = if initial { Pair::new() } else { waiting() };
        assert_eq!(pair.server.read(&[kind, 0, a]), Ok(false));
        assert_eq!(alert(pair.server.read(&[b])), DECODE_ERROR, "{kind}");
    }
    let [a, b] = (MAX_MESSAGE_OCTETS as u16).to_be_bytes();
    assert_eq!(Pair::new().server.read(&[1, 0, a, b]), Ok(false));
    assert!(seed::is_clear());
}

// ---- The replay's guard and its randomness ----------------------------------------

/// One key must never be used for two texts. So a later run that doesn't
/// give what an earlier one gave out ends the handshake, and says nothing.
#[test]
fn runs_that_differ_end_the_handshake() {
    let _lock = lock();
    for (pieces, reason) in [
        (0, "two runs of one handshake differ"),
        // More than any run gives, with what is new in it.
        (99, "a later run gave less"),
    ] {
        let expected = Fault::Alert(INTERNAL_ERROR, reason.into());

        // The client, whose first run gave its hello out.
        let mut pair = Pair::new();
        let hello = pair.take(true);
        pair.give(false, &hello).unwrap();
        let [server_hello, rest] = pair.take(false);
        pair.client.read(&server_hello).unwrap();
        pair.take(true);
        pair.client.read(&rest).unwrap();
        let question = pair.client.status().question.unwrap();
        let verdict = pair.answer(true, &question);
        // The verdict's run ends in a question, and the signature's doesn't.
        pair.client.answer(verdict).unwrap();
        let question = pair.client.status().question.unwrap();
        assert!(matches!(question.ask, Ask::Signature { .. }));
        pair.client.misremember(pieces);
        let signature = pair.answer(true, &question);
        assert_eq!(pair.client.answer(signature), Err(expected.clone()));
        let given = pair.client.keys_given();
        assert_eq!(pair.take(true), [vec![], vec![]]);
        assert_eq!(pair.client.keys_given(), given);
        assert!(pair.client.is_handshaking() && pair.client.next_keys().is_none());

        // The server, which has given its whole flight out.
        let mut pair = Pair::new();
        let result = pair.run_with(|pair, to_client| {
            if !to_client && pair.server.keys_given() == 2 {
                pair.server.misremember(pieces);
            }
        });
        assert_eq!(result, Err(expected));
        assert_eq!(pair.take(false), [vec![], vec![]]);
        assert!(pair.server.is_handshaking() && pair.server.peer().is_none());
    }
    assert!(seed::is_clear());
}

/// Each draw is another stream. If two were the same, the X25519 secret
/// would be the start of the ML-KEM seed, and the hello's random octets, in
/// clear, the start of both.
#[test]
fn no_two_draws_are_alike() {
    let _lock = lock();
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut draws: Vec<Vec<u8>> = Vec::new();
    let mut taken = 0;
    // Over two claims of one run, in lengths that TLS draws.
    for lengths in [&[32, 64, 32][..], &[8, 32, 64, 200]] {
        let claim = seed::Claim::take(&seed, taken).unwrap();
        for length in lengths {
            let mut out = vec![0; *length];
            seed::draw(&mut out).unwrap();
            draws.push(out);
        }
        taken = claim.end();
    }
    assert_eq!(taken, 7);
    for (i, a) in draws.iter().enumerate() {
        for b in &draws[i + 1..] {
            assert_ne!(a[..8], b[..8]);
        }
    }
    // SHAKE256 of the label, the seed and the number, made with Python's
    // hashlib.
    let known = [
        "7bf8f6099219781e16ffbb901ff19d57",
        "30cbaf4e4e23d59fc3a184825d937f87",
    ];
    for (draw, known) in draws.iter().zip(known) {
        let hex: String = draw[..16].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, known);
    }
    // A draw's number counts, and not only how many came before in a claim.
    let claim = seed::Claim::take(&seed, 0x0102_0304_0506_0708).unwrap();
    let mut out = [0; 8];
    seed::draw(&mut out).unwrap();
    assert_eq!(out, [0x61, 0xb9, 0x3f, 0xea, 0xfe, 0xeb, 0xa4, 0xe6]);
    drop(claim);

    // A real hello: its random octets are the start of one draw, and no
    // secret behind its key share is.
    let hello = flight(&mut Pair::new().client);
    let random: [u8; 32] = hello[0][6..38].try_into().unwrap();
    let claim = seed::Claim::take(&seeds(1)[0], 0).unwrap();
    let mut starts = Vec::new();
    for _ in 0..8 {
        let mut out = [0; 64];
        seed::draw(&mut out).unwrap();
        starts.push(out);
    }
    drop(claim);
    let same = |d: &&[u8; 64]| d[..32] == random;
    assert_eq!(starts.iter().filter(same).count(), 1);
    let share = |ml_kem: &[u8; 64], x25519: &[u8; 64]| {
        let x25519 = x25519[..32].try_into().unwrap();
        let key = aspis_crypto::hybrid::X25519MlKem768DecapsulationKey::from_seed(ml_kem, x25519);
        key.client_share().to_bytes().to_vec()
    };
    let is_there = |share: Vec<u8>| hello[0].windows(share.len()).any(|w| w == share);
    let found = starts.windows(2).filter(|w| is_there(share(&w[0], &w[1])));
    let found: Vec<_> = found.flatten().collect();
    assert_eq!(found.len(), 2, "the two draws of the key share");
    assert!(!found.iter().any(|d| d[..32] == random));
}

/// quinn's generator has a secret seed, which guards its packet numbers and
/// path challenges. A line in a log must not hold it.
#[test]
fn a_printed_endpoint_does_not_show_its_seeds() {
    use crate::config::{EndpointSeeds, endpoint};
    let seeds = EndpointSeeds {
        generator: Zeroizing::new([0xa7; 32]),
        connection_ids: Zeroizing::new([0xa8; 32]),
        reset_key: Zeroizing::new([0xa9; 32]),
    };
    let config = Arc::new(endpoint(seeds));
    let printed = format!("{config:?} {config:x?}");
    let endpoint = quinn_proto::Endpoint::new(config, None, false, None);
    let printed = format!("{printed} {endpoint:?} {endpoint:x?}");
    assert!(printed.contains("rng_seed"));
    for octet in ["167", "168", "169", "a7", "a8", "a9"] {
        assert!(!printed.contains(octet), "{printed}");
    }
}

// ---- RFC 9001, appendix A ---------------------------------------------------------

#[path = "../../crypto/tests/common/json.rs"]
mod json;

/// The packets of RFC 9001, appendix A, through the keys that quinn gets.
#[test]
fn rfc_9001_appendix_a() {
    use crate::packet::retry_tag;
    use crate::session::initial_keys;
    use bytes::BytesMut;
    use quinn_proto::Side;

    const FILE: &str = include_str!("../../crypto/tests/data/rfc9001.json");
    let file = json::parse(FILE);
    let tests = file.get("tests").as_array();
    let hex = |test: &json::Value, name: &str| -> Vec<u8> {
        let text = test.get(name).as_str();
        let pair = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(pair).collect()
    };
    let [client, server, retry, short] = tests else {
        panic!("other tests")
    };

    for (test, from, to) in [
        (client, Side::Client, Side::Server),
        (server, Side::Server, Side::Client),
    ] {
        let dcid = hex(test, "dcid");
        let header = hex(test, "header");
        let number = test.get("packetNumber").as_u64();
        let mut payload = if from == Side::Client {
            let mut frame = hex(test, "cryptoFrame");
            frame.resize(test.get("payloadLength").as_u64() as usize, 0);
            frame
        } else {
            hex(test, "payload")
        };
        let packet = hex(test, "packet");
        // The header ends with the packet number.
        let number_len = usize::from(header[0] & 3) + 1;
        let offset = header.len() - number_len;

        let keys = initial_keys(&dcid, from);
        let mut made = [&header[..], &payload, &[0; 16]].concat();
        keys.packet.local.encrypt(number, &mut made, header.len());
        keys.header.local.encrypt(offset, &mut made);
        assert_eq!(made, packet);

        let keys = initial_keys(&dcid, to);
        keys.header.remote.decrypt(offset, &mut made);
        assert_eq!(made[..header.len()], header);
        let mut body = BytesMut::from(&made[header.len()..]);
        keys.packet
            .remote
            .decrypt(number, &header, &mut body)
            .unwrap();
        assert_eq!(body[..], payload);
        // And one octet off.
        let mut body = BytesMut::from(&made[header.len()..]);
        body[9] ^= 1;
        assert!(
            keys.packet
                .remote
                .decrypt(number, &header, &mut body)
                .is_err()
        );
        payload.clear();
    }

    let packet = hex(retry, "packet");
    let (body, tag) = packet.split_last_chunk::<16>().unwrap();
    assert_eq!(retry_tag(&hex(retry, "odcid"), body), *tag);

    // A.5, under the cipher of every connection.
    let suite = provider::CHACHA20_POLY1305.quic.unwrap();
    let key = |name| <[u8; 32]>::try_from(hex(short, name)).unwrap().into();
    let iv = <[u8; 12]>::try_from(hex(short, "iv")).unwrap().into();
    let packet_key = suite.packet_key(key("key"), iv);
    let header_key = suite.header_protection_key(key("hp"));
    let mut header = hex(short, "header");
    let mut payload = hex(short, "plaintext");
    let number = short.get("packetNumber").as_u64();
    let tag = packet_key.encrypt_in_place(number, &header, &mut payload, None);
    payload.extend_from_slice(tag.unwrap().as_ref());
    assert_eq!(payload, hex(short, "ciphertext"));
    let (first, rest) = header.split_first_mut().unwrap();
    // The packet number has 3 octets, and the sample begins one after them.
    let sample = &payload[1..17];
    header_key.encrypt_in_place(sample, first, rest).unwrap();
    let sealed = [header, payload].concat();
    assert_eq!(sealed, hex(short, "packet"));
}
