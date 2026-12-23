// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis-network-time`'s TLS against this package's server: handshakes that
//! are right, those that are wrong in one way each, and one over
//! `aspis-nts`'s own TCP.

#[path = "../../../crates/nts/tests/common/peer.rs"]
mod tcp_peer;

use aspis_network_time::tls::Connection;
use aspis_nts::ke::LABEL;
use aspis_nts::round::{Broken, Tls};
use aspis_nts::tcp::{self, Tcp};
use aspis_public_cert::servers::Server as Listed;
use aspis_public_cert::{Error as Bad, Root, verify};
use aspis_tls::provider;
use aspis_tls::seed::Claim;
use nts_peer::data::{NAME, chain, key, root};
use nts_peer::says::{self, message, sized};
use nts_peer::tls::{self, BOTH_GROUPS, HYBRID_ALONE, Server, Settings, X25519_ALONE, turn};
use rustls::Tls13CipherSuite;
use rustls::crypto::kx::{NamedGroup, StartedKeyExchange, SupportedKxGroup};
use rustls::crypto::{CipherSuite, CipherSuiteCommon, SignatureScheme};
use zeroize::Zeroizing;

/// The client of the server [`NAME`] under the root `letter`.
fn client_for(name: &str, letter: char) -> Connection {
    let root = root(letter);
    let server = Listed {
        name,
        operator: "a test",
        root: Root::new("a test root", &root),
    };
    Connection::new(&server, Zeroizing::new([0xC1; 32])).expect("a connection")
}

fn client() -> Connection {
    client_for(NAME, 'a')
}

fn good() -> Settings {
    Settings::good(chain("shape-mbix"))
}

fn sent(client: &mut Connection) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = [0; 700];
    loop {
        let length = client.send(&mut piece);
        if length == 0 {
            return out;
        }
        out.extend(&piece[..length]);
    }
}

/// How the two ends left it: the client's error, and whether the server had
/// one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ends {
    client: Result<(), Broken>,
    server_is_well: bool,
}

const WELL: Ends = Ends {
    client: Ok(()),
    server_is_well: true,
};

/// Lets them talk until both are silent, in pieces of this many octets.
fn talk(client: &mut Connection, server: &mut Server, piece: usize) -> Ends {
    let mut ends = WELL;
    for _ in 0..10 {
        let to_server = sent(client);
        for piece in to_server.chunks(piece) {
            if ends.server_is_well {
                ends.server_is_well = server.receive(piece).is_ok();
            }
        }
        let to_client = server.send();
        if to_server.is_empty() && to_client.is_empty() {
            return ends;
        }
        for piece in to_client.chunks(piece) {
            if ends.client.is_ok() {
                ends.client = client.receive(piece);
            }
        }
    }
    panic!("they never stop");
}

fn meet(settings: Settings) -> (Connection, Server, Ends) {
    let (mut client, mut server) = (client(), Server::new(settings, 0x5E));
    let ends = talk(&mut client, &mut server, 1_000);
    (client, server, ends)
}

/// Both have the same keys, each other's octets, and the end of them.
fn check_open(client: &mut Connection, server: &mut Server, piece: usize) {
    for (context, length) in [([0, 0, 0, 17, 0], 64), ([0, 0, 0, 15, 1], 32)] {
        let mut ours = vec![0; length];
        client.export(&context, &mut ours).unwrap();
        assert_eq!(ours, server.export(LABEL, &context, length));
        assert_ne!(ours, vec![0; length]);
    }
    let mut out = [0; 5];
    assert_eq!(client.read(&mut out), Ok(0), "nothing was said yet");
    client.write(b"the question").unwrap();
    assert_eq!(talk(client, server, piece), WELL);
    assert_eq!(server.read(), b"the question");
    server.write(b"the answer");
    server.close();
    assert_eq!(talk(client, server, piece), WELL);
    assert_eq!((client.read(&mut out), &out), (Ok(5), b"the a"));
    assert_eq!((client.read(&mut out), &out), (Ok(5), b"nswer"));
    assert_eq!(client.read(&mut out), Ok(0));
    client.close();
    let last = sent(client);
    assert!(!last.is_empty(), "it says that it goes");
    assert!(server.receive(&last).is_ok());
    client.close();
    assert_eq!(sent(client), [], "once");
}

// ---- Right -----------------------------------------------------------------

#[test]
fn good_handshakes() {
    let _turn = turn();
    for name in [
        "shape-mbix",
        "root-alone",
        "root-sent",
        "root-crossed",
        "rubbish-above",
        "five-certificates",
        "two-names",
    ] {
        for groups in [BOTH_GROUPS, X25519_ALONE, HYBRID_ALONE] {
            let mut settings = Settings::good(chain(name));
            settings.groups = groups;
            let (mut client, mut server, ends) = meet(settings);
            assert_eq!(ends, WELL, "{name}");
            assert!(server.is_open());
            let sent = chain(name);
            let slices: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
            let root = root('a');
            let span = verify(&slices, NAME, &Root::new("a", &root)).unwrap();
            assert_eq!(client.span(), Some(span), "{name}");
            check_open(&mut client, &mut server, 1_000);
        }
    }
}

/// Each octet alone. So the connection is cut off after each octet of each
/// message once, and nothing is there before the last one.
#[test]
fn one_octet_at_a_time() {
    let _turn = turn();
    let (mut client, mut server) = (client(), Server::new(good(), 1));
    for octet in sent(&mut client) {
        assert_eq!(server.send(), [], "it waits for the whole hello");
        server.receive(&[octet]).unwrap();
    }
    let flight = server.send();
    let mut key = [0; 32];
    let mut between = Vec::new();
    for (at, octet) in flight.iter().enumerate() {
        assert_eq!(client.span(), None, "after {at} octets");
        between.extend(sent(&mut client));
        assert_eq!(client.export(&[0; 5], &mut key), Err(Broken::Protocol));
        assert_eq!(client.read(&mut key), Ok(0));
        client.receive(&[*octet]).unwrap();
    }
    assert!(client.span().is_some());
    // The change of ciphers that means nothing in TLS 1.3 (RFC 9846,
    // appendix E.4), and nothing else.
    assert_eq!(between, [20, 3, 3, 0, 1, 1]);
    server.receive(&between).unwrap();
    assert_eq!(talk(&mut client, &mut server, 1), WELL);
    assert!(server.is_open());
    check_open(&mut client, &mut server, 1);
}

/// A different seed gives another connection, and the same one the same.
#[test]
fn the_seed_makes_the_hello() {
    let _turn = turn();
    let listed_root = root('a');
    let hello = |seed: u8| {
        let server = Listed {
            name: NAME,
            operator: "a test",
            root: Root::new("a test root", &listed_root),
        };
        sent(&mut Connection::new(&server, Zeroizing::new([seed; 32])).unwrap())
    };
    assert_eq!(hello(1), hello(1));
    assert_ne!(hello(1), hello(2));
}

// ---- The certificates ------------------------------------------------------

/// The reason comes through rustls. Each chain's own tests are in
/// `crates/public-cert`.
#[test]
fn bad_certificates() {
    let _turn = turn();
    for (name, why) in [
        ("other-name", Bad::Name),
        ("wildcard", Bad::Name),
        ("self-signed", Bad::NoRoot),
        ("no-intermediate", Bad::NoRoot),
        ("wrong-order", Bad::Issuer),
        ("signature-changed", Bad::Signature),
        ("root-of-that-name", Bad::Signature),
        ("sha384", Bad::Algorithm),
        ("pss", Bad::Algorithm),
        ("elliptic-curve-key", Bad::Key),
        ("server-is-ca", Bad::ServerIsCa),
        ("six-certificates", Bad::TooManyCertificates),
    ] {
        let (mut client, server, ends) = meet(Settings::good(chain(name)));
        let why = Broken::Certificate(why);
        assert_eq!(ends.client, Err(why), "{name}");
        assert!(!ends.server_is_well, "{name}: it was told");
        assert!(!server.is_open());
        // It stays so.
        assert_eq!(client.span(), None);
        assert_eq!(client.receive(b"more"), Err(why));
        assert_eq!(client.write(b"more"), Err(why));
        assert_eq!(client.read(&mut [0; 9]), Err(why));
        assert_eq!(client.export(&[0; 5], &mut [0; 32]), Err(why));
        client.close();
        assert_eq!(sent(&mut client), []);
    }
}

/// The certificates are good for another server, and under another root.
#[test]
fn another_name_or_root() {
    let _turn = turn();
    for (name, letter, why) in [
        ("other.example.test", 'a', Bad::Name),
        (NAME, 'b', Bad::NoRoot),
    ] {
        let mut client = client_for(name, letter);
        let mut server = Server::new(good(), 2);
        let ends = talk(&mut client, &mut server, 1_000);
        assert_eq!(ends.client, Err(Broken::Certificate(why)));
    }
    let root = root('a');
    let server = Listed {
        name: "192.0.2.1",
        operator: "a test",
        root: Root::new("a test root", &root),
    };
    let mut client = Connection::new(&server, Zeroizing::new([1; 32]));
    if let Some(client) = &mut client {
        // An address isn't a server's name, whatever the certificate says.
        let ends = talk(client, &mut Server::new(good(), 2), 1_000);
        assert_eq!(ends.client, Err(Broken::Certificate(Bad::Name)));
    }
}

/// As many as TCP takes octets for. The check sees their number or their
/// length, and none of them is read.
#[test]
fn thousands_of_certificates() {
    let _turn = turn();
    for (count, length, why) in [
        (6, 1, Bad::TooManyCertificates),
        (1_000, 1, Bad::TooManyCertificates),
        (400, 20, Bad::TooManyCertificates),
        (4_900, 1, Bad::ChainTooLong),
        (1_500, 20, Bad::ChainTooLong),
        (6, 6_000, Bad::ChainTooLong),
        (1, 30_000, Bad::ChainTooLong),
        // More than TCP takes of one connection.
        (15_000, 3, Bad::ChainTooLong),
    ] {
        let (mut client, _, ends) = meet(Settings::good(vec![vec![0x30; length]; count]));
        let why = Err(Broken::Certificate(why));
        assert_eq!(ends.client, why, "{count} of {length} octets");
        assert_eq!(client.receive(&[]), why);
    }
}

// ---- How much the server says ------------------------------------------------

/// The header of a record in the open: a handshake message, or a part of one.
fn record(length: usize) -> Vec<u8> {
    [&[22, 3, 3][..], &sized::<2>(&vec![0; length])[..2]].concat()
}

/// The server's handshake in the open has 2,048 octets at most. What says
/// more is refused at once, before any of it is there.
#[test]
fn a_long_hello() {
    let _turn = turn();
    const MOST: usize = 2_048;
    let mut one = client();
    assert_eq!(one.receive(&record(MOST)), Ok(()), "it may come");
    let mut one = client();
    let early = one.receive(&record(MOST + 1));
    assert_eq!(early, Err(Broken::Protocol));
    // Both records together, of one hello.
    let hello = message(2, &vec![0; MOST - 4]);
    let (first, _) = hello.split_at(MOST / 2);
    for (more, is) in [(0, Ok(())), (1, Err(Broken::Protocol))] {
        let mut client = client();
        let octets = [record(first.len()), first.to_vec()].concat();
        assert_eq!(client.receive(&octets), Ok(()));
        assert_eq!(client.receive(&record(MOST - first.len() + more)), is);
    }
    // The longest honest one leaves 700 octets for a request for another
    // hello, which may come before it, with a cookie.
    let mut settings = good();
    settings.groups = HYBRID_ALONE;
    let mut server = Server::new(settings, 3);
    server.receive(&sent(&mut client())).unwrap();
    let flight = server.send();
    assert_eq!(flight[0], 22);
    let length = usize::from(u16::from_be_bytes([flight[3], flight[4]]));
    assert!((1_120..MOST - 700).contains(&length), "{length}");
}

/// A ticket whose value has this many octets (RFC 9846, section 4.7.1).
fn ticket(length: usize) -> Vec<u8> {
    let value = sized::<2>(&vec![0x71; length]);
    let body = [&[0; 8][..], &sized::<1>(&[7]), &value, &[0, 0]].concat();
    message(4, &body)
}

/// Under one key there are 16 handshake messages at most, and a ticket has
/// 2,048 octets at most.
#[test]
fn messages_after_the_handshake() {
    let _turn = turn();
    const BESIDE: usize = 14;
    assert_eq!(ticket(100).len(), 4 + BESIDE + 100);
    for (what, words, is) in [
        ("16", ticket(20).repeat(16), Ok(())),
        ("17", ticket(20).repeat(17), Err(Broken::Protocol)),
        ("a long one", ticket(2_048 - BESIDE), Ok(())),
        ("too long", ticket(2_049 - BESIDE), Err(Broken::Protocol)),
    ] {
        let mut settings = good();
        settings.suites = says::SUITES;
        let (mut client, mut server, ends) = meet(settings);
        assert_eq!(ends, WELL);
        says::next(words);
        server.write(b"its place is taken");
        let came = server.send();
        assert!(says::is_said());
        assert_eq!(client.receive(&came), is, "{what}");
    }
    // One in each record counts as well.
    let mut settings = good();
    settings.suites = says::SUITES;
    let (mut client, mut server, _) = meet(settings);
    for n in 1..=17 {
        says::next(ticket(20));
        server.write(b"its place is taken");
        let is = if n <= 16 {
            Ok(())
        } else {
            Err(Broken::Protocol)
        };
        assert_eq!(client.receive(&server.send()), is, "{n}");
    }
}

// ---- The signature in the handshake ----------------------------------------

/// The server doesn't have the certificate's key, or signs otherwise than
/// TLS 1.3 says.
#[test]
fn bad_signatures() {
    let _turn = turn();
    const PSS: SignatureScheme = SignatureScheme::RSA_PSS_SHA256;
    const PKCS1: SignatureScheme = SignatureScheme::RSA_PKCS1_SHA256;
    let ways: [(&str, SignatureScheme, tls::Signs); 9] = [
        ("changed", PSS, |key, message| {
            let (scheme, mut signature) = tls::pss(key, message);
            signature[100] ^= 1;
            (scheme, signature)
        }),
        ("of another message", PSS, |key, message| {
            let mut message = message.to_vec();
            *message.last_mut().unwrap() ^= 1;
            tls::pss(key, &message)
        }),
        ("empty", PSS, |_, _| (PSS, Vec::new())),
        ("shorter", PSS, |key, message| {
            let (scheme, mut signature) = tls::pss(key, message);
            signature.pop();
            (scheme, signature)
        }),
        ("no salt", PSS, |key, message| {
            tls::pss_with_salt(key, message, 0)
        }),
        ("a salt of 20", PSS, |key, message| {
            tls::pss_with_salt(key, message, 20)
        }),
        // Certificates alone may have it, though it was offered.
        ("PKCS #1", PKCS1, tls::pkcs1),
        ("PKCS #1 under the name of PSS", PSS, |key, message| {
            (PSS, tls::pkcs1(key, message).1)
        }),
        ("PSS under the name of PKCS #1", PKCS1, tls::pss),
    ];
    for (what, scheme, signs) in ways {
        let mut settings = good();
        (settings.scheme, settings.signs) = (scheme, signs);
        let (client, _, ends) = meet(settings);
        assert_eq!(ends.client, Err(Broken::Protocol), "{what}");
        assert_eq!(client.span(), None, "{what}");
    }
    // The certificate is good, and its key is somebody else's.
    let (_, _, ends) = meet(Settings::good(chain("shape-ptb")));
    assert_eq!(ends.client, Err(Broken::Protocol));
    assert_eq!(key(), good().key);
}

// ---- What they agree on ----------------------------------------------------

#[test]
fn the_application_protocol() {
    let _turn = turn();
    for (alpn, open) in [
        (&[&b"ntske/1"[..]][..], true),
        (&[b"h2", b"ntske/1"], true),
        (&[b"h2"], false),
        (&[b"ntske/2"], false),
        // It chooses none, and goes on. That isn't enough.
        (&[], false),
    ] {
        let mut settings = good();
        settings.alpn = alpn.to_vec();
        let (client, _, ends) = meet(settings);
        let is = if open { Ok(()) } else { Err(Broken::Protocol) };
        assert_eq!(ends.client, is, "{alpn:?}");
        assert_eq!(client.span().is_some(), open);
    }
}

/// The server has another cipher suite alone, which the client doesn't
/// offer.
#[test]
fn another_suite() {
    let _turn = turn();
    static OTHER: Tls13CipherSuite = Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            ..provider::CHACHA20_POLY1305
        },
        protocol_version: rustls::version::TLS13_VERSION,
        hkdf_provider: provider::HKDF_SHA256,
        aead_alg: &aspis_tls::records::ChaCha20Poly1305Records,
        quic: None,
    };
    static ALONE: &[&Tls13CipherSuite] = &[&OTHER];
    let mut settings = good();
    settings.suites = ALONE;
    let (_, server, ends) = meet(settings);
    assert_eq!(
        (ends.client, server.is_open()),
        (Err(Broken::Protocol), false)
    );
}

/// X25519 under the number of another group.
#[derive(Debug)]
struct Renamed;

impl SupportedKxGroup for Renamed {
    fn start(&self) -> Result<StartedKeyExchange, rustls::Error> {
        tls::SoleX25519.start()
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

#[test]
fn another_group() {
    let _turn = turn();
    static ALONE: &[&dyn SupportedKxGroup] = &[&Renamed];
    let mut settings = good();
    settings.groups = ALONE;
    let (_, server, ends) = meet(settings);
    assert_eq!(
        (ends.client, server.is_open()),
        (Err(Broken::Protocol), false)
    );
}

/// The place of `what` in `octets`, which has it once.
fn place(octets: &[u8], what: &[u8]) -> usize {
    let found = octets.windows(what.len());
    let mut places = found.enumerate().filter(|(_, w)| *w == what);
    let (at, _) = places.next().expect("it is there");
    assert!(places.next().is_none(), "once");
    at
}

/// The server's hello is in the open, so anybody can write it. It names what
/// wasn't offered, or what fits no other part of it.
#[test]
fn a_changed_hello() {
    let _turn = turn();
    // The suite and the empty compression, the version, and the group with
    // its share's length.
    let changes: [(&str, &[u8], usize, u8); 6] = [
        ("AES-128", &[0x13, 0x03, 0], 1, 0x01),
        ("AES-256", &[0x13, 0x03, 0], 1, 0x02),
        ("TLS 1.2", &[0, 0x2b, 0, 2, 3, 4], 5, 3),
        ("P-256", &[0, 0x33, 0, 36, 0, 0x1d, 0, 32], 5, 0x17),
        ("X448", &[0, 0x33, 0, 36, 0, 0x1d, 0, 32], 5, 0x1e),
        ("a short share", &[0, 0x33, 0, 36, 0, 0x1d, 0, 32], 7, 31),
    ];
    for (what, old, at, new) in changes {
        let mut settings = good();
        settings.groups = X25519_ALONE;
        let (mut client, mut server) = (client(), Server::new(settings, 3));
        server.receive(&sent(&mut client)).unwrap();
        let mut flight = server.send();
        let at = place(&flight[..200], old) + at;
        flight[at] = new;
        assert_eq!(client.receive(&flight), Err(Broken::Protocol), "{what}");
    }
}

/// A server may ask for another share (RFC 9846, section 4.1.4). The client
/// sent one for each of its groups, so it never has another.
#[test]
fn a_request_for_another_share() {
    let _turn = turn();
    for group in [0x001d_u16, 0x11ec, 0x0017] {
        let mut client = client();
        let hello = sent(&mut client);
        // After the record's header, the message's, the version and the
        // random octets.
        let session = &hello[5 + 4 + 2 + 32..][..33];
        assert_eq!(session[0], 32);
        let random = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
        let octet = |i: usize| u8::from_str_radix(&random[2 * i..][..2], 16).unwrap();
        let mut body = vec![3, 3];
        body.extend((0..32).map(octet));
        body.extend(session);
        body.extend([0x13, 0x03, 0, 0, 12]);
        body.extend([0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 2]);
        body.extend(group.to_be_bytes());
        let mut record = vec![22, 3, 3, 0, body.len() as u8 + 4, 2, 0, 0, body.len() as u8];
        record.extend(body);
        assert_eq!(client.receive(&record), Err(Broken::Protocol), "{group:#x}");
    }
}

/// Something else in the place of each record of the server's: nothing that
/// comes in the middle is taken for the end.
#[test]
fn cut_off_at_each_record() {
    let _turn = turn();
    let (mut first, mut server) = (client(), Server::new(good(), 4));
    server.receive(&sent(&mut first)).unwrap();
    let flight = server.send();
    let mut cuts = vec![0];
    while let Some(header) = flight[*cuts.last().unwrap()..].first_chunk::<5>() {
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        cuts.push(cuts.last().unwrap() + 5 + length);
    }
    assert_eq!(cuts.pop(), Some(flight.len()), "whole records");
    assert!(cuts.len() >= 3, "{} records", cuts.len());
    for at in cuts {
        for (what, other) in [
            ("an empty record", &[23, 3, 3, 0, 0][..]),
            (
                "no tag",
                &[
                    23, 3, 3, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            ("a farewell in the open", &[21, 3, 3, 0, 2, 1, 0]),
            ("an alert in the open", &[21, 3, 3, 0, 2, 2, 40]),
            ("HTTP", b"HTTP/1.1 400 Bad Request\r\n\r\n"),
        ] {
            // The same seed, so the server's flight is for it too.
            let mut client = client();
            sent(&mut client);
            client.receive(&flight[..at]).unwrap();
            let is = client.receive(other);
            assert_eq!(client.span(), None);
            // Before the server's hello, rustls ignores a warning, since
            // anybody can write one. The handshake goes on.
            if (at, what) == (0, "a farewell in the open") {
                assert_eq!(is, Ok(()));
                assert_eq!(client.receive(&flight), Ok(()));
                assert!(client.span().is_some());
                continue;
            }
            assert_eq!(is, Err(Broken::Protocol), "{what} at {at}");
        }
    }
}

// ---- The process -----------------------------------------------------------

/// Another handshake of the process is in the middle of a call.
#[test]
fn one_call_at_a_time() {
    let _turn = turn();
    let mut open = client();
    let claim = Claim::take(&[9; 32], 0).unwrap();
    let root = root('a');
    let server = Listed {
        name: NAME,
        operator: "a test",
        root: Root::new("a test root", &root),
    };
    assert!(Connection::new(&server, Zeroizing::new([1; 32])).is_none());
    assert_eq!(open.receive(&[22]), Err(Broken::Protocol));
    drop(claim);
    assert!(Connection::new(&server, Zeroizing::new([1; 32])).is_some());
}

// ---- Over TCP --------------------------------------------------------------

/// The octets go through `aspis-nts`'s TCP, against its tests' other end.
#[test]
fn over_our_own_tcp() {
    let _turn = turn();
    let (mut client, mut server) = (client(), Server::new(good(), 6));
    let (mut tcp, mut peer) = (Tcp::open(77), tcp_peer::Peer::new(4_000_000_000));
    let mut now = 0;
    let (mut asked, mut answered) = (false, false);
    let mut turns = 0;
    let mut heard: Vec<u8> = Vec::new();
    while heard != b"the answer" {
        turns += 1;
        assert!(turns < 200, "it never ends");
        now += 1_000_000;
        // The client's side, as `aspis-nts` runs it.
        if client.span().is_some() && !asked {
            client.write(b"the question").unwrap();
            asked = true;
        }
        let mut piece = [0; 1_000];
        let room = tcp.room().min(piece.len());
        let length = client.send(&mut piece[..room]);
        if length > 0 {
            tcp.write(&piece[..length]).unwrap();
        }
        let mut segment = [0; tcp::MAX_SEGMENT];
        while let Some(length) = tcp.poll(now, &mut segment) {
            let new = peer.receive(now, &segment[..length]);
            server.receive(&new).unwrap();
        }
        // The server's.
        if server.read() == b"the question" {
            server.write(b"the answer");
            answered = true;
        }
        let output = server.send();
        peer.write(&output);
        while let Some(segment) = peer.poll(now) {
            client.receive(tcp.receive(&segment)).unwrap();
        }
        let length = client.read(&mut piece).unwrap();
        heard.extend(&piece[..length]);
    }
    assert!(asked && answered);
    let mut key = [0; 64];
    client.export(&[0, 0, 0, 17, 0], &mut key).unwrap();
    assert_eq!(key[..], server.export(LABEL, &[0, 0, 0, 17, 0], 64));
}
