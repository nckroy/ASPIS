// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The most heap that a TLS connection to a time server takes, with the
//! longest good chain and with a server that wants to use up the program's
//! memory (C34c). The program has [`HEAP`] in all, and a full heap ends it.
//!
//! It is its own test binary, with one test, so no other test's allocations
//! are counted. **It counts twice:** the octets that were asked for, and what
//! they take in the process's own allocator, which puts a header before each
//! block and rounds it up ([`takes`]). The second number is what counts.

use std::sync::Mutex;

use aspis_network_time::tls::Connection;
use aspis_nts::round::{Broken, Tls};
use aspis_nts::tcp::{MAX_DATA, MAX_RECEIVED};
use aspis_public_cert::servers::Server as Listed;
use aspis_public_cert::{Error as Bad, MAX_CERTIFICATES, Root};
use aspis_rt::heap::takes;
use aspis_tls::provider;
use aspis_tls::records::ChaCha20Poly1305Records;
use nts_peer::data::{NAME, chain, root};
use nts_peer::tls::{HYBRID_ALONE, Server, Settings, X25519_ALONE};
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, Iv, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};
use zeroize::Zeroizing;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::as_in(takes);

const KIB: usize = 1024;
/// The heap of `network-time`.
const HEAP: usize = 1024 * KIB;

/// What the client has allocated.
#[derive(Default)]
struct Meter {
    live: [usize; 2],
    peak: [usize; 2],
}

fn now() -> [usize; 2] {
    [fuzz_alloc::live(), fuzz_alloc::held()]
}

impl Meter {
    fn call<T>(&mut self, call: impl FnOnce() -> T) -> T {
        let before = now();
        fuzz_alloc::reset_peak();
        let result = call();
        let peak = [fuzz_alloc::peak(), fuzz_alloc::peak_held()];
        for (i, after) in now().into_iter().enumerate() {
            self.peak[i] = self.peak[i].max(self.live[i] + peak[i] - before[i]);
            self.live[i] = self.live[i] + after - before[i];
        }
        result
    }
}

// ---- A server that says anything -------------------------------------------

/// What the server says in the place of the next record that it encrypts.
static WORDS: Mutex<Option<(ContentType, Vec<u8>)>> = Mutex::new(None);

/// The records' cipher, which puts [`WORDS`] under the keys.
struct Says;
struct Saying {
    inner: Box<dyn RecordEncrypter>,
    number: u64,
}

impl Tls13AeadAlgorithm for Says {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        let inner = ChaCha20Poly1305Records.encrypter(key, iv);
        Box::new(Saying { inner, number: 0 })
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        ChaCha20Poly1305Records.decrypter(key, iv)
    }
    fn key_len(&self) -> usize {
        ChaCha20Poly1305Records.key_len()
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        ChaCha20Poly1305Records.extract_keys(key, iv)
    }
}

impl RecordEncrypter for Saying {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        _: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut seal = |typ, plain: OutboundPlain<'_>| {
            let version = EncodableVersion::Legacy(ProtocolVersion::TLSv1_3);
            self.number += 1;
            let record = Record::new(typ, version, plain);
            self.inner.encrypt(record, self.number - 1, out)
        };
        match WORDS.lock().unwrap().take() {
            Some((typ, words)) => words
                .chunks(1 << 14)
                .try_for_each(|piece| seal(typ, piece.into())),
            None => seal(record.typ, record.payload),
        }
    }
    fn encrypted_payload_len(&self, length: usize) -> usize {
        self.inner.encrypted_payload_len(length)
    }
}

static SAYS: Tls13CipherSuite = Tls13CipherSuite {
    common: provider::CHACHA20_POLY1305,
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: provider::HKDF_SHA256,
    aead_alg: &Says,
    quic: None,
};
static SUITES: &[&Tls13CipherSuite] = &[&SAYS];

// ---- What it says ----------------------------------------------------------

/// `body` after its length in `N` octets.
fn sized<const N: usize>(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&length[4 - N..], body].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &sized::<3>(body)].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &sized::<2>(body)].concat()
}

/// How much the server says of what it says: as much as the client's own
/// limits let through, or as much as TCP takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Amount {
    Allowed,
    Everything,
}

/// As many of `item` as fit `allowed` octets, or the octets that a connection
/// takes, with room for the hello before them, a signature after them and
/// the records' own.
fn many(item: &[u8], amount: Amount, allowed: usize) -> Vec<u8> {
    let room = match amount {
        Amount::Allowed => allowed,
        Amount::Everything => MAX_RECEIVED - 700,
    };
    item.repeat(room / item.len())
}

/// What a list of certificates may have at most, and any other message,
/// less what the tests put around their items.
const LIST: usize = 12 * KIB + 300;
const OTHER: usize = KIB - 40;

const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;

/// The encrypted extensions with the protocol, and what comes after them.
fn after_extensions(more: &[u8]) -> Vec<u8> {
    let alpn = extension(16, &sized::<2>(&sized::<1>(b"ntske/1")));
    [
        message(ENCRYPTED_EXTENSIONS, &sized::<2>(&alpn)),
        more.into(),
    ]
    .concat()
}

fn extensions(kind: u16, body: &[u8]) -> Vec<u8> {
    message(ENCRYPTED_EXTENSIONS, &sized::<2>(&extension(kind, body)))
}

fn certificates(entry: &[u8], amount: Amount) -> Vec<u8> {
    let list = sized::<3>(&many(entry, amount, LIST));
    let body = [&[0][..], &list].concat();
    // rustls looks at the certificates once this is there.
    let signature = [&[8, 4][..], &sized::<2>(&[0x55; 256])].concat();
    let signature = message(CERTIFICATE_VERIFY, &signature);
    after_extensions(&[message(CERTIFICATE, &body), signature].concat())
}

fn request(kind: u16, body: &[u8]) -> Vec<u8> {
    let body = [&[0][..], &sized::<2>(&extension(kind, body))].concat();
    after_extensions(&message(CERTIFICATE_REQUEST, &body))
}

// ---- The measure -----------------------------------------------------------

fn client(meter: &mut Meter) -> Connection {
    let root = root('a');
    let listed = Listed {
        name: NAME,
        operator: "a test",
        root: Root::new("a test root", &root),
    };
    let seed = Zeroizing::new([7; 32]);
    meter.call(|| Connection::new(&listed, seed).unwrap())
}

/// Lets the client read what the server says, in pieces as TCP gives them.
fn hear(meter: &mut Meter, client: &mut Connection, server: &mut Server) -> Result<(), Broken> {
    for _ in 0..4 {
        let mut piece = [0; 2_000];
        loop {
            let length = meter.call(|| client.send(&mut piece));
            if length == 0 {
                break;
            }
            // It may have an error of its own by then.
            let _ = server.receive(&piece[..length]);
        }
        for piece in server.send().chunks(MAX_DATA) {
            meter.call(|| client.receive(piece))?;
        }
    }
    Ok(())
}

fn row(what: &str, meter: &Meter) {
    let [asked, takes] = meter.peak.map(|n| n.div_ceil(KIB));
    println!("{what}: {asked} KiB, and {takes} KiB in the process's allocator");
    assert!(meter.peak[1] < HEAP, "{what} fills the heap");
}

#[test]
fn a_connections_heap() {
    // The longest good chain: as many certificates as may be, and the hybrid
    // group, whose keys are the longer ones.
    let longest = chain("five-certificates");
    assert_eq!(longest.len(), MAX_CERTIFICATES);
    for (what, chain) in [("five", longest), ("RSA-4096", chain("shape-cambridge"))] {
        let mut meter = Meter::default();
        let mut client = client(&mut meter);
        let mut settings = Settings::good(chain);
        settings.groups = HYBRID_ALONE;
        let mut server = Server::new(settings, 1);
        let end = hear(&mut meter, &mut client, &mut server);
        // Only one of them has the key that the server has.
        assert_eq!(end.is_ok(), what == "five");
        if end.is_ok() {
            // The longest answer that `aspis-nts` takes, unread.
            server.write(&[0x55; 16 * KIB]);
            hear(&mut meter, &mut client, &mut server).unwrap();
            assert!(client.span().is_some());
        }
        row(what, &meter);
    }

    let mut most = 0;
    for amount in [Amount::Allowed, Amount::Everything] {
        for (what, words) in worst(amount) {
            let mut meter = Meter::default();
            let mut client = client(&mut meter);
            let mut settings = Settings::good(chain("shape-mbix"));
            (settings.groups, settings.suites) = (X25519_ALONE, SUITES);
            let mut server = Server::new(settings, 1);
            *WORDS.lock().unwrap() = Some((ContentType::Handshake, words));
            let end = hear(&mut meter, &mut client, &mut server);
            assert!(WORDS.lock().unwrap().is_none(), "{what}: it was said");
            assert_eq!(client.span(), None, "{what}");
            row(&format!("{what}, {amount:?}, {end:?}"), &meter);
            // What is too much is refused at its first octets.
            if amount == Amount::Everything {
                assert!(end.is_err(), "{what}");
                assert!(meter.peak[1] < 128 * KIB, "{what}");
            }
            if what == "certificates of one octet" && amount == Amount::Allowed {
                assert_eq!(end, Err(Broken::Certificate(Bad::TooManyCertificates)));
            }
            most = most.max(meter.peak[1]);
        }
    }
    println!("the most: {} KiB of {}", most.div_ceil(KIB), HEAP / KIB);
}

/// Messages of many short parts, of which rustls makes a list each.
fn worst(amount: Amount) -> Vec<(&'static str, Vec<u8>)> {
    let many = |item: &[u8]| many(item, amount, OTHER);
    let unknown: Vec<u8> = (0x1000..)
        .flat_map(|kind| extension(kind, &[]))
        .take(many(&[0; 4]).len())
        .collect();
    vec![
        ("empty certificates", certificates(&[0, 0, 0, 0, 0], amount)),
        (
            "certificates of one octet",
            certificates(&[0, 0, 1, 0x30, 0, 0], amount),
        ),
        (
            "certificates with an extension",
            certificates(&[0, 0, 1, 0x30, 0, 4, 0xaa, 0xaa, 0, 0], amount),
        ),
        (
            "certificates with an answer about them",
            certificates(&[0, 0, 1, 0x30, 0, 9, 0, 5, 0, 5, 1, 0, 0, 1, 0x30], amount),
        ),
        (
            "configurations for an encrypted hello",
            extensions(0xfe0d, &sized::<2>(&many(&[0, 0, 0, 0]))),
        ),
        (
            "extensions that nobody knows",
            message(ENCRYPTED_EXTENSIONS, &sized::<2>(&unknown)),
        ),
        (
            "names of CAs",
            request(47, &sized::<2>(&many(&[0, 1, 0x30]))),
        ),
        (
            "signature schemes",
            request(13, &sized::<2>(&many(&[8, 4]))),
        ),
        (
            "a message that never ends",
            after_extensions(&[&[CERTIFICATE, 0, 0xff, 0xff][..], &many(&[0])].concat()),
        ),
        (
            "a list that never ends",
            after_extensions(&[&[CERTIFICATE, 0, 0x2f, 0xff][..], &many(&[0])].concat()),
        ),
    ]
}
