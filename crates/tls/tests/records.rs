// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TLS 1.3's records with ChaCha20-Poly1305: a second implementation's
//! records, octet for octet, and records from somebody who lies.

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_tls::records::{ChaCha20Poly1305Records, TLS13_CHACHA20_POLY1305_SHA256};
use rustls::{
    Error,
    crypto::cipher::{
        AeadKey, EncodableVersion, InboundOpaque, Iv, OutboundPlain, Record, Tls13AeadAlgorithm,
    },
    enums::{ContentType, ProtocolVersion},
    error::PeerMisbehaved,
};

const HEADER: usize = 5;
const TAG: usize = 16;
/// The most plain octets of a record (RFC 9846, section 5.1).
const MOST: usize = 1 << 14;

const KEY: [u8; 32] = [0x4b; 32];
const IV: [u8; 12] = [0x69; 12];

fn wire(version: ProtocolVersion) -> EncodableVersion {
    EncodableVersion::Legacy(version)
}

/// Decrypts what follows a record's header. The header says what `outer`
/// does, and always the length that is there.
fn open_as(
    (key, iv): ([u8; 32], [u8; 12]),
    outer: ContentType,
    payload: &[u8],
    number: u64,
) -> Result<(ContentType, Vec<u8>), Error> {
    let mut payload = payload.to_vec();
    let mut cipher = ChaCha20Poly1305Records.decrypter(AeadKey::from(key), Iv::from(iv));
    let version = wire(ProtocolVersion::TLSv1_2);
    let record = Record::new(outer, version, InboundOpaque(&mut payload));
    let record = cipher.decrypt(record, number)?;
    assert_eq!(record.version, wire(ProtocolVersion::TLSv1_3));
    Ok((record.typ, record.payload.to_vec()))
}

fn open(payload: &[u8], number: u64) -> Result<(ContentType, Vec<u8>), Error> {
    open_as((KEY, IV), ContentType::ApplicationData, payload, number)
}

fn seal_with(
    (key, iv): ([u8; 32], [u8; 12]),
    typ: ContentType,
    plain: OutboundPlain<'_>,
    number: u64,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut cipher = ChaCha20Poly1305Records.encrypter(AeadKey::from(key), Iv::from(iv));
    // rustls hands it over as TLS 1.3, and the wire says 1.2.
    let record = Record::new(typ, wire(ProtocolVersion::TLSv1_3), plain);
    cipher.encrypt(record, number, out)
}

fn seal(plain: &[u8], number: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let data = ContentType::ApplicationData;
    seal_with((KEY, IV), data, plain.into(), number, &mut out).unwrap();
    out
}

/// A record with any inner octets at all, sealed as a peer would: what
/// follows its header.
fn forge(inner: &[u8]) -> Vec<u8> {
    let mut body = inner.to_vec();
    let length = u16::try_from(inner.len() + TAG).unwrap().to_be_bytes();
    let header = [0x17, 3, 3, length[0], length[1]];
    let key = ChaCha20Poly1305Key::from_bytes(&KEY);
    let tag = key.seal_in_place(&IV, &header, &mut body).unwrap();
    body.extend_from_slice(&tag);
    body
}

struct Vector {
    keys: ([u8; 32], [u8; 12]),
    number: u64,
    typ: ContentType,
    padding: usize,
    plain: Vec<u8>,
    record: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2);
    let octet = |two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap();
    digits.map(octet).collect()
}

fn vectors() -> Vec<Vector> {
    let text = include_str!("data/records.txt");
    let lines = text.lines().filter(|l| !l.starts_with('#'));
    let read = |line: &str| {
        let fields: Vec<&str> = line.split(' ').collect();
        let [key, iv, number, typ, padding, plain, record] = fields[..] else {
            panic!("{line}");
        };
        Vector {
            keys: (hex(key).try_into().unwrap(), hex(iv).try_into().unwrap()),
            number: number.parse().unwrap(),
            typ: ContentType(typ.parse().unwrap()),
            padding: padding.parse().unwrap(),
            plain: if plain == "-" { vec![] } else { hex(plain) },
            record: hex(record),
        }
    };
    let all: Vec<_> = lines.map(read).collect();
    assert_eq!(all.len(), 9, "the file has its vectors");
    all
}

#[test]
fn the_second_implementations_records() {
    for v in vectors() {
        let payload = &v.record[HEADER..];
        let outer = ContentType::ApplicationData;
        let opened = open_as(v.keys, outer, payload, v.number).unwrap();
        assert_eq!(opened, (v.typ, v.plain.clone()));
        if v.padding == 0 {
            // We never pad. What is in front stays there.
            let mut out = b"before".to_vec();
            seal_with(v.keys, v.typ, v.plain[..].into(), v.number, &mut out).unwrap();
            assert_eq!(out, [b"before", &v.record[..]].concat());
        }
    }
}

/// A record in pieces is the same record.
#[test]
fn pieces_make_the_same_record() {
    let plain: Vec<u8> = (0..200).collect();
    let pieces = [&plain[..3], &[], &plain[3..150], &plain[150..]];
    let mut out = Vec::new();
    let data = ContentType::ApplicationData;
    seal_with((KEY, IV), data, OutboundPlain::new(&pieces), 9, &mut out).unwrap();
    assert_eq!(out, seal(&plain, 9));
    assert_eq!(open(&out[HEADER..], 9), Ok((data, plain)));
}

#[test]
fn a_changed_octet_fails() {
    let record = seal(b"The time, please.", 3);
    for at in HEADER..record.len() {
        for bit in 0..8 {
            let mut changed = record.clone();
            changed[at] ^= 1 << bit;
            let is = open(&changed[HEADER..], 3);
            assert_eq!(is, Err(Error::DecryptError), "octet {at}, bit {bit}");
        }
    }
}

/// The header is under the tag too: its length, and what it says it holds.
#[test]
fn another_length_or_type_fails() {
    let record = seal(b"The time, please.", 0);
    let payload = &record[HEADER..];
    for length in 0..payload.len() {
        assert_eq!(open(&payload[..length], 0), Err(Error::DecryptError));
    }
    for more in 1..40 {
        let longer = [payload, &vec![0; more][..]].concat();
        assert_eq!(open(&longer, 0), Err(Error::DecryptError));
    }
    for outer in [ContentType::Handshake, ContentType::Alert, ContentType(0)] {
        let is = open_as((KEY, IV), outer, payload, 0);
        assert_eq!(is, Err(Error::DecryptError));
    }
}

#[test]
fn another_number_or_key_fails() {
    for number in [0, 1, 255, 1 << 40, u64::MAX] {
        let record = seal(b"The time, please.", number);
        let payload = &record[HEADER..];
        assert!(open(payload, number).is_ok());
        for other in [number.wrapping_add(1), number.wrapping_sub(1), !number] {
            assert_eq!(open(payload, other), Err(Error::DecryptError));
        }
        let outer = ContentType::ApplicationData;
        let mut keys = (KEY, IV);
        keys.0[31] ^= 1;
        assert!(open_as(keys, outer, payload, number).is_err());
        keys = (KEY, IV);
        keys.1[0] ^= 1;
        assert!(open_as(keys, outer, payload, number).is_err());
    }
}

/// The tag is right, and what is inside isn't a record.
#[test]
fn what_is_inside_is_checked_too() {
    let data = ContentType::ApplicationData;
    let bad: Error = PeerMisbehaved::IllegalTlsInnerPlaintext.into();
    // No content type at all: nothing, or padding alone.
    for zeros in [0, 1, 17, MOST + 1] {
        assert_eq!(
            open(&forge(&vec![0; zeros]), 0),
            Err(bad.clone()),
            "{zeros}"
        );
    }
    // A content type alone is an empty record.
    assert_eq!(open(&forge(&[23]), 0), Ok((data, vec![])));
    // The most, and one octet more, as plain octets and as padding.
    let mut inner = vec![7; MOST];
    inner.push(23);
    assert_eq!(open(&forge(&inner), 0), Ok((data, vec![7; MOST])));
    inner.push(23);
    assert_eq!(open(&forge(&inner), 0), Err(Error::PeerSentOversizedRecord));
    let mut inner = vec![0; MOST + 2];
    inner[0] = 23;
    assert_eq!(open(&forge(&inner), 0), Err(Error::PeerSentOversizedRecord));
    // It may never be under a tag.
    let changes: Error = PeerMisbehaved::IllegalMiddleboxChangeCipherSpec.into();
    assert_eq!(open(&forge(&[1, 20]), 0), Err(changes));
}

/// Too long to be a record: an error, and not one plain octet is left.
#[test]
fn a_record_that_is_too_long_is_not_begun() {
    let most = usize::from(u16::MAX) - TAG - 1;
    let data = ContentType::ApplicationData;
    let mut out = b"before".to_vec();
    let plain = vec![7; most + 1];
    let done = seal_with((KEY, IV), data, plain[..].into(), 0, &mut out);
    assert_eq!((done, &out[..]), (Err(Error::EncryptError), &b"before"[..]));
    let done = seal_with((KEY, IV), data, plain[1..].into(), 0, &mut out);
    assert_eq!(
        (done, out.len()),
        (Ok(()), 6 + HEADER + usize::from(u16::MAX))
    );
}

#[test]
fn the_suite_has_records_and_no_quic() {
    let suite = &TLS13_CHACHA20_POLY1305_SHA256;
    assert!(suite.quic.is_none());
    assert_eq!(suite.aead_alg.key_len(), 32);
    assert_eq!(suite.aead_alg.iv_len(), 12);
    let keys = suite
        .aead_alg
        .extract_keys(AeadKey::from(KEY), Iv::from(IV));
    assert!(keys.is_err(), "the keys stay where they are");
}
