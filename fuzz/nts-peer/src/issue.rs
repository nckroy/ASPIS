// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Certificates for servers of any name, made when a test wants them. Every
//! root and every server has the one test key of [`crate::data`]. A server's
//! certificate comes right after its root's, and has the extensions that
//! public CAs write.
//!
//! The chains that are kept in the repository came from OpenSSL. These here
//! are for tests with several servers and dates of their own.

use std::sync::OnceLock;

use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;

const INTEGER: u8 = 2;
const BITS: u8 = 3;
const OCTETS: u8 = 4;
const UTF8: u8 = 12;
const UTC: u8 = 0x17;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// `sha256WithRSAEncryption` and `rsaEncryption`, each with its NULL.
const SHA256_WITH_RSA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
const RSA_ENCRYPTION: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
/// 2.5.4.3, a common name.
const COMMON_NAME: &[u8] = &[6, 3, 0x55, 4, 3];
/// `serverAuth`.
const SERVER_AUTH: &[u8] = &[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let length = u16::try_from(body.len()).expect("64 KiB").to_be_bytes();
    let mut out = vec![tag];
    match body.len() {
        0..0x80 => out.push(length[1]),
        0x80..0x100 => out.extend([0x81, length[1]]),
        _ => out.extend([0x82, length[0], length[1]]),
    }
    out.extend(body);
    out
}

/// A number that is never negative.
fn integer(octets: &[u8]) -> Vec<u8> {
    let first = octets.iter().position(|o| *o != 0);
    let octets = &octets[first.expect("not zero")..];
    let sign: &[u8] = if octets[0] & 0x80 == 0 { &[] } else { &[0] };
    tlv(INTEGER, &[sign, octets])
}

fn name(common: &str) -> Vec<u8> {
    let text = tlv(UTF8, &[common.as_bytes()]);
    let one = tlv(SEQUENCE, &[COMMON_NAME, &text]);
    tlv(SEQUENCE, &[&tlv(SET, &[&one])])
}

/// The extension 2.5.29.`arc`.
fn extension(arc: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[1, 1, 0xff] } else { &[] };
    let value = tlv(OCTETS, &[value]);
    tlv(SEQUENCE, &[&[6, 3, 0x55, 0x1d, arc], critical, &value])
}

/// A date from 1970 to 2049, from its seconds since 1970.
fn date(seconds: i64) -> Vec<u8> {
    let days = u64::try_from(seconds / 86_400).expect("after 1970");
    let rest = seconds % 86_400;
    // Years that begin in March, so that a leap day is a year's last.
    let (mut year, mut day) = (1970, days as i64 + 306);
    year -= 1;
    let length = |year: i64| {
        let next = year + 1;
        let leap = next % 4 == 0 && (next % 100 != 0 || next % 400 == 0);
        365 + i64::from(leap)
    };
    while day >= length(year) {
        day -= length(year);
        year += 1;
    }
    let mut month = 3;
    for days in [31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 31, 29] {
        if day < days {
            break;
        }
        day -= days;
        month += 1;
    }
    if month > 12 {
        (month, year) = (month - 12, year + 1);
    }
    assert!((1970..2050).contains(&year), "a UTCTime");
    let (year, day) = (year % 100, day + 1);
    let (hour, minute, second) = (rest / 3_600, rest / 60 % 60, rest % 60);
    let text = format!("{year:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    tlv(UTC, &[text.as_bytes()])
}

/// Seconds since 1970 between which a certificate is valid.
pub type Dates = (i64, i64);

struct Signed<'a> {
    issuer: &'a str,
    subject: &'a str,
    dates: Dates,
    extensions: Vec<Vec<u8>>,
}

fn sign(c: &Signed<'_>) -> Vec<u8> {
    static KEY: OnceLock<rsa::PrivateKey> = OnceLock::new();
    let key = KEY.get_or_init(crate::data::key);
    let both = [integer(&key.n_bytes()), integer(&key.e_bytes())];
    let public = tlv(SEQUENCE, &[&both.concat()]);
    let public = tlv(BITS, &[&[0], &public]);
    let algorithm = tlv(SEQUENCE, &[SHA256_WITH_RSA]);
    let extensions = tlv(SEQUENCE, &[&c.extensions.concat()]);
    let content = tlv(
        SEQUENCE,
        &[
            // Version 3, and a number.
            &[0xa0, 3, 2, 1, 2],
            &[2, 1, 7],
            &algorithm,
            &name(c.issuer),
            &tlv(SEQUENCE, &[&date(c.dates.0), &date(c.dates.1)]),
            &name(c.subject),
            &tlv(SEQUENCE, &[&tlv(SEQUENCE, &[RSA_ENCRYPTION]), &public]),
            &tlv(0xa3, &[&extensions]),
        ],
    );
    let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
    let signature = signer.sign(&content).to_vec();
    let signature = tlv(BITS, &[&[0], &signature]);
    tlv(SEQUENCE, &[&content, &algorithm, &signature])
}

/// A root of this name.
pub fn root(name: &str, dates: Dates) -> Vec<u8> {
    let extensions = vec![
        extension(19, true, &tlv(SEQUENCE, &[&[1, 1, 0xff]])),
        // It signs certificates and lists.
        extension(15, true, &[3, 2, 1, 6]),
    ];
    let (issuer, subject) = (name, name);
    sign(&Signed {
        issuer,
        subject,
        dates,
        extensions,
    })
}

/// The certificate of the server `host`, from the root `root`.
pub fn server(host: &str, root: &str, dates: Dates) -> Vec<u8> {
    let extensions = vec![
        // It signs handshakes.
        extension(15, true, &[3, 2, 7, 0x80]),
        extension(37, false, &tlv(SEQUENCE, &[SERVER_AUTH])),
        extension(17, false, &tlv(SEQUENCE, &[&tlv(0x82, &[host.as_bytes()])])),
    ];
    sign(&Signed {
        issuer: root,
        subject: host,
        dates,
        extensions,
    })
}
