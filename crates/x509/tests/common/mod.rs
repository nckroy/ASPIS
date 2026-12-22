// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a DER writer of their own, so that a test can
//! write what ASPIS's writer never would, a certificate made of parts that
//! a test replaces one at a time, and RFC 10073's certificate.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// aspis-crypto's test reader: hex, base64 and the JSON vector files.
#[path = "../../../crypto/tests/common/mod.rs"]
pub mod vectors;

pub mod bundles;
pub mod columns;
pub mod crls;
pub mod paths;
pub mod pki;
pub mod requests;
pub mod seeds;

/// RFC 10073's test of our algorithm, from aspis-crypto's copy.
static RFC10073: LazyLock<vectors::Value> =
    LazyLock::new(|| vectors::vectors(include_str!("../../../crypto/tests/data/rfc10073.json")));

/// A field of RFC 10073's appendix E, test 0, in base64.
pub fn rfc10073(field: &str) -> Vec<u8> {
    let tests = RFC10073.get("appendixE").get("tests");
    vectors::base64(tests.as_array()[0].get(field).as_str())
}

/// The repository's `grammars/` directory.
pub fn grammars() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../grammars")
}

/// An element with this tag, whose value is `parts` one after another.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let value = parts.concat();
    let mut out = vec![tag];
    match value.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n @ 0x100..=0xffff => out.extend([0x82, (n >> 8) as u8, n as u8]),
        n => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    out.extend(value);
    out
}

/// The composite's AlgorithmIdentifier.
pub const ALGORITHM: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x29,
];
/// The OBJECT IDENTIFIER of `commonName`.
pub const CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

/// The OBJECT IDENTIFIER 2.5.29.`last`, where most extensions are.
pub fn id_ce(last: u8) -> Vec<u8> {
    vec![0x06, 0x03, 0x55, 0x1d, last]
}

/// One part of a name: an attribute and its value.
pub fn rdn(attribute: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(0x31, &[&tlv(0x30, &[attribute, &tlv(tag, &[value])])])
}

/// The name `CN=<text>`, as a UTF8String.
pub fn common_name(text: &str) -> Vec<u8> {
    tlv(0x30, &[&rdn(&CN, 0x0c, text.as_bytes())])
}

/// An extension, with the criticality left out when it is false, as DER
/// has it.
pub fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[1, 1, 0xff] } else { &[] };
    tlv(0x30, &[oid, critical, &tlv(0x04, &[value])])
}

/// A certificate's parts, each in DER. A test replaces one and builds.
#[derive(Clone)]
pub struct Parts {
    pub version: Vec<u8>,
    pub serial: Vec<u8>,
    pub inner_algorithm: Vec<u8>,
    pub issuer: Vec<u8>,
    pub not_before: Vec<u8>,
    pub not_after: Vec<u8>,
    pub subject: Vec<u8>,
    pub key_algorithm: Vec<u8>,
    pub key: Vec<u8>,
    /// What stands between the key and the extensions: the unique IDs.
    pub unique_ids: Vec<u8>,
    pub extensions: Vec<Vec<u8>>,
    pub algorithm: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Default for Parts {
    /// A certificate that decodes. Its key and signature are of the right
    /// length and nothing else.
    fn default() -> Self {
        Self {
            version: vec![0xa0, 3, 2, 1, 2],
            serial: vec![2, 1, 0x40],
            inner_algorithm: ALGORITHM.to_vec(),
            issuer: common_name("issuer"),
            not_before: tlv(0x17, &[b"260101000000Z"]),
            not_after: tlv(0x17, &[b"260108000000Z"]),
            subject: tlv(0x30, &[]),
            key_algorithm: ALGORITHM.to_vec(),
            key: tlv(0x03, &[&[0], &[0x11; 2350]]),
            unique_ids: Vec::new(),
            extensions: vec![extension(&id_ce(15), true, &[3, 2, 7, 0x80])],
            algorithm: ALGORITHM.to_vec(),
            signature: tlv(0x03, &[&[0], &[0x22; 3693]]),
        }
    }
}

impl Parts {
    /// The default with this one extension.
    pub fn with_extension(oid: &[u8], critical: bool, value: &[u8]) -> Self {
        Self {
            extensions: vec![extension(oid, critical, value)],
            ..Self::default()
        }
    }

    pub fn build(&self) -> Vec<u8> {
        self.build_with(&self.extension_field())
    }

    /// The octets a signature covers.
    pub fn tbs(&self) -> Vec<u8> {
        self.content(&self.extension_field())
    }

    fn extension_field(&self) -> Vec<u8> {
        tlv(0xa3, &[&tlv(0x30, &[&self.extensions.concat()])])
    }

    /// The certificate with `extensions` as the whole last field.
    pub fn build_with(&self, extensions: &[u8]) -> Vec<u8> {
        let tbs = self.content(extensions);
        tlv(0x30, &[&tbs, &self.algorithm, &self.signature])
    }

    /// The signed part, with `extensions` as the whole last field.
    fn content(&self, extensions: &[u8]) -> Vec<u8> {
        let validity = tlv(0x30, &[&self.not_before, &self.not_after]);
        let key_info = tlv(0x30, &[&self.key_algorithm, &self.key]);
        tlv(
            0x30,
            &[
                &self.version,
                &self.serial,
                &self.inner_algorithm,
                &self.issuer,
                &validity,
                &self.subject,
                &key_info,
                &self.unique_ids,
                extensions,
            ],
        )
    }
}
