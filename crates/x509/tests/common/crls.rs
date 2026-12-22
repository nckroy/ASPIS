// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root's CRL made of parts that a test replaces one at a time.

use super::columns::ca_name;
use super::pki::{golden, public, serial};
use super::{ALGORITHM, extension, id_ce, tlv};

/// A CRL's parts, each in DER.
#[derive(Clone)]
pub struct Parts {
    pub version: Vec<u8>,
    pub inner_algorithm: Vec<u8>,
    pub issuer: Vec<u8>,
    pub this_update: Vec<u8>,
    pub next_update: Vec<u8>,
    /// `None` leaves the list out.
    pub revoked: Option<Vec<Vec<u8>>>,
    pub extensions: Vec<Vec<u8>>,
    pub algorithm: Vec<u8>,
    pub signature: Vec<u8>,
}

pub const ISSUED: &[u8] = b"270101000000Z";

pub fn utc(text: &[u8]) -> Vec<u8> {
    tlv(0x17, &[text])
}

pub fn generalized(text: &[u8]) -> Vec<u8> {
    tlv(0x18, &[text])
}

/// One revoked certificate, with these extensions.
pub fn entry(serial: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let extensions = match extensions {
        [] => Vec::new(),
        list => tlv(0x30, &[&list.concat()]),
    };
    tlv(0x30, &[&tlv(2, &[serial]), &utc(ISSUED), &extensions])
}

pub fn reason(code: u8) -> Vec<u8> {
    extension(&id_ce(21), false, &[0x0a, 1, code])
}

pub fn number(content: &[u8]) -> Vec<u8> {
    extension(&id_ce(20), false, &tlv(2, &[content]))
}

pub fn issuer_key(critical: bool) -> Vec<u8> {
    let id = &aspis_crypto::hash::sha3_256(&public("root").to_bytes())[..20];
    let value = tlv(0x30, &[&tlv(0x80, &[id])]);
    extension(&id_ce(35), critical, &value)
}

impl Default for Parts {
    /// The committed `root.crl`, written by hand.
    fn default() -> Self {
        let der = golden("root.crl");
        let revoked = |label: &str, extensions: &[Vec<u8>]| {
            let serial = serial(label).octets();
            (serial, entry(&serial, extensions))
        };
        let mut list = [
            revoked("cross", &[reason(9)]),
            revoked("an old tree key", &[reason(1)]),
            revoked("an old CA", &[]),
        ];
        list.sort();
        Self {
            version: vec![2, 1, 1],
            inner_algorithm: ALGORITHM.to_vec(),
            issuer: ca_name("realm", "ASPIS Root CA G1"),
            this_update: utc(ISSUED),
            next_update: utc(b"280101000000Z"),
            revoked: Some(list.into_iter().map(|(_, entry)| entry).collect()),
            extensions: vec![issuer_key(false), number(&[1, 0x2c])],
            algorithm: ALGORITHM.to_vec(),
            signature: tlv(3, &[&[0], &der[der.len() - 3693..]]),
        }
    }
}

impl Parts {
    pub fn build(&self) -> Vec<u8> {
        let list = tlv(0x30, &[&self.extensions.concat()]);
        self.build_with(&tlv(0xa0, &[&list]))
    }

    /// The CRL with `extensions` as the whole last field.
    pub fn build_with(&self, extensions: &[u8]) -> Vec<u8> {
        let revoked = match &self.revoked {
            None => Vec::new(),
            Some(list) => tlv(0x30, &[&list.concat()]),
        };
        let list = tlv(
            0x30,
            &[
                &self.version,
                &self.inner_algorithm,
                &self.issuer,
                &self.this_update,
                &self.next_update,
                &revoked,
                extensions,
            ],
        );
        tlv(0x30, &[&list, &self.algorithm, &self.signature])
    }
}
