// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test data, which `data/README.md` describes. The fuzz gate includes
//! this file by path, for its seeds.

#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;

use aspis_public_cert::testing::NAME;
use aspis_public_cert::{Root, UnixTime};

/// This folder's files, by a path that is right from this crate and from
/// the fuzz gate, which both lie two folders below the repository's root.
const DATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/public-cert/tests/data"
);

/// A file of `tests/data`.
pub fn data(name: &str) -> Vec<u8> {
    let path = PathBuf::from(DATA).join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The certificates of `bytes`, one after the other. The files hold whole
/// ones of 128 to 65,535 octets, but for `rubbish-above`'s last.
pub fn split(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        assert_eq!(bytes[0], 0x30);
        let len = match bytes[1] {
            0x82 => 4 + usize::from(u16::from_be_bytes([bytes[2], bytes[3]])),
            0x81 => 3 + usize::from(bytes[2]),
            short => 2 + usize::from(short),
        };
        let (one, rest) = bytes.split_at(len);
        out.push(one.to_vec());
        bytes = rest;
    }
    out
}

/// `chain` as the verifier takes it.
pub fn slices(chain: &[Vec<u8>]) -> Vec<&[u8]> {
    chain.iter().map(Vec::as_slice).collect()
}

/// 2026-12-22T12:00:00Z, when the real chains were saved, and as of which
/// OpenSSL judged the test chains.
pub fn saved() -> UnixTime {
    UnixTime::new(1_797_940_800).unwrap()
}

/// A chain made by `data/make-chains.py`, with what OpenSSL says of it.
pub struct Made {
    pub name: String,
    pub chain: Vec<Vec<u8>>,
    /// The certificate of its root, A or B.
    pub root: Vec<u8>,
    pub openssl: String,
}

impl Made {
    /// The verifier's answer for the name in the certificates.
    pub fn verify(&self) -> Result<aspis_public_cert::Span, aspis_public_cert::Error> {
        let root = Root::new("a test root", &self.root);
        aspis_public_cert::verify(&slices(&self.chain), NAME, &root)
    }
}

/// Every chain that the script made, in its order.
pub fn made() -> Vec<Made> {
    let list = String::from_utf8(data("openssl.txt")).unwrap();
    list.lines()
        .map(|line| {
            let mut parts = line.splitn(3, '\t');
            let mut part = || parts.next().expect("three columns").to_owned();
            let (name, root, openssl) = (part(), part(), part());
            Made {
                chain: split(&data(&format!("chains/{name}.certs"))),
                root: data(&format!("roots/root-{}.cer", root.to_lowercase())),
                name,
                openssl,
            }
        })
        .collect()
}

/// One of them.
pub fn made_one(name: &str) -> Made {
    made().into_iter().find(|m| m.name == name).expect(name)
}

/// The names of the servers whose real chains are in `data/real`.
pub const REAL: [&str; 5] = [
    "any.time.nl",
    "nts.netnod.se",
    "ohio.time.system76.com",
    "nts.meta.com",
    "time.web-clock.ca",
];

/// The real chain of the server `name`.
pub fn real(name: &str) -> Vec<Vec<u8>> {
    split(&data(&format!("real/{name}.certs")))
}
