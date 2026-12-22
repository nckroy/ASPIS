// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Bundles of certificates made of parts that a test replaces one at a time.

use super::tlv;

/// 1.2.840.113549.1.7.1 and .2: `id-data` and `id-signedData`.
pub const DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
pub const SIGNED_DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];

/// A bundle's parts, each in DER.
#[derive(Clone)]
pub struct Parts {
    pub content_type: Vec<u8>,
    pub version: Vec<u8>,
    pub digests: Vec<u8>,
    pub content: Vec<u8>,
    pub certificates: Vec<u8>,
    pub signers: Vec<u8>,
}

impl Parts {
    pub fn of(certificates: &[&[u8]]) -> Self {
        Self {
            content_type: SIGNED_DATA.to_vec(),
            version: vec![2, 1, 1],
            digests: vec![0x31, 0],
            content: tlv(0x30, &[&DATA]),
            certificates: tlv(0xa0, certificates),
            signers: vec![0x31, 0],
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let data = tlv(
            0x30,
            &[
                &self.version,
                &self.digests,
                &self.content,
                &self.certificates,
                &self.signers,
            ],
        );
        tlv(0x30, &[&self.content_type, &tlv(0xa0, &[&data])])
    }
}

/// An element that isn't a certificate, which a bundle doesn't mind.
pub fn opaque(number: u8) -> Vec<u8> {
    tlv(0x30, &[&[2, 1, number]])
}
