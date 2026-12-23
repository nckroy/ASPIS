// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each server on the list was seen to have on 2026-12-22, over IPv4.
//! A run that sees anything else fails: somebody then looks at the change,
//! and writes the new state here.
//!
//! The names are in `aspis_public_cert::servers` alone. A row here for a
//! server that isn't there does nothing, and one that is missing fails.

/// What a server has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The bits of its RSA key.
    pub key_bits: u32,
    /// Whether it has AEAD_AES_SIV_CMAC_512 (number 17) besides _256, which
    /// each must have. A node uses no other cipher, so the others are
    /// printed and not compared.
    pub siv_512: bool,
    /// Whether it has the hybrid key exchange X25519MLKEM768.
    pub hybrid: bool,
}

/// What is expected of the server `name`.
pub fn of(name: &str) -> Option<Facts> {
    let (key_bits, siv_512) = match name {
        "nts.netnod.se" => (4096, false),
        "ptbtime1.ptb.de" => (3072, false),
        "any.time.nl" => (4096, false),
        "time1.mbix.ca" => (2048, true),
        "ntp0.cam.ac.uk" => (4096, false),
        _ => return None,
    };
    Some(Facts {
        key_bits,
        siv_512,
        hybrid: false,
    })
}
