// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The servers' half of DNS, NTS-KE and NTP, written for the tests from the
//! RFCs. The fuzz gate includes this file by path, for its seeds.

#![allow(dead_code)] // Each test file uses its own part of it.

use std::net::Ipv6Addr;

use aspis_crypto::outside::siv::{AesSivCmac256Key, AesSivCmac512Key};
use aspis_nts::ke::{Aead, record};
use aspis_nts::ntp::field;

/// The seconds from 1900 to 1970.
pub const TO_1970: i128 = 2_208_988_800;

/// `len` octets of a pattern that has no short period.
pub fn pattern(len: usize, first: u8) -> Vec<u8> {
    let octet = |i: usize| (i as u8).wrapping_mul(7).wrapping_add(first) ^ (i >> 8) as u8;
    (0..len).map(octet).collect()
}

/// A name as DNS writes it.
pub fn labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend(label.bytes());
    }
    out.push(0);
    out
}

/// One record of a DNS answer, whose owner is written as it is given.
pub fn dns_record(owner: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend(kind.to_be_bytes());
    out.extend([0, 1, 0, 0, 1, 0]);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

/// An answer to the question for `name`'s addresses, with these records.
pub fn dns_answer(id: u16, flags: u16, name: &str, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend(flags.to_be_bytes());
    out.extend([0, 1]);
    out.extend((records.len() as u16).to_be_bytes());
    out.extend([0; 4]);
    out.extend(labels(name));
    out.extend([0, 28, 0, 1]);
    out.extend(records.concat());
    out
}

/// One with addresses alone, whose owner points to the question.
pub fn dns_addresses(id: u16, name: &str, addresses: &[Ipv6Addr]) -> Vec<u8> {
    let records = addresses
        .iter()
        .map(|a| dns_record(&[0xc0, 12], 28, &a.octets()));
    dns_answer(id, 0x8180, name, &records.collect::<Vec<_>>())
}

/// One record of the key establishment.
pub fn ke_record(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

/// A good answer with these cookies, and `more` before its end.
pub fn ke_answer(aead: Aead, cookies: &[Vec<u8>], more: &[Vec<u8>]) -> Vec<u8> {
    let mut out = ke_record(record::CRITICAL | record::PROTOCOL, &[0, 0]);
    out.extend(ke_record(record::AEAD, &aead.number().to_be_bytes()));
    for cookie in cookies {
        out.extend(ke_record(record::COOKIE, cookie));
    }
    out.extend(more.concat());
    out.extend(ke_record(record::CRITICAL | record::END, &[]));
    out
}

/// The tag and the ciphertext of `text`.
pub fn seal(aead: Aead, key: &[u8], nonce: &[u8], over: &[u8], text: &[u8]) -> Vec<u8> {
    let mut out = vec![0; text.len() + 16];
    match aead {
        Aead::Siv256 => {
            let key = AesSivCmac256Key::from_bytes(key.first_chunk().unwrap());
            key.seal(nonce, over, text, &mut out).unwrap();
        }
        Aead::Siv512 => {
            let key = AesSivCmac512Key::from_bytes(key.first_chunk().unwrap());
            key.seal(nonce, over, text, &mut out).unwrap();
        }
    }
    out
}

/// An extension field, with zeros up to a whole word.
pub fn ntp_field(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    body.resize(body.len().next_multiple_of(4), 0);
    let mut out = kind.to_be_bytes().to_vec();
    out.extend((body.len() as u16 + 4).to_be_bytes());
    out.extend(body);
    out
}

/// The field with the tag over all of `over`, and `text` in secret.
pub fn tag_field(aead: Aead, key: &[u8], nonce: &[u8], over: &[u8], text: &[u8]) -> Vec<u8> {
    let sealed = seal(aead, key, nonce, over, text);
    let mut body = (nonce.len() as u16).to_be_bytes().to_vec();
    body.extend((sealed.len() as u16).to_be_bytes());
    body.extend(nonce);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend(sealed);
    ntp_field(field::TAG, &body)
}

/// The header of a server's answer.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub first: u8,
    pub stratum: u8,
    /// Both with 16 bits after the point.
    pub delay: u32,
    pub dispersion: u32,
    /// Its source, or a kiss of death.
    pub source: [u8; 4],
    pub origin: [u8; 8],
    pub transmit: u64,
}

impl Header {
    pub fn octets(&self) -> Vec<u8> {
        let mut out = vec![self.first, self.stratum, 6, 0xec];
        out.extend(self.delay.to_be_bytes());
        out.extend(self.dispersion.to_be_bytes());
        out.extend(self.source);
        out.extend(self.transmit.wrapping_sub(5 << 32).to_be_bytes());
        out.extend(self.origin);
        out.extend(self.transmit.wrapping_sub(1 << 10).to_be_bytes());
        out.extend(self.transmit.to_be_bytes());
        out
    }
}

/// NTP's time for a moment in nanoseconds since 1970.
pub fn ntp_time(nanos: i128) -> u64 {
    let second = 1_000_000_000;
    let seconds = nanos.div_euclid(second) + TO_1970;
    let part = (nanos.rem_euclid(second) << 32) / second;
    (seconds.rem_euclid(1 << 32) as u64) << 32 | part as u64
}

/// What a server reads in a question.
#[derive(Clone, Debug)]
pub struct Asked {
    pub transmit: [u8; 8],
    pub unique: Vec<u8>,
    pub cookie: Vec<u8>,
    /// How much of the question the tag is over, and the tag's nonce.
    over: usize,
    nonce: Vec<u8>,
    tag: Vec<u8>,
}

impl Asked {
    pub fn read(packet: &[u8]) -> Asked {
        assert_eq!(packet[0], 0x23);
        assert!(packet[1..40].iter().all(|b| *b == 0), "it tells something");
        let mut asked = Asked {
            transmit: packet[40..48].try_into().unwrap(),
            unique: Vec::new(),
            cookie: Vec::new(),
            over: 0,
            nonce: Vec::new(),
            tag: Vec::new(),
        };
        let mut at = 48;
        while at < packet.len() {
            let kind = u16::from_be_bytes([packet[at], packet[at + 1]]);
            let len = usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
            assert!(len >= 16 && len.is_multiple_of(4));
            let body = packet[at + 4..at + len].to_vec();
            match kind {
                field::UNIQUE => asked.unique = body,
                field::COOKIE => asked.cookie = body,
                field::TAG => {
                    assert_eq!(body[..4], [0, 16, 0, 16]);
                    asked.over = at;
                    asked.nonce = body[4..20].to_vec();
                    asked.tag = body[20..].to_vec();
                    assert_eq!(at + len, packet.len(), "the tag is last");
                }
                other => panic!("field {other:#x}"),
            }
            at += len;
        }
        asked
    }

    /// Whether the client had the key.
    pub fn authentic(&self, aead: Aead, key: &[u8], packet: &[u8]) -> bool {
        seal(aead, key, &self.nonce, &packet[..self.over], &[]) == self.tag
    }
}

/// A server's answer with its tag, and new cookies inside it.
pub fn ntp_answer(aead: Aead, back: &[u8], header: &Header, unique: &[u8]) -> Vec<u8> {
    let mut out = header.octets();
    out.extend(ntp_field(field::UNIQUE, unique));
    let cookie = ntp_field(field::COOKIE, &pattern(100, 9));
    let nonce = pattern(16, unique.first().copied().unwrap_or(0));
    let tag = tag_field(aead, back, &nonce, &out, &cookie);
    out.extend(tag);
    out
}
