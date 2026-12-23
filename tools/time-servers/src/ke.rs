// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! As much of NTS key establishment (RFC 8915, section 4) as it takes to ask
//! which ciphers a server has: a row of records, each a type, a length and a
//! body. `aspis-nts` will have a node's own reader of them.

/// The ciphers that time servers are known to have, with their numbers in
/// IANA's registry of AEADs. A node uses the first two alone.
pub const AEADS: [(u16, &str); 4] = [
    (15, "SIV-CMAC-256"),
    (17, "SIV-CMAC-512"),
    (30, "128-GCM-SIV"),
    (31, "256-GCM-SIV"),
];

/// The bit that says that a record must be understood.
pub const CRITICAL: u16 = 0x8000;
/// The records' types.
pub const END: u16 = 0;
pub const NEXT_PROTOCOL: u16 = 1;
pub const ERROR: u16 = 2;
pub const AEAD: u16 = 4;
pub const COOKIE: u16 = 5;

/// One record.
pub fn record(kind: u16, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a short record");
    [&kind.to_be_bytes()[..], &len.to_be_bytes(), body].concat()
}

/// A request for NTP version 4 with the cipher `aead` and no other.
pub fn request(aead: u16) -> Vec<u8> {
    [
        record(CRITICAL | NEXT_PROTOCOL, &[0, 0]),
        record(CRITICAL | AEAD, &aead.to_be_bytes()),
        record(CRITICAL | END, &[]),
    ]
    .concat()
}

/// The records of `octets` up to the one that ends the answer, each with its
/// type without the critical bit, or `None` if that one isn't there yet.
pub fn records(mut octets: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    loop {
        let [a, b, c, d, rest @ ..] = octets else {
            return None;
        };
        let kind = u16::from_be_bytes([*a, *b]) & !CRITICAL;
        let len = usize::from(u16::from_be_bytes([*c, *d]));
        if kind == END {
            return Some(out);
        }
        out.push((kind, rest.get(..len)?));
        octets = &rest[len..];
    }
}

/// Whether the answer `octets` grants `aead`: it names that one cipher and
/// no error, and has at least one cookie. A server that lacks a cipher may
/// also answer with another, which it wasn't offered.
pub fn grants(octets: &[u8], aead: u16) -> Result<bool, &'static str> {
    let records = records(octets).ok_or("the answer has no end")?;
    let of = |kind| records.iter().filter(move |r| r.0 == kind);
    Ok(of(ERROR).count() == 0
        && of(AEAD).map(|r| r.1).eq([&aead.to_be_bytes()[..]])
        && of(COOKIE).count() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_what_the_standard_says() {
        let octets = [0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 2, 0, 15, 0x80, 0, 0, 0];
        assert_eq!(request(15), octets);
        assert_eq!(
            records(&octets),
            Some(vec![(1, &[0, 0][..]), (4, &[0, 15])])
        );
        for len in 0..octets.len() {
            assert_eq!(records(&octets[..len]), None, "{len}");
        }
    }

    #[test]
    fn a_grant_names_the_cipher_and_has_a_cookie() {
        let end = record(CRITICAL | END, &[]);
        let cookie = record(COOKIE, &[7; 100]);
        let aead = |n: u16| record(CRITICAL | AEAD, &n.to_be_bytes());
        let error = record(CRITICAL | ERROR, &[0, 1]);
        for (parts, answer) in [
            (vec![&aead(15), &cookie, &end], Ok(true)),
            (vec![&cookie, &aead(15), &cookie, &end], Ok(true)),
            (vec![&aead(17), &cookie, &end], Ok(false)),
            (vec![&aead(15), &aead(15), &cookie, &end], Ok(false)),
            (vec![&aead(15), &end], Ok(false)),
            (vec![&cookie, &end], Ok(false)),
            (vec![&error, &end], Ok(false)),
            (vec![&error, &aead(15), &cookie, &end], Ok(false)),
            (vec![&aead(15), &cookie], Err("the answer has no end")),
            (vec![], Err("the answer has no end")),
        ] {
            let octets: Vec<u8> = parts.into_iter().flatten().copied().collect();
            assert_eq!(grants(&octets, 15), answer, "{octets:?}");
        }
    }
}
