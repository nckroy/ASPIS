// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test chains of `crates/public-cert/tests/data`, whose README
//! describes them, and the one private key that is kept there. It is a test
//! key, which is public and protects nothing.

use std::fs;

use rsa::pkcs8::DecodePrivateKey;

/// The name in the servers' certificates.
pub const NAME: &str = "time.example.test";

fn file(name: &str) -> Vec<u8> {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/public-cert/tests/data"
    );
    fs::read(format!("{folder}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The certificates of the chain `name`, in DER, the server's first.
pub fn chain(name: &str) -> Vec<Vec<u8>> {
    let octets = file(&format!("chains/{name}.certs"));
    let mut rest = &octets[..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let length = match rest {
            [0x30, 0x82, high, low, ..] => 4 + usize::from(u16::from_be_bytes([*high, *low])),
            // What `rubbish-above` has at its end.
            [0x30, 0x81, length, ..] => 3 + usize::from(*length),
            [0x30, length, ..] => 2 + usize::from(*length),
            _ => panic!("{name}"),
        };
        let (one, more) = rest.split_at(length);
        out.push(one.to_vec());
        rest = more;
    }
    out
}

/// The certificate of the root `letter`: `a`, or the other one, `b`.
pub fn root(letter: char) -> Vec<u8> {
    file(&format!("roots/root-{letter}.cer"))
}

/// The key of the server's certificate in `shape-mbix` and most others.
pub fn key() -> rsa::PrivateKey {
    let pem = String::from_utf8(file("server.key")).expect("PEM");
    let text: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    rsa::PrivateKey::from_pkcs8_der(&base64(&text)).expect("PKCS #8")
}

fn base64(text: &str) -> Vec<u8> {
    let digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut bits, mut held) = (0u32, 0);
    for c in text.trim_end_matches('=').chars() {
        let digit = digits.find(c).expect("base64");
        bits = bits << 6 | digit as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}
