// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Finds the peer's certificates in the handshake octets it sent.
//!
//! rustls has parsed them already and shows them to the verifier, but the
//! verifier has no way to hand something that long out of rustls. So it
//! hands out the chain's identifier, and the handshake reads the chain here,
//! from the octets it keeps, and compares the identifiers.

use alloc::vec::Vec;

/// `Certificate` in TLS 1.3's list of handshake messages (RFC 9846, section
/// 4).
const CERTIFICATE: u8 = 11;

/// The certificates in the last `Certificate` message of `messages`, a run
/// of whole handshake messages of which the last may be incomplete.
pub(crate) fn find(mut messages: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut found = None;
    while let Some((&kind, rest)) = messages.split_first() {
        let Some((body, rest)) = vector::<3>(rest) else {
            break;
        };
        if kind == CERTIFICATE {
            found = Some(body);
        }
        messages = rest;
    }
    // A request context, which is empty in a handshake, then the list.
    let (_, body) = vector::<1>(found?)?;
    let (mut list, _) = vector::<3>(body)?;
    let mut chain = Vec::new();
    while !list.is_empty() {
        let (certificate, rest) = vector::<3>(list)?;
        let (_extensions, rest) = vector::<2>(rest)?;
        chain.push(certificate.to_vec());
        list = rest;
    }
    Some(chain)
}

/// A vector with a length of `N` octets in front, and what comes after it.
fn vector<const N: usize>(from: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = from.split_first_chunk::<N>()?;
    let length = length.iter().fold(0, |n, b| n << 8 | usize::from(*b));
    rest.split_at_checked(length)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn finds_the_last_certificate_message() {
        let octets = [
            8, 0, 0, 2, 9, 9, // another message
            11, 0, 0, 20, 0, 0, 0, 16, // a certificate message, and its list
            0, 0, 3, 1, 2, 3, 0, 0, // a certificate without extensions
            0, 0, 1, 7, 0, 2, 5, 5, // one with some
            15, 0, 0, 9, 1, // a message that isn't whole
        ];
        assert_eq!(find(&octets), Some(vec![vec![1, 2, 3], vec![7]]));
    }

    #[test]
    fn refuses_what_is_cut_short() {
        assert_eq!(find(&[]), None);
        assert_eq!(find(&[8, 0, 0, 0]), None);
        assert_eq!(find(&[11, 0, 0, 1, 0]), None);
        assert_eq!(find(&[11, 0, 0, 5, 0, 0, 0, 9, 1]), None);
        assert_eq!(find(&[11, 0, 0, 7, 0, 0, 0, 3, 0, 0, 9]), None);
    }
}
