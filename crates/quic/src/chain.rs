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
/// `ClientHello` there.
const CLIENT_HELLO: u8 = 1;

/// A handshake message whose length is there.
pub(crate) struct Message<'a> {
    kind: u8,
    /// How long its body is, by its own word.
    pub(crate) length: usize,
    /// The body, once all of it is there.
    pub(crate) body: Option<&'a [u8]>,
}

impl<'a> Message<'a> {
    /// The octets before the body: the type and the length.
    pub(crate) const HEADER: usize = 4;

    /// The first of `messages`, once its length is there.
    pub(crate) fn first(messages: &'a [u8]) -> Option<Self> {
        let (&[kind, a, b, c], rest) = messages.split_first_chunk::<4>()?;
        let length = u32::from_be_bytes([0, a, b, c]) as usize;
        Some(Self {
            kind,
            length,
            body: rest.get(..length),
        })
    }

    pub(crate) fn is_certificate(&self) -> bool {
        self.kind == CERTIFICATE
    }

    pub(crate) fn is_client_hello(&self) -> bool {
        self.kind == CLIENT_HELLO
    }
}

/// The certificates in the last `Certificate` message of `messages`, a run
/// of whole handshake messages of which the last may be incomplete.
pub(crate) fn find(mut messages: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut found = None;
    while let Some(message) = Message::first(messages) {
        let Some(body) = message.body else {
            break;
        };
        if message.is_certificate() {
            found = Some(body);
        }
        messages = messages.get(Message::HEADER + message.length..)?;
    }
    let mut chain = Vec::new();
    each(found?, |certificate| chain.push(certificate.to_vec()))?;
    Some(chain)
}

/// How many certificates the body of a `Certificate` message has. It takes
/// no memory. `None` if the list is malformed.
pub(crate) fn count(body: &[u8]) -> Option<usize> {
    let mut count = 0;
    each(body, |_| count += 1)?;
    Some(count)
}

/// Gives each certificate of a `Certificate` message's body to `take`.
fn each<'a>(body: &'a [u8], mut take: impl FnMut(&'a [u8])) -> Option<()> {
    // A request context, which is empty in a handshake, then the list.
    let (_, body) = vector::<1>(body)?;
    let (mut list, _) = vector::<3>(body)?;
    while !list.is_empty() {
        let (certificate, rest) = vector::<3>(list)?;
        let (_extensions, rest) = vector::<2>(rest)?;
        take(certificate);
        list = rest;
    }
    Some(())
}

/// A vector with a length of `N` octets in front, and what comes after it.
pub(crate) fn vector<const N: usize>(from: &[u8]) -> Option<(&[u8], &[u8])> {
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
        let message = Message::first(&octets[6..]).unwrap();
        assert!(message.is_certificate());
        assert_eq!(message.length, 20);
        assert_eq!(count(message.body.unwrap()), Some(2));
        // One whose end isn't there tells its length already.
        let message = Message::first(&octets[30..]).unwrap();
        assert_eq!((message.length, message.body), (9, None));
        assert!(Message::first(&octets[..3]).is_none());
    }

    #[test]
    fn refuses_what_is_cut_short() {
        assert_eq!(find(&[]), None);
        assert_eq!(find(&[8, 0, 0, 0]), None);
        assert_eq!(find(&[11, 0, 0, 1, 0]), None);
        assert_eq!(find(&[11, 0, 0, 5, 0, 0, 0, 9, 1]), None);
        assert_eq!(find(&[11, 0, 0, 7, 0, 0, 0, 3, 0, 0, 9]), None);
        assert_eq!(count(&[0, 0, 0, 9, 1]), None);
        assert_eq!(count(&[0, 0, 0, 0]), Some(0));
    }
}
