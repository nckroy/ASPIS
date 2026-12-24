// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reads which application protocols a ClientHello offers.
//!
//! What a server asks of a client depends on the protocol, and rustls has to
//! know it before it reads the first octet. So the handshake looks at the
//! ClientHello first. rustls then reads all of it again, and refuses whatever
//! else is wrong with it.

use crate::chain::vector;

/// `application_layer_protocol_negotiation` in TLS's list of extensions (RFC
/// 7301, section 3.1).
const ALPN: u16 = 16;

/// The octets before the first list: the version and the client's random
/// value.
const FIXED: usize = 2 + 32;

/// How many protocols the body of a ClientHello offers (RFC 9846, section
/// 4.1.2), and the last one's name. `None` if it can't be read so far.
pub(crate) fn protocols(body: &[u8]) -> Option<(usize, &[u8])> {
    let (_session, rest) = vector::<1>(body.get(FIXED..)?)?;
    let (_suites, rest) = vector::<2>(rest)?;
    let (_compression, rest) = vector::<1>(rest)?;
    let (mut extensions, _) = vector::<2>(rest)?;
    let (mut count, mut last) = (0, &[][..]);
    while let Some((kind, rest)) = extensions.split_first_chunk::<2>() {
        let (value, rest) = vector::<2>(rest)?;
        extensions = rest;
        if u16::from_be_bytes(*kind) != ALPN {
            continue;
        }
        let (mut names, _) = vector::<2>(value)?;
        while !names.is_empty() {
            let (name, rest) = vector::<1>(names)?;
            (count, last) = (count + 1, name);
            names = rest;
        }
    }
    Some((count, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello's body with these extensions.
    fn hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3; FIXED];
        body.extend([2, 9, 9]); // a session ID
        body.extend([0, 2, 0x13, 3]); // one suite
        body.extend([1, 0]); // no compression
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        body
    }

    #[test]
    fn finds_every_name() {
        let other = [0, 43, 0, 3, 2, 3, 4];
        let one = [0, 16, 0, 5, 0, 3, 2, b'h', b'3'];
        let two = [0, 16, 0, 6, 0, 4, 1, b'a', 1, b'b'];
        type Case<'a> = (&'a [&'a [u8]], usize, &'a [u8]);
        let cases: [Case<'_>; 6] = [
            (&[], 0, b""),
            (&[&other], 0, b""),
            (&[&other, &one], 1, b"h3"),
            (&[&one, &other], 1, b"h3"),
            (&[&other, &two], 2, b"b"),
            // The extension twice, which rustls refuses too.
            (&[&one, &one], 2, b"h3"),
        ];
        for (extensions, count, last) in cases {
            let body = hello(&extensions.concat());
            assert_eq!(protocols(&body), Some((count, last)), "{extensions:?}");
        }
    }

    #[test]
    fn refuses_what_is_cut_short() {
        let one = [0, 16, 0, 5, 0, 3, 2, b'h', b'3'];
        let whole = hello(&one);
        for end in 0..whole.len() {
            assert_eq!(protocols(&whole[..end]), None, "{end}");
        }
        // Lengths that run past what holds them.
        for (at, value) in [(3, 6), (5, 4), (6, 3)] {
            let mut one = one;
            one[at] = value;
            assert_eq!(protocols(&hello(&one)), None, "{at}");
        }
    }
}
