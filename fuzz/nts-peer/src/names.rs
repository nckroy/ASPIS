// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A name server.

use std::net::Ipv6Addr;

use crate::halves::{dns_addresses, dns_answer};

/// The name that a question asks for, and the question's number.
pub fn asked(question: &[u8]) -> (u16, String) {
    let mut labels = Vec::new();
    let mut at = 12;
    while question[at] != 0 {
        let end = at + 1 + usize::from(question[at]);
        let label = std::str::from_utf8(&question[at + 1..end]);
        labels.push(label.expect("a server's name").to_owned());
        at = end;
    }
    // For addresses of IPv6, and nothing after that.
    assert_eq!(question[at..], [0, 0, 28, 0, 1]);
    let number = u16::from_be_bytes([question[0], question[1]]);
    (number, labels.join("."))
}

/// The answer with these addresses. With none, there is no such name.
pub fn answer(question: &[u8], addresses: &[Ipv6Addr]) -> Vec<u8> {
    let (number, name) = asked(question);
    if addresses.is_empty() {
        return dns_answer(number, 0x8183, &name, &[]);
    }
    dns_addresses(number, &name, addresses)
}
