// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's DER writer (ADR 0083, rule 2). It builds from the inside out:
//! each function takes finished octets.

use alloc::vec::Vec;

use crate::oid::Oid;

/// UTF8String's tag.
pub(crate) const UTF8_STRING: u8 = 0x0c;
/// IA5String's tag.
pub(crate) const IA5_STRING: u8 = 0x16;
/// SEQUENCE's tag.
pub(crate) const SEQUENCE: u8 = 0x30;
/// SET's tag.
pub(crate) const SET: u8 = 0x31;
/// OBJECT IDENTIFIER's tag.
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;

/// An element with this tag, whose value is `parts` one after another.
pub(crate) fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(len + 10);
    out.push(tag);
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let octets = len.to_be_bytes();
            let zeros = octets.iter().take_while(|&&o| o == 0).count();
            // At most 8 octets of length.
            out.push(0x80 | (octets.len() - zeros) as u8);
            out.extend(octets.iter().skip(zeros));
        }
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// An OBJECT IDENTIFIER.
pub(crate) fn oid(oid: &Oid) -> Vec<u8> {
    element(OBJECT_IDENTIFIER, &[oid.as_bytes()])
}
