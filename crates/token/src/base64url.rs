// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Base64url without padding (RFC 7515, section 2; RFC 4648, section 5).
//! `base64ct` refuses a padding, another alphabet's characters, a length
//! that no octets have, and unused bits that aren't zero, so octets have one
//! text. `tests/grammar.rs` holds it to that.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use base64ct::{Base64UrlUnpadded, Encoding};

use crate::work::step;

/// The length of the text of `octets` octets.
pub(crate) const fn text_len(octets: usize) -> usize {
    (octets * 4).div_ceil(3)
}

/// The text of `octets`.
pub(crate) fn encode(octets: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(octets)
}

/// The octets that `text` spells, or `None` if it isn't their one text. No
/// octets have no text here: nothing in a token is empty.
pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    step(text.len());
    if text.is_empty() {
        return None;
    }
    let mut octets = vec![0; text.len() * 3 / 4];
    let len = Base64UrlUnpadded::decode(text, &mut octets).ok()?.len();
    (len == octets.len()).then_some(octets)
}

/// The `N` octets that `text` spells.
pub(crate) fn decode_array<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != text_len(N) {
        return None;
    }
    decode(text)?.try_into().ok()
}
