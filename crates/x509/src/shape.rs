// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The scan that comes before decoding (ADR 0083, rule 2).
//!
//! `x509-cert` allocates for every element of a list and sorts sets, so
//! its work isn't bounded by anything but the input. [`scan`] walks the
//! elements first, with no recursion and no allocation, and refuses input
//! that is too long, too deep or has too many elements. What passes costs a
//! bounded amount to decode.
//!
//! It also refuses what the comparison of octets after decoding (`strict`)
//! would miss, because the decoder keeps some values as raw octets: forms
//! of tags, lengths and OBJECT IDENTIFIERs that DER doesn't allow.

use crate::DecodeError;

/// How deeply elements may nest, the outermost counted as 1.
pub const MAX_DEPTH: usize = 16;

/// What a structure may cost to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most octets it may have.
    pub octets: usize,
    /// The most elements it may have, the outermost included.
    pub items: usize,
}

impl Limits {
    /// A certificate, or a request.
    pub const CERTIFICATE: Limits = Limits {
        octets: 16 * 1024,
        items: 512,
    };
    /// The value of one extension.
    pub const EXTENSION: Limits = Limits {
        octets: 16 * 1024,
        items: 256,
    };
    /// A CRL, which has at most [`crate::crl::MAX_REVOCATIONS`].
    pub const CRL: Limits = Limits {
        octets: 64 * 1024,
        items: 16 * 1024,
    };
}

/// One element: a tag, a length and the value's octets.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Element {
    /// The tag's octet.
    pub tag: u8,
    /// Where the element starts.
    pub start: usize,
    /// Where its value starts.
    pub value: usize,
    /// Where it ends.
    pub end: usize,
}

impl Element {
    /// Whether the value is made of elements.
    fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }
}

/// Reads the element at `start`, which must end at or before `limit`.
pub(crate) fn element(bytes: &[u8], start: usize, limit: usize) -> Result<Element, DecodeError> {
    let octet = |at: usize| match bytes.get(at) {
        Some(&o) if at < limit => Ok(o),
        _ => Err(DecodeError::Truncated),
    };
    let tag = octet(start)?;
    check_tag(tag)?;
    let first = octet(start + 1)?;
    let (value, len) = if first < 0x80 {
        (start + 2, usize::from(first))
    } else {
        // 0x80 alone is the indefinite form. Four octets of length are more
        // than any limit here needs.
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return Err(DecodeError::Length);
        }
        let mut len = 0usize;
        for i in 0..count {
            let o = octet(start + 2 + i)?;
            if i == 0 && o == 0 {
                return Err(DecodeError::Length);
            }
            len = (len << 8) | usize::from(o);
        }
        if len < 0x80 {
            return Err(DecodeError::Length);
        }
        (start + 2 + count, len)
    };
    let end = value.checked_add(len).ok_or(DecodeError::Truncated)?;
    if end > limit || end > bytes.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(Element {
        tag,
        start,
        value,
        end,
    })
}

/// Refuses a tag that no structure here has. In the universal class, DER
/// constructs SEQUENCE and SET, and nothing else that X.509 uses.
fn check_tag(tag: u8) -> Result<(), DecodeError> {
    let number = tag & 0x1f;
    let universal = tag & 0xc0 == 0;
    let constructed = tag & 0x20 != 0;
    if number == 0x1f || (universal && (number == 0 || constructed != matches!(number, 16 | 17))) {
        return Err(DecodeError::Tag);
    }
    Ok(())
}

/// The tag of an OBJECT IDENTIFIER, and that of the one implicitly tagged
/// one here: a `GeneralName`'s `registeredID`, `[8]`. Nothing else in a
/// certificate, a request or a CRL has a primitive `[8]`.
const OBJECT_IDENTIFIER: u8 = 6;
const REGISTERED_ID: u8 = 0x88;

/// Checks the content of an OBJECT IDENTIFIER (X.690, 8.19.2). It is a list
/// of numbers in base 128, whose octets but the last have their top bit set.
/// Each has the fewest octets that hold it, so none starts with 0x80.
///
/// `const-oid` accepts such padding and keeps it, so two OIDs with the same
/// numbers would differ.
fn check_oid(content: &[u8]) -> Result<(), DecodeError> {
    // Before a number, as after one that has ended.
    let mut last = 0;
    for &octet in content {
        if octet == 0x80 && last < 0x80 {
            return Err(DecodeError::ObjectIdentifier);
        }
        last = octet;
    }
    if content.is_empty() || last >= 0x80 {
        return Err(DecodeError::ObjectIdentifier);
    }
    Ok(())
}

/// Checks that `bytes` are one element, made of elements with DER's tags and
/// lengths all the way down, within `limits` and [`MAX_DEPTH`].
///
/// Of the values of primitive elements, it looks inside OBJECT IDENTIFIERs
/// only.
pub fn scan(bytes: &[u8], limits: &Limits) -> Result<(), DecodeError> {
    if bytes.len() > limits.octets {
        return Err(DecodeError::TooLong);
    }
    // Where each open element ends, the outermost first.
    let mut ends = [0usize; MAX_DEPTH];
    let mut depth = 0usize;
    let mut items = 0usize;
    let mut at = 0usize;
    loop {
        // Close every element that ends here.
        let limit = loop {
            let Some(&end) = depth.checked_sub(1).and_then(|d| ends.get(d)) else {
                break bytes.len();
            };
            if at < end {
                break end;
            }
            depth -= 1;
        };
        if depth == 0 && items > 0 {
            return if at == bytes.len() {
                Ok(())
            } else {
                Err(DecodeError::Trailing)
            };
        }
        let e = element(bytes, at, limit)?;
        items += 1;
        if items > limits.items {
            return Err(DecodeError::TooMany);
        }
        let Some(slot) = ends.get_mut(depth) else {
            return Err(DecodeError::TooDeep);
        };
        if matches!(e.tag, OBJECT_IDENTIFIER | REGISTERED_ID) {
            check_oid(bytes.get(e.value..e.end).ok_or(DecodeError::Truncated)?)?;
        }
        let next = if e.is_constructed() {
            *slot = e.end;
            depth += 1;
            e.value
        } else {
            e.end
        };
        // Every step passes at least a tag and a length, so the loop ends.
        debug_assert!(next >= at + 2);
        at = next;
    }
}
