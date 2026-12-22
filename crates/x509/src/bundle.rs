// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A bundle of certificates (RFC 5652; ADR 0020, rule 9; ADR 0083, rule
//! 10): a CMS `SignedData` with certificates and no signers, as a CA's
//! `caIssuers` URL serves it.
//!
//! Nothing vouches for a bundle or what is in it. Its certificates stay
//! undecoded, since a partner may have signed one with an algorithm ASPIS
//! doesn't have. The scan looks at each, so they are DER as far as it can
//! tell.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use crate::DecodeError;
use crate::shape::{self, Limits};
use crate::write::{self, SEQUENCE, context_constructed, sequence};

/// The most certificates in a bundle, each of at most 16 KiB.
pub const MAX_CERTIFICATES: usize = 16;
/// The most octets of a bundle.
pub const MAX_OCTETS: usize = 256 * 1024;

/// The OBJECT IDENTIFIER `id-signedData`, 1.2.840.113549.1.7.2.
const SIGNED_DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];
/// What a `SignedData` holds before the certificates: version 1, no digest
/// algorithms, and content of type `id-data`, 1.2.840.113549.1.7.1, that is
/// absent.
const BEFORE: [u8; 18] = [
    0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
    0x07, 0x01,
];
/// What it holds after them: no signers.
const AFTER: [u8; 2] = [0x31, 0x00];
/// The tag of both `[0]` fields.
const FIELD: u8 = context_constructed(0);

/// A bundle of 1 to [`MAX_CERTIFICATES`] certificates, none decoded.
#[derive(Clone)]
pub struct Bundle {
    der: Vec<u8>,
    /// Where each certificate is in `der`.
    certificates: Vec<Range<usize>>,
}

impl Bundle {
    /// The bundle of `certificates`, given in any order, each once. DER
    /// sets their order.
    pub fn new(certificates: &[&[u8]]) -> Result<Self, DecodeError> {
        let mut sorted = certificates.to_vec();
        sorted.sort_unstable();
        let set = write::element(FIELD, &sorted);
        let data = sequence(&[&BEFORE, &set, &AFTER]);
        let der = sequence(&[&SIGNED_DATA, &write::element(FIELD, &[&data])]);
        Self::decode(&der)
    }

    /// Decodes the DER octets of a bundle. Everything but the certificates
    /// is fixed, so a bundle has one encoding.
    pub fn decode(der: &[u8]) -> Result<Self, DecodeError> {
        if der.len() > MAX_OCTETS {
            return Err(DecodeError::TooLong);
        }
        let at = enter(der, 0, SEQUENCE)?;
        let at = fixed(der, at, &SIGNED_DATA)?;
        let at = enter(der, at, FIELD)?;
        let at = enter(der, at, SEQUENCE)?;
        let at = fixed(der, at, &BEFORE)?;
        let set = shape::element(der, at, der.len())?;
        if set.tag != FIELD {
            return Err(DecodeError::Syntax);
        }

        let mut certificates = Vec::new();
        let mut before: &[u8] = &[];
        let mut at = set.value;
        // Each element passes at least two octets, so this ends.
        while at < set.end {
            if certificates.len() == MAX_CERTIFICATES {
                return Err(DecodeError::TooMany);
            }
            let element = shape::element(der, at, set.end)?;
            if element.tag != SEQUENCE {
                return Err(DecodeError::Syntax);
            }
            let range = element.start..element.end;
            let certificate = der.get(range.clone()).ok_or(DecodeError::Truncated)?;
            shape::scan(certificate, &Limits::CERTIFICATE)?;
            // DER's order for a SET OF. No element is the start of another,
            // so padding the shorter one with zeros changes nothing.
            if certificate <= before {
                return Err(DecodeError::Order);
            }
            before = certificate;
            certificates.push(range);
            at = element.end;
        }
        if certificates.is_empty() {
            return Err(DecodeError::Empty);
        }
        // The last field ends where everything around it does.
        if fixed(der, set.end, &AFTER)? != der.len() {
            return Err(DecodeError::Trailing);
        }
        Ok(Self {
            der: der.to_vec(),
            certificates,
        })
    }

    /// The bundle's DER octets.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The certificates' DER octets, in the bundle's order, which means
    /// nothing. Each is one element that passed the scan, and may still not
    /// be a certificate.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        // `decode` took the ranges from these octets.
        self.certificates
            .iter()
            .filter_map(|range| self.der.get(range.clone()))
    }
}

impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bundle({} certificates)", self.certificates.len())
    }
}

/// Goes into the element at `at`, which must have this tag and end where
/// the input does, and gives where its value starts.
fn enter(der: &[u8], at: usize, tag: u8) -> Result<usize, DecodeError> {
    let element = shape::element(der, at, der.len())?;
    if element.tag != tag {
        return Err(DecodeError::Syntax);
    }
    if element.end != der.len() {
        return Err(DecodeError::Trailing);
    }
    Ok(element.value)
}

/// Passes the octets `expected` at `at`, and gives where they end.
fn fixed(der: &[u8], at: usize, expected: &[u8]) -> Result<usize, DecodeError> {
    let rest = der.get(at..).ok_or(DecodeError::Truncated)?;
    if rest.starts_with(expected) {
        Ok(at + expected.len())
    } else if expected.starts_with(rest) {
        Err(DecodeError::Truncated)
    } else {
        Err(DecodeError::Syntax)
    }
}
