// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Strict decoding (ADR 0083, rule 2): scan, decode, encode again, compare.

use der::{Decode, Encode};

use crate::DecodeError;
use crate::shape::{self, Limits};

/// Decodes `bytes` as a `T`, and refuses them unless they are the encoding
/// that `T` itself writes. So a value has one encoding, and there is no
/// doubt about which octets were signed.
///
/// The scan comes first, and bounds what the other steps cost.
pub(crate) fn strict<T>(bytes: &[u8], limits: &Limits) -> Result<T, DecodeError>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    shape::scan(bytes, limits)?;
    let value = T::from_der(bytes).map_err(|_| DecodeError::Syntax)?;
    match value.to_der() {
        Ok(again) if again == bytes => Ok(value),
        _ => Err(DecodeError::NotCanonical),
    }
}
