// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The randomness of the handshake that runs. It is `aspis-tls`'s, since
//! rustls has one source of it for a whole process.

pub(crate) use aspis_tls::seed::{Claim, LEN, expand};
#[cfg(test)]
pub(crate) use aspis_tls::seed::{draw, is_clear};
