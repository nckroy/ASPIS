// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's boot logic, tested on the host (ADR 0073; C19).
//!
//! - [`manifest`]: the boot manifest's types, generated from
//!   `interfaces/aspis/boot/manifest/v1.idl`, and [`decode`] and
//!   [`encoded_len`] and [`encode`] for the record in the initial image;
//! - [`check`]: the checks a manifest must pass, which `cargo xtask build`
//!   runs on what it writes and the root server on what it reads (ADR
//!   0073, rule 8);
//! - [`env`](mod@env): an entry's environment, its writer and its reader.
//!
//! Nothing here calls the kernel, allocates, or panics on a manifest's
//! content.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod check;
pub mod env;

pub use aspis_interfaces::aspis::boot::manifest::v1 as manifest;

use idl_rt::wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Writer, decode_all};
use manifest::types::Manifest;

/// Decodes a manifest strictly: every octet is read, and a field this
/// build doesn't know is refused, since the root server and the manifest
/// come from one build. What it returns borrows `octets`.
pub fn decode(octets: &[u8]) -> Result<Manifest<'_>, DecodeError> {
    let mut cx = DecodeCx::new(manifest::MINOR, Mode::Strict, 0);
    decode_all(octets, &mut cx, Manifest::decode)
}

/// The octets [`encode`] writes for `m`.
pub fn encoded_len(m: &Manifest<'_>) -> Result<usize, EncodeError> {
    let mut w = Writer::measure();
    m.encode(&mut w, &EncodeCx::at(manifest::MINOR))?;
    Ok(w.len())
}

/// Encodes `m` into `buf`, and returns the octets written.
pub fn encode<'b>(m: &Manifest<'_>, buf: &'b mut [u8]) -> Result<&'b [u8], EncodeError> {
    let len = {
        let mut w = Writer::new(buf);
        m.encode(&mut w, &EncodeCx::at(manifest::MINOR))?;
        w.len()
    };
    buf.get(..len).ok_or(EncodeError::Overflow)
}
