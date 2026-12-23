// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a public time server's certificates (C34c).
//!
//! A realm's first node asks public servers for the time, over Network Time
//! Security (RFC 8915). Their certificates come from public certification
//! authorities (CAs), so none of [`aspis_x509`]'s rules for a realm's own
//! certificates (ADR 0083) fits them. This crate has the rules for those,
//! and nothing else uses it.
//!
//! [`verify`] reads the chain that a server sends and says whether one
//! [`Root`] vouches for one name. [`servers`] has the list of the servers,
//! each with its one root, and [`roots`] the three roots. [`verify_server`]
//! gives the server's key too, for TLS.
//!
//! # No dates
//!
//! **[`verify`] never asks what time it is.** The node doesn't know yet, and
//! a certificate judged by a wrong clock would throw out every honest
//! server. It gives back the [`Span`] in which every certificate of the
//! chain, and the root, are valid. The caller compares the server's own
//! answer with it. **A chain isn't good until that is done.**
//!
//! # What it accepts
//!
//! - **Size:** at most [`MAX_CERTIFICATES`] certificates, of
//!   [`MAX_CERTIFICATE`] octets each and [`MAX_CHAIN`] together. This comes
//!   first. `aspis_x509::shape::scan` then bounds each certificate's depth
//!   and number of elements before anything is allocated.
//! - **Form:** each certificate is version 3 and in DER, so its octets are
//!   the one encoding of its value.
//! - **Path:** from the server's certificate up, each one's issuer is the
//!   next one's subject, octet for octet, until one's issuer is the root.
//!   What the server sends after that is never read, but for its size. So a
//!   root that is also sent as a cross-certificate does no harm.
//! - **Signatures:** `sha256WithRSAEncryption` alone, named alike in both
//!   places, and RSA keys of 2,048 to 4,096 bits with the exponent 65537.
//! - **Roles:** the server's certificate isn't a CA's, its key may sign
//!   (`digitalSignature`) and it may serve TLS (`serverAuth`). Each
//!   certificate above it is a CA's, may sign certificates (`keyCertSign`),
//!   and allows as many CAs beneath it as there are. If it names purposes,
//!   `serverAuth` is among them.
//! - **Extensions:** none twice, no name constraints, and no critical one
//!   that isn't checked here.
//! - **Name:** one DNS name of the `subjectAltName` is the server's,
//!   octet for octet, in lower case (RFC 9525). A wildcard never matches,
//!   and the subject's common name isn't looked at. This comes last, so
//!   [`Error::Name`] says that all else was right.
//!
//! # What it leaves out
//!
//! It doesn't check whether a certificate was revoked, and it asks for no
//! proof that a certificate was logged (Certificate Transparency). One
//! server's stolen key does nothing: three servers must agree on the time.
//!
//! The crate is `no_std` with `alloc`, forbids `unsafe`, does no input or
//! output, keeps no state, and never panics on its input. Everything here
//! is public data, so nothing needs to run in constant time.

#![no_std]
// The chains come from servers outside the realm, before anything vouches
// for them (ADR 0068, rule 4): nothing here may index out of bounds or
// panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

extern crate alloc;

mod certificate;
mod error;
pub mod roots;
pub mod servers;
#[cfg(feature = "test-chains")]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "for tests and the fuzz gate alone"
)]
pub mod testing;
mod verify;

pub use aspis_x509::{DecodeError, UnixTime, Validity as Span};
pub use error::Error;
pub use roots::Root;
pub use verify::{
    MAX_CERTIFICATE, MAX_CERTIFICATES, MAX_CHAIN, MAX_EXTENSIONS, Signed, is_server_name, verify,
    verify_server,
};
