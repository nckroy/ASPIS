// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's X.509 library (ADR 0020; ADR 0083, which is Proposed; C28).
//!
//! A realm is its own certificate authority (CA). This crate reads its
//! certificates, and knows their names and numbers:
//!
//! - strict DER: [`shape`] bounds hostile input before anything is
//!   allocated, and every structure must be the one encoding of its value
//!   (rule 2);
//! - certificates ([`Certificate`]) and their extensions ([`ext`], rule 5);
//! - names ([`RealmDomain`], [`CaName`], [`Identity`], rule 3);
//! - serial numbers and key identifiers ([`Serial`], [`KeyId`], rule 4);
//! - times and lifetimes ([`time`], rule 8);
//! - policy numbers ([`policy`], rule 9);
//! - the profile, which gives each kind of certificate its exact extensions
//!   ([`profile`], rules 3 and 5 to 8), and the issuers that have it
//!   ([`TrustAnchor`], [`CaCertificate`]);
//! - requests ([`request`]), the root's revocation list ([`crl`]) and
//!   bundles of certificates ([`bundle`], rule 10);
//! - a realm's fingerprint, which a person compares ([`fingerprint`]).
//!
//! It also writes them, from specifications that leave no room for
//! anything outside the profile ([`issue`], rule 2). It holds no private
//! key: the caller signs.
//!
//! Whether a peer's certificate is good for a purpose is [`path`]'s to say
//! (rule 1), and its answer always asks for one more check: the
//! authorization tree, or the root's revocation list. [`genesis`] checks the
//! founding node's first certificate, which no CA issues (rule 3).
//!
//! `x509-cert` and `der` supply types and decoding. Every signature and
//! hash is `aspis-crypto`'s (ADR 0069, rule 2). Everything here is public
//! data, so nothing needs to run in constant time.
//!
//! The crate is `no_std` with `alloc`, forbids `unsafe`, does no input or
//! output, keeps no state, and never panics on its input. It draws no
//! randomness and reads no clock: both are arguments.

#![no_std]
// Certificates come from other nodes and realms, and the decoder is fuzzed
// (ADR 0068, rule 4): nothing here may index out of bounds or panic.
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

pub mod bundle;
mod ca;
mod certificate;
pub mod crl;
mod error;
pub mod ext;
pub mod fingerprint;
pub mod fuzz;
pub mod genesis;
mod identity;
mod ids;
pub mod issue;
mod name;
pub mod oid;
pub mod path;
pub mod policy;
pub mod profile;
pub mod request;
pub mod shape;
mod signed;
mod strict;
#[cfg(feature = "testing")]
pub mod testing;
pub mod time;
mod write;

use core::fmt;

pub use bundle::Bundle;
pub use ca::{CaCertificate, TrustAnchor};
pub use certificate::Certificate;
pub use crl::{Crl, VerifiedCrl};
pub use error::{DecodeError, NameError, NumberError, PathError, ProfileError, WriteError};
pub use identity::Identity;
pub use ids::{KeyId, Serial, SerialNumber};
pub use name::{CaName, MAX_ATTRIBUTE, MAX_RDNS, Name, RealmDomain, Role};
pub use policy::{EnterpriseNumber, RealmPolicy};
pub use request::Request;
pub use time::{UnixTime, Validity};

/// Octets, displayed as lowercase hex.
pub(crate) struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|o| write!(f, "{o:02x}"))
    }
}
