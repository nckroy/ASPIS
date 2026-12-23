// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The public roots that vouch for time servers.
//!
//! The three come from the list of Mozilla's Network Security Services,
//! `certdata.txt`, as it was on 2026-12-22, which is under MPL-2.0. That
//! list trusts each for TLS servers, with no end set. `tests/roots.rs`
//! checks the SHA-256 of each, and `cargo xtask time-servers --certdata
//! FILE` compares them with a newer copy of the list.
//!
//! A root is trusted because it is here. Its own signature, key usage and
//! constraints aren't checked: only its name, its key and its dates count.

use core::fmt;

use crate::certificate::Certificate;
use crate::{Error, Span};

/// A root certificate, and the name it goes by.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Root<'a> {
    name: &'a str,
    certificate: &'a [u8],
}

impl<'a> Root<'a> {
    /// The root `name`, whose certificate in DER is `certificate`. Nothing
    /// is checked here: [`crate::verify`] gives [`crate::Error::Root`] for
    /// one that it can't read.
    pub const fn new(name: &'a str, certificate: &'a [u8]) -> Self {
        Self { name, certificate }
    }

    /// What Mozilla's list calls it.
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// Its certificate, in DER.
    pub const fn certificate(&self) -> &'a [u8] {
        self.certificate
    }

    /// The time in which it is valid.
    pub fn span(&self) -> Result<Span, Error> {
        self.read().map(|root| root.span)
    }

    /// Reads it.
    pub(crate) fn read(&self) -> Result<Certificate, Error> {
        Certificate::read(self.certificate).map_err(|_| Error::Root)
    }
}

impl fmt::Debug for Root<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Root({})", self.name)
    }
}

/// The Internet Security Research Group's root, which vouches for Let's
/// Encrypt. RSA-4096. It ends on 4 June 2035.
pub const ISRG_ROOT_X1: Root<'static> =
    Root::new("ISRG Root X1", include_bytes!("../roots/isrg-root-x1.der"));

/// The root of the Hellenic Academic and Research Institutions' CA.
/// RSA-4096. It ends on 13 February 2045.
pub const HARICA_TLS_RSA_2021: Root<'static> = Root::new(
    "HARICA TLS RSA Root CA 2021",
    include_bytes!("../roots/harica-tls-rsa-root-ca-2021.der"),
);

/// DigiCert's second global root. RSA-2048. It ends on 15 January 2038.
pub const DIGICERT_GLOBAL_G2: Root<'static> = Root::new(
    "DigiCert Global Root G2",
    include_bytes!("../roots/digicert-global-root-g2.der"),
);

/// Every root.
pub const ALL: [Root<'static>; 3] = [ISRG_ROOT_X1, HARICA_TLS_RSA_2021, DIGICERT_GLOBAL_G2];
