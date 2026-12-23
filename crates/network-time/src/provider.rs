// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What rustls may use for a public time server: `aspis-tls`'s parts, and
//! X25519 as a group of its own.

use alloc::{borrow::Cow, boxed::Box};

use aspis_crypto::outside::x25519::{KEY_LEN, SoleX25519Key};
use aspis_tls::provider::{Draws, NeverVerifies, NoKeys, NoTickets, X25519MlKem768, draw};
use rustls::crypto::kx::{
    ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup,
};
use rustls::crypto::{CryptoProvider, SignatureScheme, WebPkiSupportedAlgorithms};
use rustls::error::PeerMisbehaved;
use rustls::{Error, Tls13CipherSuite};

use crate::guard::GUARDED;

static SUITES: &[&Tls13CipherSuite] = &[&GUARDED];

/// Everything that rustls may use. The groups are in the order in which the
/// client prefers them.
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Borrowed(SUITES),
        kx_groups: Cow::Borrowed(&[&X25519MlKem768, &SoleX25519]),
        signature_verification_algorithms: UNUSED_WEBPKI,
        secure_random: &Draws,
        key_provider: &NoKeys,
        ticketer_factory: &NoTickets,
    }
}

/// Only rustls's own check of certificates would read it.
const UNUSED_WEBPKI: WebPkiSupportedAlgorithms = match WebPkiSupportedAlgorithms::new(
    &[],
    &[(SignatureScheme::RSA_PSS_SHA256, &[&NeverVerifies])],
) {
    Ok(algorithms) => algorithms,
    // While the crate is compiled, never later.
    Err(_) => panic!("rustls changed what it takes"),
};

/// X25519 as a group of its own.
///
/// **Its key has nothing to do with the hybrid group's,** which draws its
/// own. rustls could take one X25519 key for both shares
/// (`HybridKeyExchange`), but whoever broke this one would then have that
/// half of the other too.
#[derive(Debug)]
pub(crate) struct SoleX25519;

struct Active {
    key: SoleX25519Key,
    share: [u8; KEY_LEN],
}

impl SupportedKxGroup for SoleX25519 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let key = SoleX25519Key::from_seed(&*draw::<KEY_LEN>()?);
        let share = key.public_key();
        Ok(StartedKeyExchange::Single(Box::new(Active { key, share })))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let bad = |_| Error::from(PeerMisbehaved::InvalidKeyShare);
        let secret = self.key.agree(peer).map_err(bad)?;
        Ok(SharedSecret::from(&secret.as_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.share
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
