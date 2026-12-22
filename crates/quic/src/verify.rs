// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! rustls's signer and its verifier, which ask instead of answering.
//!
//! Each is made for one run of one handshake and holds the answers that are
//! there. One that is missing goes into the [`Outbox`], and rustls gets an
//! error, which ends the run.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::{vec, vec::Vec};
use core::fmt;
use core::hash::Hasher;

use aspis_crypto::composite::{self, CompositeSignature, CompositeVerifyingKey, PREHASH_LEN};
use aspis_crypto::hash::Sha3_256;
use rustls::client::danger::{HandshakeSignatureValid, ServerIdentity, ServerVerifier};
use rustls::crypto::{Identity, SignatureScheme, Signer, SigningKey, VerifiedIdentity};
use rustls::error::CertificateError;
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::server::danger::{ClientIdentity, ClientVerifier, SignatureVerificationInput};
use rustls::{DistinguishedName, Error};

use crate::ask::{Asked, Outbox, chain_id};
use crate::provider::COMPOSITE;

/// The context of the signature in a handshake: none
/// (draft-ietf-tls-composite-mldsa-01, a draft).
const CONTEXT: &[u8] = b"";

/// Ends a run. It never reaches the peer, because the run is dropped.
fn stop() -> Error {
    Error::General("the handshake waits for an answer".into())
}

/// The chain that the caller approved.
#[derive(Clone)]
pub(crate) struct Approved {
    pub(crate) chain: [u8; 32],
    /// The handshake holds it, and drops it when it is complete. rustls
    /// keeps a client's verifier for as long as the connection lasts, and
    /// this key is 50 KiB.
    pub(crate) key: Weak<CompositeVerifyingKey>,
}

/// Says that a chain is good if the caller said so, and asks otherwise.
pub(crate) struct Verifier {
    pub(crate) outbox: Arc<Outbox>,
    pub(crate) approved: Option<Approved>,
    /// The signature that an earlier run found good.
    pub(crate) verified: Option<[u8; 32]>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Verifier { .. }")
    }
}

impl Verifier {
    fn identity<'a>(&self, identity: &Identity<'a>) -> Result<VerifiedIdentity<'a>, Error> {
        let Identity::X509(chain) = identity else {
            return Err(CertificateError::BadEncoding.into());
        };
        let certificates = core::iter::once(&chain.end_entity).chain(&chain.intermediates);
        let id = chain_id(certificates.map(|c| c.as_ref()));
        match &self.approved {
            Some(approved) if approved.chain == id => {
                Ok(VerifiedIdentity::assertion(identity.clone(), None))
            }
            _ => {
                self.outbox.ask(Asked::Verdict(id));
                Err(stop())
            }
        }
    }

    fn signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        let bad = || Error::from(CertificateError::BadSignature);
        let approved = self.approved.as_ref().ok_or_else(bad)?;
        if input.signature.scheme != COMPOSITE {
            return Err(bad());
        }
        // The same signature over the same message by the same peer passes
        // at once in a later run.
        let mut id = Sha3_256::new();
        id.update(b"ASPIS aspis-quic good signature v1");
        id.update(&approved.chain);
        id.update(&(input.message.len() as u64).to_be_bytes());
        id.update(input.message);
        id.update(input.signature.signature());
        let id = id.finalize();
        if self.verified != Some(id) {
            let signature = CompositeSignature::from_bytes(input.signature.signature());
            let key = approved.key.upgrade().ok_or_else(bad)?;
            key.verify(input.message, CONTEXT, &signature.map_err(|_| bad())?)
                .map_err(|_| bad())?;
        }
        self.outbox.set_verified(&id);
        Ok(HandshakeSignatureValid::assertion())
    }
}

/// TLS 1.3 only: this is never called.
fn no_tls12() -> Error {
    Error::General("TLS 1.2 is off".into())
}

impl ServerVerifier for Verifier {
    fn verify_identity<'a>(
        &self,
        input: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        self.identity(input.identity)
    }
    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }
    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(input)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![COMPOSITE]
    }
    fn request_ocsp_response(&self) -> bool {
        false
    }
    fn hash_config(&self, h: &mut dyn Hasher) {
        // It keys stored sessions, and none are stored.
        h.write(b"aspis-quic");
    }
}

impl ClientVerifier for Verifier {
    fn verify_identity<'a>(
        &self,
        input: &ClientIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        self.identity(input.identity)
    }
    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }
    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(input)
    }
    fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
        Arc::new([])
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![COMPOSITE]
    }
}

/// This node's signature, if it is there.
#[derive(Clone)]
pub(crate) struct Signed {
    pub(crate) digest: [u8; PREHASH_LEN],
    pub(crate) signature: Arc<[u8]>,
}

/// Gives the signature if it is there, and asks otherwise. It holds no
/// private key.
#[derive(Clone)]
pub(crate) struct Asks {
    pub(crate) outbox: Arc<Outbox>,
    pub(crate) signed: Option<Signed>,
}

impl fmt::Debug for Asks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Asks { .. }")
    }
}

impl SigningKey for Asks {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let offers = offered.contains(&COMPOSITE);
        offers.then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        None
    }
}

impl Signer for Asks {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = composite::prehash(message);
        match &self.signed {
            Some(signed) if signed.digest == digest => Ok(signed.signature.to_vec()),
            _ => {
                self.outbox.ask(Asked::Signature(digest));
                Err(stop())
            }
        }
    }
    fn scheme(&self) -> SignatureScheme {
        COMPOSITE
    }
}
