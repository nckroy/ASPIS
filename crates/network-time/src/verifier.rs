// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! rustls's question about a server's certificates, which
//! `aspis-public-cert` answers, and the check of the signature with which
//! the server shows that it has the key.

use alloc::sync::Arc;
use alloc::{string::String, vec, vec::Vec};
use core::hash::Hasher;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicUsize, Ordering};

use aspis_crypto::outside::rsa::{MAX_MODULUS_LEN, RsaVerifyingKey};
use aspis_public_cert::{
    Error as BadCertificate, MAX_CERTIFICATES, Root, Span, UnixTime, verify_server,
};
use rustls::Error;
use rustls::client::danger::{HandshakeSignatureValid, ServerIdentity, ServerVerifier};
use rustls::crypto::{Identity, SignatureScheme, VerifiedIdentity};
use rustls::error::{CertificateError, OtherError};
use rustls::pki_types::CertificateDer;
use rustls::server::danger::SignatureVerificationInput;

/// What the server's certificates gave: its key, and when they are valid.
///
/// rustls shares its verifier, and asks it twice. Without `std` nothing but
/// atomics can keep something between the two. One thread uses them.
#[derive(Debug)]
pub(crate) struct Found {
    /// Whether the rest is there.
    whole: AtomicBool,
    not_before: AtomicI64,
    not_after: AtomicI64,
    modulus: [AtomicU8; MAX_MODULUS_LEN],
    length: AtomicUsize,
}

impl Found {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Found {
            whole: AtomicBool::new(false),
            not_before: AtomicI64::new(0),
            not_after: AtomicI64::new(0),
            modulus: [const { AtomicU8::new(0) }; MAX_MODULUS_LEN],
            length: AtomicUsize::new(0),
        })
    }

    fn keep(&self, span: &Span, key: &RsaVerifyingKey) {
        self.whole.store(false, Ordering::Relaxed);
        self.not_before
            .store(span.not_before().seconds(), Ordering::Relaxed);
        self.not_after
            .store(span.not_after().seconds(), Ordering::Relaxed);
        let modulus = key.modulus();
        for (to, from) in self.modulus.iter().zip(&modulus) {
            to.store(*from, Ordering::Relaxed);
        }
        self.length.store(modulus.len(), Ordering::Relaxed);
        self.whole.store(true, Ordering::Release);
    }

    fn is_whole(&self) -> bool {
        self.whole.load(Ordering::Acquire)
    }

    /// When the certificates are valid.
    pub(crate) fn span(&self) -> Option<Span> {
        if !self.is_whole() {
            return None;
        }
        let time = |at: &AtomicI64| UnixTime::new(at.load(Ordering::Relaxed)).ok();
        Span::new(time(&self.not_before)?, time(&self.not_after)?)
    }

    fn key(&self) -> Option<RsaVerifyingKey> {
        if !self.is_whole() {
            return None;
        }
        let length = self.length.load(Ordering::Relaxed);
        let octets = self.modulus.iter().take(length);
        let modulus: Vec<u8> = octets.map(|o| o.load(Ordering::Relaxed)).collect();
        RsaVerifyingKey::from_modulus(&modulus).ok()
    }
}

/// The checks of one connection to one server.
#[derive(Debug)]
pub(crate) struct Verifier {
    /// The name that the server's certificate must have.
    pub(crate) name: String,
    /// The one root that may vouch for it, in DER.
    pub(crate) root: Vec<u8>,
    pub(crate) found: Arc<Found>,
}

/// The error that says why the certificates aren't good, for rustls.
pub(crate) fn refused(why: BadCertificate) -> Error {
    CertificateError::Other(OtherError::new(why)).into()
}

/// Why the certificates weren't good, if that is what this error says.
pub(crate) fn why(error: &Error) -> Option<BadCertificate> {
    let Error::InvalidCertificate(CertificateError::Other(other)) = error else {
        return None;
    };
    let source = core::error::Error::source(other)?;
    source.downcast_ref::<BadCertificate>().copied()
}

impl Verifier {
    fn check(
        &self,
        server: &CertificateDer<'_>,
        above: &[CertificateDer<'_>],
    ) -> Result<(), BadCertificate> {
        // Before a list is made of them, since there may be thousands.
        if above.len() >= MAX_CERTIFICATES {
            return Err(BadCertificate::TooManyCertificates);
        }
        let mut chain: Vec<&[u8]> = vec![server];
        chain.extend(above.iter().map(|der| &**der));
        let root = Root::new("the server's", &self.root);
        let (span, key) = verify_server(&chain, &self.name, &root)?;
        self.found.keep(&span, &key);
        Ok(())
    }
}

impl ServerVerifier for Verifier {
    /// **It doesn't look at the time,** since nobody knows it yet. Whoever
    /// uses the connection compares [`Found::span`] with the time that the
    /// server gives.
    fn verify_identity<'a>(
        &self,
        input: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        let Identity::X509(chain) = input.identity else {
            return Err(CertificateError::BadEncoding.into());
        };
        self.check(&chain.end_entity, &chain.intermediates)
            .map_err(refused)?;
        Ok(VerifiedIdentity::assertion(input.identity.clone(), None))
    }

    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is off".into()))
    }

    /// PSS alone (RFC 9846, section 4.2.3). PKCS #1 v1.5 is good in the
    /// certificates and nowhere else.
    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        let bad = || Error::from(CertificateError::BadSignature);
        if input.signature.scheme != SignatureScheme::RSA_PSS_SHA256 {
            return Err(bad());
        }
        let key = self.found.key().ok_or_else(bad)?;
        key.verify_pss(input.message, input.signature.signature())
            .map_err(|_| bad())?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, h: &mut dyn Hasher) {
        // It keys stored sessions, and none are stored.
        h.write(b"aspis-network-time");
    }
}
