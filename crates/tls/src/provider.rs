// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The parts of a [`CryptoProvider`](rustls::crypto::CryptoProvider), all of
//! them over `aspis-crypto` (ADR 0069, rule 2). Each user puts together the
//! ones it needs.

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use aspis_crypto::{hash as ahash, hybrid, mac, ml_kem};
use rustls::Error;
use rustls::crypto::kx::{
    ActiveKeyExchange, CompletedKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange,
    SupportedKxGroup,
};
use rustls::crypto::tls13::{Hkdf, HkdfUsingHmac};
use rustls::crypto::{
    CipherSuite, CipherSuiteCommon, GetRandomFailed, HashAlgorithm, KeyProvider, SecureRandom,
    SigningKey, TicketProducer, TicketerFactory, hash, hmac,
};
use rustls::error::PeerMisbehaved;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use zeroize::Zeroizing;

use crate::seed;

// ---- Randomness -----------------------------------------------------------

/// The draws of the handshake that runs. Outside one, every draw fails.
#[derive(Debug)]
pub struct Draws;

impl SecureRandom for Draws {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        seed::draw(buf).map_err(|_| GetRandomFailed)
    }
}

/// The next `N` octets of the handshake that runs.
pub fn draw<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0; N]);
    seed::draw(&mut *out).map_err(|_| Error::from(GetRandomFailed))?;
    Ok(out)
}

// ---- Hash and HMAC --------------------------------------------------------

/// SHA-256, for the transcript.
#[derive(Debug)]
pub struct Sha256;

impl hash::Hash for Sha256 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Transcript(ahash::Sha256::new()))
    }
    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&ahash::sha256(data))
    }
    fn output_len(&self) -> usize {
        ahash::Sha256::LEN
    }
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

struct Transcript(ahash::Sha256);

impl hash::Context for Transcript {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

/// HMAC-SHA-256.
#[derive(Debug)]
pub struct HmacSha256;

/// HKDF over it, the key schedule of both ciphers with SHA-256 (RFC 8446,
/// section 7.1).
pub static HKDF_SHA256: &dyn Hkdf = &HkdfUsingHmac(&HmacSha256);

struct HmacKey(Zeroizing<Vec<u8>>);

impl hmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        Box::new(HmacKey(Zeroizing::new(key.to_vec())))
    }
    fn hash_output_len(&self) -> usize {
        mac::HmacSha256::LEN
    }
}

impl hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut mac = mac::HmacSha256::new(&self.0);
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        hmac::Tag::new(&mac.finalize())
    }
    fn tag_len(&self) -> usize {
        mac::HmacSha256::LEN
    }
}

// ---- ChaCha20-Poly1305 with SHA-256 ----------------------------------------

/// What a cipher suite of ChaCha20-Poly1305 says of itself, for QUIC and for
/// records alike.
pub const CHACHA20_POLY1305: CipherSuiteCommon = CipherSuiteCommon {
    suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    hash_provider: &Sha256,
    // No limit but the packet's or the record's number (RFC 9001, section
    // 6.6; RFC 8446, section 5.5).
    confidentiality_limit: u64::MAX,
};

// ---- Key exchange: X25519MLKEM768 (ADR 0003, rule 1) -------------------------

/// An X25519 secret key's length in octets (RFC 7748, section 5).
const X25519_SEED_LEN: usize = 32;

/// The hybrid group, the only one of ASPIS's own protocols. Its keys come from the claim's draws.
#[derive(Debug)]
pub struct X25519MlKem768;

struct Active {
    key: hybrid::X25519MlKem768DecapsulationKey,
    share: [u8; hybrid::CLIENT_SHARE_LEN],
}

fn bad_share(_: aspis_crypto::Error) -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let ml_kem_seed = draw::<{ ml_kem::SEED_LEN }>()?;
        let x25519_seed = draw::<X25519_SEED_LEN>()?;
        let key = hybrid::X25519MlKem768DecapsulationKey::from_seed(&ml_kem_seed, &x25519_seed);
        let share = key.client_share().to_bytes();
        Ok(StartedKeyExchange::Single(Box::new(Active { key, share })))
    }
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let share = hybrid::X25519MlKem768ClientShare::from_bytes(peer).map_err(bad_share)?;
        let m = draw::<{ ml_kem::RANDOMNESS_LEN }>()?;
        let x25519_seed = draw::<X25519_SEED_LEN>()?;
        let (ours, secret) = share.encapsulate(&m, &x25519_seed).map_err(bad_share)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: ours.to_bytes().to_vec(),
            secret: SharedSecret::from(&secret.as_bytes()[..]),
        })
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let share = hybrid::X25519MlKem768ServerShare::from_bytes(peer).map_err(bad_share)?;
        let secret = self.key.decapsulate(&share).map_err(bad_share)?;
        Ok(SharedSecret::from(&secret.as_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.share
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

// ---- What nobody uses, and rustls's types ask for ----------------------------

/// Private keys never come here: the key service signs.
#[derive(Debug)]
pub struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(&self, _: PrivateKeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        Err(Error::General("no private key is loaded".into()))
    }
}

/// A server gives no tickets.
#[derive(Debug)]
pub struct NoTickets;

impl TicketerFactory for NoTickets {
    fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, Error> {
        Err(Error::General("no tickets".into()))
    }
}

/// An algorithm that always fails. rustls refuses an empty list of what its
/// own check of certificates may use, so a user names this one for each
/// scheme. No user uses that check.
#[derive(Debug)]
pub struct NeverVerifies;

impl SignatureVerificationAlgorithm for NeverVerifies {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
    fn verify_signature(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), InvalidSignature> {
        Err(InvalidSignature)
    }
}
