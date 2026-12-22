// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What rustls may use, all of it over `aspis-crypto` (ADR 0069, rule 2).
//!
//! It has one key exchange group, one signature scheme and one cipher that
//! can be negotiated. TLS records are refused, since QUIC has none.

use alloc::{borrow::Cow, boxed::Box, sync::Arc, vec::Vec};

use aspis_crypto::{aead, hash as ahash, hybrid, mac, ml_kem, quic as aquic};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::kx::{
    ActiveKeyExchange, CompletedKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange,
    SupportedKxGroup,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    CipherSuite, CipherSuiteCommon, CryptoProvider, GetRandomFailed, HashAlgorithm, KeyProvider,
    SecureRandom, SignatureScheme, SigningKey, TicketProducer, TicketerFactory,
    WebPkiSupportedAlgorithms, hash, hmac,
};
use rustls::error::PeerMisbehaved;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::server::CipherSuiteSelector;
use rustls::{ConnectionTrafficSecrets, Error, Tls12CipherSuite, Tls13CipherSuite, quic};
use zeroize::Zeroizing;

use crate::seed;

/// The TLS number of the composite signature of ML-DSA-65 and RSA-3072.
///
/// It is from the range for private use, because the number that
/// draft-ietf-tls-composite-mldsa-01 asks for isn't assigned.
pub const COMPOSITE: SignatureScheme = SignatureScheme(0xfe10);

/// **Claude's default for question Q21, which is open: the project owner
/// hasn't decided it.** Whether AES-128-GCM is on the list of ciphers that
/// this node offers and takes.
///
/// ADR 0069, rule 6 lets no TLS number select AES-128-GCM. rustls doesn't
/// start QUIC unless the list has it, because QUIC's Initial packets are
/// always encrypted with it. So it is listed last, and nothing selects it:
/// a server passes it over ([`NeverAes128`]), and a handshake in which it
/// was selected anyway ends before any key of it is used. If the answer is
/// no, this becomes `false`, and rustls needs a patch.
pub const LIST_AES_128_GCM: bool = true;

/// The ciphers that a peer is told of, the preferred one first.
pub(crate) static SUITES: &[&Tls13CipherSuite] = if LIST_AES_128_GCM {
    &[&CHACHA20_POLY1305, &INITIAL_ONLY_AES_128_GCM]
} else {
    &[&CHACHA20_POLY1305]
};

/// Everything that rustls may use.
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::Borrowed(&[]),
        tls13_cipher_suites: Cow::Borrowed(SUITES),
        kx_groups: Cow::Borrowed(&[&X25519MlKem768]),
        signature_verification_algorithms: UNUSED_WEBPKI,
        secure_random: &Draws,
        key_provider: &NoKeys,
        ticketer_factory: &NoTickets,
    }
}

/// A server's choice of cipher: the client's first that isn't AES-128-GCM.
#[derive(Debug)]
pub(crate) struct NeverAes128;

impl CipherSuiteSelector for NeverAes128 {
    fn select_tls12_cipher_suite(
        &self,
        _: &mut dyn Iterator<Item = &'static Tls12CipherSuite>,
        _: &[&'static Tls12CipherSuite],
    ) -> Option<&'static Tls12CipherSuite> {
        None
    }
    fn select_tls13_cipher_suite(
        &self,
        mut client: &mut dyn Iterator<Item = &'static Tls13CipherSuite>,
        _: &[&'static Tls13CipherSuite],
    ) -> Option<&'static Tls13CipherSuite> {
        // Written so because a trait object has no `find` of its own.
        Iterator::find(&mut client, |suite| {
            suite.common.suite != CipherSuite::TLS13_AES_128_GCM_SHA256
        })
    }
}

/// The cipher of every connection.
pub(crate) static CHACHA20_POLY1305: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256,
        // No limit but the packet number's (RFC 9001, section 6.6).
        confidentiality_limit: u64::MAX,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &NoRecords,
    quic: Some(&ChaCha20Packets),
};

/// The cipher of Initial packets, whose keys come from public octets (RFC
/// 9001, section 5.2). Why it is on the list too: [`LIST_AES_128_GCM`].
pub(crate) static INITIAL_ONLY_AES_128_GCM: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &Sha256,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &NoRecords,
    quic: Some(&Aes128Packets),
};

// ---- Randomness -----------------------------------------------------------

/// The draws of the handshake that runs. Outside one, every draw fails.
#[derive(Debug)]
struct Draws;

impl SecureRandom for Draws {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        seed::draw(buf).map_err(|_| GetRandomFailed)
    }
}

fn draw<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0; N]);
    seed::draw(&mut *out).map_err(|_| Error::from(GetRandomFailed))?;
    Ok(out)
}

// ---- Hash and HMAC --------------------------------------------------------

struct Sha256;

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

struct HmacSha256;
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

// ---- Key exchange: X25519MLKEM768 alone (ADR 0003, rule 1) ------------------

/// An X25519 secret key's length in octets (RFC 7748, section 5).
const X25519_SEED_LEN: usize = 32;

#[derive(Debug)]
pub(crate) struct X25519MlKem768;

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

// ---- Packet protection (RFC 9001, section 5) --------------------------------

struct ChaCha20Packets;
struct Aes128Packets;

/// The most forged packets a key may see (RFC 9001, section 6.6).
const CHACHA20_INTEGRITY_LIMIT: u64 = 1 << 36;
const AES_128_INTEGRITY_LIMIT: u64 = 1 << 52;

fn sample_error() -> Error {
    Error::General("a header protection sample of another length".into())
}

macro_rules! packets {
    ($alg:ty, $len:expr, $key:ty, $hp:ty, $confidentiality:expr, $integrity:expr) => {
        const _: () = {
            struct Packet($key, Iv);
            struct Header($hp);

            /// rustls takes the key's length from `aead_key_len`, so a key
            /// of another length can't come.
            fn key(key: &AeadKey) -> Zeroizing<[u8; $len]> {
                let mut out = Zeroizing::new([0; $len]);
                for (to, from) in out.iter_mut().zip(key.as_ref()) {
                    *to = *from;
                }
                out
            }

            impl quic::Algorithm for $alg {
                fn packet_key(&self, k: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
                    Box::new(Packet(<$key>::from_bytes(&key(&k)), iv))
                }
                fn header_protection_key(&self, k: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
                    Box::new(Header(<$hp>::from_bytes(&key(&k))))
                }
                fn aead_key_len(&self) -> usize {
                    $len
                }
            }

            impl quic::PacketKey for Packet {
                fn encrypt_in_place(
                    &self,
                    packet_number: u64,
                    header: &[u8],
                    payload: &mut [u8],
                    path_id: Option<u32>,
                ) -> Result<quic::Tag, Error> {
                    let nonce = Nonce::quic(path_id, &self.1, packet_number).to_array()?;
                    let tag = self
                        .0
                        .seal_in_place(&nonce, header, payload)
                        .map_err(|_| Error::EncryptError)?;
                    Ok(quic::Tag::from(&tag[..]))
                }
                fn decrypt_in_place<'a>(
                    &self,
                    packet_number: u64,
                    header: &[u8],
                    payload: &'a mut [u8],
                    path_id: Option<u32>,
                ) -> Result<&'a [u8], Error> {
                    let nonce = Nonce::quic(path_id, &self.1, packet_number).to_array()?;
                    let (body, tag) = payload
                        .split_last_chunk_mut::<{ aead::TAG_LEN }>()
                        .ok_or(Error::DecryptError)?;
                    self.0
                        .open_in_place(&nonce, header, body, tag)
                        .map_err(|_| Error::DecryptError)?;
                    Ok(body)
                }
                fn tag_len(&self) -> usize {
                    aead::TAG_LEN
                }
                fn confidentiality_limit(&self) -> u64 {
                    $confidentiality
                }
                fn integrity_limit(&self) -> u64 {
                    $integrity
                }
            }

            impl Header {
                /// Adds or takes off the mask (RFC 9001, section 5.4.1).
                fn apply(
                    &self,
                    sample: &[u8],
                    first: &mut u8,
                    packet_number: &mut [u8],
                    masked: bool,
                ) -> Result<(), Error> {
                    let sample = sample.try_into().map_err(|_| sample_error())?;
                    let [bits, mask @ ..] = self.0.mask(sample);
                    // A long header hides 4 bits, a short one 5.
                    let bits = bits & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
                    let plain = if masked { *first ^ bits } else { *first };
                    let length = usize::from(plain & 3) + 1;
                    *first ^= bits;
                    for (octet, mask) in packet_number.iter_mut().zip(mask).take(length) {
                        *octet ^= mask;
                    }
                    Ok(())
                }
            }

            impl quic::HeaderProtectionKey for Header {
                fn encrypt_in_place(
                    &self,
                    sample: &[u8],
                    first: &mut u8,
                    packet_number: &mut [u8],
                ) -> Result<(), Error> {
                    self.apply(sample, first, packet_number, false)
                }
                fn decrypt_in_place(
                    &self,
                    sample: &[u8],
                    first: &mut u8,
                    packet_number: &mut [u8],
                ) -> Result<(), Error> {
                    self.apply(sample, first, packet_number, true)
                }
                fn sample_len(&self) -> usize {
                    aquic::SAMPLE_LEN
                }
            }
        };
    };
}

packets!(
    ChaCha20Packets,
    aead::KEY_LEN,
    aead::ChaCha20Poly1305Key,
    aquic::ChaCha20HeaderProtectionKey,
    u64::MAX,
    CHACHA20_INTEGRITY_LIMIT
);
packets!(
    Aes128Packets,
    aead::AES_128_KEY_LEN,
    aead::Aes128GcmKey,
    aquic::Aes128HeaderProtectionKey,
    1 << 23,
    AES_128_INTEGRITY_LIMIT
);

// ---- What QUIC doesn't use, and rustls's types ask for ------------------------

/// TLS records, which QUIC replaces with its packets. rustls makes keys for
/// them all the same and never uses them.
struct NoRecords;

impl Tls13AeadAlgorithm for NoRecords {
    fn encrypter(&self, _: AeadKey, _: Iv) -> Box<dyn RecordEncrypter> {
        Box::new(Self)
    }
    fn decrypter(&self, _: AeadKey, _: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(Self)
    }
    fn key_len(&self) -> usize {
        aead::KEY_LEN
    }
    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl RecordEncrypter for NoRecords {
    fn encrypt(
        &mut self,
        _: Record<OutboundPlain<'_>>,
        _: u64,
        _: &mut Vec<u8>,
    ) -> Result<(), Error> {
        Err(Error::EncryptError)
    }
    fn encrypted_payload_len(&self, length: usize) -> usize {
        // The content type and the tag.
        length.saturating_add(1 + aead::TAG_LEN)
    }
}

impl RecordDecrypter for NoRecords {
    fn decrypt<'a>(
        &mut self,
        _: Record<InboundOpaque<'a>>,
        _: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        Err(Error::DecryptError)
    }
}

/// Private keys never come here: the key service signs.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(&self, _: PrivateKeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        Err(Error::General("no private key is loaded".into()))
    }
}

#[derive(Debug)]
struct NoTickets;

impl TicketerFactory for NoTickets {
    fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, Error> {
        Err(Error::General("no tickets".into()))
    }
}

#[derive(Debug)]
struct NeverVerifies;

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

/// rustls refuses an empty list, so this one names an algorithm that always
/// fails. Only rustls's own verifier would read it.
const UNUSED_WEBPKI: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(&[], &[(COMPOSITE, &[&NeverVerifies])]) {
        Ok(algorithms) => algorithms,
        // While the crate is compiled, never later.
        Err(_) => panic!("rustls changed what it takes"),
    };
