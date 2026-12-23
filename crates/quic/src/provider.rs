// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What rustls may use, all of it over `aspis-crypto` (ADR 0069, rule 2).
//!
//! It has one key exchange group, one signature scheme and one cipher that
//! can be negotiated. TLS records are refused, since QUIC has none. The
//! parts that TLS over TCP needs too are in `aspis-tls`.

use alloc::{borrow::Cow, boxed::Box, vec::Vec};

use aspis_crypto::{aead, quic as aquic};
pub(crate) use aspis_tls::provider::X25519MlKem768;
use aspis_tls::provider::{self as shared, Draws, NeverVerifies, NoKeys, NoTickets, Sha256};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{
    CipherSuite, CipherSuiteCommon, CryptoProvider, SignatureScheme, WebPkiSupportedAlgorithms,
};
use rustls::server::CipherSuiteSelector;
use rustls::{ConnectionTrafficSecrets, Error, Tls12CipherSuite, Tls13CipherSuite, quic};
use zeroize::Zeroizing;

/// The TLS number of the composite signature of ML-DSA-65 and RSA-3072.
///
/// It is from the range for private use, because the number that
/// draft-ietf-tls-composite-mldsa-01 asks for isn't assigned.
pub const COMPOSITE: SignatureScheme = SignatureScheme(0xfe10);

/// Whether AES-128-GCM is on the list of ciphers that this node offers and
/// takes. It is, last, and no connection uses it: the project owner decided
/// so on 2026-12-22 (ADR 0069, rule 6).
///
/// Rule 6 lets no TLS number select AES-128-GCM. rustls doesn't start QUIC
/// unless the list has it, because QUIC's Initial packets are always
/// encrypted with it. So nothing selects it: a server passes it over
/// ([`NeverAes128`]), and a handshake in which it was selected anyway ends
/// before any key of it is used. With `false`, rustls needs a patch.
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
    common: shared::CHACHA20_POLY1305,
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: shared::HKDF_SHA256,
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
    hkdf_provider: shared::HKDF_SHA256,
    aead_alg: &NoRecords,
    quic: Some(&Aes128Packets),
};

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

/// rustls refuses an empty list, so this one names an algorithm that always
/// fails. Only rustls's own verifier would read it.
const UNUSED_WEBPKI: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(&[], &[(COMPOSITE, &[&NeverVerifies])]) {
        Ok(algorithms) => algorithms,
        // While the crate is compiled, never later.
        Err(_) => panic!("rustls changed what it takes"),
    };
