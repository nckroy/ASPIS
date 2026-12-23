// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A TLS server that says anything under its keys: rustls's own, whose
//! cipher puts other handshake messages in the place of a record.

use std::sync::Mutex;

use aspis_tls::provider;
use aspis_tls::records::ChaCha20Poly1305Records;
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, Iv, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};

/// What the server says in the place of the next record that it encrypts.
static WORDS: Mutex<Option<Vec<u8>>> = Mutex::new(None);

/// These handshake messages take the place of the next record. The tests of
/// one process take turns ([`crate::tls::turn`]), or there is one alone.
pub fn next(words: Vec<u8>) {
    *WORDS.lock().unwrap() = Some(words);
}

/// Whether they were said.
pub fn is_said() -> bool {
    WORDS.lock().unwrap().is_none()
}

/// The records' cipher, which puts [`WORDS`] under the keys.
struct Says;
struct Saying {
    inner: Box<dyn RecordEncrypter>,
    number: u64,
}

impl Tls13AeadAlgorithm for Says {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        let inner = ChaCha20Poly1305Records.encrypter(key, iv);
        Box::new(Saying { inner, number: 0 })
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        ChaCha20Poly1305Records.decrypter(key, iv)
    }
    fn key_len(&self) -> usize {
        ChaCha20Poly1305Records.key_len()
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        ChaCha20Poly1305Records.extract_keys(key, iv)
    }
}

impl RecordEncrypter for Saying {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        _: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut seal = |typ, plain: OutboundPlain<'_>| {
            let version = EncodableVersion::Legacy(ProtocolVersion::TLSv1_3);
            self.number += 1;
            let record = Record::new(typ, version, plain);
            self.inner.encrypt(record, self.number - 1, out)
        };
        match WORDS.lock().unwrap().take() {
            Some(words) => words
                .chunks(1 << 14)
                .try_for_each(|piece| seal(ContentType::Handshake, piece.into())),
            None => seal(record.typ, record.payload),
        }
    }
    fn encrypted_payload_len(&self, length: usize) -> usize {
        self.inner.encrypted_payload_len(length)
    }
}

static SAYS: Tls13CipherSuite = Tls13CipherSuite {
    common: provider::CHACHA20_POLY1305,
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: provider::HKDF_SHA256,
    aead_alg: &Says,
    quic: None,
};
/// The cipher suite that a server has for it.
pub static SUITES: &[&Tls13CipherSuite] = &[&SAYS];

/// `body` after its length in `N` octets.
pub fn sized<const N: usize>(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&length[4 - N..], body].concat()
}

/// A handshake message of this kind.
pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &sized::<3>(body)].concat()
}
