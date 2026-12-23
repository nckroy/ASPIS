// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TLS 1.3's records over TCP, with ChaCha20-Poly1305 (RFC 9846, section
//! 5.2). QUIC has packets in their place, so `aspis-quic` never uses it.
//!
//! A record's nonce is the key's IV with the record's number added by
//! exclusive or, and its header is the associated data. rustls counts the
//! records and starts again from 0 with each key. A record that is lost,
//! repeated or moved therefore fails, and rustls then ends the connection.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::aead::{ChaCha20Poly1305Key, KEY_LEN, TAG_LEN};
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter, Tls13AeadAlgorithm, UnsupportedOperationError, encode_record_header,
    make_tls13_aad,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};
use zeroize::Zeroizing;

use crate::provider;

/// ChaCha20-Poly1305 with SHA-256, for TLS over TCP. It has no QUIC.
pub static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: provider::CHACHA20_POLY1305,
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: provider::HKDF_SHA256,
    aead_alg: &ChaCha20Poly1305Records,
    quic: None,
};

/// The records' cipher.
#[derive(Debug)]
pub struct ChaCha20Poly1305Records;

/// One direction's key and IV.
struct Keyed {
    key: ChaCha20Poly1305Key,
    iv: Iv,
}

impl Keyed {
    /// rustls takes the key's length from `key_len`, so a key of another
    /// length can't come.
    fn new(key: &AeadKey, iv: Iv) -> Box<Self> {
        let mut octets = Zeroizing::new([0; KEY_LEN]);
        for (to, from) in octets.iter_mut().zip(key.as_ref()) {
            *to = *from;
        }
        let key = ChaCha20Poly1305Key::from_bytes(&octets);
        Box::new(Keyed { key, iv })
    }
}

impl Tls13AeadAlgorithm for ChaCha20Poly1305Records {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        Keyed::new(&key, iv)
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Keyed::new(&key, iv)
    }
    fn key_len(&self) -> usize {
        KEY_LEN
    }
    /// Nobody else encrypts for us, so the keys stay in here.
    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl RecordEncrypter for Keyed {
    fn encrypt(
        &mut self,
        record: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let length = self.encrypted_payload_len(record.payload.len());
        let length = u16::try_from(length).map_err(|_| Error::EncryptError)?;
        let nonce = Nonce::new(&self.iv, seq).to_array()?;
        // What a record says of itself in the open is always this.
        let header = encode_record_header(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            length,
        );
        let start = out.len();
        out.reserve(header.len() + usize::from(length));
        out.extend_from_slice(&header);
        record.payload.copy_to_vec(out);
        out.push(record.typ.into());
        let sealed = out
            .get_mut(start + header.len()..)
            .and_then(|body| self.key.seal_in_place(&nonce, &header, body).ok());
        let Some(tag) = sealed else {
            // Never the plain octets.
            out.truncate(start);
            return Err(Error::EncryptError);
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn encrypted_payload_len(&self, length: usize) -> usize {
        // The content type and the tag.
        length.saturating_add(1 + TAG_LEN)
    }
}

impl RecordDecrypter for Keyed {
    fn decrypt<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let version = record.version.version();
        let nonce = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(record.typ, version, record.payload.len());
        let (body, tag) = record
            .payload
            .split_last_chunk_mut::<TAG_LEN>()
            .ok_or(Error::DecryptError)?;
        self.key
            .open_in_place(&nonce, &aad, body, tag)
            .map_err(|_| Error::DecryptError)?;
        let length = body.len();
        record.payload.truncate(length);
        // Takes the padding and the content type off, and refuses more than
        // 2^14 octets.
        record.into_tls13_unpadded_record()
    }
}
