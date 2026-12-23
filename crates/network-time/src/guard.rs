// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A look at the server's handshake messages before rustls reads them.
//!
//! **rustls takes much memory for a message of many short parts.** A list of
//! 40 KiB, which is all that TCP takes of a connection, costs up to 2.8 MiB,
//! and the program has 1 MiB. A full heap ends it. An honest server's
//! messages are far shorter. So each kind of message has a longest length
//! here, and one that says it is longer ends the connection before any of it
//! is kept.
//!
//! Only the messages' own headers are read, of four octets each. The server's
//! first message is in the open, and [`Hello`] looks at the records that TCP
//! brings. The others are under keys, and [`Guarded`] looks at each record
//! that was decrypted.

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_public_cert::{Error as BadCertificate, MAX_CERTIFICATES, MAX_CHAIN};
use aspis_tls::provider;
use aspis_tls::records::ChaCha20Poly1305Records;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Record, RecordDecrypter, RecordEncrypter, Tls13AeadAlgorithm,
    UnsupportedOperationError,
};
use rustls::enums::{ContentType, HandshakeType};
use rustls::error::{InvalidMessage, PeerMisbehaved};
use rustls::{ConnectionTrafficSecrets, Error, Tls13CipherSuite};

use crate::verifier::refused;

/// The most octets of handshake that the server sends in the open. Its hello
/// has 1,120 octets of key for the hybrid group, and about 90 more.
const HELLO: usize = 2 * 1024;
/// The longest message of a kind that has no limit of its own. The longest
/// signature has 512 octets.
const OTHER: usize = 1024;
/// The longest ticket. Nothing is done with one.
const TICKET: usize = 2 * 1024;
/// The most that the list of certificates may have beside them: its own
/// length and context, and for each its length and 64 octets of extensions,
/// though none was asked for.
const BESIDE: usize = 4 + MAX_CERTIFICATES * (3 + 2 + 64);
/// The most messages under one key. A handshake has five, and servers send up
/// to four tickets after it.
const MESSAGES: usize = 16;

/// The longest message of this kind, in octets.
fn longest(kind: HandshakeType) -> usize {
    match kind {
        HandshakeType::Certificate => MAX_CHAIN + BESIDE,
        HandshakeType::NewSessionTicket => TICKET,
        _ => OTHER,
    }
}

fn too_long() -> Error {
    InvalidMessage::HandshakePayloadTooLarge.into()
}

/// Where the handshake messages under one key begin and end.
#[derive(Debug, Default)]
struct Messages {
    /// The next message's header, as far as it is there.
    header: Vec<u8>,
    /// How much of the message before it is still to come.
    left: usize,
    count: usize,
}

impl Messages {
    /// Looks at the next octets of the messages.
    fn look(&mut self, mut octets: &[u8]) -> Result<(), Error> {
        while let Some(rest) = skip(octets, &mut self.left) {
            let Some(header) = gather::<4>(&mut self.header, rest) else {
                return Ok(());
            };
            let ([kind, a, b, c], rest) = header;
            octets = rest;
            let kind = HandshakeType(kind);
            self.left = u32::from_be_bytes([0, a, b, c]) as usize;
            self.count = self.count.saturating_add(1);
            if self.left > longest(kind) {
                return Err(match kind {
                    HandshakeType::Certificate => refused(BadCertificate::ChainTooLong),
                    _ => too_long(),
                });
            }
            if self.count > MESSAGES {
                return Err(
                    PeerMisbehaved::TooManyConsecutiveHandshakeMessagesAfterHandshake.into(),
                );
            }
        }
        Ok(())
    }
}

/// What follows the next `left` octets, which are taken off it. None if
/// nothing does yet.
fn skip<'a>(octets: &'a [u8], left: &mut usize) -> Option<&'a [u8]> {
    let rest = octets.get(*left..);
    *left = left.saturating_sub(octets.len());
    rest.filter(|rest| !rest.is_empty())
}

/// The next `N` octets, of which `held` has those that came before, and what
/// follows them. None if they aren't all there.
fn gather<'a, const N: usize>(held: &mut Vec<u8>, octets: &'a [u8]) -> Option<([u8; N], &'a [u8])> {
    let (new, rest) = octets.split_at(N.saturating_sub(held.len()).min(octets.len()));
    held.extend_from_slice(new);
    let whole = held.as_slice().try_into().ok()?;
    held.clear();
    Some((whole, rest))
}

/// The server's handshake in the open, in the records as TCP brings them.
#[derive(Debug, Default)]
pub(crate) struct Hello {
    /// The next record's header, as far as it is there.
    header: Vec<u8>,
    /// How much of the record before it is still to come.
    left: usize,
    /// How much of the handshake was in the open.
    seen: usize,
}

impl Hello {
    /// Looks at the next octets of the connection.
    pub(crate) fn look(&mut self, mut octets: &[u8]) -> Result<(), Error> {
        while let Some(rest) = skip(octets, &mut self.left) {
            let Some(header) = gather::<5>(&mut self.header, rest) else {
                return Ok(());
            };
            let ([kind, _, _, a, b], rest) = header;
            octets = rest;
            self.left = u16::from_be_bytes([a, b]).into();
            if ContentType(kind) == ContentType::Handshake {
                self.seen = self.seen.saturating_add(self.left);
                if self.seen > HELLO {
                    return Err(too_long());
                }
            }
        }
        Ok(())
    }
}

/// `aspis-tls`'s cipher suite, with a look at what was decrypted.
pub(crate) static GUARDED: Tls13CipherSuite = Tls13CipherSuite {
    common: provider::CHACHA20_POLY1305,
    protocol_version: rustls::version::TLS13_VERSION,
    hkdf_provider: provider::HKDF_SHA256,
    aead_alg: &Guarded,
    quic: None,
};

struct Guarded;

struct Decrypter {
    inner: Box<dyn RecordDecrypter>,
    messages: Messages,
}

impl Tls13AeadAlgorithm for Guarded {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        ChaCha20Poly1305Records.encrypter(key, iv)
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(Decrypter {
            inner: ChaCha20Poly1305Records.decrypter(key, iv),
            messages: Messages::default(),
        })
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

impl RecordDecrypter for Decrypter {
    fn decrypt<'a>(
        &mut self,
        record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let record = self.inner.decrypt(record, seq)?;
        if record.typ == ContentType::Handshake {
            self.messages.look(record.payload)?;
        }
        Ok(record)
    }
}
