// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A [`Handshake`] as quinn's `crypto::Session`, and the keys of tokens and
//! resets.
//!
//! **How a question gets out and an answer in.** When a handshake asks
//! something, quinn's `Connection` gives the event `HandshakeDataReady`, and
//! `connection.crypto_session().handshake_data()` holds a [`Status`]. The
//! answer goes in as `connection.handshake_answer(now, Box::new(answer))`,
//! with an [`Answer`]. A new question may follow in the same way. The event
//! also comes when the protocol is known, so a caller compares the
//! question's `id` with the last one's.

use alloc::{boxed::Box, string::ToString, sync::Arc, vec::Vec};
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

use aspis_crypto::{aead, mac};
use bytes::BytesMut;
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey,
    KeyPair, Keys, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::quic;
use zeroize::Zeroizing;

use crate::ask::Answer;
use crate::handshake::{Fault, Handshake, Identity, Status};
use crate::packet::{self, retry_tag};

/// QUIC version 1 (RFC 9000), the only one.
const VERSION_1: u32 = 1;

/// The randomness of one handshake. A second handshake with it is refused:
/// two that share their randomness would share their keys.
pub struct Seed {
    octets: Zeroizing<[u8; 32]>,
    used: AtomicBool,
}

impl Seed {
    /// From 32 octets that are fresh from the entropy service (ADR 0069,
    /// rule 3).
    pub fn new(octets: Zeroizing<[u8; 32]>) -> Self {
        Self {
            octets,
            used: AtomicBool::new(false),
        }
    }
    fn take(&self) -> Option<Zeroizing<[u8; 32]>> {
        let used = self.used.swap(true, Ordering::Relaxed);
        (!used).then(|| self.octets.clone())
    }
}

/// TLS for one connection that this node opens.
pub struct Client {
    identity: Arc<Identity>,
    seed: Seed,
}

impl Client {
    /// For one connection.
    pub fn new(identity: Arc<Identity>, seed: Seed) -> Self {
        Self { identity, seed }
    }
}

/// TLS for the connections that come in.
pub struct Server {
    identity: Arc<Identity>,
    seed: Option<Seed>,
}

impl Server {
    /// For an endpoint, which needs it to read first packets and to answer
    /// with Retry. It accepts no connection.
    pub fn listen(identity: Arc<Identity>) -> Self {
        Self {
            identity,
            seed: None,
        }
    }
    /// For one connection that is accepted.
    pub fn accept(identity: Arc<Identity>, seed: Seed) -> Self {
        Self {
            identity,
            seed: Some(seed),
        }
    }
}

/// One connection's TLS.
struct Session(Result<Handshake, Fault>);

fn encoded(parameters: &TransportParameters) -> Vec<u8> {
    let mut out = Vec::new();
    parameters.write(&mut out);
    out
}

impl crypto::ClientConfig for Client {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        name: &str,
        parameters: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != VERSION_1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        // quinn has no error that fits: the seed was used, or another
        // handshake runs.
        let failed = || ConnectError::InvalidServerName(name.into());
        let seed = self.seed.take().ok_or_else(failed)?;
        let handshake = Handshake::client(self.identity.clone(), seed, encoded(parameters));
        Ok(Box::new(Session(Ok(handshake.map_err(|_| failed())?))))
    }
}

impl crypto::ServerConfig for Server {
    fn initial_keys(&self, version: u32, cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        if version != VERSION_1 {
            return Err(UnsupportedVersion);
        }
        Ok(initial_keys(cid, Side::Server))
    }
    fn retry_tag(&self, _: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        retry_tag(cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        _: u32,
        parameters: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // This can't fail in quinn's types, so a fault waits for the first
        // read.
        let seed = self.seed.as_ref().and_then(Seed::take);
        Box::new(Session(match seed {
            Some(seed) => Handshake::server(self.identity.clone(), seed, encoded(parameters)),
            None => Err(Fault::Protocol("no seed for this connection".into())),
        }))
    }
}

/// A fault as QUIC's error. An alert becomes 0x0100 and its number (RFC
/// 9001, section 4.8).
fn transport_error(fault: Fault) -> TransportError {
    let reason = fault.to_string();
    let code = match fault {
        Fault::Alert(number, _) => TransportErrorCode::crypto(number),
        Fault::Protocol(_) => TransportErrorCode::PROTOCOL_VIOLATION,
        Fault::TooLong => TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
    };
    TransportError {
        code,
        frame: None,
        reason,
    }
}

impl Session {
    fn get(&mut self) -> Result<&mut Handshake, TransportError> {
        self.0.as_mut().map_err(|e| transport_error(e.clone()))
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(cid, side)
    }
    /// A [`Status`].
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let status = self.0.as_ref().ok()?.status();
        let known = status != Status::default();
        known.then(|| Box::new(status) as Box<dyn Any>)
    }
    /// The approved chain's identifier, `[u8; 32]`.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let peer = self.0.as_ref().ok()?.peer()?;
        Some(Box::new(peer))
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }
    fn is_handshaking(&self) -> bool {
        self.0.as_ref().map_or(true, Handshake::is_handshaking)
    }
    fn read_handshake(&mut self, octets: &[u8]) -> Result<bool, TransportError> {
        self.get()?.read(octets).map_err(transport_error)
    }
    /// Takes an [`Answer`].
    fn answer(&mut self, answer: Box<dyn Any>) -> Result<bool, TransportError> {
        let answer = answer
            .downcast::<Answer>()
            .map_err(|_| transport_error(Fault::Protocol("this isn't an answer".into())))?;
        self.get()?.answer(*answer).map_err(transport_error)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Ok(handshake) = &self.0 else {
            return Ok(None);
        };
        let side = if handshake.is_client() {
            Side::Client
        } else {
            Side::Server
        };
        let Some(mut octets) = handshake.peer_parameters() else {
            return Ok(None);
        };
        Ok(Some(TransportParameters::read(side, &mut octets)?))
    }
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
        self.0.as_mut().ok()?.write(out).map(keys)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let keys = self.0.as_mut().ok()?.next_keys()?;
        Some(KeyPair {
            local: Box::new(Packet(keys.local)),
            remote: Box::new(Packet(keys.remote)),
        })
    }
    fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some((body, tag)) = payload.split_last_chunk::<{ aead::TAG_LEN }>() else {
            return false;
        };
        // The key is public, so the tag is no secret, and plain equality
        // does.
        retry_tag(cid, &[header, body].concat()) == *tag
    }
    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let handshake = self.0.as_ref().map_err(|_| ExportKeyingMaterialError)?;
        let done = handshake.export(out, label, context);
        done.ok_or(ExportKeyingMaterialError)
    }
}

// ---- Keys -------------------------------------------------------------------

/// [`packet::initial_keys`], as quinn takes them.
pub fn initial_keys(cid: &[u8], side: Side) -> Keys {
    keys(packet::initial_keys(cid, side.is_client()))
}

fn keys(keys: quic::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(Header(keys.local.header)),
            remote: Box::new(Header(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(Packet(keys.local.packet)),
            remote: Box::new(Packet(keys.remote.packet)),
        },
    }
}

struct Packet(Box<dyn quic::PacketKey>);
struct Header(Box<dyn quic::HeaderProtectionKey>);

impl crypto::PacketKey for Packet {
    fn encrypt(&self, packet_number: u64, packet: &mut [u8], header_len: usize) {
        // quinn's type has no error here, and a packet that wasn't encrypted
        // must not leave.
        let sealed = packet::seal(&*self.0, packet_number, packet, header_len);
        assert!(sealed.is_some(), "a packet that can't be encrypted");
    }
    fn decrypt(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let opened = self
            .0
            .decrypt_in_place(packet_number, header, payload.as_mut(), None);
        let length = opened.map_err(|_| CryptoError)?.len();
        payload.truncate(length);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }
    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

impl HeaderKey for Header {
    fn decrypt(&self, offset: usize, packet: &mut [u8]) {
        packet::unmask(&*self.0, offset, packet);
    }
    fn encrypt(&self, offset: usize, packet: &mut [u8]) {
        packet::mask(&*self.0, offset, packet);
    }
    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

/// The key of stateless resets, and the one that address validation tokens
/// are sealed under. Each needs its own octets.
pub struct EndpointKey(Zeroizing<[u8; 32]>);

impl EndpointKey {
    /// From 32 octets that are fresh from the entropy service.
    pub fn new(octets: Zeroizing<[u8; 32]>) -> Self {
        Self(octets)
    }
}

impl HmacKey for EndpointKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        for (to, from) in out.iter_mut().zip(mac::hmac_sha256(&*self.0, data)) {
            *to = from;
        }
    }
    fn signature_len(&self) -> usize {
        mac::HmacSha256::LEN
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut mac = mac::HmacSha256::new(&*self.0);
        mac.update(data);
        mac.verify(signature).map_err(|_| CryptoError)
    }
}

impl HandshakeTokenKey for EndpointKey {
    fn aead_from_hkdf(&self, random: &[u8]) -> Box<dyn AeadKey> {
        let key = Zeroizing::new(mac::hmac_sha256(&*self.0, random));
        Box::new(TokenKey(aead::ChaCha20Poly1305Key::from_bytes(&key)))
    }
}

/// The key of one token. quinn draws 16 octets (a `u128`) for each, and the
/// key is made from them and the endpoint's key. Two tokens of one
/// [`EndpointKey`] share a key only after about 2^64 of them, so the nonce
/// can be constant. **An endpoint key must not seal that many.** Each run of
/// an endpoint has a new one, which keeps far below it.
struct TokenKey(aead::ChaCha20Poly1305Key);

const TOKEN_NONCE: [u8; 12] = [0; 12];

impl AeadKey for TokenKey {
    fn seal(&self, data: &mut Vec<u8>, additional: &[u8]) -> Result<(), CryptoError> {
        let tag = self.0.seal_in_place(&TOKEN_NONCE, additional, data);
        data.extend_from_slice(&tag.map_err(|_| CryptoError)?);
        Ok(())
    }
    fn open<'a>(&self, data: &'a mut [u8], additional: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        let (body, tag) = data
            .split_last_chunk_mut::<{ aead::TAG_LEN }>()
            .ok_or(CryptoError)?;
        self.0
            .open_in_place(&TOKEN_NONCE, additional, body, tag)
            .map_err(|_| CryptoError)?;
        Ok(body)
    }
}
