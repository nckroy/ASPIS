// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node over the published quinn-proto. Its adapter answers its own
//! questions at once, since that quinn has no way for a late answer.

pub use quinn_proto as quinn;

#[path = "../../../crates/quic/tests/common/node.rs"]
mod node;
#[allow(unused_imports, reason = "the heap's test has no node")]
pub use node::Node;

pub mod glue {
    use std::any::Any;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use aspis_crypto::{aead, mac};
    use aspis_quic::{Answer, Fault, Handshake, Identity, Question, Status, packet};
    use bytes::BytesMut;
    use quinn_proto::crypto::{
        self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey,
        HmacKey, KeyPair, Keys, UnsupportedVersion,
    };
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::{
        ClientConfig, ConnectError, Connection, ConnectionId, Endpoint, EndpointConfig,
        ServerConfig, Side, TransportConfig, TransportError, TransportErrorCode,
    };
    use zeroize::Zeroizing;

    use crate::common::net::Peer;
    use crate::common::ours::glue::ALPN;

    // ---- Configurations -----------------------------------------------------

    /// This quinn reads `std`'s clock type, so the model's zero is some
    /// moment of the test's process.
    fn origin() -> Instant {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        *ORIGIN.get_or_init(Instant::now)
    }
    pub fn instant(now: Duration) -> Instant {
        origin() + now
    }
    pub fn duration(at: Instant) -> Duration {
        at.saturating_duration_since(origin())
    }

    pub type ServerKeys = Arc<Key>;

    /// quinn's defaults, but for room for a whole handshake.
    pub fn transport() -> TransportConfig {
        let mut transport = TransportConfig::default();
        transport.crypto_buffer_size(aspis_quic::MAX_HANDSHAKE_OCTETS);
        transport
    }

    pub fn endpoint(
        me: &Arc<Peer>,
        serves: bool,
        transport: &Arc<TransportConfig>,
        seed: &mut dyn FnMut() -> [u8; 32],
    ) -> (ServerKeys, Endpoint) {
        let mut config = EndpointConfig::new(Arc::new(Key(seed())));
        config.rng_seed(Some(seed()));
        let keys = Arc::new(Key(seed()));
        let listen = Tls {
            me: me.clone(),
            them: me.clone(),
            seed: [0; 32],
        };
        let server = serves.then(|| server(listen, &keys, transport));
        (keys, Endpoint::new(Arc::new(config), server, true, None))
    }

    pub fn client(
        me: &Arc<Peer>,
        them: &Arc<Peer>,
        seed: [u8; 32],
        transport: &Arc<TransportConfig>,
    ) -> ClientConfig {
        let mut config = ClientConfig::new(Arc::new(Tls {
            me: me.clone(),
            them: them.clone(),
            seed,
        }));
        config.transport_config(transport.clone());
        config
    }

    pub fn accept(
        me: &Arc<Peer>,
        them: &Arc<Peer>,
        seed: [u8; 32],
        keys: &ServerKeys,
        transport: &Arc<TransportConfig>,
    ) -> Arc<ServerConfig> {
        let tls = Tls {
            me: me.clone(),
            them: them.clone(),
            seed,
        };
        server(tls, keys, transport)
    }

    fn server(tls: Tls, keys: &ServerKeys, transport: &Arc<TransportConfig>) -> Arc<ServerConfig> {
        let mut config = ServerConfig::new(Arc::new(tls), keys.clone());
        config.transport_config(transport.clone());
        Arc::new(config)
    }

    /// Never one: the session answers by itself.
    pub fn question(_: &Connection) -> Option<Question> {
        None
    }
    pub fn answer(_: &mut Connection, _: Duration, _: Answer) {}

    // ---- TLS ------------------------------------------------------------------

    struct Tls {
        me: Arc<Peer>,
        them: Arc<Peer>,
        seed: [u8; 32],
    }

    struct Session {
        handshake: Handshake,
        me: Arc<Peer>,
        them: Arc<Peer>,
    }

    impl Tls {
        fn session(&self, side: Side, parameters: &TransportParameters) -> Box<Session> {
            let mut octets = Vec::new();
            parameters.write(&mut octets);
            let identity = Identity::new(self.me.chain.clone(), ALPN).expect("an identity");
            let start = match side {
                Side::Client => Handshake::client,
                Side::Server => Handshake::server,
            };
            let handshake = start(Arc::new(identity), Zeroizing::new(self.seed), octets);
            Box::new(Session {
                handshake: handshake.expect("a handshake"),
                me: self.me.clone(),
                them: self.them.clone(),
            })
        }
    }

    impl crypto::ClientConfig for Tls {
        fn start_session(
            self: Arc<Self>,
            _: u32,
            _: &str,
            parameters: &TransportParameters,
        ) -> Result<Box<dyn crypto::Session>, ConnectError> {
            Ok(self.session(Side::Client, parameters))
        }
    }

    impl crypto::ServerConfig for Tls {
        fn initial_keys(
            &self,
            version: u32,
            cid: &ConnectionId,
        ) -> Result<Keys, UnsupportedVersion> {
            if version != 1 {
                return Err(UnsupportedVersion);
            }
            Ok(keys(packet::initial_keys(cid, false)))
        }
        fn retry_tag(&self, _: u32, cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
            packet::retry_tag(cid, packet)
        }
        fn start_session(
            self: Arc<Self>,
            _: u32,
            parameters: &TransportParameters,
        ) -> Box<dyn crypto::Session> {
            self.session(Side::Server, parameters)
        }
    }

    fn transport_error(fault: Fault) -> TransportError {
        let code = match fault {
            Fault::Alert(number, _) => TransportErrorCode::crypto(number),
            _ => TransportErrorCode::PROTOCOL_VIOLATION,
        };
        TransportError {
            code,
            frame: None,
            reason: fault.to_string(),
        }
    }

    impl crypto::Session for Session {
        fn initial_keys(&self, cid: &ConnectionId, side: Side) -> Keys {
            keys(packet::initial_keys(cid, side.is_client()))
        }
        fn handshake_data(&self) -> Option<Box<dyn Any>> {
            let status = self.handshake.status();
            (status != Status::default()).then(|| Box::new(status) as Box<dyn Any>)
        }
        fn peer_identity(&self) -> Option<Box<dyn Any>> {
            Some(Box::new(self.handshake.peer()?))
        }
        fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn crypto::PacketKey>)> {
            None
        }
        fn early_data_accepted(&self) -> Option<bool> {
            Some(false)
        }
        fn is_handshaking(&self) -> bool {
            self.handshake.is_handshaking()
        }
        fn read_handshake(&mut self, octets: &[u8]) -> Result<bool, TransportError> {
            let mut news = self.handshake.read(octets).map_err(transport_error)?;
            // At most two questions for each end.
            for _ in 0..2 {
                let Some(question) = self.handshake.status().question else {
                    break;
                };
                let answer = self.me.answer(&question, &self.them);
                news |= self.handshake.answer(answer).map_err(transport_error)?;
            }
            Ok(news)
        }
        fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
            let side = if self.handshake.is_client() {
                Side::Client
            } else {
                Side::Server
            };
            let Some(mut octets) = self.handshake.peer_parameters() else {
                return Ok(None);
            };
            Ok(Some(TransportParameters::read(side, &mut octets)?))
        }
        fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
            self.handshake.write(out).map(keys)
        }
        fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
            let keys = self.handshake.next_keys()?;
            Some(KeyPair {
                local: Box::new(Packet(keys.local)),
                remote: Box::new(Packet(keys.remote)),
            })
        }
        fn is_valid_retry(&self, cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
            let Some((body, tag)) = payload.split_last_chunk::<16>() else {
                return false;
            };
            packet::retry_tag(cid, &[header, body].concat()) == *tag
        }
        fn export_keying_material(
            &self,
            out: &mut [u8],
            label: &[u8],
            context: &[u8],
        ) -> Result<(), ExportKeyingMaterialError> {
            let done = self.handshake.export(out, label, context);
            done.ok_or(ExportKeyingMaterialError)
        }
    }

    // ---- Keys -----------------------------------------------------------------

    struct Packet(Box<dyn rustls::quic::PacketKey>);
    struct Header(Box<dyn rustls::quic::HeaderProtectionKey>);

    fn keys(keys: rustls::quic::Keys) -> Keys {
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

    impl crypto::PacketKey for Packet {
        fn encrypt(&self, number: u64, packet: &mut [u8], header_len: usize) {
            packet::seal(&*self.0, number, packet, header_len).expect("an encrypted packet");
        }
        fn decrypt(
            &self,
            number: u64,
            header: &[u8],
            payload: &mut BytesMut,
        ) -> Result<(), CryptoError> {
            let opened = self.0.decrypt_in_place(number, header, payload, None);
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

    /// The key of resets and tokens.
    pub struct Key([u8; 32]);

    impl HmacKey for Key {
        fn sign(&self, data: &[u8], out: &mut [u8]) {
            out.copy_from_slice(&mac::hmac_sha256(&self.0, data));
        }
        fn signature_len(&self) -> usize {
            mac::HmacSha256::LEN
        }
        fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
            let mut mac = mac::HmacSha256::new(&self.0);
            mac.update(data);
            mac.verify(signature).map_err(|_| CryptoError)
        }
    }

    impl HandshakeTokenKey for Key {
        fn aead_from_hkdf(&self, random: &[u8]) -> Box<dyn AeadKey> {
            let key = mac::hmac_sha256(&self.0, random);
            Box::new(TokenKey(aead::ChaCha20Poly1305Key::from_bytes(&key)))
        }
    }

    struct TokenKey(aead::ChaCha20Poly1305Key);

    impl AeadKey for TokenKey {
        fn seal(&self, data: &mut Vec<u8>, additional: &[u8]) -> Result<(), CryptoError> {
            let tag = self.0.seal_in_place(&[0; 12], additional, data);
            data.extend(tag.map_err(|_| CryptoError)?);
            Ok(())
        }
        fn open<'a>(
            &self,
            data: &'a mut [u8],
            additional: &[u8],
        ) -> Result<&'a mut [u8], CryptoError> {
            let (body, tag) = data.split_last_chunk_mut::<16>().ok_or(CryptoError)?;
            let opened = self.0.open_in_place(&[0; 12], additional, body, tag);
            opened.map_err(|_| CryptoError)?;
            Ok(body)
        }
    }
}
