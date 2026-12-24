// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A TLS that costs nothing, for thousands of seeded runs.
//!
//! It has TLS 1.3's shape: the server signs first and shows its
//! certificates, the client asks for a verdict and then signs, and the
//! server asks for its verdict last, when the client is already connected.
//! The questions and the answers are `aspis-quic`'s. The certificates are
//! real, and the engine really checks them. A signature is the digest and
//! the hash of the signer's certificate, and every packet's key is known.

use std::any::Any;
use std::sync::Arc;

use aspis_crypto::composite::PREHASH_LEN;
use aspis_crypto::hash::sha3_256;
use aspis_quic::quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
    UnsupportedVersion,
};
use aspis_quic::quinn_proto::transport_parameters::TransportParameters;
use aspis_quic::quinn_proto::{
    ClientConfig, ConnectError, ConnectionId, NoneTokenStore, ServerConfig, Side, TransportError,
    TransportErrorCode,
};
use aspis_quic::{Answer, Ask, Question, Status};
use aspis_rpc::peers::Tls;
use aspis_rpc::peers::tls::{ALPN, Shared};
use bytes::BytesMut;
use zeroize::Zeroizing;

const TAG: [u8; 16] = [0x5a; 16];

/// The signature that the owner of the certificate `leaf` makes.
pub fn signature(leaf: &[u8], digest: &[u8; PREHASH_LEN]) -> Vec<u8> {
    [digest.as_slice(), &sha3_256(leaf)].concat()
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StandIn;

impl Tls for StandIn {
    type Identity = Arc<[Vec<u8>]>;

    fn identity(&self, chain: &[Vec<u8>]) -> Option<Self::Identity> {
        Some(chain.into())
    }
    fn client(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ClientConfig {
        let first = sha3_256(&[seed.as_slice(), b"first"].concat());
        let mut config = ClientConfig::with_sources(
            Arc::new(Config {
                chain: identity.clone(),
                seed: *seed,
            }),
            Arc::new(NoneTokenStore),
            Arc::new(move || ConnectionId::new(&first[..20])),
        );
        config.transport_config(shared.transport.clone());
        config
    }
    fn listen(&self, identity: &Self::Identity, shared: &Shared) -> ServerConfig {
        self.accept(identity, Zeroizing::new([0; 32]), shared)
    }
    fn accept(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ServerConfig {
        let crypto = Config {
            chain: identity.clone(),
            seed: *seed,
        };
        let (tokens, clock) = (shared.tokens.clone(), shared.clock.clone());
        let mut config = ServerConfig::with_time_source(Arc::new(crypto), tokens, clock);
        config.transport_config(shared.transport.clone());
        config
    }
}

struct Config {
    chain: Arc<[Vec<u8>]>,
    seed: [u8; 32],
}

impl Config {
    fn session(&self, side: Side, parameters: &TransportParameters) -> Box<Session> {
        let mut own = Vec::new();
        parameters.write(&mut own);
        let mut session = Session {
            side,
            chain: self.chain.clone(),
            seed: self.seed,
            own,
            came: Vec::new(),
            stage: Stage::First,
            question: None,
            asked: 0,
            parameters: None,
            theirs: Arc::default(),
            given: 0,
            ready: 0,
            said: Vec::new(),
            later: Vec::new(),
        };
        if side == Side::Client {
            // A client's first message has its transport parameters.
            let own = session.own.clone();
            say(&mut session.said, &own);
        }
        Box::new(session)
    }
}

impl crypto::ClientConfig for Config {
    fn start_session(
        self: Arc<Self>,
        _: u32,
        _: &str,
        parameters: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        Ok(self.session(Side::Client, parameters))
    }
}

impl crypto::ServerConfig for Config {
    fn initial_keys(&self, version: u32, _: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        if version == 1 {
            Ok(keys())
        } else {
            Err(UnsupportedVersion)
        }
    }
    fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
        TAG
    }
    fn start_session(
        self: Arc<Self>,
        _: u32,
        parameters: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        self.session(Side::Server, parameters)
    }
}

/// What a session waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The peer's first message.
    First,
    /// The peer's certificates.
    Chain,
    /// Its own signature.
    Sign,
    /// The verdict on the peer.
    Verdict,
    Done,
}

struct Session {
    side: Side,
    chain: Arc<[Vec<u8>]>,
    seed: [u8; 32],
    own: Vec<u8>,
    /// Octets that aren't a whole message yet.
    came: Vec<u8>,
    stage: Stage,
    question: Option<Question>,
    asked: u8,
    /// The peer's transport parameters, and its chain.
    parameters: Option<Vec<u8>>,
    theirs: Arc<[Vec<u8>]>,
    given: u8,
    ready: u8,
    said: Vec<u8>,
    /// What is said under the next keys.
    later: Vec<u8>,
}

/// Puts a length before a message.
fn say(out: &mut Vec<u8>, message: &[u8]) {
    out.extend(u32::try_from(message.len()).unwrap().to_be_bytes());
    out.extend(message);
}

fn heard(octets: &mut Vec<u8>) -> Option<Vec<u8>> {
    let length = usize::try_from(u32::from_be_bytes(*octets.first_chunk()?)).unwrap();
    let message = octets.get(4..4 + length)?.to_vec();
    octets.drain(..4 + length);
    Some(message)
}

fn error(code: u8, reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(code),
        frame: None,
        reason: reason.into(),
    }
}

impl Session {
    fn ask(&mut self, stage: Stage) {
        self.stage = stage;
        self.asked += 1;
        let id = sha3_256(&[self.seed.as_slice(), &[self.asked]].concat());
        let ask = match stage {
            Stage::Sign => {
                let mut digest = [0; PREHASH_LEN];
                let half = PREHASH_LEN / 2;
                digest[..half].copy_from_slice(&id[..half]);
                digest[half..].copy_from_slice(&id[..half]);
                Ask::Signature { digest }
            }
            _ => Ask::Verdict {
                chain: self.theirs.clone(),
            },
        };
        self.question = Some(Question { id, ask });
    }

    /// Its certificates, its parameters and its signature, as one message.
    fn shows(&self, signature: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        say(&mut out, &self.own);
        say(&mut out, signature);
        for certificate in self.chain.iter() {
            say(&mut out, certificate);
        }
        out
    }

    fn go_on(&mut self) -> Result<(), TransportError> {
        if self.stage == Stage::First
            && let Some(message) = heard(&mut self.came)
        {
            if self.side == Side::Server {
                self.parameters = Some(message);
                self.ask(Stage::Sign);
            } else {
                self.ready = 1;
                self.stage = Stage::Chain;
            }
        }
        if self.stage == Stage::Chain
            && let Some(mut message) = heard(&mut self.came)
        {
            let parts: Vec<_> = std::iter::from_fn(|| heard(&mut message)).collect();
            let [parameters, signature, chain @ ..] = parts.as_slice() else {
                return Err(error(50, "decode_error"));
            };
            let leaf = chain.first().ok_or(error(50, "no certificate"))?;
            if !signature.ends_with(&sha3_256(leaf)) {
                return Err(error(51, "a wrong signature"));
            }
            if self.side == Side::Client {
                self.parameters = Some(parameters.clone());
            }
            self.theirs = chain.into();
            self.ask(Stage::Verdict);
        }
        Ok(())
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
        keys()
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        Some(Box::new(Status {
            alpn: Some(ALPN.to_vec()),
            question: self.question.clone(),
        }))
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }
    fn is_handshaking(&self) -> bool {
        self.stage != Stage::Done
    }
    fn read_handshake(&mut self, octets: &[u8]) -> Result<bool, TransportError> {
        self.came.extend_from_slice(octets);
        let before = self.asked;
        self.go_on()?;
        Ok(self.asked != before)
    }
    fn answer(&mut self, answer: Box<dyn Any>) -> Result<bool, TransportError> {
        let answer = *answer.downcast::<Answer>().expect("an answer");
        let (Answer::Signature { question, .. }
        | Answer::Approved { question, .. }
        | Answer::Refused { question }) = &answer;
        if self.question.as_ref().is_none_or(|q| q.id != *question) {
            return Ok(false);
        }
        self.question = None;
        match (self.stage, answer) {
            (Stage::Sign, Answer::Signature { signature, .. }) => {
                let shown = self.shows(&signature);
                if self.side == Side::Server {
                    say(&mut self.said, b"S");
                    say(&mut self.later, &shown);
                    self.ready = 2;
                    self.stage = Stage::Chain;
                } else {
                    say(&mut self.said, &shown);
                    self.ready = 2;
                    self.stage = Stage::Done;
                }
            }
            (Stage::Verdict, Answer::Approved { .. }) if self.side == Side::Server => {
                self.stage = Stage::Done;
            }
            (Stage::Verdict, Answer::Approved { .. }) => self.ask(Stage::Sign),
            _ => return Err(error(49, "refused")),
        }
        self.go_on()?;
        Ok(true)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(octets) = &self.parameters else {
            return Ok(None);
        };
        let read = TransportParameters::read(self.side, &mut octets.as_slice())?;
        Ok(Some(read))
    }
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
        out.append(&mut self.said);
        if self.given == self.ready {
            return None;
        }
        self.given += 1;
        self.said = std::mem::take(&mut self.later);
        Some(keys())
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        Some(keys().packet)
    }
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], payload: &[u8]) -> bool {
        payload.ends_with(&TAG)
    }
    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

/// A key that everybody knows.
struct Open;

fn keys() -> Keys {
    fn pair<T>(key: impl Fn() -> T) -> KeyPair<T> {
        KeyPair {
            local: key(),
            remote: key(),
        }
    }
    Keys {
        header: pair(|| Box::new(Open) as Box<dyn HeaderKey>),
        packet: pair(|| Box::new(Open) as Box<dyn PacketKey>),
    }
}

impl PacketKey for Open {
    fn encrypt(&self, _: u64, packet: &mut [u8], header_len: usize) {
        let (_, payload) = packet.split_at_mut(header_len);
        *payload.last_chunk_mut().expect("room for the tag") = TAG;
    }
    fn decrypt(&self, _: u64, _: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let length = payload.strip_suffix(&TAG).ok_or(CryptoError)?.len();
        payload.truncate(length);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        TAG.len()
    }
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

impl HeaderKey for Open {
    fn decrypt(&self, _: usize, _: &mut [u8]) {}
    fn encrypt(&self, _: usize, _: &mut [u8]) {}
    fn sample_size(&self) -> usize {
        16
    }
}
