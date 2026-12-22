// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C29's target `quic-datagram`: what a peer sends to the vendored and
//! patched quinn-proto (`third_party/quinn-proto`; ADR 0068, rules 2, 4 and
//! 5).
//!
//! **The keys are known.** A datagram with a wrong tag is dropped before
//! anything in it is read, so with real keys a fuzzer would only ever reach
//! the header's parser. Here TLS is a [`Known`] session: its handshake is
//! an octet each way, headers have no mask, and every packet's tag is
//! [`TAG`]. So an input's frames reach the frame parser, the streams, flow
//! control, acknowledgments, connection IDs, paths and key updates. TLS
//! itself is `crates/quic`'s, which this target doesn't touch.
//!
//! **An input** is a [`World`]'s setting (an octet), transport parameters to
//! add to the peer's (a length octet and the octets), and then steps, each
//! an octet for its kind, a length of two octets and that many octets
//! ([`World::step`]). A step is a datagram as it is, frames in a packet that
//! the harness builds, time that passes, an answer to the session, or
//! something that this node's application does.
//!
//! **What is checked,** besides panics, overflow, debug assertions and the
//! memory bound: no datagram is empty or longer than the path allows, no
//! answer to a stranger is over three times what it sent, each
//! step ends within [`TURNS`] turns, what a connection keeps of its peer's
//! streams is within the limits for all of them together and wasn't copied
//! too often, what it remembers of its own packets is within its limits
//! ([`World::check_kept`]), and once the peer is silent the
//! connection is over and forgotten within [`QUIET_TURNS`] timers. So
//! nothing a peer sends leaves state behind for ever.

use std::any::Any;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use quinn_proto::congestion::NewRenoConfig;
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey,
    KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::time::{Duration, Instant, SystemTime};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle, ConnectionId,
    ConnectionIdGenerator, ConnectionStats, DatagramEvent, Dir, Endpoint, EndpointConfig, Event,
    NoneTokenStore, ServerConfig, Side, StreamId, TimeSource, TransportConfig, TransportError,
    VarInt,
};

use crate::KIB;

/// The longest input.
pub const INPUT_MAX: usize = 16 * KIB;

/// What stands at the end of every packet.
pub const TAG: [u8; 16] = [0x5a; 16];
/// The connection ID that a client picks for a server it doesn't know.
const FIRST_CID: [u8; 8] = [0xc0; 8];
/// The peer's own connection ID.
const PEER_CID: [u8; 4] = [0xb0; 4];
/// The first octet of the connection IDs that this node picks.
const OUR_CID: u8 = 0xa0;

/// The most turns of one step: a turn sends a datagram.
const TURNS: usize = 4096;
/// The most timers until a connection whose peer is silent is gone. There
/// are few: the timer of lost packets doubles, and the idle time is 30 s.
const QUIET_TURNS: usize = 1000;
/// The most separate pieces of its peer's data that a connection keeps after
/// a packet, for all of its streams together: 1,024 of them, and 128 for the
/// handshake in each of the three spaces.
const PIECES: usize = 1024 + 3 * 128;
/// The most octets that it keeps for them in vain.
const WASTE: usize = (32 + 3 * 8) * KIB;
/// The most octets that compacting copies for each octet that comes. It
/// takes hundreds of tiny pieces that all grow at once to get near it.
const COPIES: u64 = 32;
/// The most packets of its own that a connection remembers: 128 that have to
/// be acknowledged in each of the three spaces, and the probes, which are
/// few, and 64 others in each space.
const REMEMBERED: (usize, usize) = (3 * 128 + 64, 3 * 64);
/// The longest datagram that this node sends: the path's largest that is
/// probed for, by quinn's defaults.
const MTU: usize = 1452;

// ---- TLS, for this target -----------------------------------------------------

/// A session whose handshake is one CRYPTO octet from each side at each
/// level. More octets are read and mean nothing.
struct Known {
    side: Side,
    /// 0 before the peer's first octet, 1 before its second, and then 2.
    stage: u8,
    /// Whether it asks at each stage, as `aspis-quic` does.
    asks: bool,
    asking: bool,
    /// The keys that quinn has, and those that are ready: 1 for Handshake
    /// packets, and 2.
    given: u8,
    ready: u8,
    /// Octets to send at the present level.
    said: Vec<u8>,
    /// The peer's transport parameters.
    parameters: Bytes,
}

impl Known {
    fn go_on(&mut self) {
        self.stage += 1;
        match (self.side, self.stage) {
            // The server's hello, and its last message.
            (Side::Server, 1) => {
                self.said = b"S".to_vec();
                self.ready = 2;
            }
            (Side::Client, 1) => self.ready = 1,
            (Side::Client, 2) => {
                self.said = b"F".to_vec();
                self.ready = 2;
            }
            _ => {}
        }
    }
}

impl crypto::Session for Known {
    fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
        keys()
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        Some(Box::new(self.asking))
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
        self.stage < 2
    }
    fn read_handshake(&mut self, octets: &[u8]) -> Result<bool, TransportError> {
        assert!(!octets.is_empty(), "quinn reads no empty piece");
        if self.stage == 2 || self.asking {
            return Ok(false);
        }
        if self.asks {
            self.asking = true;
        } else {
            self.go_on();
        }
        Ok(self.asks)
    }
    fn answer(&mut self, answer: Box<dyn Any>) -> Result<bool, TransportError> {
        if !std::mem::take(&mut self.asking) {
            return Ok(false);
        }
        if !answer.downcast::<bool>().is_ok_and(|yes| *yes) {
            return Err(TransportError {
                code: quinn_proto::TransportErrorCode::crypto(49),
                frame: None,
                reason: "refused".into(),
            });
        }
        self.go_on();
        Ok(false)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        if self.stage == 0 {
            return Ok(None);
        }
        let read = TransportParameters::read(self.side, &mut self.parameters.clone())?;
        Ok(Some(read))
    }
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
        out.append(&mut self.said);
        if self.given == self.ready {
            return None;
        }
        self.given += 1;
        if self.side == Side::Server && self.given == 1 {
            self.said = b"E".to_vec();
        }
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
        let tag = payload.last_chunk_mut().expect("room for the tag");
        *tag = TAG;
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

impl HmacKey for Open {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        out.fill(data.iter().fold(0x33, |a, b| a.rotate_left(1) ^ b));
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut right = [0; 32];
        self.sign(data, &mut right);
        (signature == right).then_some(()).ok_or(CryptoError)
    }
}

impl HandshakeTokenKey for Open {
    fn aead_from_hkdf(&self, _: &[u8]) -> Box<dyn AeadKey> {
        Box::new(Open)
    }
}

impl AeadKey for Open {
    fn seal(&self, data: &mut Vec<u8>, _: &[u8]) -> Result<(), CryptoError> {
        data.extend(TAG);
        Ok(())
    }
    fn open<'a>(&self, data: &'a mut [u8], _: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        let length = data.strip_suffix(&TAG).ok_or(CryptoError)?.len();
        Ok(&mut data[..length])
    }
}

/// The configuration of both sides' sessions.
struct Tls {
    asks: bool,
    parameters: Bytes,
}

impl Tls {
    fn session(&self, side: Side) -> Box<Known> {
        let said = match side {
            Side::Client => b"C".to_vec(),
            Side::Server => Vec::new(),
        };
        Box::new(Known {
            side,
            stage: 0,
            asks: self.asks,
            asking: false,
            given: 0,
            ready: 0,
            said,
            parameters: self.parameters.clone(),
        })
    }
}

impl crypto::ClientConfig for Tls {
    fn start_session(
        self: Arc<Self>,
        _: u32,
        _: &str,
        _: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        Ok(self.session(Side::Client))
    }
}

impl crypto::ServerConfig for Tls {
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
    fn start_session(self: Arc<Self>, _: u32, _: &TransportParameters) -> Box<dyn crypto::Session> {
        self.session(Side::Server)
    }
}

struct Numbers(u32);

impl ConnectionIdGenerator for Numbers {
    fn generate_cid(&mut self) -> ConnectionId {
        self.0 += 1;
        ConnectionId::new(&our_cid(self.0 - 1))
    }
    fn cid_len(&self) -> usize {
        8
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn our_cid(number: u32) -> [u8; 8] {
    let [a, b, c, d] = number.to_be_bytes();
    [OUR_CID, 0, 0, 0, a, b, c, d]
}

struct Clock;

impl TimeSource for Clock {
    fn now(&self) -> SystemTime {
        SystemTime::from_origin(Duration::from_secs(1_800_000_000))
    }
}

// ---- The world ------------------------------------------------------------------

/// The three kinds of packet that hold frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    /// In the clear, for all purposes.
    Initial = 0,
    /// Under the Handshake keys.
    Handshake = 1,
    /// 1-RTT packets.
    Data = 2,
}

/// The bits of an input's first octet.
pub mod setting {
    /// This node dialed. Otherwise the peer did.
    pub const DIALS: u8 = 1;
    /// The session asks, and goes on when an answer comes.
    pub const ASKS: u8 = 2;
    /// This node answers a first packet with Retry.
    pub const RETRY: u8 = 4;
    /// The harness runs the handshake before the first step.
    pub const CONNECTED: u8 = 8;
    /// The peer sends its first flight, too, in one datagram.
    pub const TOGETHER: u8 = 16;
}

/// The kinds of step.
pub mod step {
    /// A datagram as it is.
    pub const DATAGRAM: u8 = 0;
    /// Frames in an Initial packet.
    pub const INITIAL: u8 = 1;
    /// Frames in a Handshake packet.
    pub const HANDSHAKE: u8 = 2;
    /// Frames in a 1-RTT packet.
    pub const DATA: u8 = 3;
    /// Milliseconds that pass, big-endian.
    pub const WAIT: u8 = 4;
    /// An answer to the session: no if the first octet is 0.
    pub const ANSWER: u8 = 5;
    /// This node opens a stream: of one direction if the first octet is odd.
    pub const OPEN: u8 = 6;
    /// It writes: the stream's place in its list, and the octets.
    pub const WRITE: u8 = 7;
    /// It ends a stream.
    pub const FINISH: u8 = 8;
    /// It resets a stream.
    pub const RESET: u8 = 9;
    /// It asks the peer to stop one.
    pub const STOP: u8 = 10;
    /// It reads from a stream, in order if the second octet is even.
    pub const READ: u8 = 11;
    /// It closes the connection.
    pub const CLOSE: u8 = 12;
    /// It changes its keys.
    pub const KEYS: u8 = 13;
    /// The peer changes its keys.
    pub const PEER_KEYS: u8 = 14;
    /// The peer leaves out packet numbers.
    pub const SKIP: u8 = 15;
    /// The peer comes from another port from now on.
    pub const MOVE: u8 = 16;
    /// Frames in a 1-RTT packet that PADDING makes long, so that a few
    /// octets of an input keep a whole datagram.
    pub const LONG_DATA: u8 = 17;
}

/// An endpoint, its connection, and the peer that the input plays.
pub struct World {
    endpoint: Endpoint,
    accept: Option<Arc<ServerConfig>>,
    retry: bool,
    connection: Option<(ConnectionHandle, Connection)>,
    now: Duration,
    port: u16,
    streams: Vec<StreamId>,
    /// The peer's next packet number in each space.
    numbers: [u32; 3],
    key_phase: bool,
    /// The connection ID that the peer's Initial packets go to, and the
    /// token in them.
    first_cid: Vec<u8>,
    token: Vec<u8>,
    /// What happened, by the names of [`DATAGRAM_KINDS`].
    pub kinds: Vec<&'static str>,
    /// Octets that the application read.
    pub read: usize,
    /// The numbers of the last 1-RTT packets that this node sent, the
    /// newest first.
    pub sent: [u32; 16],
}

/// A QUIC integer of variable length (RFC 9000, section 16).
pub fn varint(n: u64) -> Vec<u8> {
    match n {
        0..0x40 => vec![n as u8],
        0x40..0x4000 => (n as u16 | 0x4000).to_be_bytes().to_vec(),
        0x4000..0x4000_0000 => (n as u32 | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (n | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

/// A transport parameter: its number, its length and its octets.
fn parameter(number: u64, value: &[u8]) -> Vec<u8> {
    [&varint(number)[..], &varint(value.len() as u64), value].concat()
}

/// The transport parameters of a peer that means well. `dialed` says that
/// this node dialed it.
fn peer_parameters(dialed: bool) -> Vec<u8> {
    let mut out = parameter(0x0f, &PEER_CID);
    if dialed {
        out.extend(parameter(0x00, &FIRST_CID));
    }
    for (number, value) in [
        (0x01, 30_000),
        (0x04, 1 << 20),
        (0x05, 1 << 18),
        (0x06, 1 << 18),
        (0x07, 1 << 18),
        (0x08, 100),
        (0x09, 100),
    ] {
        out.extend(parameter(number, &varint(value)));
    }
    out
}

/// The windows of the connections here: small, so that an input fills them.
/// The network server's are near these (C29).
pub fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(NewRenoConfig::default()))
        .receive_window(VarInt::from_u32(128 << 10))
        .stream_receive_window(VarInt::from_u32(64 << 10))
        .send_window(128 << 10)
        .max_unacked_packets(128)
        .max_concurrent_bidi_streams(VarInt::from_u32(8))
        .max_concurrent_uni_streams(VarInt::from_u32(8))
        .datagram_receive_buffer_size(None);
    transport
}

impl World {
    /// A world by its setting, with `more` transport parameters of the
    /// peer's after the good ones.
    pub fn new(setting: u8, more: &[u8], transport: TransportConfig) -> Self {
        let dials = setting & setting::DIALS != 0;
        let parameters = [&peer_parameters(dials), more].concat();
        let tls = Arc::new(Tls {
            asks: setting & setting::ASKS != 0,
            parameters: parameters.into(),
        });
        let transport = Arc::new(transport);
        let config =
            EndpointConfig::with_sources(Arc::new(Open), || Box::new(Numbers(0)), Some([7; 32]));
        let accept = (!dials).then(|| {
            let mut config =
                ServerConfig::with_time_source(tls.clone(), Arc::new(Open), Arc::new(Clock));
            config.transport_config(transport.clone());
            Arc::new(config)
        });
        let mut world = Self {
            endpoint: Endpoint::new(Arc::new(config), accept.clone(), true, None),
            accept,
            retry: setting & setting::RETRY != 0,
            connection: None,
            now: Duration::from_secs(1),
            port: 1,
            streams: Vec::new(),
            numbers: [0; 3],
            key_phase: false,
            first_cid: FIRST_CID.to_vec(),
            token: Vec::new(),
            kinds: Vec::new(),
            read: 0,
            sent: [0; 16],
        };
        if dials {
            let mut config = ClientConfig::with_sources(
                tls,
                Arc::new(NoneTokenStore),
                Arc::new(|| ConnectionId::new(&FIRST_CID)),
            );
            config.transport_config(transport);
            let (at, to) = (world.at(), world.peer());
            let connection = world.endpoint.connect(at, config, to, "peer.invalid");
            world.connection = Some(connection.expect("a connection"));
            world.turn();
        }
        if setting & setting::CONNECTED != 0 {
            world.handshake(setting & setting::TOGETHER != 0);
        }
        world
    }

    fn at(&self) -> Instant {
        Instant::from_origin(self.now)
    }

    fn peer(&self) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::LOCALHOST, self.port))
    }

    fn kind(&mut self, kind: &'static str) {
        if !self.kinds.contains(&kind) {
            self.kinds.push(kind);
        }
    }

    /// The good peer's handshake.
    fn handshake(&mut self, together: bool) {
        // CRYPTO, at 0, one octet.
        let crypto = [6, 0, 1, b'x'];
        if together {
            let mut datagram = self.packet(Space::Initial, &crypto);
            datagram.extend(self.packet(Space::Handshake, &crypto));
            self.receive(&datagram);
            self.answer(true);
        } else {
            self.frames(Space::Initial, &crypto);
            if !self.token.is_empty() {
                // After Retry, the client says it again.
                self.frames(Space::Initial, &crypto);
            }
            self.answer(true);
            self.frames(Space::Handshake, &crypto);
        }
        self.answer(true);
        if self.accept.is_none() {
            // HANDSHAKE_DONE.
            self.frames(Space::Data, &[0x1e]);
        }
    }

    /// One step of an input.
    pub fn step(&mut self, kind: u8, octets: &[u8]) {
        let number = |i: usize| octets.get(i).copied().unwrap_or_default();
        match kind {
            step::DATAGRAM => self.receive(octets),
            step::INITIAL => self.frames(Space::Initial, octets),
            step::HANDSHAKE => self.frames(Space::Handshake, octets),
            step::DATA => self.frames(Space::Data, octets),
            step::LONG_DATA => {
                let mut frames = octets.to_vec();
                frames.resize(octets.len().max(1100), 0);
                self.frames(Space::Data, &frames);
            }
            step::WAIT => {
                let ms = octets.iter().take(3).fold(0, |n, o| n << 8 | u64::from(*o));
                self.wait(Duration::from_millis(ms));
            }
            step::ANSWER => self.answer(number(0) != 0),
            step::KEYS => {
                if let Some((_, connection)) = &mut self.connection {
                    connection.force_key_update();
                }
            }
            step::PEER_KEYS => self.key_phase ^= true,
            step::SKIP => {
                let space = usize::from(number(0)) % 3;
                self.numbers[space] = self.numbers[space].saturating_add(number(1).into());
            }
            step::MOVE => self.port = 1 + u16::from(number(0)),
            _ => self.application(kind, number(0), octets.get(1..).unwrap_or_default()),
        }
        self.turn();
        self.check_kept();
    }

    fn application(&mut self, kind: u8, which: u8, octets: &[u8]) {
        let Some((_, connection)) = &mut self.connection else {
            return;
        };
        if kind == step::CLOSE {
            let reason = Bytes::copy_from_slice(octets);
            connection.close(Instant::from_origin(self.now), which.into(), reason);
            return;
        }
        if kind == step::OPEN {
            let dir = if which & 1 == 0 { Dir::Bi } else { Dir::Uni };
            self.streams.extend(connection.streams().open(dir));
            return;
        }
        let Some(&id) = self.streams.get(usize::from(which)) else {
            return;
        };
        let ours = id.initiator() == connection.side();
        let (sends, receives) = (ours || id.dir() == Dir::Bi, !ours || id.dir() == Dir::Bi);
        match kind {
            step::WRITE if sends => {
                let _ = connection.send_stream(id).write(octets);
            }
            step::FINISH if sends => {
                let _ = connection.send_stream(id).finish();
            }
            step::RESET if sends => {
                let _ = connection.send_stream(id).reset(5u32.into());
            }
            step::STOP if receives => {
                let _ = connection.recv_stream(id).stop(6u32.into());
            }
            step::READ if receives => {
                let ordered = octets.first().is_none_or(|o| o & 1 == 0);
                let mut stream = connection.recv_stream(id);
                if let Ok(mut chunks) = stream.read(ordered) {
                    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                        self.read += chunk.bytes.len();
                    }
                    let _ = chunks.finalize();
                }
            }
            _ => {}
        }
    }

    fn answer(&mut self, yes: bool) {
        let at = self.at();
        if let Some((_, connection)) = &mut self.connection {
            let session = connection.crypto_session().handshake_data();
            let asking = session.is_some_and(|d| d.downcast::<bool>().is_ok_and(|a| *a));
            connection.handshake_answer(at, Box::new(yes));
            if asking {
                self.kind(if yes { "answered" } else { "refused" });
            }
        }
        self.turn();
    }

    /// Time passes, and timers go off.
    fn wait(&mut self, by: Duration) {
        let end = self.now + by;
        for _ in 0..QUIET_TURNS {
            let timer = self.timer().filter(|at| *at <= end);
            self.now = self.now.max(timer.unwrap_or(end));
            let at = self.at();
            if let Some((_, connection)) = &mut self.connection {
                connection.handle_timeout(at);
            }
            self.turn();
            if timer.is_none() {
                return;
            }
        }
        panic!("timers without end");
    }

    fn timer(&mut self) -> Option<Duration> {
        let (_, connection) = self.connection.as_mut()?;
        connection.poll_timeout().map(Instant::since_origin)
    }

    /// A packet of the peer's with these frames (RFC 9000, section 17).
    pub fn packet(&mut self, space: Space, frames: &[u8]) -> Vec<u8> {
        let number = self.numbers[space as usize];
        self.numbers[space as usize] = number.saturating_add(1);
        let number = number.to_be_bytes();
        let mut frames = frames.to_vec();
        // Short packets have no room for the header's sample.
        frames.resize(frames.len().max(4), 0);
        let mut packet = match space {
            Space::Data => {
                let mut packet = vec![0x43 | u8::from(self.key_phase) << 2];
                packet.extend(our_cid(0));
                packet
            }
            _ => {
                let initial = space == Space::Initial;
                let to = if initial && self.accept.is_some() {
                    self.first_cid.clone()
                } else {
                    our_cid(0).to_vec()
                };
                let mut packet = vec![if initial { 0xc3 } else { 0xe3 }, 0, 0, 0, 1];
                packet.push(to.len() as u8);
                packet.extend(to);
                packet.push(PEER_CID.len() as u8);
                packet.extend(PEER_CID);
                if initial {
                    packet.extend(varint(self.token.len() as u64));
                    packet.extend(&self.token);
                    // A first packet fills its datagram.
                    let length = packet.len() + 2 + 4 + TAG.len();
                    frames.resize(frames.len().max(1200 - length.min(1200)), 0);
                }
                let length = 4 + frames.len() + TAG.len();
                packet.extend(varint(length as u64));
                packet
            }
        };
        packet.extend(number);
        packet.extend(frames);
        packet.extend(TAG);
        packet
    }

    /// The peer sends these frames in one packet.
    pub fn frames(&mut self, space: Space, frames: &[u8]) {
        let packet = self.packet(space, frames);
        self.receive(&packet);
    }

    /// A datagram comes.
    pub fn receive(&mut self, datagram: &[u8]) {
        let (at, from) = (self.at(), self.peer());
        let mut out = Vec::new();
        match self
            .endpoint
            .handle(at, from, None, None, datagram.into(), &mut out)
        {
            None => {}
            Some(DatagramEvent::Response(transmit)) => {
                // A stateless reset is an octet shorter than what came, or
                // more, however long that was. And nothing here helps an
                // attacker who writes somebody else's address on a packet
                // (RFC 9000, section 8).
                let most = MTU.max(datagram.len() - 1).min(3 * datagram.len());
                assert!((1..=most).contains(&transmit.size), "{}", transmit.size);
                self.kind("stateless-response");
            }
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                let (known, connection) = self.connection.as_mut().expect("a known connection");
                assert_eq!(*known, handle);
                connection.handle_event(event);
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                if self.connection.is_some() {
                    self.endpoint.ignore(incoming);
                    self.kind("second-connection");
                } else if self.retry && !incoming.remote_address_validated() {
                    let transmit = self.endpoint.retry(incoming, &mut out).expect("a retry");
                    self.take_retry(&out[..transmit.size]);
                    self.kind("retried");
                } else {
                    let accept = self.accept.clone();
                    match self.endpoint.accept(incoming, at, &mut out, accept) {
                        Ok(connection) => self.connection = Some(connection),
                        Err(e) => {
                            assert!(e.response.is_none_or(|t| t.size <= out.len()));
                            self.lost(&e.cause);
                        }
                    }
                }
            }
        }
        self.turn();
    }

    /// The peer takes what it needs from this node's Retry packet.
    fn take_retry(&mut self, packet: &[u8]) {
        let rest = &packet[5..];
        let (_, rest) = rest[1..].split_at(rest[0].into());
        let (cid, rest) = rest[1..].split_at(rest[0].into());
        self.first_cid = cid.to_vec();
        self.token = rest[..rest.len() - TAG.len()].to_vec();
    }

    fn lost(&mut self, reason: &ConnectionError) {
        self.kind(match reason {
            ConnectionError::VersionMismatch => "version-mismatch",
            ConnectionError::TransportError(e) => code(e),
            ConnectionError::ConnectionClosed(_) => "closed-by-the-peer",
            ConnectionError::ApplicationClosed(_) => "closed-by-its-application",
            ConnectionError::Reset => "reset",
            ConnectionError::TimedOut => "timed-out",
            ConnectionError::LocallyClosed => "closed-here",
            ConnectionError::CidsExhausted => "ids-exhausted",
        });
    }

    /// Everything that is to be done now.
    fn turn(&mut self) {
        let at = self.at();
        for _ in 0..TURNS {
            let Some((handle, connection)) = &mut self.connection else {
                return;
            };
            while let Some(event) = connection.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(*handle, event) {
                    connection.handle_event(event);
                }
            }
            let mut packet = Vec::new();
            let sent = connection.poll_transmit(at, 1, &mut packet);
            if let Some(transmit) = &sent {
                assert!((1..=MTU).contains(&transmit.size), "{}", transmit.size);
                assert_eq!(transmit.size, packet.len());
                if let Some(number) = packet_number(&packet, self.sent[0]) {
                    self.sent.rotate_right(1);
                    self.sent[0] = number;
                }
            }
            let event = connection.poll();
            let done = sent.is_none() && event.is_none();
            match event {
                Some(Event::Connected) => self.kind("connected"),
                Some(Event::ConnectionLost { reason }) => self.lost(&reason),
                Some(Event::Stream(_)) => self.kind("stream-event"),
                _ => {}
            }
            self.accept_streams();
            if done {
                return;
            }
        }
        panic!("a step without end");
    }

    fn accept_streams(&mut self) {
        if let Some((_, connection)) = &mut self.connection {
            for dir in [Dir::Bi, Dir::Uni] {
                while let Some(id) = connection.streams().accept(dir) {
                    self.streams.push(id);
                }
            }
        }
    }

    /// The peer is silent from now on. The connection ends by itself, and
    /// the endpoint forgets it.
    pub fn end(&mut self) {
        for _ in 0..QUIET_TURNS {
            let Some(at) = self.timer() else { break };
            self.now = self.now.max(at);
            let at = self.at();
            if let Some((_, connection)) = &mut self.connection {
                connection.handle_timeout(at);
            }
            self.turn();
        }
        let over = |(_, connection): &(_, Connection)| connection.is_drained();
        assert!(self.connection.as_ref().is_none_or(over), "still there");
        assert_eq!(self.endpoint.open_connections(), 0);
    }

    /// What the connection keeps of its peer's data.
    pub fn stats(&self) -> ConnectionStats {
        let stats = self.connection.as_ref().map(|(_, c)| c.stats());
        stats.unwrap_or_default()
    }

    /// The place of the newest stream in that list.
    pub fn newest(&self) -> u8 {
        u8::try_from(self.streams.len().saturating_sub(1)).unwrap_or(u8::MAX)
    }

    /// Where a stream stands in the list that [`step::READ`] and its like
    /// take a place of.
    pub fn place(&self, id: u64) -> Option<u8> {
        let place = self.streams.iter().position(|s| u64::from(*s) == id)?;
        u8::try_from(place).ok()
    }

    /// The limits for what is kept hold for all streams together, and
    /// keeping them doesn't cost much time. So do those for this node's own
    /// packets that the peer hasn't acknowledged.
    fn check_kept(&self) {
        let stats = self.stats();
        let own = stats.unacknowledged;
        assert!(own.ack_eliciting <= REMEMBERED.0, "{own:?}");
        assert!(own.others <= REMEMBERED.1, "{own:?}");
        let kept = stats.reassembly;
        assert!(kept.chunks <= PIECES, "{} pieces", kept.chunks);
        assert!(kept.waste <= WASTE, "{} wasted octets", kept.waste);
        // The first windows may be copied before much more has come.
        let most = COPIES * stats.udp_rx.bytes + 128 * KIB as u64;
        assert!(kept.copied <= most, "{} copied octets", kept.copied);
    }

    /// Whether the connection is established and open.
    pub fn is_open(&self) -> bool {
        let open = |(_, c): &(_, Connection)| !c.is_closed() && !c.is_handshaking();
        self.connection.as_ref().is_some_and(open)
    }
}

/// The number of the 1-RTT packet at a datagram's start, if one stands
/// there. It comes after `last`, whose upper octets it shares or follows.
fn packet_number(datagram: &[u8], last: u32) -> Option<u32> {
    if datagram[0] & 0x80 != 0 {
        return None;
    }
    let length = usize::from(datagram[0] & 3) + 1;
    let number = datagram.get(1 + PEER_CID.len()..)?.get(..length)?;
    let low = number.iter().fold(0, |n, o| n << 8 | u32::from(*o));
    let step = 1_u32.checked_shl(8 * length as u32).unwrap_or(0);
    let number = last & 0_u32.wrapping_sub(step) | low;
    Some(if number < last {
        number.wrapping_add(step)
    } else {
        number
    })
}

/// The name of an error that this node ended a connection with.
fn code(e: &TransportError) -> &'static str {
    match u64::from(e.code) {
        // quinn's word for too many gaps in a stream.
        0x1 => "too-many-gaps",
        0x2 => "refused-by-the-endpoint",
        0x3 => "flow-control",
        0x4 => "stream-limit",
        0x5 => "stream-state",
        0x6 => "final-size",
        0x7 => "frame-encoding",
        0x8 => "transport-parameter",
        0x9 => "connection-id-limit",
        0xa => "protocol-violation",
        0xb => "invalid-token",
        0xd => "crypto-buffer",
        0xe => "key-update",
        0x100..0x200 => "tls",
        _ => "another-error",
    }
}

// ---- The target -----------------------------------------------------------------

/// How a connection went, and each error that a peer can make this node end
/// it with. `another-error` isn't here: no peer can cause it.
pub const DATAGRAM_KINDS: &[&str] = &[
    "nothing",
    "stateless-response",
    "second-connection",
    "retried",
    "answered",
    "refused",
    "connected",
    "stream-event",
    "closed-by-the-peer",
    "closed-by-its-application",
    "reset",
    "timed-out",
    "version-mismatch",
    "too-many-gaps",
    "flow-control",
    "stream-limit",
    "stream-state",
    "final-size",
    "frame-encoding",
    "transport-parameter",
    "connection-id-limit",
    "protocol-violation",
    "crypto-buffer",
    "key-update",
    "tls",
];

fn play(data: &[u8]) -> Vec<&'static str> {
    let Some((&setting, rest)) = data.split_first() else {
        return vec!["nothing"];
    };
    let (&length, rest) = rest.split_first().unwrap_or((&0, &[]));
    let (more, mut rest) = rest.split_at(rest.len().min(length.into()));
    let mut world = World::new(setting, more, transport());
    while let [kind, a, b, after @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*a, *b])).min(after.len());
        let (octets, after) = after.split_at(length);
        world.step(*kind, octets);
        rest = after;
    }
    world.end();
    if world.kinds.is_empty() {
        world.kinds.push("nothing");
    }
    world.kinds
}

/// `quic-datagram`'s entry.
pub fn datagram(data: &[u8]) {
    let _ = play(data);
}

/// The kinds that an input reaches.
pub fn datagram_kinds(data: &[u8]) -> Vec<&'static str> {
    play(data)
}

/// An input: a setting, more transport parameters, and steps.
pub fn input(setting: u8, more: &[u8], steps: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = vec![setting, more.len() as u8];
    out.extend(more);
    for (kind, octets) in steps {
        out.push(*kind);
        out.extend((octets.len() as u16).to_be_bytes());
        out.extend(*octets);
    }
    out
}

/// A STREAM frame with an offset, a length and maybe an end.
pub fn stream_frame(id: u64, offset: u64, octets: &[u8], fin: bool) -> Vec<u8> {
    let length = varint(octets.len() as u64);
    let head = [&varint(id)[..], &varint(offset), &length].concat();
    [&[0x0e | u8::from(fin)], &head[..], octets].concat()
}

/// A few of each sort, and one for each kind.
pub fn datagram_seeds() -> Vec<(String, Vec<u8>)> {
    use setting::{ASKS, CONNECTED, DIALS, RETRY, TOGETHER};
    use step::*;

    const CRYPTO: &[u8] = &[6, 0, 1, b'x'];
    let version = |to: &[u8], from: &[u8], versions: &[u8]| {
        let ids = [&[to.len() as u8], to, &[from.len() as u8], from].concat();
        [&[0x80, 0, 0, 0, 0], &ids[..], versions].concat()
    };
    let hello = |version: u8| {
        let mut world = World::new(0, &[], transport());
        let mut packet = world.packet(Space::Initial, CRYPTO);
        packet[4] = version;
        packet
    };
    let stream = |id, offset, octets: &[u8], fin| stream_frame(id, offset, octets, fin);
    let frame = |parts: &[u64]| parts.iter().flat_map(|n| varint(*n)).collect::<Vec<u8>>();
    let new_id = |sequence: u64, retire: u64| {
        let mut frame = frame(&[0x18, sequence, retire]);
        frame.push(8);
        frame.extend([sequence as u8 | 0x80; 8]);
        frame.extend([sequence as u8; 16]);
        frame
    };
    let mut seeds: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("no-steps", input(0, &[], &[])),
        ("noise", input(0, &[], &[(DATAGRAM, &[0x41; 60])])),
        // Raw datagrams, which the fuzzer can change freely.
        ("raw-hello", input(0, &[], &[(DATAGRAM, &hello(1))])),
        ("raw-other-version", input(0, &[], &[(DATAGRAM, &hello(9))])),
        (
            "raw-versions",
            input(
                DIALS,
                &[],
                &[(DATAGRAM, &version(&our_cid(0), &FIRST_CID, &[0, 0, 0, 9]))],
            ),
        ),
        (
            "raw-reset",
            input(
                DIALS | CONNECTED,
                &parameter(0x02, &[0x77; 16]),
                &[(DATAGRAM, &[&[0x41; 40][..], &[0x77; 16]].concat())],
            ),
        ),
        (
            "raw-short-unknown",
            input(0, &[], &[(DATAGRAM, &[&[0x41], &[9; 80][..]].concat())]),
        ),
        (
            "raw-short-unknown-and-long",
            input(0, &[], &[(DATAGRAM, &[0x41; 3000])]),
        ),
        // Handshakes.
        (
            "steps",
            input(0, &[], &[(INITIAL, CRYPTO), (HANDSHAKE, CRYPTO)]),
        ),
        (
            "steps-dialed",
            input(DIALS, &[], &[(INITIAL, CRYPTO), (HANDSHAKE, CRYPTO)]),
        ),
        (
            "asked",
            input(
                ASKS,
                &[],
                &[
                    (INITIAL, CRYPTO),
                    (WAIT, &[0x3a, 0x98]),
                    (ANSWER, &[1]),
                    (HANDSHAKE, CRYPTO),
                    (ANSWER, &[1]),
                ],
            ),
        ),
        (
            "asked-and-refused",
            input(
                ASKS | DIALS,
                &[],
                &[
                    (INITIAL, CRYPTO),
                    (ANSWER, &[1]),
                    (HANDSHAKE, CRYPTO),
                    (ANSWER, &[0]),
                    (ANSWER, &[1]),
                ],
            ),
        ),
        (
            "asked-and-closed",
            input(
                ASKS,
                &[],
                &[(INITIAL, CRYPTO), (CLOSE, &[1]), (ANSWER, &[1])],
            ),
        ),
        ("retry", input(RETRY | CONNECTED, &[], &[])),
        ("together", input(CONNECTED | TOGETHER, &[], &[])),
        ("second-hello", {
            let mut other = hello(1);
            other[6..14].fill(0xc1);
            input(CONNECTED, &[], &[(DATAGRAM, &other)])
        }),
        (
            "crypto-far",
            input(0, &[], &[(INITIAL, &[6, 0xc0, 0, 0, 0, 0, 1, 0, 0, 1, 1])]),
        ),
        (
            "ping-alone",
            input(DIALS | CONNECTED, &[], &[(WAIT, &[1, 0]), (DATA, &[1])]),
        ),
    ];
    let connected = |more: &[u8], steps: &[(u8, &[u8])]| input(CONNECTED, more, steps);
    // Packets of 200 octets with a gap after each, in this many streams.
    let with_gaps = |streams: u64, packets: u64| {
        let piece = |n: u64| stream(4 * (n % streams), 1 + 2 * (n / streams), b"x", false);
        let packets: Vec<Vec<u8>> = (0..packets)
            .map(|p| (0..200).flat_map(|i| piece(200 * p + i)).collect())
            .collect();
        let steps: Vec<(u8, &[u8])> = packets.iter().map(|p| (DATA, &p[..])).collect();
        connected(&[], &steps)
    };
    seeds.extend([
        // Streams.
        (
            "echo",
            connected(
                &[],
                &[
                    (DATA, &stream(0, 0, b"hello", true)),
                    (READ, &[0, 0]),
                    (WRITE, b"\0hello"),
                    (FINISH, &[0]),
                    (DATA, &frame(&[2, 1, 0, 0, 1])),
                ],
            ),
        ),
        (
            "out-of-order",
            connected(
                &[],
                &[
                    (DATA, &stream(2, 5, b"world", true)),
                    (READ, &[0, 1]),
                    (DATA, &stream(2, 0, b"hello", false)),
                    (READ, &[0, 1]),
                ],
            ),
        ),
        (
            "opened-here",
            connected(
                &[],
                &[
                    (OPEN, &[0]),
                    (OPEN, &[1]),
                    (WRITE, &[&[0], &[7; 3000][..]].concat()),
                    (WRITE, b"\x01one way"),
                    (FINISH, &[1]),
                    (RESET, &[0]),
                    (WAIT, &[2, 0]),
                    (DATA, &frame(&[5, 1, 9])),
                ],
            ),
        ),
        (
            "peer-resets",
            connected(
                &[],
                &[
                    (DATA, &stream(0, 0, b"hel", false)),
                    (DATA, &frame(&[4, 0, 7, 5])),
                    (DATA, &frame(&[4, 0, 7, 5])),
                    (READ, &[0, 0]),
                    (STOP, &[0]),
                ],
            ),
        ),
        (
            "stopped-here",
            connected(
                &[],
                &[
                    (DATA, &stream(0, 0, b"hel", false)),
                    (STOP, &[0]),
                    (DATA, &stream(0, 3, b"lo", true)),
                ],
            ),
        ),
        (
            "over-the-window",
            connected(&[], &[(DATA, &stream(0, 1 << 17, b"x", false))]),
        ),
        (
            "too-many-streams",
            connected(&[], &[(DATA, &stream(400, 0, b"x", false))]),
        ),
        (
            "a-stream-of-ours",
            connected(&[], &[(DATA, &stream(1, 0, b"x", false))]),
        ),
        (
            "two-ends",
            connected(
                &[],
                &[
                    (DATA, &stream(0, 0, b"hello", true)),
                    (DATA, &stream(0, 5, b"more", true)),
                ],
            ),
        ),
        // Upstream's e533a3fd.
        (
            "an-end-before-the-data",
            connected(
                &[],
                &[
                    (DATA, &stream(0, 10, b"hello", false)),
                    (DATA, &stream(0, 0, b"he", true)),
                    (DATA, &frame(&[4, 0, 7, 2])),
                ],
            ),
        ),
        // The other frames.
        ("unknown-frame", connected(&[], &[(DATA, &[0x3f])])),
        (
            "cut-frame",
            connected(&[], &[(DATA, &[1, 1, 1, 1, 0x0e, 0])]),
        ),
        ("no-frame", connected(&[], &[(DATA, &[])])),
        (
            "ack-of-nothing",
            connected(&[], &[(DATA, &frame(&[2, 90, 0, 0, 0]))]),
        ),
        (
            "ack-with-gaps",
            connected(
                &[],
                &[
                    (OPEN, &[0]),
                    (WRITE, &[&[0], &[7; 9000][..]].concat()),
                    (DATA, &frame(&[2, 6, 0, 1, 0, 1, 1])),
                    (DATA, &frame(&[3, 6, 0, 0, 6, 1, 1, 1])),
                ],
            ),
        ),
        (
            "limits-raised",
            connected(
                &[],
                &[(
                    DATA,
                    &frame(&[
                        0x10,
                        1 << 30,
                        0x11,
                        0,
                        1 << 30,
                        0x12,
                        200,
                        0x13,
                        200,
                        0x14,
                        9,
                        0x15,
                        0,
                        9,
                        0x16,
                        9,
                        0x17,
                        9,
                    ]),
                )],
            ),
        ),
        ("new-ids", {
            let ids = [new_id(1, 0), new_id(2, 1), new_id(3, 3)].concat();
            connected(&[], &[(DATA, &ids), (WAIT, &[4, 0]), (OPEN, &[0])])
        }),
        ("too-many-ids", {
            let ids: Vec<u8> = (1..12).flat_map(|n| new_id(n, 0)).collect();
            connected(&[], &[(DATA, &ids)])
        }),
        (
            "retired-ids",
            connected(
                &[],
                &[(DATA, &frame(&[0x19, 1])), (DATA, &frame(&[0x19, 99]))],
            ),
        ),
        ("moved", {
            let challenge = [0x1a, 1, 2, 3, 4, 5, 6, 7, 8];
            connected(
                &[],
                &[
                    (DATA, &new_id(1, 0)),
                    (MOVE, &[9]),
                    (DATA, &challenge),
                    (WAIT, &[1, 0]),
                    (DATA, &[0x1b, 1, 2, 3, 4, 5, 6, 7, 8]),
                    (WAIT, &[40, 0]),
                ],
            )
        }),
        (
            "token",
            input(DIALS | CONNECTED, &[], &[(DATA, &[7, 3, 1, 2, 3])]),
        ),
        ("token-to-a-server", connected(&[], &[(DATA, &[7, 1, 1])])),
        (
            "datagram-frame",
            connected(&[], &[(DATA, &[0x31, 2, 1, 2])]),
        ),
        (
            "closed",
            connected(&[], &[(DATA, &[0x1c, 0x0a, 0, 1, b'x'])]),
        ),
        (
            "closed-by-the-application",
            connected(&[], &[(DATA, &[0x1d, 5, 1, b'x']), (WAIT, &[8, 0])]),
        ),
        (
            "closed-by-the-first-packet",
            input(0, &[], &[(INITIAL, &[0x1c, 2, 0, 0])]),
        ),
        (
            "closed-here",
            connected(&[], &[(CLOSE, b"\x07bye"), (DATA, &[1]), (DATA, &[1])]),
        ),
        // Keys and numbers.
        (
            "peer-changes-keys",
            connected(
                &[],
                &[
                    (DATA, &[1]),
                    (PEER_KEYS, &[]),
                    (DATA, &[1]),
                    (WAIT, &[9, 0]),
                    (PEER_KEYS, &[]),
                    (DATA, &[1]),
                ],
            ),
        ),
        ("peer-changes-keys-at-once", {
            // Before this node acknowledged the first change.
            let mut world = World::new(CONNECTED, &[], transport());
            let mut packets = Vec::new();
            for phase in [true, false] {
                world.key_phase = phase;
                packets.push(world.packet(Space::Data, &[0; 8]));
            }
            connected(&[], &[(DATAGRAM, &packets[0]), (DATAGRAM, &packets[1])])
        }),
        (
            "keys-changed-here",
            connected(
                &[],
                &[
                    (KEYS, &[]),
                    (DATA, &[1]),
                    (PEER_KEYS, &[]),
                    (DATA, &frame(&[2, 1, 0, 0, 1])),
                ],
            ),
        ),
        (
            "numbers-left-out",
            connected(
                &[],
                &[
                    (SKIP, &[2, 200]),
                    (DATA, &[1]),
                    (SKIP, &[2, 3]),
                    (DATA, &[1]),
                    (WAIT, &[1, 0]),
                ],
            ),
        ),
        // Transport parameters: twice the same, one that is too small, an
        // unknown one, and other limits.
        (
            "a-parameter-twice",
            connected(&parameter(0x01, &varint(5)), &[]),
        ),
        (
            "a-small-payload",
            connected(&parameter(0x03, &varint(100)), &[]),
        ),
        (
            "an-unknown-parameter",
            connected(&parameter(0x3f, b"??"), &[(DATA, &[1])]),
        ),
        (
            "a-preferred-address",
            input(DIALS | CONNECTED, &parameter(0x0d, &[1; 49]), &[]),
        ),
        ("a-cut-parameter", connected(&[0x03, 0x40], &[])),
        // The costliest: as many gaps as a connection takes before it
        // compacts, and one packet more. In 8 streams the limit is the same.
        ("gaps", with_gaps(1, 5)),
        ("too-many-gaps", with_gaps(1, 6)),
        ("gaps-in-all-streams", with_gaps(8, 5)),
        ("too-many-gaps-in-all-streams", with_gaps(8, 6)),
        // Compacted for the packets that single octets keep, not for their
        // number; and then the stream becomes one piece and is read.
        ("wasteful", {
            let mut packets: Vec<Vec<u8>> = (0..36)
                .map(|n| stream(4 * (n % 8), 1 + n / 8, b"x", false))
                .collect();
            packets.extend((0..8).map(|n| stream(4 * n, 0, b"x", true)));
            let mut steps: Vec<(u8, &[u8])> = packets.iter().map(|p| (LONG_DATA, &p[..])).collect();
            steps.extend([(READ, &[0, 0][..]), (READ, &[1, 1])]);
            connected(&[], &steps)
        }),
    ]);
    let named = seeds.into_iter().map(|(name, seed)| (name.into(), seed));
    named.collect()
}

/// `quic-datagram`'s dictionary: the frames' first octets with the usual
/// streams, headers, and limits of integers.
pub fn datagram_dict() -> Vec<Vec<u8>> {
    let mut words = vec![
        our_cid(0).to_vec(),
        our_cid(1).to_vec(),
        FIRST_CID.to_vec(),
        PEER_CID.to_vec(),
        TAG.to_vec(),
        vec![0xc3, 0, 0, 0, 1],
        vec![0xe3, 0, 0, 0, 1],
        vec![0xf0, 0, 0, 0, 1],
        vec![0x80, 0, 0, 0, 0],
        vec![6, 0, 1],
        vec![0x3f, 0xff],
    ];
    for n in [
        63,
        64,
        16_383,
        16_384,
        (1 << 16) - 1,
        1 << 17,
        (1 << 62) - 1,
    ] {
        words.push(varint(n));
    }
    for id in 0..4 {
        for kind in [0x04, 0x05, 0x08, 0x0e, 0x0f, 0x11, 0x15] {
            words.push(vec![kind, id]);
        }
    }
    for kind in [
        2, 3, 7, 0x10, 0x12, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x40,
    ] {
        words.push(vec![kind]);
    }
    words
}
