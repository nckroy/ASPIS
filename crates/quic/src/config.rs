// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! quinn's configurations.
//!
//! quinn takes randomness and the time from its caller here, since it has
//! no `std` to take them from. **Every seed must be fresh from the entropy
//! service, and used once** (ADR 0069, rule 3). quinn stretches one of them
//! with a generator of its own, ChaCha, for the gaps between packet numbers
//! and its tokens' keys: that isn't `aspis-crypto`'s, and nothing of it is a
//! key but a token's.
//!
//! **Every limit of a connection is a constant of this module.** A peer can
//! make a node keep what these allow, so the network server's heap is set
//! from what they cost (`fuzz/gate`'s `quic_heap`, `fuzz/quinn-oracle`'s
//! `heap`). None is stored or sent as a promise, so each may change in any
//! release.

use alloc::{boxed::Box, sync::Arc};

use quinn_proto::congestion::NewRenoConfig;
use quinn_proto::time::Duration;
use quinn_proto::{
    ClientConfig, ConnectionId, ConnectionIdGenerator, EndpointConfig, IdleTimeout,
    MtuDiscoveryConfig, NoneTokenStore, ServerConfig, TimeSource, TransportConfig, VarInt,
};
use zeroize::Zeroizing;

use crate::handshake::{Identity, MAX_HANDSHAKE_OCTETS};
use crate::seed::expand;
use crate::session::{Client, EndpointKey, Seed, Server};

/// The length of the connection IDs that this node picks.
const CID_LEN: usize = 8;
/// The length of the first one a client uses for a server that it doesn't
/// know yet.
const FIRST_CID_LEN: usize = 20;

/// The streams that a peer may have open at once, in both directions.
pub const STREAMS_BOTH_WAYS: u32 = 32;
/// The streams that a peer may have open at once, from it to this node.
pub const STREAMS_ONE_WAY: u32 = 8;
/// The octets that a peer may send on one stream before they are read.
pub const STREAM_WINDOW: u32 = 64 * 1024;
/// The octets that a peer may send on all streams before they are read.
pub const CONNECTION_WINDOW: u32 = 128 * 1024;
/// The octets that this node keeps for each peer until they have arrived.
pub const SEND_WINDOW: u64 = 128 * 1024;
/// The packets that may wait until the peer says that they have come. Each is
/// remembered, however short it is. 128 KiB are at most 110 whole ones, so
/// this holds back only very many short ones.
pub const UNACKNOWLEDGED_PACKETS: usize = 128;
/// A connection on which nothing comes for this long is over. The peer's
/// may be shorter, and then holds.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a connection that has to stay is kept alive. quinn has one
/// setting for a connection's whole life, so it is off there, and the caller
/// sends a PING when it wants one.
pub const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// The longest datagram that every path takes (RFC 9000, section 14).
pub const FIRST_DATAGRAM: u16 = 1200;
/// The longest datagram that is probed for, and that a peer may send: what
/// an Ethernet frame holds after IPv6 and UDP.
pub const LONGEST_DATAGRAM: u16 = 1452;
/// First packets that wait until the caller has decided on them. It decides
/// at once, so there is one.
pub const WAITING_FIRST_PACKETS: usize = 1;
/// The octets of a client's further packets that are kept in the meantime.
pub const WAITING_OCTETS: u64 = 0;

/// The randomness of one endpoint.
pub struct EndpointSeeds {
    /// quinn's own generator.
    pub generator: Zeroizing<[u8; 32]>,
    /// The connection IDs.
    pub connection_ids: Zeroizing<[u8; 32]>,
    /// The key of stateless resets.
    pub reset_key: Zeroizing<[u8; 32]>,
}

/// An endpoint's configuration. Make a new one, with new seeds, for each
/// endpoint.
pub fn endpoint(seeds: EndpointSeeds) -> EndpointConfig {
    let EndpointSeeds {
        generator,
        connection_ids,
        reset_key,
    } = seeds;
    let mut config = EndpointConfig::with_sources(
        Arc::new(EndpointKey::new(reset_key)),
        move || {
            Box::new(ConnectionIds {
                seed: connection_ids.clone(),
                next: 0,
            })
        },
        Some(*generator),
    );
    // It is refused below 1,200, which the constant isn't.
    let _ = config.max_udp_payload_size(LONGEST_DATAGRAM);
    config
}

/// Connection IDs that nobody can tell from random ones, so they give away
/// nothing about the node or about each other.
struct ConnectionIds {
    seed: Zeroizing<[u8; 32]>,
    next: u64,
}

impl ConnectionIdGenerator for ConnectionIds {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut id = [0; CID_LEN];
        expand(
            b"ASPIS aspis-quic connection ID v1",
            &self.seed,
            self.next,
            &mut id,
        );
        self.next = self.next.wrapping_add(1);
        ConnectionId::new(&id)
    }
    fn cid_len(&self) -> usize {
        CID_LEN
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// What every connection has: NewReno, the simplest congestion control; the
/// limits above; room for a whole handshake; and no datagram frames.
pub fn transport() -> TransportConfig {
    let mut probing = MtuDiscoveryConfig::default();
    probing.upper_bound(LONGEST_DATAGRAM);
    let idle = IdleTimeout::from(VarInt::from_u32(IDLE_TIMEOUT.as_millis() as u32));
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(NewRenoConfig::default()))
        .crypto_buffer_size(MAX_HANDSHAKE_OCTETS)
        .max_concurrent_bidi_streams(VarInt::from_u32(STREAMS_BOTH_WAYS))
        .max_concurrent_uni_streams(VarInt::from_u32(STREAMS_ONE_WAY))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW))
        .send_window(SEND_WINDOW)
        .max_unacked_packets(UNACKNOWLEDGED_PACKETS)
        .max_idle_timeout(Some(idle))
        .keep_alive_interval(None)
        .initial_mtu(FIRST_DATAGRAM)
        .min_mtu(FIRST_DATAGRAM)
        .mtu_discovery_config(Some(probing))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    transport
}

/// The configuration of one connection that this node opens.
pub fn client(
    identity: Arc<Identity>,
    seed: Zeroizing<[u8; 32]>,
    transport: Arc<TransportConfig>,
) -> ClientConfig {
    let mut id = [0; FIRST_CID_LEN];
    expand(
        b"ASPIS aspis-quic first connection ID v1",
        &seed,
        0,
        &mut id,
    );
    let mut config = ClientConfig::with_sources(
        Arc::new(Client::new(identity, Seed::new(seed))),
        Arc::new(NoneTokenStore),
        Arc::new(move || ConnectionId::new(&id)),
    );
    config.transport_config(transport);
    config
}

/// The configuration of an endpoint that is dialed. It can read a first
/// packet and answer with Retry. To accept a connection takes [`accept`].
///
/// `clock` gives the time that tokens carry. Only this run of the endpoint
/// reads them, so it need not be the date.
pub fn listen(
    identity: Arc<Identity>,
    token_key: Arc<EndpointKey>,
    clock: Arc<dyn TimeSource>,
    transport: Arc<TransportConfig>,
) -> ServerConfig {
    server(Server::listen(identity), token_key, clock, transport)
}

/// The configuration of one connection that this node accepts.
pub fn accept(
    identity: Arc<Identity>,
    seed: Zeroizing<[u8; 32]>,
    token_key: Arc<EndpointKey>,
    clock: Arc<dyn TimeSource>,
    transport: Arc<TransportConfig>,
) -> ServerConfig {
    let server_side = Server::accept(identity, Seed::new(seed));
    server(server_side, token_key, clock, transport)
}

fn server(
    tls: Server,
    token_key: Arc<EndpointKey>,
    clock: Arc<dyn TimeSource>,
    transport: Arc<TransportConfig>,
) -> ServerConfig {
    let mut config = ServerConfig::with_time_source(Arc::new(tls), token_key, clock);
    config
        .transport_config(transport)
        .migration(true)
        .max_incoming(WAITING_FIRST_PACKETS)
        .incoming_buffer_size(WAITING_OCTETS)
        .incoming_buffer_size_total(WAITING_OCTETS);
    config
}
