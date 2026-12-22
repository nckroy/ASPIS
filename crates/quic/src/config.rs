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
//! The limits of a connection, such as its windows, are the caller's to add
//! to [`transport`].

use alloc::{boxed::Box, sync::Arc};

use quinn_proto::congestion::NewRenoConfig;
use quinn_proto::time::Duration;
use quinn_proto::{
    ClientConfig, ConnectionId, ConnectionIdGenerator, EndpointConfig, NoneTokenStore,
    ServerConfig, TimeSource, TransportConfig,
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
    EndpointConfig::with_sources(
        Arc::new(EndpointKey::new(reset_key)),
        move || {
            Box::new(ConnectionIds {
                seed: connection_ids.clone(),
                next: 0,
            })
        },
        Some(*generator),
    )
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

/// What every connection has: NewReno, the simplest congestion control;
/// room for a whole handshake; and no datagram frames.
pub fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(NewRenoConfig::default()))
        .crypto_buffer_size(MAX_HANDSHAKE_OCTETS)
        .datagram_receive_buffer_size(None);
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
    config.transport_config(transport);
    config
}
