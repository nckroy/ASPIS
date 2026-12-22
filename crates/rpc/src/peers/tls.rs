// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the engine's TLS comes from.
//!
//! The product has one answer, [`Quic`]: `aspis-quic`. A handshake there
//! signs, checks and exchanges keys, and one runs at a time in a process,
//! so thousands of seeded runs of two engines would take minutes. They bring
//! a stand-in, whose sessions ask the same two questions
//! ([`aspis_quic::Question`], in the [`aspis_quic::Status`] that quinn hands
//! out) and take the same answers.

use alloc::{sync::Arc, vec::Vec};

use aspis_quic::config;
use aspis_quic::quinn_proto::{ClientConfig, ServerConfig, TimeSource, TransportConfig};
use aspis_quic::session::EndpointKey;
use zeroize::Zeroizing;

/// The name of the protocol in the handshake (ALPN). `aspis-enroll/1` (C36)
/// and `aspis-time/1` (C34b) are reserved for others.
pub const ALPN: &[u8] = b"aspis-rpc/1";

/// The parts of an endpoint that its handshakes share.
#[derive(Clone)]
pub struct Shared {
    /// The key of the tokens that Retry gives out.
    pub tokens: Arc<EndpointKey>,
    /// The time in them, which only this endpoint reads.
    pub clock: Arc<dyn TimeSource>,
    pub transport: Arc<TransportConfig>,
}

/// Makes quinn's configurations, and with them its TLS sessions.
pub trait Tls {
    /// What it makes of a chain of certificates, once for all handshakes.
    type Identity: Clone;
    /// None if these octets can't be this node's certificates.
    fn identity(&self, chain: &[Vec<u8>]) -> Option<Self::Identity>;
    /// For one connection that this node opens, with a seed that nothing
    /// else has.
    fn client(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ClientConfig;
    /// For an endpoint that answers first packets with Retry, and accepts
    /// none.
    fn listen(&self, identity: &Self::Identity, shared: &Shared) -> ServerConfig;
    /// For one connection that this node accepts.
    fn accept(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ServerConfig;
}

/// `aspis-quic`'s TLS, the product's.
#[derive(Clone, Copy, Debug, Default)]
pub struct Quic;

impl Tls for Quic {
    type Identity = Arc<aspis_quic::Identity>;

    fn identity(&self, chain: &[Vec<u8>]) -> Option<Self::Identity> {
        let identity = aspis_quic::Identity::new(chain.to_vec(), ALPN);
        identity.map(Arc::new)
    }
    fn client(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ClientConfig {
        config::client(identity.clone(), seed, shared.transport.clone())
    }
    fn listen(&self, identity: &Self::Identity, shared: &Shared) -> ServerConfig {
        let (tokens, clock) = (shared.tokens.clone(), shared.clock.clone());
        config::listen(identity.clone(), tokens, clock, shared.transport.clone())
    }
    fn accept(
        &self,
        identity: &Self::Identity,
        seed: Zeroizing<[u8; 32]>,
        shared: &Shared,
    ) -> ServerConfig {
        let (tokens, clock) = (shared.tokens.clone(), shared.clock.clone());
        let transport = shared.transport.clone();
        config::accept(identity.clone(), seed, tokens, clock, transport)
    }
}
