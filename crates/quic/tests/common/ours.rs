// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis-quic` under a [`Node`], as the network server will use it.

pub use aspis_quic::quinn_proto as quinn;

#[path = "node.rs"]
mod node;
#[allow(unused_imports)]
pub use node::Node;

pub mod glue {
    use std::sync::Arc;
    use std::time::Duration;

    use aspis_quic::config::{self, EndpointSeeds};
    use aspis_quic::quinn_proto::time::{Instant, SystemTime};
    use aspis_quic::quinn_proto::{
        ClientConfig, Connection, Endpoint, ServerConfig, TimeSource, TransportConfig,
    };
    use aspis_quic::session::EndpointKey;
    use aspis_quic::{Answer, Identity, Question, Status};
    use zeroize::Zeroizing;

    use crate::common::net::Peer;

    pub const ALPN: &[u8] = b"aspis-rpc/1";
    /// A protocol in which the server alone shows certificates.
    pub const ALONE: &[u8] = b"aspis-enroll/1";

    pub type ServerKeys = Arc<EndpointKey>;

    struct Clock;
    impl TimeSource for Clock {
        fn now(&self) -> SystemTime {
            SystemTime::from_origin(Duration::from_secs(1_800_000_000))
        }
    }

    pub fn instant(now: Duration) -> Instant {
        Instant::from_origin(now)
    }
    pub fn duration(at: Instant) -> Duration {
        at.since_origin()
    }
    pub fn transport() -> TransportConfig {
        config::transport()
    }
    /// Without certificates a peer is a client of the server alone, and one
    /// with three also serves such clients.
    fn identity(me: &Peer) -> Arc<Identity> {
        if me.chain.is_empty() {
            return Arc::new(Identity::none(ALONE));
        }
        let identity = Identity::new(me.chain.clone(), ALPN);
        let identity = match me.chain.len() {
            3 => identity.and_then(|i| i.with_server_alone(me.chain.clone(), ALONE)),
            _ => identity,
        };
        Arc::new(identity.expect("an identity"))
    }
    pub fn endpoint(
        me: &Peer,
        serves: bool,
        transport: &Arc<TransportConfig>,
        seed: &mut dyn FnMut() -> [u8; 32],
    ) -> (ServerKeys, Endpoint) {
        let mut seed = || Zeroizing::new(seed());
        let seeds = EndpointSeeds {
            generator: seed(),
            connection_ids: seed(),
            reset_key: seed(),
        };
        let keys = Arc::new(EndpointKey::new(seed()));
        let server = config::listen(
            identity(me),
            keys.clone(),
            Arc::new(Clock),
            transport.clone(),
        );
        let server = serves.then(|| Arc::new(server));
        let endpoint = Endpoint::new(Arc::new(config::endpoint(seeds)), server, true, None);
        (keys, endpoint)
    }
    pub fn client(
        me: &Peer,
        _: &Arc<Peer>,
        seed: [u8; 32],
        transport: &Arc<TransportConfig>,
    ) -> ClientConfig {
        config::client(identity(me), Zeroizing::new(seed), transport.clone())
    }
    pub fn accept(
        me: &Peer,
        _: &Arc<Peer>,
        seed: [u8; 32],
        keys: &ServerKeys,
        transport: &Arc<TransportConfig>,
    ) -> Arc<ServerConfig> {
        let seed = Zeroizing::new(seed);
        let clock = Arc::new(Clock);
        let config = config::accept(identity(me), seed, keys.clone(), clock, transport.clone());
        Arc::new(config)
    }
    pub fn question(connection: &Connection) -> Option<Question> {
        let data = connection.crypto_session().handshake_data()?;
        data.downcast::<Status>().ok()?.question
    }
    pub fn answer(connection: &mut Connection, now: Duration, answer: Answer) {
        connection.handshake_answer(instant(now), Box::new(answer));
    }
}
