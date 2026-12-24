// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A peer with good certificates and no engine: it does with its connection
//! what the test says, such as leaving the hello out.

use std::net::SocketAddr;
use std::sync::Arc;

use aspis_quic::config::{self, EndpointSeeds};
use aspis_quic::quinn_proto::time::{Duration, Instant, SystemTime};
use aspis_quic::quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, Event, StreamEvent, StreamId,
    TimeSource, TransportConfig,
};
use aspis_quic::session::EndpointKey;
use aspis_quic::{Answer, Ask, Status};
use aspis_rpc::peers::tls::Shared;
use aspis_x509::Certificate;
use zeroize::Zeroizing;

use super::{Rng, Sort, Who};

struct Always;

impl TimeSource for Always {
    fn now(&self) -> SystemTime {
        SystemTime::from_origin(Duration::from_secs(1))
    }
}

pub struct Raw<S: Sort> {
    pub who: &'static Who,
    pub at: SocketAddr,
    tls: S,
    identity: S::Identity,
    shared: Shared,
    endpoint: Endpoint,
    rng: Rng,
    pub connection: Option<(ConnectionHandle, Connection)>,
    pub connected: bool,
    /// How many connections it has had.
    pub times: u32,
    /// Why the connection is over, in quinn's words.
    pub lost: Option<String>,
    /// Whether it answers its own TLS session's questions.
    pub answers: bool,
    /// Whether it resets a stream that its peer asks it to stop.
    pub heeds: bool,
}

fn instant(now: u64) -> Instant {
    Instant::from_origin(Duration::from_nanos(now))
}

impl<S: Sort> Raw<S> {
    pub fn new(who: &'static Who, at: SocketAddr, seed: u64, transport: TransportConfig) -> Self {
        let mut rng = Rng::new(seed);
        let mut seed = || {
            let mut octets = Zeroizing::new([0; 32]);
            rng.fill(octets.as_mut_slice());
            octets
        };
        let endpoint = config::endpoint(EndpointSeeds {
            generator: seed(),
            connection_ids: seed(),
            reset_key: seed(),
        });
        let shared = Shared {
            tokens: Arc::new(EndpointKey::new(seed())),
            clock: Arc::new(Always),
            transport: Arc::new(transport),
        };
        let tls = S::of(who);
        let (identity, _) = tls.identity(who.chain(), None).expect("an identity");
        let listen = tls.listen(&identity, &shared);
        Self {
            who,
            at,
            tls,
            identity,
            shared,
            endpoint: Endpoint::new(Arc::new(endpoint), Some(Arc::new(listen)), true, None),
            rng,
            connection: None,
            connected: false,
            times: 0,
            lost: None,
            answers: true,
            heeds: true,
        }
    }

    fn seed(&mut self) -> Zeroizing<[u8; 32]> {
        let mut octets = Zeroizing::new([0; 32]);
        self.rng.fill(octets.as_mut_slice());
        octets
    }

    pub fn dial(&mut self, now: u64, to: SocketAddr) {
        let seed = self.seed();
        let config = self.tls.client(&self.identity, seed, &self.shared);
        let connection = self
            .endpoint
            .connect(instant(now), config, to, "node.invalid");
        self.connection = Some(connection.unwrap());
        self.times += 1;
        (self.connected, self.lost) = (false, None);
    }

    /// Dials as the client of a first call, which shows nothing.
    pub fn dial_first(&mut self, now: u64, to: SocketAddr) {
        let own = std::mem::replace(&mut self.identity, self.tls.stranger());
        self.dial(now, to);
        self.identity = own;
    }

    pub fn receive(&mut self, now: u64, from: SocketAddr, datagram: &[u8]) {
        let mut out = Vec::new();
        let at = instant(now);
        match self
            .endpoint
            .handle(at, from, None, None, datagram.into(), &mut out)
        {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some((own, connection)) = &mut self.connection
                    && *own == handle
                {
                    connection.handle_event(event);
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                let seed = self.seed();
                let config = self.tls.accept(&self.identity, seed, &self.shared);
                let config = Some(Arc::new(config));
                if let Ok(new) = self.endpoint.accept(incoming, at, &mut out, config) {
                    self.connection = Some(new);
                    self.times += 1;
                    (self.connected, self.lost) = (false, None);
                }
            }
            Some(DatagramEvent::Response(_)) | None => {}
        }
        self.turn(now);
    }

    /// Timers, events and its own questions, answered at once.
    pub fn turn(&mut self, now: u64) {
        let Some((handle, connection)) = &mut self.connection else {
            return;
        };
        for _ in 0..64 {
            if connection.poll_timeout().is_none_or(|t| t > instant(now)) {
                break;
            }
            connection.handle_timeout(instant(now));
        }
        for _ in 0..1000 {
            while let Some(event) = connection.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(*handle, event) {
                    connection.handle_event(event);
                }
            }
            match connection.poll() {
                None => return,
                Some(Event::Connected) => self.connected = true,
                Some(Event::ConnectionLost { reason }) => {
                    self.lost.get_or_insert(reason.to_string());
                }
                Some(Event::HandshakeDataReady) if self.answers => {
                    let data = connection.crypto_session().handshake_data().unwrap();
                    let status = data.downcast::<Status>().unwrap();
                    let Some(question) = status.question else {
                        continue;
                    };
                    let id = question.id;
                    let answer = match question.ask {
                        Ask::Signature { digest } => Answer::Signature {
                            question: id,
                            signature: S::sign(self.who, &digest),
                        },
                        Ask::Verdict { chain } => Answer::Approved {
                            question: id,
                            key: Certificate::decode(&chain[0])
                                .unwrap()
                                .public_key()
                                .unwrap(),
                        },
                    };
                    connection.handshake_answer(instant(now), Box::new(answer));
                }
                // As RFC 9000, section 3.5 asks.
                Some(Event::Stream(StreamEvent::Stopped { id, error_code })) if self.heeds => {
                    let _ = connection.send_stream(id).reset(error_code);
                }
                Some(_) => {}
            }
        }
        panic!("too many events");
    }

    pub fn transmit(&mut self, now: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some((_, connection)) = &mut self.connection {
            assert!(out.len() < 1000, "it sends without end");
            let mut octets = Vec::new();
            let Some(sent) = connection.poll_transmit(instant(now), 1, &mut octets) else {
                break;
            };
            out.push((sent.destination, octets));
        }
        self.turn(now);
        out
    }

    pub fn wake(&mut self) -> Option<u64> {
        let (_, connection) = self.connection.as_mut()?;
        let at = connection.poll_timeout()?;
        Some(u64::try_from(at.since_origin().as_nanos()).unwrap())
    }

    /// Its connection, which it must have.
    pub fn quic(&mut self) -> &mut Connection {
        &mut self.connection.as_mut().expect("a connection").1
    }

    pub fn close(&mut self, now: u64) {
        let code = aspis_quic::quinn_proto::VarInt::from_u32(0);
        self.quic().close(instant(now), code, Default::default());
    }

    /// Opens a stream, writes these octets on it, and ends it if `ends`.
    pub fn say(&mut self, dir: Dir, octets: &[u8], ends: bool) -> StreamId {
        let id = self.may_say(dir, octets, ends);
        id.unwrap_or_else(|| panic!("no place for a stream: {dir:?}"))
    }

    /// The same, if there is a place for a stream.
    pub fn may_say(&mut self, dir: Dir, octets: &[u8], ends: bool) -> Option<StreamId> {
        let quic = self.quic();
        let id = quic.streams().open(dir)?;
        let mut stream = quic.send_stream(id);
        assert_eq!(stream.write(octets), Ok(octets.len()));
        if ends {
            stream.finish().unwrap();
        }
        Some(id)
    }
}
