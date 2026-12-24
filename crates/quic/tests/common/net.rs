// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A network of two ends in memory, whose time is a number that it moves.

use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_crypto::hash::Shake256;
use aspis_quic::{Answer, Ask, Question};

/// The most steps of one test, so that a fault ends it.
pub const STEPS: usize = 20_000;
/// How long a datagram is under way.
pub const LATENCY: Duration = Duration::from_millis(5);

/// Handshakes of one process take turns, because their randomness is behind
/// one static. A test that failed poisons nothing.
pub fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A node's identity in these tests. The "certificate" is its public key,
/// since what a certificate says isn't this crate's business.
pub struct Peer {
    pub key: CompositeSigningKey,
    pub chain: Vec<Vec<u8>>,
}

impl Peer {
    /// Two peers, made once for each process.
    pub fn pair() -> [Arc<Self>; 2] {
        static PEERS: OnceLock<[Arc<Peer>; 2]> = OnceLock::new();
        let peers = PEERS.get_or_init(|| [Self::new("first"), Self::new("second")].map(Arc::new));
        peers.clone()
    }
    /// The second one, with the three certificates that it shows alone.
    pub fn three() -> Arc<Self> {
        static PEER: OnceLock<Arc<Peer>> = OnceLock::new();
        let peer = PEER.get_or_init(|| {
            let mut peer = Self::new("second");
            peer.chain.push(b"a root's certificate".to_vec());
            Arc::new(peer)
        });
        peer.clone()
    }
    /// The first, without its certificates.
    pub fn stranger() -> Arc<Self> {
        Arc::new(Self {
            key: Self::first_key(),
            chain: Vec::new(),
        })
    }
    /// The first peer's private key, for an impostor.
    pub fn first_key() -> CompositeSigningKey {
        Self::generate("first")
    }
    /// A private key by its name.
    pub fn generate(name: &str) -> CompositeSigningKey {
        CompositeSigningKey::generate(&Self::expand(name, 0)).expect("a key")
    }
    fn new(name: &str) -> Self {
        let key = Self::generate(name);
        let leaf = key.verifying_key().to_bytes().to_vec();
        Self {
            key,
            chain: vec![leaf, b"an intermediate certificate".to_vec()],
        }
    }
    fn expand<const N: usize>(label: &str, number: u64) -> [u8; N] {
        let mut shake = Shake256::new();
        shake.update(label.as_bytes());
        shake.update(&number.to_be_bytes());
        let mut out = [0; N];
        shake.finalize_xof().read(&mut out);
        out
    }
    /// A seed that is another for each label and number. **Not random.**
    pub fn seed(label: &str, number: u64) -> [u8; 32] {
        Self::expand(label, number)
    }
    /// The right answer to a question of this peer's, who talks to `them`.
    pub fn answer(&self, question: &Question, them: &Self) -> Answer {
        match &question.ask {
            Ask::Signature { digest } => {
                let randomness: [u8; RANDOMNESS_LEN] = Self::expand("sign", 1);
                let signature = self.key.sign_prehashed(digest, b"", &randomness);
                Answer::Signature {
                    question: question.id,
                    signature: signature.expect("a signature").to_bytes().to_vec(),
                }
            }
            Ask::Verdict { chain } if **chain == *them.chain => Answer::Approved {
                question: question.id,
                key: CompositeVerifyingKey::from_bytes(&chain[0]).expect("a public key"),
            },
            Ask::Verdict { .. } => Answer::Refused {
                question: question.id,
            },
        }
    }
}

/// When an answer comes.
#[derive(Clone, Copy, Debug)]
pub enum Reply {
    After(Duration),
    Never,
    Refuse,
}

pub const AT_ONCE: Reply = Reply::After(Duration::ZERO);

/// What one end does.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub serves: bool,
    pub retry: bool,
    pub key_update: bool,
    /// How many octets a client sends and wants back.
    pub payload: usize,
    pub sign: Reply,
    pub verdict: Reply,
}

pub const CLIENT: Plan = Plan {
    serves: false,
    retry: false,
    key_update: false,
    payload: 5,
    sign: AT_ONCE,
    verdict: AT_ONCE,
};
pub const SERVER: Plan = Plan {
    serves: true,
    payload: 0,
    ..CLIENT
};

impl Plan {
    pub fn message(&self) -> Vec<u8> {
        (0..self.payload).map(|i| (i * 31) as u8).collect()
    }
}

/// What happened at one end.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub connected: Option<Duration>,
    pub lost: Option<String>,
    pub retried: bool,
    pub echoed: bool,
    pub questions: Vec<(Duration, Question)>,
    /// When each answer was given, and whether the same turn brought
    /// packets, a new question, or the connection.
    pub answers: Vec<(Duration, bool)>,
}

/// One end, over any version of quinn.
pub trait End {
    fn connect(&mut self, now: Duration, to: SocketAddr);
    /// Takes a datagram, and may answer it outside any connection.
    fn receive(&mut self, now: Duration, from: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>>;
    /// Timers, answers, the application, and what is to be sent.
    fn turn(&mut self, now: Duration) -> Result<Vec<Vec<u8>>, String>;
    fn wake(&mut self) -> Option<Duration>;
    fn close(&mut self, now: Duration);
    fn drained(&self) -> bool;
    fn log(&self) -> &Log;
    fn export(&self) -> Option<[u8; 32]>;
}

/// Whether a datagram goes to the server, and its octets.
pub type Tamper = dyn FnMut(bool, &[u8]) -> Vec<Vec<u8>>;

pub struct Net<A, B> {
    pub client: A,
    pub server: B,
    pub now: Duration,
    /// Every how manieth datagram is lost, or none.
    pub drop_every: Option<usize>,
    /// Every datagram so far: whether it went to the server, and its octets.
    pub sent: Vec<(bool, Vec<u8>)>,
    /// Somebody on the way, who gives what arrives in place of a datagram.
    pub tamper: Option<Box<Tamper>>,
    wire: VecDeque<(Duration, bool, Vec<u8>)>,
    steps: usize,
}

fn address(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, port))
}

impl<A: End, B: End> Net<A, B> {
    pub fn new(client: A, server: B) -> Self {
        Self {
            client,
            server,
            now: Duration::from_secs(1),
            drop_every: None,
            sent: Vec::new(),
            tamper: None,
            wire: VecDeque::new(),
            steps: 0,
        }
    }

    pub fn connect(&mut self) {
        self.client.connect(self.now, address(2));
    }

    fn send(&mut self, to_server: bool, packets: Vec<Vec<u8>>) {
        for packet in packets {
            self.sent.push((to_server, packet.clone()));
            let lost = self
                .drop_every
                .is_some_and(|n| self.sent.len().is_multiple_of(n));
            if lost {
                continue;
            }
            let packets = match &mut self.tamper {
                Some(tamper) => tamper(to_server, &packet),
                None => vec![packet],
            };
            let at = self.now + LATENCY;
            self.wire
                .extend(packets.into_iter().map(|p| (at, to_server, p)));
        }
    }

    /// Goes on until `done`, or gives why it can't.
    pub fn run_until(&mut self, done: impl Fn(&Self) -> bool) -> Result<(), String> {
        loop {
            self.steps += 1;
            if self.steps > STEPS {
                return Err(format!("no end after {STEPS} steps, at {:?}", self.now));
            }
            let packets = self.client.turn(self.now)?;
            self.send(true, packets);
            let packets = self.server.turn(self.now)?;
            self.send(false, packets);
            if done(self) {
                return Ok(());
            }
            let wire = self.wire.front().map(|(at, ..)| *at);
            let times = [wire, self.client.wake(), self.server.wake()];
            let Some(next) = times.into_iter().flatten().min() else {
                return Err(format!("nothing left to do at {:?}", self.now));
            };
            self.now = self.now.max(next);
            while self.wire.front().is_some_and(|(at, ..)| *at <= self.now) {
                let Some((_, to_server, packet)) = self.wire.pop_front() else {
                    break;
                };
                let out = if to_server {
                    self.server.receive(self.now, address(1), &packet)
                } else {
                    self.client.receive(self.now, address(2), &packet)
                };
                self.send(!to_server, out);
            }
        }
    }

    pub fn both_connected(&self) -> bool {
        self.client.log().connected.is_some() && self.server.log().connected.is_some()
    }

    /// A whole connection: handshake, echo, and a clean end.
    pub fn round_trip(&mut self) -> Result<(), String> {
        self.connect();
        self.run_until(|net| {
            net.client.log().echoed
                || net.client.log().lost.is_some()
                || net.server.log().lost.is_some()
        })?;
        for (name, log) in [("client", self.client.log()), ("server", self.server.log())] {
            if let Some(lost) = &log.lost {
                return Err(format!("the {name} lost its connection: {lost}"));
            }
        }
        let secrets = (self.client.export(), self.server.export());
        if secrets.0.is_none() || secrets.0 != secrets.1 {
            return Err("the exported secrets differ".into());
        }
        self.client.close(self.now);
        self.run_until(|net| net.client.drained() && net.server.drained())
    }

    /// Runs a handshake that is to fail, and gives why each end lost it.
    pub fn failure(&mut self) -> [Option<String>; 2] {
        self.connect();
        let _ = self.run_until(|net| net.client.log().lost.is_some());
        let logs = [self.client.log(), self.server.log()];
        logs.map(|log| {
            assert!(log.connected.is_none() || log.lost.is_some(), "{log:?}");
            log.lost.clone()
        })
    }
}
