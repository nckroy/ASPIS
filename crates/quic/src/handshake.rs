// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One TLS handshake, which is run again when an answer comes.
//!
//! It keeps every octet that the peer sent, its seed, the answers it has,
//! and how much of its own output it has given out. See the crate's
//! documentation for why.
//!
//! None of quinn's types are here, so the same handshake can be put under
//! another version of quinn, which the tests do.

use alloc::borrow::ToOwned;
use alloc::{collections::VecDeque, format, string::String, sync::Arc, vec::Vec};
use core::fmt;
use core::time::Duration;

use aspis_crypto::composite;
use aspis_crypto::hash::Sha3_256;
use rustls::crypto::{self, CipherSuite, Credentials, CryptoProvider, SingleCredential};
use rustls::error::AlertDescription;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::quic::{self, KeyChange, Quic, QuicEvent, Space, Version};
use rustls::server::CipherSuiteSelector;
use rustls::time_provider::TimeProvider;
use rustls::{
    ClientConfig, ClientSide, Connection, Error, KeyingMaterialExporter, ServerConfig, ServerSide,
    SliceInput,
};
use zeroize::{Zeroize, Zeroizing};

use crate::ask::{Answer, Ask, Asked, Outbox, Question, chain_id, signature_id};
use crate::verify::{Approved, Asks, Signed, Verifier};
use crate::{chain, hello, provider, seed};

/// The most octets that a peer may send in one handshake. A node of the
/// realm sends two certificates of at most 10 KiB each, 3.7 KiB of
/// signature, and under 2 KiB of everything else. A stranger can make a node
/// keep this much, and about ten times as much memory while it is read,
/// before anyone has looked at a certificate.
pub const MAX_HANDSHAKE_OCTETS: usize = 32 * 1024;

/// The most octets of the certificates that a server shows alone. Its part of
/// the handshake then has them, its signature, and under 2 KiB of everything
/// else, so it is within [`MAX_HANDSHAKE_OCTETS`] at the client.
pub const MAX_CHAIN_OCTETS: usize = 26 * 1024;

/// The most octets of one handshake message, but for a `Certificate` in a
/// Handshake packet. The longest that an ASPIS node sends is its signature,
/// of 3,701 octets. A list of very short items takes some 16 times its octets
/// when rustls takes it apart, so a longer ClientHello could cost a node
/// close to 1 MiB.
pub const MAX_MESSAGE_OCTETS: usize = 4 * 1024;

/// The most certificates that a peer may send: its own and eight more, which
/// is what `aspis-x509` looks at (its `MAX_CANDIDATES`). A short one costs
/// far more memory than its octets.
pub const MAX_CERTIFICATES: usize = 9;

/// The most runs of one handshake: the first, one for each of the two
/// questions that a side may have, and one to spare.
pub const MAX_RUNS: u8 = 4;

/// The name that rustls wants to have for a server. It is never sent and
/// never compared.
const SERVER_NAME: &str = "node.invalid";

/// TLS's alert numbers that this module sends by itself (RFC 9846, section
/// 6).
mod alert {
    pub(super) const UNEXPECTED_MESSAGE: u8 = 10;
    pub(super) const HANDSHAKE_FAILURE: u8 = 40;
    pub(super) const ACCESS_DENIED: u8 = 49;
    pub(super) const DECODE_ERROR: u8 = 50;
    pub(super) const INTERNAL_ERROR: u8 = 80;
    pub(super) const NO_APPLICATION_PROTOCOL: u8 = 120;
}

/// Why a handshake ended without a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// With this TLS alert, which goes to the peer as a QUIC transport
    /// error.
    Alert(u8, String),
    /// The peer broke TLS's rules in a way that has no alert.
    Protocol(String),
    /// The peer sent more than [`MAX_HANDSHAKE_OCTETS`].
    TooLong,
}

impl Fault {
    fn alert(number: u8, reason: &str) -> Self {
        Self::Alert(number, reason.to_owned())
    }
    fn internal(reason: &str) -> Self {
        Self::alert(alert::INTERNAL_ERROR, reason)
    }
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        match AlertDescription::try_from(&e) {
            Ok(alert) => Self::Alert(alert.0, format!("{e}")),
            Err(()) => Self::Protocol(format!("{e}")),
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alert(number, reason) => write!(f, "TLS alert {number}: {reason}"),
            Self::Protocol(reason) => f.write_str(reason),
            Self::TooLong => f.write_str("the handshake is too long"),
        }
    }
}

/// What a handshake has to tell its caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// The protocol that both ends chose, once it is known. A server knows it
    /// before its first question.
    pub alpn: Option<Vec<u8>>,
    /// What the handshake waits for, if anything.
    pub question: Option<Question>,
}

/// One application protocol, and what this end shows in it.
#[derive(Clone)]
struct Offer {
    alpn: Vec<u8>,
    /// This end's certificates. None: it shows none.
    chain: Option<Arc<crypto::Identity<'static>>>,
    /// Whether both ends show theirs. If not, the server alone does.
    both: bool,
}

/// Who this node is to its peers: the protocols that it talks, and its
/// certificates in each. The private key stays with whoever answers
/// [`Ask::Signature`].
pub struct Identity {
    /// A client offers the first alone. A server takes any.
    offers: Vec<Offer>,
    provider: Arc<CryptoProvider>,
    selector: &'static dyn CipherSuiteSelector,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity { .. }")
    }
}

fn certificates(chain: Vec<Vec<u8>>) -> Option<Arc<crypto::Identity<'static>>> {
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    Some(Arc::new(crypto::Identity::from_cert_chain(chain).ok()?))
}

impl Identity {
    fn of(offers: Vec<Offer>) -> Self {
        Self {
            offers,
            provider: Arc::new(provider::provider()),
            selector: &provider::NeverAes128,
        }
    }

    /// An identity from its certificates in DER, the node's own first, and
    /// an application protocol in which both ends show theirs. `None` without
    /// a certificate.
    pub fn new(chain: Vec<Vec<u8>>, alpn: &[u8]) -> Option<Self> {
        Some(Self::of(alloc::vec![Offer {
            alpn: alpn.to_vec(),
            chain: Some(certificates(chain)?),
            both: true,
        }]))
    }

    /// A client that shows no certificate, for a protocol in which the server
    /// alone shows one. A server can't use it.
    pub fn none(alpn: &[u8]) -> Self {
        Self::of(alloc::vec![Offer {
            alpn: alpn.to_vec(),
            chain: None,
            both: false,
        }])
    }

    /// The same, for a server that also talks a protocol in which it alone
    /// shows certificates: these. `None` without a certificate, or with more
    /// than [`MAX_CHAIN_OCTETS`] of them.
    pub fn with_server_alone(mut self, chain: Vec<Vec<u8>>, alpn: &[u8]) -> Option<Self> {
        if chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN_OCTETS {
            return None;
        }
        self.offers.push(Offer {
            alpn: alpn.to_vec(),
            chain: Some(certificates(chain)?),
            both: false,
        });
        Some(self)
    }

    /// The same, for a peer that isn't as it should be.
    #[cfg(test)]
    pub(crate) fn with(
        mut self,
        provider: CryptoProvider,
        selector: &'static dyn CipherSuiteSelector,
    ) -> Self {
        self.provider = Arc::new(provider);
        self.selector = selector;
        self
    }
}

/// rustls asks for the time and hands it to the verifier, which doesn't
/// read it: the caller checks the certificate's dates. So this is constant,
/// and a second run sees what the first one saw.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}

/// Which end of the connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

enum Tls {
    Client(Connection<ClientSide, Quic>),
    Server(Connection<ServerSide, Quic>),
}

macro_rules! each {
    ($tls:expr, $c:ident => $e:expr) => {
        match $tls {
            Tls::Client($c) => $e,
            Tls::Server($c) => $e,
        }
    };
}

/// A piece of a handshake's own output.
enum Output {
    Message(Vec<u8>),
    Handshake(quic::Keys),
    OneRtt(quic::Keys, quic::Secrets),
}

/// The output that was made so far: how many pieces, and their hash.
#[derive(Clone)]
struct Made {
    pieces: usize,
    hash: Sha3_256,
}

impl Made {
    fn new() -> Self {
        Self {
            pieces: 0,
            hash: Sha3_256::new(),
        }
    }
    fn add(&mut self, piece: &Output) {
        let (kind, octets) = match piece {
            Output::Message(octets) => (0, &octets[..]),
            Output::Handshake(_) => (1, &[][..]),
            Output::OneRtt(..) => (2, &[][..]),
        };
        self.pieces += 1;
        self.hash.update(&[kind]);
        self.hash.update(&(octets.len() as u64).to_be_bytes());
        self.hash.update(octets);
    }
    fn is(&self, other: &Self) -> bool {
        self.pieces == other.pieces && self.hash.clone().finalize() == other.hash.clone().finalize()
    }
}

/// One rustls connection and the octets that it hasn't taken.
struct Run {
    tls: Tls,
    /// rustls reads whole messages, and moves them about in here.
    pending: Vec<u8>,
    /// Its random draws so far.
    draws: u64,
}

/// What only a handshake that isn't complete needs.
struct Progress {
    seed: Zeroizing<[u8; seed::LEN]>,
    /// The peer's octets, those in Initial packets first.
    record: Vec<u8>,
    /// How many of them came in Initial packets.
    initial: usize,
    /// Where the first message begins that wasn't seen to be within the
    /// limits.
    checked: usize,
    /// How many came before this end asked for another ClientHello, or
    /// answered such a wish. rustls then takes nothing that is already
    /// there, so a later run must stop there too.
    retried: usize,
    outbox: Arc<Outbox>,
    signed: Option<Signed>,
    approved: Option<Approved>,
    /// The approved chain's key.
    key: Option<Arc<composite::CompositeVerifyingKey>>,
    verified: Option<[u8; 32]>,
    question: Option<Question>,
    /// This node's transport parameters, encoded.
    parameters: Vec<u8>,
    identity: Arc<Identity>,
    /// Which of its protocols this handshake is for. A server learns it from
    /// the ClientHello.
    offer: Option<Offer>,
    runs: u8,
    made: Made,
}

/// A TLS 1.3 handshake over QUIC, of either side.
pub struct Handshake {
    side: Side,
    /// The run that waits for the peer. `None` while a question stands, and
    /// after a fault.
    run: Option<Run>,
    /// `None` once the handshake is complete, or has failed.
    progress: Option<Progress>,
    complete: bool,
    /// Output that quinn hasn't taken.
    output: VecDeque<Output>,
    /// Which keys were made, and which quinn has: 1 for the Handshake
    /// packets', 2 for the 1-RTT packets' too.
    keys_made: u8,
    keys_given: u8,
    next: Option<quic::Secrets>,
    exporter: Option<KeyingMaterialExporter>,
    alpn: Option<Vec<u8>>,
    peer: Option<[u8; 32]>,
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("side", &self.side)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// Starts a handshake at the end that dialed. `seed` must be fresh from
    /// the entropy service and used for nothing else (ADR 0069, rule 3).
    /// `parameters` are this node's QUIC transport parameters, encoded.
    pub fn client(
        identity: Arc<Identity>,
        seed: Zeroizing<[u8; 32]>,
        parameters: Vec<u8>,
    ) -> Result<Self, Fault> {
        Self::new(Side::Client, identity, seed, parameters)
    }

    /// The same at the end that was dialed.
    pub fn server(
        identity: Arc<Identity>,
        seed: Zeroizing<[u8; 32]>,
        parameters: Vec<u8>,
    ) -> Result<Self, Fault> {
        Self::new(Side::Server, identity, seed, parameters)
    }

    fn new(
        side: Side,
        identity: Arc<Identity>,
        seed: Zeroizing<[u8; 32]>,
        parameters: Vec<u8>,
    ) -> Result<Self, Fault> {
        let offer = match side {
            Side::Client => identity.offers.first().cloned(),
            Side::Server => None,
        };
        let mut handshake = Self {
            side,
            run: None,
            progress: Some(Progress {
                seed,
                record: Vec::new(),
                initial: 0,
                checked: 0,
                retried: 0,
                outbox: Outbox::new(),
                signed: None,
                approved: None,
                key: None,
                verified: None,
                question: None,
                parameters,
                identity,
                offer,
                runs: 0,
                made: Made::new(),
            }),
            complete: false,
            output: VecDeque::new(),
            keys_made: 0,
            keys_given: 0,
            next: None,
            exporter: None,
            alpn: None,
            peer: None,
        };
        if side == Side::Client {
            let result = handshake.run_from_the_start();
            handshake.settle(result)?;
        }
        Ok(handshake)
    }

    /// Whether this is the end that dialed.
    pub fn is_client(&self) -> bool {
        self.side == Side::Client
    }

    /// Whether the handshake isn't complete. A handshake that failed never
    /// is.
    pub fn is_handshaking(&self) -> bool {
        !self.complete
    }

    /// The protocol that was chosen, and the question that stands.
    pub fn status(&self) -> Status {
        Status {
            alpn: self.alpn.clone(),
            question: self.progress.as_ref().and_then(|p| p.question.clone()),
        }
    }

    /// The chain that the peer proved to hold, named by its question's `id`,
    /// once the handshake is complete.
    pub fn peer(&self) -> Option<[u8; 32]> {
        self.peer
    }

    /// The peer's transport parameters, encoded, once it has sent them.
    pub fn peer_parameters(&self) -> Option<&[u8]> {
        each!(&self.run.as_ref()?.tls, c => c.quic_transport_parameters())
    }

    /// Octets of the peer's CRYPTO frames, in order. `true` if
    /// [`Self::status`] has something new.
    ///
    /// quinn doesn't say which kind of packet they came in. It is known all
    /// the same: they come in the packets whose keys quinn got last. **So
    /// octets that come after the keys were changed, but before quinn has
    /// the new keys, came under the old ones, and are refused.** That is
    /// RUSTSEC-2026-0285: an attacker could otherwise put a message of its
    /// own, in an Initial packet, where one under the Handshake keys
    /// belongs.
    pub fn read(&mut self, octets: &[u8]) -> Result<bool, Fault> {
        if octets.is_empty() {
            return Ok(false);
        }
        let result = self.read_unsettled(octets);
        self.settle(result)
    }

    fn read_unsettled(&mut self, octets: &[u8]) -> Result<bool, Fault> {
        if self.complete {
            // TLS lets a server send tickets here. An ASPIS node sends none,
            // and rustls would keep up to 64 KiB of one that never ends, for
            // as long as the connection lasts.
            return Err(Fault::alert(
                alert::UNEXPECTED_MESSAGE,
                "nobody has anything to say after the handshake",
            ));
        }
        let space = match self.keys_given {
            0 => Space::Initial,
            _ => Space::Handshake,
        };
        if space == Space::Initial && self.keys_made != 0 {
            return Err(Fault::alert(
                alert::UNEXPECTED_MESSAGE,
                "a handshake message under keys that were changed",
            ));
        }
        let Some(progress) = &mut self.progress else {
            return Err(Fault::internal("the handshake has failed"));
        };
        if octets.len() > MAX_HANDSHAKE_OCTETS - progress.record.len() {
            return Err(Fault::TooLong);
        }
        progress.record.extend_from_slice(octets);
        if space == Space::Initial {
            progress.initial = progress.record.len();
        }
        if progress.question.is_some() {
            // They are read when the answer is there.
            return Ok(false);
        }
        progress.check(self.side)?;
        if progress.runs == 0 {
            // A server's first run needs the whole ClientHello.
            return match &progress.offer {
                Some(_) => self.run_from_the_start(),
                None => Ok(false),
            };
        }
        let Some(mut run) = self.run.take() else {
            return Err(Fault::internal("no run"));
        };
        let result = progress.feed(&mut run, &[(space, octets)]);
        self.advance(run, result, false)
    }

    /// The answer to a question. `true` if [`Self::status`] has something
    /// new. An answer to anything but the question that stands changes
    /// nothing.
    pub fn answer(&mut self, answer: Answer) -> Result<bool, Fault> {
        let result = self.answer_unsettled(answer);
        self.settle(result)
    }

    fn answer_unsettled(&mut self, answer: Answer) -> Result<bool, Fault> {
        let Some(progress) = &mut self.progress else {
            return Ok(false);
        };
        let Some(question) = progress
            .question
            .take_if(|question| question.id == *answer.question())
        else {
            return Ok(false);
        };
        match (question.ask, answer) {
            (Ask::Signature { digest }, Answer::Signature { signature, .. }) => {
                if signature.len() != composite::SIGNATURE_LEN {
                    return Err(Fault::internal("a signature of another length"));
                }
                progress.signed = Some(Signed {
                    digest,
                    signature: signature.into(),
                });
            }
            (Ask::Verdict { .. }, Answer::Approved { key, .. }) => {
                let key = progress.key.insert(Arc::new(key));
                progress.approved = Some(Approved {
                    chain: question.id,
                    key: Arc::downgrade(key),
                });
            }
            (Ask::Verdict { .. }, Answer::Refused { .. }) => {
                return Err(Fault::alert(alert::ACCESS_DENIED, "the peer isn't let in"));
            }
            (Ask::Signature { .. }, Answer::Refused { .. }) => {
                return Err(Fault::internal("this node doesn't sign"));
            }
            _ => return Err(Fault::internal("an answer of another kind")),
        }
        self.run_from_the_start()
    }

    fn run_from_the_start(&mut self) -> Result<bool, Fault> {
        let Some(progress) = &mut self.progress else {
            return Err(Fault::internal("no progress"));
        };
        if progress.runs == MAX_RUNS {
            // Only if the runs differ, since a question is asked once.
            return Err(Fault::internal("too many runs"));
        }
        progress.runs += 1;
        progress.check(self.side)?;
        let mut run = progress.start(self.side)?;
        let (initial, handshake) = progress.pieces();
        let (first, second) = initial
            .split_at_checked(progress.retried)
            .unwrap_or_default();
        let pieces = [
            (Space::Initial, first),
            (Space::Initial, second),
            (Space::Handshake, handshake),
        ];
        let result = progress.feed(&mut run, &pieces);
        self.advance(run, result, true)
    }

    /// Takes in what a run came to: its output, its question or its fault.
    fn advance(
        &mut self,
        mut run: Run,
        result: Result<(), Error>,
        from_the_start: bool,
    ) -> Result<bool, Fault> {
        let Some(progress) = &mut self.progress else {
            return Err(Fault::internal("no progress"));
        };
        if let Some(verified) = progress.outbox.verified() {
            progress.verified = Some(verified);
        }
        // A server has taken the one name that its client offers.
        let taken = progress
            .offer
            .as_ref()
            .filter(|_| self.side == Side::Server);
        let taken = taken.map(|offer| offer.alpn.clone());
        let asked = progress.outbox.take();
        match (result, asked) {
            (Ok(()), None) => {}
            // The run is dropped, and nothing of it leaves the node.
            (Err(_), Some(asked)) => {
                drop(run);
                self.alpn = taken.or(self.alpn.take());
                progress.question = Some(progress.question_of(asked)?);
                return Ok(true);
            }
            (Err(e), None) => return Err(e.into()),
            (Ok(()), Some(_)) => return Err(Fault::internal("a run went on without an answer")),
        }

        // No connection uses AES-128-GCM, whichever end chose it. No key has
        // left this function yet (provider::LIST_AES_128_GCM).
        let suite = each!(&run.tls, c => c.negotiated_cipher_suite());
        if suite.is_some_and(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256) {
            return Err(Fault::alert(
                alert::HANDSHAKE_FAILURE,
                "AES-128-GCM was selected",
            ));
        }

        // What an earlier run gave out must come again, octet for octet.
        let mut again = Made::new();
        let made = progress.made.clone();
        let output: Vec<Output> = each!(&mut run.tls, c => {
            c.events().filter_map(Output::from_event).collect()
        });
        for piece in output {
            if from_the_start && again.pieces < made.pieces {
                again.add(&piece);
                if again.pieces == made.pieces && !again.is(&made) {
                    return Err(Fault::internal("two runs of one handshake differ"));
                }
                continue;
            }
            progress.made.add(&piece);
            self.keys_made += u8::from(!matches!(piece, Output::Message(_)));
            self.output.push_back(piece);
        }
        if from_the_start && again.pieces < made.pieces {
            return Err(Fault::internal("a later run gave less"));
        }
        if self.keys_made == 0 && progress.made.pieces > made.pieces {
            // A ClientHello, or the wish for another.
            progress.retried = progress.record.len();
        }

        let alpn = each!(&run.tls, c => c.alpn_protocol()).map(|p| p.as_ref().to_vec());
        let alpn = taken.or(alpn);
        let news = alpn != self.alpn;
        self.alpn = alpn;
        if !each!(&run.tls, c => c.is_handshaking()) {
            self.complete = true;
            self.exporter = each!(&mut run.tls, c => c.exporter()).ok();
            self.peer = progress.approved.as_ref().map(|a| a.chain);
            // The seed, the answers and the peer's octets are done with.
            self.progress = None;
            // It is empty, but as large as all that the peer sent.
            run.pending = Vec::new();
        }
        self.run = Some(run);
        Ok(news)
    }

    /// After a fault nothing is left that could go on.
    fn settle<T>(&mut self, result: Result<T, Fault>) -> Result<T, Fault> {
        if result.is_err() {
            self.run = None;
            self.progress = None;
            self.output.clear();
        }
        result
    }

    /// Changes what this handshake remembers of its output, so that its next
    /// run differs from it: in how many pieces there were, or in what they
    /// held.
    #[cfg(test)]
    pub(crate) fn misremember(&mut self, pieces: usize) {
        let made = &mut self.progress.as_mut().unwrap().made;
        made.pieces += pieces;
        made.hash.update(b"x");
    }

    /// How many runs an unfinished handshake has had.
    #[cfg(test)]
    pub(crate) fn runs(&self) -> Option<u8> {
        self.progress.as_ref().map(|p| p.runs)
    }

    #[cfg(test)]
    pub(crate) fn keys_given(&self) -> u8 {
        self.keys_given
    }

    /// Appends the messages to send, up to the next change of keys, and
    /// gives the new keys.
    pub fn write(&mut self, out: &mut Vec<u8>) -> Option<quic::Keys> {
        while let Some(piece) = self.output.pop_front() {
            match piece {
                Output::Message(octets) => out.extend_from_slice(&octets),
                Output::Handshake(keys) => {
                    self.keys_given = 1;
                    return Some(keys);
                }
                Output::OneRtt(keys, next) => {
                    self.keys_given = 2;
                    self.next = Some(next);
                    return Some(keys);
                }
            }
        }
        None
    }

    /// The keys after the next key update (RFC 9001, section 6).
    pub fn next_keys(&mut self) -> Option<quic::PacketKeySet> {
        Some(self.next.as_mut()?.next_packet_keys())
    }

    /// Keying material of the complete handshake (RFC 9846, section 7.5).
    pub fn export(&self, out: &mut [u8], label: &[u8], context: &[u8]) -> Option<()> {
        let exporter = self.exporter.as_ref()?;
        exporter.derive(label, Some(context), out).ok()?;
        Some(())
    }
}

impl Output {
    fn from_event(event: QuicEvent) -> Option<Self> {
        match event {
            QuicEvent::Message(octets) => Some(Self::Message(octets)),
            QuicEvent::KeyChange(KeyChange::Handshake { keys }) => Some(Self::Handshake(keys)),
            QuicEvent::KeyChange(KeyChange::OneRtt { keys, next }) => {
                Some(Self::OneRtt(keys, next))
            }
            _ => None,
        }
    }
}

impl Run {
    fn read(&mut self, space: Space, octets: &[u8]) -> Result<(), Error> {
        self.pending.extend_from_slice(octets);
        let mut input = SliceInput::new(&mut self.pending);
        let result = each!(&mut self.tls, c => c.read_hs(&mut input, space));
        let used = input.into_used();
        self.pending.drain(..used.min(self.pending.len()));
        result
    }
}

impl Progress {
    /// The peer's octets: those in Initial packets, and those in Handshake
    /// packets.
    fn pieces(&self) -> (&[u8], &[u8]) {
        let at = self.initial.min(self.record.len());
        self.record.split_at_checked(at).unwrap_or_default()
    }

    /// Refuses what would cost too much memory if rustls took it apart. So
    /// this comes before every [`Self::feed`]. It looks at each message once
    /// its length is there, and at a `Certificate` when it is whole.
    ///
    /// A server also finds out here which protocol its client wants, once the
    /// ClientHello is whole.
    fn check(&mut self, side: Side) -> Result<(), Fault> {
        let too_much = |reason| Err(Fault::alert(alert::DECODE_ERROR, reason));
        while let Some((_, rest)) = self.record.split_at_checked(self.checked) {
            let Some(message) = chain::Message::first(rest) else {
                break;
            };
            let certificates = message.is_certificate() && self.checked >= self.initial;
            if !certificates && message.length > MAX_MESSAGE_OCTETS {
                return too_much("a handshake message is too long");
            }
            let hello = side == Side::Server && self.checked < self.initial;
            if hello && !message.is_client_hello() {
                return Err(Fault::alert(
                    alert::UNEXPECTED_MESSAGE,
                    "this isn't a ClientHello",
                ));
            }
            let Some(body) = message.body else {
                break;
            };
            if hello {
                let (names, name) = hello::protocols(body)
                    .ok_or_else(|| Fault::alert(alert::DECODE_ERROR, "a bad ClientHello"))?;
                self.offer = Some(self.offer_of(names, name)?);
            }
            if certificates && chain::count(body).is_none_or(|n| n > MAX_CERTIFICATES) {
                return too_much("too many certificates, or a list that isn't one");
            }
            self.checked += chain::Message::HEADER + message.length;
        }
        Ok(())
    }

    /// The protocol that a ClientHello is for: the one that it names. A second
    /// one, after a wish for it, names the same.
    fn offer_of(&self, names: usize, name: &[u8]) -> Result<Offer, Fault> {
        let mut offers = self.offer.iter().chain(match self.offer {
            Some(_) => &[][..],
            None => &self.identity.offers[..],
        });
        let offer = offers.find(|offer| names == 1 && offer.alpn == name);
        offer.cloned().ok_or_else(|| {
            Fault::alert(
                alert::NO_APPLICATION_PROTOCOL,
                "the client has to name one protocol that this node talks",
            )
        })
    }

    /// Feeds a run, with this handshake's randomness in reach.
    fn feed(&self, run: &mut Run, pieces: &[(Space, &[u8])]) -> Result<(), Error> {
        let claim = seed::Claim::take(&self.seed, run.draws).ok_or_else(busy)?;
        let mut pieces = pieces.iter().filter(|(_, octets)| !octets.is_empty());
        let result = pieces.try_for_each(|(space, octets)| run.read(*space, octets));
        run.draws = claim.end();
        result
    }

    /// A new connection of rustls's, with the answers that are there.
    fn start(&self, side: Side) -> Result<Run, Fault> {
        let verifier = Arc::new(Verifier {
            outbox: self.outbox.clone(),
            approved: self.approved.clone(),
            verified: self.verified,
        });
        let asks = Asks {
            outbox: self.outbox.clone(),
            signed: self.signed.clone(),
        };
        let offer = self.offer.as_ref();
        let offer = offer.ok_or_else(|| Fault::internal("no protocol"))?;
        let credential = offer.chain.clone().map(|chain| {
            let credentials = Credentials::new_unchecked(chain, alloc::boxed::Box::new(asks));
            Arc::new(SingleCredential::from(credentials))
        });
        let no_credential = || Fault::internal("this end has no certificate");
        let provider = self.identity.provider.clone();
        let parameters = self.parameters.clone();
        let alpn = alloc::vec![offer.alpn.clone().into()];

        let claim = seed::Claim::take(&self.seed, 0).ok_or_else(busy)?;
        let tls = match side {
            Side::Client => {
                let config = ClientConfig::builder_with_details(provider, Arc::new(NoClock))
                    .dangerous()
                    .with_custom_certificate_verifier(verifier);
                let mut config = if offer.both {
                    config.with_client_credential_resolver(credential.ok_or_else(no_credential)?)?
                } else {
                    config.with_no_client_auth()?
                };
                config.alpn_protocols = alpn;
                config.enable_sni = false;
                config.enable_early_data = false;
                config.resumption = rustls::client::Resumption::disabled();
                let name = ServerName::try_from(SERVER_NAME)
                    .map_err(|_| Fault::internal("the server's name"))?;
                let connect = Arc::new(config).connect(name);
                Tls::Client(connect.build_quic(Version::V1, parameters)?)
            }
            Side::Server => {
                let config = ServerConfig::builder_with_details(provider, Arc::new(NoClock));
                let config = if offer.both {
                    config.with_client_cert_verifier(verifier)
                } else {
                    config.with_no_client_auth()
                };
                let mut config = config
                    .with_server_credential_resolver(credential.ok_or_else(no_credential)?)?;
                config.alpn_protocols = alpn;
                config.cipher_suite_selector = self.identity.selector;
                config.send_tls13_tickets.default = 0;
                config.send_tls13_tickets.max = 0;
                config.max_early_data_size = 0;
                let config = Arc::new(config);
                Tls::Server(Connection::<ServerSide, Quic>::new_quic(
                    config,
                    Version::V1,
                    parameters,
                )?)
            }
        };
        Ok(Run {
            tls,
            pending: Vec::new(),
            draws: claim.end(),
        })
    }

    fn question_of(&self, asked: Asked) -> Result<Question, Fault> {
        Ok(match asked {
            Asked::Signature(digest) => Question {
                id: signature_id(&digest),
                ask: Ask::Signature { digest },
            },
            Asked::Verdict(id) => {
                let (_, handshake) = self.pieces();
                let chain = chain::find(handshake).unwrap_or_default();
                if chain_id(chain.iter().map(|c| &c[..])) != id {
                    return Err(Fault::internal("the peer's certificates weren't found"));
                }
                Question {
                    id,
                    ask: Ask::Verdict {
                        chain: chain.into(),
                    },
                }
            }
        })
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        // `seed` clears itself. The peer's octets were sent under keys.
        self.record.zeroize();
    }
}

fn busy() -> Error {
    Error::General("another handshake runs".into())
}
