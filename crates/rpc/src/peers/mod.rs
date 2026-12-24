// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other nodes of the realm: who they are, and one QUIC connection to
//! each (ADR 0003, rule 5; ADR 0020, rules 4 and 7; C29).
//!
//! [`Peers`] is a state machine. **It never waits, and asks nobody.** The
//! time, randomness and the locator are given to each call ([`Turn`]).
//! Datagrams go in ([`Peers::receive`]) and come out ([`Peers::transmit`]),
//! and what it wants to know comes out as a numbered [`Question`]
//! ([`Peers::question`]), whose [`Answer`] may come late, twice, in any
//! order or never ([`Peers::answer`]). [`ask::answer`] finds an answer
//! through the traits [`Identity`], [`Tree`] and [`Clock`], in whatever
//! thread may wait for them.
//!
//! # Who a peer is
//!
//! A certificate that comes in a handshake is checked with
//! [`aspis_x509::path::validate`], for [`Purpose::RpcNode`], against the
//! realm's root, at the date of the time service with no leeway. Without a
//! date there is no connection. Then the tree is asked about the
//! certificate, the CA's and the node. **A node that was dialed must be the
//! one that was meant,** whatever certificate it has. This node's own ID is
//! refused. Only then does the handshake go on, and only when it is over
//! does the locator hear where the peer is.
//!
//! The verdict isn't for good. A connection is closed with
//! [`Close::NotInForce`] when the first of the certificates ends, when the
//! tree revokes one or the node, and when the tree's last answer no longer
//! stands. The tree and the date are asked again when they may have changed
//! ([`Peers::tree_changed`], [`Peers::date_changed`]), and when half of the
//! time of the tree's answer is gone. While there is no date, the end that
//! was worked out last holds.
//!
//! # One connection for each pair
//!
//! Each end's first stream in one direction has its hello and nothing else:
//! a number, drawn when the end holds nothing of the peer, which stands for
//! all that it does hold. A server says it as soon as it is connected, so
//! after its verdict, and a client when the server's has come. **A
//! connection is confirmed at an end when the peer's hello is there.**
//!
//! If a second one is confirmed, both ends keep the same one, since they
//! compare the same things. If the peer's number is another than before, it
//! has lost what it held, and the new connection stays, whatever certificates
//! were shown on it. Otherwise the one stays that has the later certificate of
//! the node with the lower ID, then the later one of the other, then the one
//! that the node with the lower ID opened, or of two by the same node the
//! first. No end uses the time at which it saw something: the ends see
//! it seconds apart. The other connection is left alone and ends when
//! nothing has gone over it for its idle time.
//!
//! **A connection keeps the certificates that it began with** (RFC 9001,
//! section 4.4). So a node with a new certificate dials the peers that it
//! needs, though it has a connection with each, and the new one stays by the
//! rule above. What the two hold of each other goes on.
//!
//! # A node's first call
//!
//! A node without a certificate makes one call to the realm's CA, on a
//! connection where only the server shows certificates: see [`first`].
//!
//! # Strangers
//!
//! The limits are in [`limits`]. A first packet from an address that hasn't
//! sent back a token gets a Retry, for which nothing is kept. Handshakes
//! have places: one for all strangers, and others for nodes that the locator
//! has at the address, of which each has one at a time. One signature is
//! made at a time.
//!
//! # Calls
//!
//! They are [`crate::calls`]'s, which reads and writes the streams of the
//! confirmed connections here. Until it says that it is there
//! ([`Peers::take_calls`]), a stream that isn't a hello is reset with
//! `ASPIS_REJECTED`, which says that no manager has seen it.

pub mod ask;
pub mod first;
pub mod limits;
mod link;
mod strangers;
pub mod tls;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::extension::Extensions;
use aspis_call::header::{Info, RequestId};
use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_net::locator::{Location, Locator};
use aspis_object_id::{ObjectId, well_known};
use aspis_quic::config::{self, EndpointSeeds, KEEP_ALIVE, LONGEST_DATAGRAM};
use aspis_quic::quinn_proto::time::{Duration, Instant, SystemTime};
use aspis_quic::quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, ConnectionStats, DatagramEvent, Dir, Endpoint,
    EndpointEvent, Event as QuicEvent, Incoming, ReadError, StreamId, TimeSource,
    TransportErrorCode, VarInt,
};
use aspis_quic::session::EndpointKey;
use aspis_time::Now;
use aspis_x509::path::{NeedsTree, PeerName, Purpose, validate};
use aspis_x509::{Certificate, PathError, RealmDomain, TrustAnchor, UnixTime};
use bytes::{Bytes, BytesMut};
use idl_rt::wire::Writer;
use zeroize::Zeroizing;

pub use ask::{Answer, Ask, Clock, Credentials, Identity, Nobody, Question, Standing, Tree};
pub use first::Three;
pub use link::{LinkId, Stage};
pub use tls::{ALPN, ENROLL, Quic, Tls};

use crate::cap::Caps;
use crate::codes::{Close, Reset};
use crate::frame::{Frame, HeadReader};
use crate::message::{Head, Message, RequestHead};
use crate::peer::{PeerMethod, PeerRequest};
use limits::*;
use link::{Ends, LONGEST_HELLO, Link, Own, Pending, Shown, Verdict, Want};
use strangers::Gate;
use tls::{Shared, THREE};

/// What each call is given.
pub struct Turn<'a> {
    /// The node's count, in nanoseconds. It never goes back.
    pub now: u64,
    /// Fills a buffer with octets from the entropy service (ADR 0069, rule
    /// 3). None of them may ever have been given to anybody else. Once there
    /// are none left it gives anything, such as zeros every time, and nothing
    /// that is made of them may leave the node. So nobody may draw until the
    /// octets suit them.
    pub random: &'a mut dyn FnMut(&mut [u8]),
    pub locator: &'a mut Locator,
}

impl Turn<'_> {
    fn seed(&mut self) -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0; 32]);
        (self.random)(seed.as_mut_slice());
        seed
    }
    pub(crate) fn number(&mut self) -> [u8; 16] {
        let mut number = [0; 16];
        (self.random)(&mut number);
        number
    }
    fn instant(&self) -> Instant {
        instant(self.now)
    }
}

fn instant(now: u64) -> Instant {
    Instant::from_origin(Duration::from_nanos(now))
}

fn count(at: Instant) -> u64 {
    u64::try_from(at.since_origin().as_nanos()).unwrap_or(u64::MAX)
}

/// The time in this endpoint's tokens: its own count.
#[derive(Debug, Default)]
struct Tick(AtomicU64);

impl TimeSource for Tick {
    fn now(&self) -> SystemTime {
        SystemTime::from_origin(Duration::from_nanos(self.0.load(Ordering::Relaxed)))
    }
}

/// A datagram that is to be sent, whose octets are in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub to: SocketAddr,
    /// Nobody has checked that `to` is where the peer is, so `aspis-net`
    /// sends it among a stranger's.
    pub unproved: bool,
}

/// What the caller has to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Calls to and from this peer go on this connection from now on.
    Standing { node: ObjectId, link: LinkId },
    /// The peer or this node has lost everything that they held of each
    /// other: sessions, imports and exports. Whatever comes next is new.
    Ended { node: ObjectId },
    /// An attempt to reach a node has failed. While it is wanted there will
    /// be another. Calls may still go on an older connection.
    Unreachable { node: ObjectId, why: Why },
    /// This node's own first call: its connection is there, or, with a
    /// reason, it is over.
    First { link: LinkId, over: Option<Why> },
}

/// Why a connection ended, or never was one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Nobody knows where the node is.
    NoAddress,
    /// Nothing came from the address.
    NoAnswer,
    /// The handshake took too long, or the peer fell silent.
    TimedOut,
    /// A question of this node's own was not answered in time.
    Unanswered,
    /// The peer's certificates aren't good.
    Certificate(PathError),
    /// They are another node's than the one that was dialed, or this node's
    /// own.
    AnotherNode,
    /// A certificate has ended or was revoked, or nobody can say any more.
    NotInForce,
    /// There is no place for the peer here.
    Busy,
    /// The peer has another connection, which stays.
    Duplicate,
    /// The peer broke a rule.
    Protocol,
    /// The peer closed it with this code of its application.
    Closed(u64),
    /// The peer refused this node's certificates (TLS's alert
    /// `access_denied`).
    Refused,
    /// The handshake failed in another way, at either end.
    Handshake,
    /// This node has closed everything.
    Shutdown,
    /// This node has forgotten everything ([`Peers::forget`]).
    Forgotten,
}

impl Why {
    /// Whether another address of the node may be better.
    fn is_of_the_address(self) -> bool {
        matches!(
            self,
            Why::NoAnswer
                | Why::TimedOut
                | Why::Certificate(_)
                | Why::AnotherNode
                | Why::Refused
                | Why::Handshake
        )
    }

    /// Whether one of the two nodes was refused over its certificate, by
    /// either end. A node that this happens to again and again at the realm's
    /// CA needs another certificate (ADR 0095). No answer at all says nothing
    /// of that kind. **Before a handshake has keys anybody on the way can
    /// forge a refusal,** so one alone means little.
    pub fn is_over_a_certificate(self) -> bool {
        const NOT_IN_FORCE: u64 = Close::NotInForce as u64;
        matches!(
            self,
            Why::Refused | Why::Certificate(_) | Why::NotInForce | Why::Closed(NOT_IN_FORCE)
        )
    }
}

/// Why a node can't be wanted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwanted {
    /// The ID isn't a node's.
    NotANode,
    /// It is this node's own.
    Own,
    /// [`WANTED`] others are.
    Full,
}

/// This node can't use these certificates: they are no node's of the realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCredentials;

/// What there is to see of a connection.
#[derive(Clone, Debug)]
pub struct View {
    pub link: LinkId,
    /// The peer. Before its certificate was looked at, it is only who was
    /// dialed.
    pub node: Option<ObjectId>,
    pub dialed: bool,
    pub stage: Stage,
    pub remote: SocketAddr,
    pub unproved: bool,
    /// Whether the peer knows an older certificate of this node from it than
    /// the one that this node has now.
    pub older: bool,
    pub stats: ConnectionStats,
}

/// Who this node is.
struct Local<I> {
    tls: I,
    realm: RealmDomain,
    root: TrustAnchor,
    own: Own,
    /// Since when it has this certificate.
    since: u64,
}

/// A node with a connection that is past its handshake.
#[derive(Default)]
struct Peer {
    /// This node's number for what it holds of the peer. It is dropped with
    /// the last connection on which it was said.
    ours: Option<[u8; 16]>,
    /// The peer's number for what it holds of this node.
    theirs: Option<[u8; 16]>,
    /// The connection that calls go on.
    standing: Option<usize>,
}

/// A node that is to be reached.
struct Dial {
    /// It is wanted until this.
    until: u64,
    /// Something is held of it, so it is wanted always and kept alive.
    held: bool,
    /// It isn't dialed before this.
    from: u64,
    /// The wait after the next failure.
    wait: u64,
}

/// The engine: every connection of this node.
pub struct Peers<T: Tls> {
    tls: T,
    local: Option<Local<T::Identity>>,
    shared: Shared,
    tick: Arc<Tick>,
    endpoint: Endpoint,
    /// By quinn's handle.
    links: BTreeMap<usize, Link>,
    peers: BTreeMap<ObjectId, Peer>,
    wanted: BTreeMap<ObjectId, Dial>,
    gate: Gate,
    /// The signature that is being made, and when it is given up.
    signing: Option<(u64, u64)>,
    /// The last number of a question, and of a connection.
    last: u64,
    /// How often there was news: of the tree, and of the date.
    news: [u64; 2],
    questions: VecDeque<Question>,
    events: VecDeque<Event>,
    stateless: VecDeque<(SocketAddr, Vec<u8>)>,
    /// The connection that sent last.
    sent: usize,
    /// Somebody else reads the streams that aren't a hello.
    calls: bool,
}

impl<T: Tls> Peers<T> {
    /// An engine that knows nobody and has no identity, so that it answers
    /// nothing.
    pub fn new(tls: T, turn: &mut Turn<'_>) -> Self {
        let tick = Arc::new(Tick::default());
        let (endpoint, shared) = fresh(&tick, turn);
        Self {
            tls,
            local: None,
            shared,
            tick,
            endpoint,
            links: BTreeMap::new(),
            peers: BTreeMap::new(),
            wanted: BTreeMap::new(),
            gate: Gate::default(),
            signing: None,
            last: 0,
            news: [0; 2],
            questions: VecDeque::new(),
            events: VecDeque::new(),
            stateless: VecDeque::new(),
            sent: 0,
            calls: false,
        }
    }

    /// Who this node is, from now on. Connections that stand stay as they
    /// are. If they show an older certificate, the next [`Self::run`] dials
    /// the peers that are held or wanted once more. Without credentials
    /// nothing new begins, and a peer whose certificates weren't looked at
    /// yet is refused. If these aren't good, nothing changes.
    ///
    /// It says whether this node answers first calls from now on. It doesn't
    /// if the credentials don't ask for that, or if its three certificates
    /// are too long for a handshake. Calls between nodes go on either way.
    pub fn set_credentials(&mut self, who: Option<&Credentials>) -> Result<bool, BadCredentials> {
        let Some(who) = who else {
            self.local = None;
            self.endpoint.set_server_config(None);
            return Ok(false);
        };
        let own = own_of(who).ok_or(BadCredentials)?;
        let tls = self.tls.identity(&who.chain, who.first_calls.as_deref());
        let (tls, first_calls) = tls.ok_or(BadCredentials)?;
        let listen = self.tls.listen(&tls, &self.shared);
        self.endpoint.set_server_config(Some(Arc::new(listen)));
        self.wanted.remove(&own.id);
        let same = self.local.as_ref().filter(|l| l.own == own);
        let since = same.map_or(self.tick.0.load(Ordering::Relaxed), |l| l.since);
        self.local = Some(Local {
            tls,
            realm: who.realm.clone(),
            root: who.root.clone(),
            own,
            since,
        });
        Ok(first_calls)
    }

    /// This node's own ID, once it has credentials.
    pub fn own(&self) -> Option<ObjectId> {
        self.local.as_ref().map(|l| l.own.id)
    }

    /// Tries to have a connection to `node` until `until`, a value of the
    /// node's count. An attempt that failed not long ago is still waited
    /// for.
    pub fn want(&mut self, node: ObjectId, until: u64) -> Result<(), Unwanted> {
        let dial = self.dial_of(node)?;
        dial.until = dial.until.max(until);
        Ok(())
    }

    /// Says that this node holds something of `node`'s, or no longer: an
    /// import or an export. Meanwhile there is to be a connection, which is
    /// kept alive.
    pub fn hold(&mut self, node: ObjectId, held: bool) -> Result<(), Unwanted> {
        if held {
            self.dial_of(node)?.held = true;
        } else if let Some(dial) = self.wanted.get_mut(&node) {
            dial.held = false;
        }
        Ok(())
    }

    fn dial_of(&mut self, node: ObjectId) -> Result<&mut Dial, Unwanted> {
        if well_known::node_object(node.authority()) != Some(node) {
            return Err(Unwanted::NotANode);
        }
        if self.own() == Some(node) {
            return Err(Unwanted::Own);
        }
        if self.wanted.len() >= WANTED && !self.wanted.contains_key(&node) {
            return Err(Unwanted::Full);
        }
        Ok(self.wanted.entry(node).or_insert(Dial {
            until: 0,
            held: false,
            from: 0,
            wait: FIRST_WAIT,
        }))
    }

    /// Says that the tree may have changed: its service says so, or has
    /// started again, so that nobody knows. It is asked again about every
    /// peer, at once, but about each at most once in a second ([`AGAIN`]).
    ///
    /// It takes no count. The service's own begins again with each of its
    /// runs, so two counts say nothing about which is newer.
    pub fn tree_changed(&mut self, turn: &mut Turn<'_>) {
        self.changed(turn, TREE);
    }

    /// Says that the date may have changed by more than the time that has
    /// passed: it was corrected, the machine slept, or there is one again
    /// after there was none. The end of every peer's certificates is worked
    /// out again.
    pub fn date_changed(&mut self, turn: &mut Turn<'_>) {
        self.changed(turn, DATE);
    }

    fn changed(&mut self, turn: &mut Turn<'_>, what: usize) {
        if let Some(news) = self.news.get_mut(what) {
            *news = news.saturating_add(1);
        }
        self.ask(turn.now);
    }

    /// The next question. It is asked once.
    pub fn question(&mut self) -> Option<Question> {
        self.questions.pop_front()
    }

    pub fn event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Every connection that there is.
    pub fn links(&self) -> impl Iterator<Item = View> {
        self.links.values().map(|l| View {
            link: l.id,
            node: l.node,
            dialed: l.dialed,
            stage: l.stage,
            remote: l.quic.remote_address(),
            unproved: l.is_unproved(),
            older: l.own.is_some_and(|own| self.is_older(own)),
            stats: l.quic.stats(),
        })
    }

    /// The connection that calls to `node` go on.
    pub fn standing(&self, node: &ObjectId) -> Option<LinkId> {
        let at = self.peers.get(node)?.standing?;
        self.links.get(&at).map(|l| l.id)
    }

    /// The numbers under which this node and `node` hold things of each
    /// other: this node's own first. None until a connection is confirmed.
    pub fn numbers(&self, node: &ObjectId) -> Option<([u8; 16], [u8; 16])> {
        let peer = self.peers.get(node)?;
        peer.ours.zip(peer.theirs)
    }

    // ---- What calls need ------------------------------------------------------

    /// Leaves every stream but a hello to [`crate::calls`], from now on.
    pub fn take_calls(&mut self) {
        self.calls = true;
    }

    /// The connections that carry calls, with whom, the ones that are
    /// leaving among them.
    pub(crate) fn roads(&self) -> Vec<(LinkId, ObjectId)> {
        let open = self.links.values().filter(|l| l.stage.is_confirmed());
        open.filter_map(|l| Some((l.id, l.node?))).collect()
    }

    /// The connection of this name, though it may be over: what came before
    /// it was can still be read.
    pub(crate) fn quic(&mut self, link: LinkId) -> Option<&mut Connection> {
        let mut all = self.links.values_mut();
        all.find(|l| l.id == link).map(|l| &mut l.quic)
    }

    /// The peer broke a rule that a working one can't.
    pub(crate) fn broke_a_rule(&mut self, turn: &mut Turn<'_>, link: LinkId) {
        let at = self.links.iter().find(|(_, l)| l.id == link);
        if let Some(at) = at.map(|(at, _)| *at) {
            self.close(turn, at, Close::Protocol, Why::Protocol);
        }
    }

    /// Whether this node tries to have a connection to `node`, or would if
    /// it had none.
    pub fn is_wanted(&self, node: &ObjectId, now: u64) -> bool {
        let dial = self.wanted.get(node);
        dial.is_some_and(|d| d.held || d.until > now)
    }

    // ---- What comes in -------------------------------------------------------

    /// Takes a datagram.
    pub fn receive(&mut self, turn: &mut Turn<'_>, from: SocketAddr, datagram: &[u8]) {
        if self.local.is_none() && self.links.is_empty() {
            return;
        }
        if location(from).is_none() || datagram.len() > usize::from(LONGEST_DATAGRAM) {
            return;
        }
        self.tick.0.store(turn.now, Ordering::Relaxed);
        let mut out = Vec::new();
        let at = turn.instant();
        let datagram = BytesMut::from(datagram);
        match self
            .endpoint
            .handle(at, from, None, None, datagram, &mut out)
        {
            None => {}
            Some(DatagramEvent::Response(transmit)) => self.respond(transmit.destination, out),
            Some(DatagramEvent::ConnectionEvent(at, event)) => {
                if let Some(link) = self.links.get_mut(&at.0) {
                    link.heard = turn.now;
                    link.quic.handle_event(event);
                }
                self.pump(turn, at.0);
                self.moved(turn, at.0);
            }
            Some(DatagramEvent::NewConnection(incoming)) => self.first_packet(turn, incoming),
        }
        self.ask(turn.now);
    }

    fn respond(&mut self, to: SocketAddr, octets: Vec<u8>) {
        if self.stateless.len() < STATELESS {
            self.stateless.push_back((to, octets));
        }
    }

    /// Another node wants to begin a handshake.
    fn first_packet(&mut self, turn: &mut Turn<'_>, incoming: Incoming) {
        let mut out = Vec::new();
        if !incoming.remote_address_validated() {
            match self.endpoint.retry(incoming, &mut out) {
                Ok(transmit) => self.respond(transmit.destination, out),
                Err(e) => self.endpoint.ignore(e.into_incoming()),
            }
            return;
        }
        let from = incoming.remote_address();
        let (Some(at), Some(local)) = (location(from), &self.local) else {
            self.endpoint.ignore(incoming);
            return;
        };
        let open = Self::waiting(self.links.values());
        let owners = turn.locator.owners(at.ip());
        let (now, own) = (turn.now, local.own);
        let Some(place) = self.gate.admit(now, *at.ip(), owners, open) else {
            self.endpoint.ignore(incoming);
            return;
        };
        let seed = turn.seed();
        let config = Arc::new(self.tls.accept(&local.tls, seed, &self.shared));
        let at = turn.instant();
        match self.endpoint.accept(incoming, at, &mut out, Some(config)) {
            Ok((at, quic)) => {
                let id = self.new_link();
                let mut link = Link::new(id, quic, Some(own), false, None, now);
                link.place = Some(place);
                self.links.insert(at.0, link);
                self.pump(turn, at.0);
            }
            Err(e) => {
                if let Some(transmit) = e.response {
                    self.respond(transmit.destination, out);
                }
            }
        }
    }

    fn new_link(&mut self) -> LinkId {
        self.last += 1;
        LinkId(self.last)
    }

    /// Takes the answer to the question with this number. It says whether
    /// anybody still waited for it. One that is of another kind than its
    /// question is as good as none.
    pub fn answer(&mut self, turn: &mut Turn<'_>, number: u64, answer: Answer) -> bool {
        self.tick.0.store(turn.now, Ordering::Relaxed);
        let is_signature = matches!(answer, Answer::Signature(_));
        if is_signature && self.signing.is_some_and(|(n, _)| n == number) {
            self.signing = None;
        }
        let mut found = None;
        for (at, link) in &self.links {
            if link.pending().any(|p| p.number == Some(number)) {
                let is = |p: &Option<Pending>| p.as_ref().is_some_and(|p| p.number == Some(number));
                found = Some((*at, link.again.iter().position(is)));
            }
        }
        let taken = match found {
            Some((at, None)) => self.answered(turn, at, answer),
            Some((at, Some(TREE))) => self.tree_again(turn, at, answer),
            Some((at, Some(_))) => self.date_again(turn, at, answer),
            None => false,
        };
        self.ask(turn.now);
        taken
    }

    /// The answer to what a handshake waits for.
    fn answered(&mut self, turn: &mut Turn<'_>, at: usize, answer: Answer) -> bool {
        let Some(link) = self.links.get_mut(&at) else {
            return false;
        };
        let Some(mut pending) = link.asked.take() else {
            return false;
        };
        let question = pending.tls;
        let (want, answer) = match (pending.want, answer) {
            // Nobody can say now.
            (want @ Want::Signature(_), Answer::Signature(None))
            | (want @ Want::Date(_), Answer::Date(None))
            | (want @ Want::Tree(..), Answer::Tree(None)) => {
                pending.number = None;
                pending.from = turn.now.saturating_add(AGAIN);
                (want, None)
            }
            (Want::Signature(_), Answer::Signature(Some(signature))) => {
                let answer = aspis_quic::Answer::Signature {
                    question,
                    signature,
                };
                self.tell(turn, at, answer);
                return true;
            }
            (Want::Date(chain), Answer::Date(Some(date))) => {
                match self.look_at(at, &chain, date, pending.news) {
                    Ok(needs) => {
                        // The verdict is one question, so its time goes on.
                        pending.number = None;
                        pending.from = turn.now;
                        (needs, None)
                    }
                    Err(why) => {
                        self.refuse(turn, at, question, why);
                        return true;
                    }
                }
            }
            (Want::Tree(needs, ends, shown), Answer::Tree(Some(standing))) => {
                if standing.until <= turn.now {
                    pending.number = None;
                    pending.from = turn.now.saturating_add(AGAIN);
                    (Want::Tree(needs, ends, shown), None)
                } else if ends.at <= turn.now {
                    // They have ended while the tree was asked.
                    self.refuse(turn, at, question, Why::NotInForce);
                    return true;
                } else {
                    let by = (standing, pending.news);
                    self.verdict(turn, at, question, *needs, (ends, shown), by);
                    return true;
                }
            }
            // An answer to something else.
            (want, answer) => (want, Some(answer)),
        };
        pending.want = want;
        if let Some(link) = self.links.get_mut(&at) {
            link.asked = Some(pending);
        }
        answer.is_none()
    }

    /// Checks a peer's certificates at a date, asked for after this news.
    /// What is left to ask is the tree.
    fn look_at(&self, at: usize, chain: &[Vec<u8>], date: Now, news: u64) -> Result<Want, Why> {
        let (Some(local), Some(link)) = (&self.local, self.links.get(&at)) else {
            return Err(Why::Shutdown);
        };
        let bad = |e| Why::Certificate(PathError::Certificate(e));
        let (leaf, issuers) = chain.split_first().ok_or(Why::Handshake)?;
        let leaf = Certificate::decode(leaf).map_err(|_| Why::Handshake)?;
        let issuers: Vec<&[u8]> = issuers.iter().map(Vec::as_slice).collect();
        let now = UnixTime::new(date.time.seconds()).map_err(|_| Why::NotInForce)?;
        let purpose = Purpose::RpcNode;
        let needs = validate(&leaf, &issuers, &local.root, &local.realm, purpose, now)
            .map_err(Why::Certificate)?;
        let lookup = needs.lookup();
        let node = lookup
            .principal
            .ok_or(bad(aspis_x509::ProfileError::SubjectAltName))?;
        let expected = match link.node {
            Some(meant) => meant == *node,
            None => true,
        };
        let own = link.own.map(|o| o.id);
        if !expected || *node == local.own.id || Some(*node) == own {
            return Err(Why::AnotherNode);
        }
        let last = needs
            .listings()
            .not_after()
            .min(local.root.validity().not_after());
        let ends = Ends::new(last, date, news);
        Ok(Want::Tree(Box::new(needs), ends, Shown::of(&leaf)))
    }

    /// What the tree says decides.
    fn verdict(
        &mut self,
        turn: &mut Turn<'_>,
        at: usize,
        question: [u8; 32],
        needs: NeedsTree,
        (ends, shown): (Ends, Shown),
        (standing, news): (Standing, u64),
    ) {
        let listings = needs.listings();
        let peer = match needs.resolve(standing.statuses) {
            Ok(peer) => peer,
            Err(e) => return self.refuse(turn, at, question, Why::Certificate(e)),
        };
        let PeerName::Principal(name) = peer.name() else {
            return self.refuse(turn, at, question, Why::AnotherNode);
        };
        if let Some(link) = self.links.get_mut(&at) {
            link.node = Some(*name.id());
            link.shown = Some(shown);
            link.verdict = Some(Verdict {
                listings,
                ends,
                until: standing.until,
                again: half(turn.now, standing.until),
                news,
                asked: [None; 2],
            });
        }
        let key: CompositeVerifyingKey = peer.key().clone();
        self.tell(turn, at, aspis_quic::Answer::Approved { question, key });
    }

    fn refuse(&mut self, turn: &mut Turn<'_>, at: usize, question: [u8; 32], why: Why) {
        if let Some(link) = self.links.get_mut(&at) {
            link.why = Some(why);
        }
        self.tell(turn, at, aspis_quic::Answer::Refused { question });
    }

    /// Gives a TLS session its answer.
    fn tell(&mut self, turn: &mut Turn<'_>, at: usize, answer: aspis_quic::Answer) {
        if let Some(link) = self.links.get_mut(&at) {
            link.quic.handshake_answer(turn.instant(), Box::new(answer));
        }
        self.pump(turn, at);
    }

    /// The tree was asked again about a peer that is in.
    fn tree_again(&mut self, turn: &mut Turn<'_>, at: usize, answer: Answer) -> bool {
        let Some(link) = self.links.get_mut(&at) else {
            return false;
        };
        let Answer::Tree(standing) = answer else {
            return false;
        };
        let [again, _] = &mut link.again;
        let Some(standing) = standing.filter(|s| s.until > turn.now) else {
            if let Some(pending) = again {
                pending.number = None;
                pending.from = turn.now.saturating_add(AGAIN);
            }
            return true;
        };
        let news = again.take().map_or(0, |p| p.news);
        if standing.statuses.check().is_err() {
            // It isn't let in before the others any more. A peer that is
            // refused in its handshake doesn't lose this: whoever it was may
            // have shown an old certificate of a good node's.
            if let Some(node) = link.node.filter(|_| link.proved.is_some()) {
                turn.locator.refused(node.authority());
            }
            self.close(turn, at, Close::NotInForce, Why::NotInForce);
        } else if let Some(verdict) = &mut link.verdict {
            verdict.until = standing.until;
            verdict.again = half(turn.now, standing.until);
            verdict.news = news;
        }
        true
    }

    /// And so was the date. If there is none, the end stays as it was, until
    /// there is news or the tree is asked again.
    fn date_again(&mut self, turn: &mut Turn<'_>, at: usize, answer: Answer) -> bool {
        let Some(link) = self.links.get_mut(&at) else {
            return false;
        };
        let Answer::Date(date) = answer else {
            return false;
        };
        let [_, again] = &mut link.again;
        let news = again.take().map_or(0, |p| p.news);
        let Some(verdict) = &mut link.verdict else {
            return false;
        };
        match date {
            Some(date) => verdict.ends = Ends::new(verdict.ends.last, date, news),
            None => verdict.ends.news = news,
        }
        if verdict.ends.at <= turn.now {
            self.close(turn, at, Close::NotInForce, Why::NotInForce);
        }
        true
    }

    // ---- What a connection says ----------------------------------------------

    /// Everything that quinn has to say of a connection.
    fn pump(&mut self, turn: &mut Turn<'_>, at: usize) {
        let mut drained = false;
        loop {
            let Some(link) = self.links.get_mut(&at) else {
                return;
            };
            while let Some(event) = link.quic.poll_endpoint_events() {
                drained |= event.is_drained();
                if let Some(event) = self.endpoint.handle_event(ConnectionHandle(at), event) {
                    link.quic.handle_event(event);
                }
            }
            match link.quic.poll() {
                None => break,
                Some(QuicEvent::HandshakeDataReady) => self.asked(turn, at),
                Some(QuicEvent::Connected) => self.connected(turn, at),
                Some(QuicEvent::ConnectionLost { reason }) => {
                    let why = link.why.unwrap_or(why(&reason, link.came() == 0));
                    self.over(turn, at, why);
                }
                Some(_) => {}
            }
        }
        self.read(turn, at);
        if drained {
            self.over(turn, at, Why::TimedOut);
            self.links.remove(&at);
        }
    }

    /// The TLS session may have a question.
    fn asked(&mut self, turn: &mut Turn<'_>, at: usize) {
        let now = turn.now;
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        let status = link.quic.crypto_session().handshake_data();
        let status = status.and_then(|s| s.downcast::<aspis_quic::Status>().ok());
        let Some(status) = status else { return };
        // A server knows the protocol before its first question, so a client
        // that finds no place costs it no signature.
        let begins = !link.dialed && !link.first && status.alpn.as_deref() == Some(ENROLL);
        if begins && !(self.begins_first(now, at) && self.calls) {
            return self.close(turn, at, Close::Busy, Why::Busy);
        }
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        let Some(question) = status.question else {
            link.asked = None;
            return;
        };
        if link.dialed && link.first {
            if let aspis_quic::Ask::Verdict { chain } = question.ask {
                link.three = Some(chain);
                self.is_shown(turn, at, question.id);
            }
            return;
        }
        // The event comes for other news too.
        if link.asked.as_ref().is_some_and(|p| p.tls == question.id) {
            return;
        }
        let until = link.answer_by();
        link.asked = Some(Pending {
            want: match question.ask {
                aspis_quic::Ask::Signature { digest } => Want::Signature(digest),
                aspis_quic::Ask::Verdict { chain } => Want::Date(chain),
            },
            tls: question.id,
            number: None,
            news: 0,
            from: now,
            until,
        });
    }

    /// The handshake is complete at this end, so the peer has the key of the
    /// certificate that was approved.
    fn connected(&mut self, turn: &mut Turn<'_>, at: usize) {
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        if link.first {
            link.asked = None;
            link.enter(Stage::First, turn.now);
            if link.dialed {
                let link = link.id;
                self.events.push_back(Event::First { link, over: None });
            }
            return;
        }
        let (Some(node), true) = (link.node, link.verdict.is_some()) else {
            // It can't be: no session is complete without the verdict.
            return self.close(turn, at, Close::Protocol, Why::Handshake);
        };
        link.asked = None;
        let remote = link.quic.remote_address();
        link.proved = Some(remote);
        if let Some(location) = location(remote) {
            // Full is no error: the address is only a hint.
            let _ = turn.locator.proved(node.authority(), location, turn.now);
        }
        if !link.dialed {
            if !self.join(turn, at, node) {
                return self.close(turn, at, Close::Busy, Why::Busy);
            }
            if let Some(link) = self.links.get_mut(&at) {
                link.enter(Stage::Greeted, turn.now);
            }
            self.greet(turn, at, node);
        }
    }

    /// A peer that went to another address has proved that it is there.
    fn moved(&mut self, turn: &mut Turn<'_>, at: usize) {
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        let remote = link.quic.remote_address();
        if link.proved.is_none_or(|p| p == remote) || !link.quic.remote_address_validated() {
            return;
        }
        link.proved = Some(remote);
        if let (Some(node), Some(location)) = (link.node, location(remote)) {
            let _ = turn.locator.proved(node.authority(), location, turn.now);
        }
    }

    /// Takes one of the places for connections, if there is one.
    fn join(&mut self, turn: &mut Turn<'_>, at: usize, node: ObjectId) -> bool {
        let others = self.links.iter().filter(|(other, _)| **other != at);
        let past = others.filter(|(_, l)| l.stage != Stage::Handshake && !l.first);
        let past: Vec<_> = past.map(|(at, l)| (*at, l.stage, l.node)).collect();
        if !self.peers.contains_key(&node) && self.peers.len() >= PEERS {
            return false;
        }
        let same = |(_, stage, of): &&(usize, Stage, Option<ObjectId>)| {
            *of == Some(node) && *stage != Stage::Over
        };
        let mut free = past.len() < CONNECTIONS;
        if past.iter().filter(same).count() >= PER_PEER {
            // One that is left anyway makes room, once the peer knows that
            // too. Until then it may be the only one that stands there.
            let standing = self.peers.get(&node).and_then(|p| p.standing);
            let standing = standing.and_then(|at| self.links.get_mut(&at));
            let left = past
                .iter()
                .find(|(_, stage, of)| *of == Some(node) && *stage == Stage::Leaving)
                .filter(|_| standing.is_some_and(Link::is_heard));
            let Some((left, ..)) = left else {
                return false;
            };
            self.close(turn, *left, Close::Duplicate, Why::Duplicate);
            free = true;
        }
        if free {
            self.peers.entry(node).or_default();
        }
        free
    }

    /// Says hello: which number stands for what this node holds of the peer.
    fn greet(&mut self, turn: &mut Turn<'_>, at: usize, node: ObjectId) {
        let Some(peer) = self.peers.get_mut(&node) else {
            return;
        };
        let holds = *peer.ours.get_or_insert_with(|| turn.number());
        let frame = hello(holds, turn.number());
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        link.said = link.quic.streams().open(Dir::Uni);
        let sent = link.said.is_some_and(|id| {
            let mut stream = link.quic.send_stream(id);
            stream.write(&frame) == Ok(frame.len()) && stream.finish().is_ok()
        });
        if !sent {
            // A peer that lets this node open no stream can't mean well.
            self.close(turn, at, Close::Protocol, Why::Protocol);
        }
    }

    /// Reads the peer's hello, and then turns away what isn't for this node
    /// yet.
    fn read(&mut self, turn: &mut Turn<'_>, at: usize) {
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        if matches!(link.stage, Stage::Handshake | Stage::Greeted) {
            if link.verdict.is_none() || link.quic.is_handshaking() {
                return;
            }
            if link.hello.is_none() {
                link.hello = link.quic.streams().accept(Dir::Uni);
            }
            match link.read_hello() {
                Ok(None) => return,
                Ok(Some(theirs)) => self.greeted(turn, at, theirs),
                Err(()) => {
                    return self.close(turn, at, Close::Protocol, Why::Protocol);
                }
            }
        }
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        if link.stage.is_confirmed() && !self.calls && link.turn_away() {
            self.close(turn, at, Close::Protocol, Why::Protocol);
        }
    }

    /// The peer's hello has come, so the connection is confirmed.
    fn greeted(&mut self, turn: &mut Turn<'_>, at: usize, theirs: [u8; 16]) {
        let Some((node, dialed)) = self.links.get(&at).and_then(|l| Some((l.node?, l.dialed)))
        else {
            return;
        };
        if dialed {
            // Its place among the handshakes is free now.
            if !self.join(turn, at, node) {
                return self.close(turn, at, Close::Busy, Why::Busy);
            }
        }
        if let Some(link) = self.links.get_mut(&at) {
            link.enter(Stage::Confirmed, turn.now);
        }
        if dialed {
            self.greet(turn, at, node);
        }
        self.confirm(turn, at, node, theirs);
        if let Some(dial) = self.wanted.get_mut(&node) {
            dial.wait = FIRST_WAIT;
        }
    }

    /// Chooses between this connection and the one that stands. **Then this
    /// one stands, is leaving or is over,** whatever has become of this
    /// node's credentials meanwhile: the peer chooses too, and knows nothing
    /// of that.
    fn confirm(&mut self, turn: &mut Turn<'_>, at: usize, node: ObjectId, theirs: [u8; 16]) {
        let still = |l: &Link| l.stage != Stage::Over;
        if !self.links.get(&at).is_some_and(still) {
            return;
        }
        let Some(peer) = self.peers.get_mut(&node) else {
            return;
        };
        let before = peer.theirs.replace(theirs);
        if before.is_some_and(|b| b != theirs) {
            // The peer has lost its side. What it had was on the others.
            peer.standing = Some(at);
            self.events.push_back(Event::Ended { node });
            let others = self.links.iter();
            let others = others.filter(|(other, l)| {
                **other != at && l.node == Some(node) && l.stage.is_confirmed()
            });
            for other in others.map(|(other, _)| *other).collect::<Vec<_>>() {
                self.close(turn, other, Close::Duplicate, Why::Duplicate);
            }
            return self.stands(node, at);
        }
        let Some(first) = peer.standing else {
            peer.standing = Some(at);
            return self.stands(node, at);
        };
        let opener = |at: usize| {
            let dialed = self.links.get(&at).filter(|l| l.dialed);
            dialed.and_then(|l| l.own).map_or(node, |own| own.id)
        };
        // Both ends know both certificates of both connections.
        let later = match (self.links.get(&at), self.links.get(&first)) {
            (Some(new), Some(old)) if new.own.map(|o| o.id) == old.own.map(|o| o.id) => {
                new.certificates(node).cmp(&old.certificates(node))
            }
            _ => core::cmp::Ordering::Equal,
        };
        let (stays, goes) = if later.then(opener(first).cmp(&opener(at))).is_gt() {
            (at, first)
        } else {
            (first, at)
        };
        if let Some(link) = self.links.get_mut(&goes) {
            link.enter(Stage::Leaving, turn.now);
        }
        if stays == at {
            if let Some(peer) = self.peers.get_mut(&node) {
                peer.standing = Some(at);
            }
            self.stands(node, at);
        }
    }

    fn stands(&mut self, node: ObjectId, at: usize) {
        if let Some(link) = self.links.get(&at) {
            let link = link.id;
            self.events.push_back(Event::Standing { node, link });
        }
    }

    // ---- How a connection ends -----------------------------------------------

    fn close(&mut self, turn: &mut Turn<'_>, at: usize, code: Close, why: Why) {
        self.close_with(turn, at, code.code(), why);
    }

    fn close_with(&mut self, turn: &mut Turn<'_>, at: usize, code: u64, why: Why) {
        if let Some(link) = self.links.get_mut(&at) {
            let code = VarInt::try_from(code).unwrap_or_default();
            link.quic.close(turn.instant(), code, Bytes::new());
        }
        self.over(turn, at, why);
    }

    /// A connection has ended, whoever ended it.
    fn over(&mut self, turn: &mut Turn<'_>, at: usize, why: Why) {
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        let before = link.stage;
        if before == Stage::Over {
            return;
        }
        link.enter(Stage::Over, turn.now);
        let [tree, date] = &mut link.again;
        let numbers = [link.asked.take(), tree.take(), date.take()];
        let (node, dialed, remote) = (link.node, link.dialed, link.dialed_to);
        if link.first && dialed {
            let (link, over) = (link.id, Some(why));
            self.events.push_back(Event::First { link, over });
        }
        for number in numbers.into_iter().flatten().filter_map(|p| p.number) {
            let taken = !self.questions.iter().any(|q| q.number == number);
            self.questions.retain(|q| q.number != number);
            // Nobody will answer what nobody was asked.
            if !taken && self.signing.is_some_and(|(n, _)| n == number) {
                self.signing = None;
            }
        }
        let Some(node) = node else { return };
        if dialed && before == Stage::Handshake {
            if let Some(to) = remote.filter(|_| why.is_of_the_address()) {
                turn.locator.failed(node.authority(), to, turn.now);
            }
            self.failed(turn.now, node, why);
        }
        self.part(turn.now, at, node);
    }

    /// An attempt has failed, and there may be another.
    fn failed(&mut self, now: u64, node: ObjectId, why: Why) {
        // Two nodes with new certificates can dial each other at once. Each
        // then has the old connection and the other's, and turns its own away.
        // With the same waits they would do so again each time.
        let is_second = why == Why::Busy && self.own() > Some(node);
        if let Some(dial) = self.wanted.get_mut(&node) {
            let more = if is_second { dial.wait / 2 } else { 0 };
            dial.from = now.saturating_add(dial.wait).saturating_add(more);
            dial.wait = dial.wait.saturating_mul(2).min(LONGEST_WAIT);
        }
        self.events.push_back(Event::Unreachable { node, why });
    }

    /// One connection of a peer's is over.
    fn part(&mut self, now: u64, at: usize, node: ObjectId) {
        let Some(peer) = self.peers.get_mut(&node) else {
            return;
        };
        let mut said = false;
        let mut open = Vec::new();
        for (other, link) in &self.links {
            let is_open = !matches!(link.stage, Stage::Over | Stage::Handshake);
            if is_open && link.node == Some(node) {
                said |= link.said.is_some();
                open.push((*other, link.stage));
            }
        }
        let mut stands = None;
        if peer.standing == Some(at) {
            // What is held goes on over the one that was to be left.
            let left = open.iter().find(|(_, stage)| *stage == Stage::Leaving);
            stands = left.map(|(other, _)| *other);
            peer.standing = stands;
            for link in self.links.values_mut() {
                // What waited beside it has the whole time for its hello.
                if stands.is_none() && link.node == Some(node) && link.stage == Stage::Greeted {
                    link.enter(Stage::Greeted, now);
                }
            }
            if let Some(dial) = self.wanted.get_mut(&node) {
                dial.from = dial.from.max(now.saturating_add(FIRST_WAIT));
            }
        }
        if !said {
            peer.ours = None;
            if peer.theirs.take().is_some() {
                self.events.push_back(Event::Ended { node });
            }
        }
        if open.is_empty() {
            self.peers.remove(&node);
        }
        if let Some(at) = stands {
            if let Some(link) = self.links.get_mut(&at) {
                link.enter(Stage::Confirmed, now);
                // It wasn't kept alive until now.
                link.pinged = now;
                link.quic.ping();
            }
            self.stands(node, at);
        }
    }

    /// Closes everything, with no error.
    pub fn shut_down(&mut self, turn: &mut Turn<'_>) {
        let _ = self.set_credentials(None);
        self.wanted.clear();
        for at in self.links.keys().copied().collect::<Vec<_>>() {
            self.close_with(turn, at, Reset::NoError.code(), Why::Shutdown);
        }
    }

    /// Forgets every connection and every seed, and takes new ones. **It sends
    /// nothing,** and none of what was still to be sent goes out: after a
    /// restore, another copy of this machine may send the same packets with
    /// other contents, under the same keys. The peers notice when
    /// nothing answers them any more.
    ///
    /// Who this node is stays, and so does whom it wants to reach.
    pub fn forget(&mut self, turn: &mut Turn<'_>) {
        for at in self.links.keys().copied().collect::<Vec<_>>() {
            self.over(turn, at, Why::Forgotten);
        }
        self.links.clear();
        debug_assert!(self.peers.is_empty(), "a peer without a connection");
        self.stateless.clear();
        self.questions.clear();
        self.signing = None;
        self.sent = 0;
        (self.endpoint, self.shared) = fresh(&self.tick, turn);
        if let Some(local) = &self.local {
            let listen = self.tls.listen(&local.tls, &self.shared);
            self.endpoint.set_server_config(Some(Arc::new(listen)));
        }
    }

    // ---- Time -----------------------------------------------------------------

    /// Does what is due: timers, limits, questions and dialing.
    pub fn run(&mut self, turn: &mut Turn<'_>) {
        self.tick.0.store(turn.now, Ordering::Relaxed);
        for at in self.links.keys().copied().collect::<Vec<_>>() {
            if let Some(link) = self.links.get_mut(&at) {
                link.time_passes(turn.now);
            }
            self.pump(turn, at);
            self.due(turn, at);
        }
        self.ask(turn.now);
        self.dial(turn);
        self.wanted
            .retain(|_, d| d.held || d.until > turn.now || d.from > turn.now);
    }

    /// The limits of one connection.
    fn due(&mut self, turn: &mut Turn<'_>, at: usize) {
        let now = turn.now;
        let Some(link) = self.links.get_mut(&at) else {
            return;
        };
        if link.stage == Stage::Over {
            return;
        }
        let held = link.stage == Stage::Confirmed
            && link
                .node
                .is_some_and(|n| self.wanted.get(&n).is_some_and(|d| d.held));
        let held = held || (link.stage == Stage::First && link.dialed);
        if held && now >= link.pinged.saturating_add(keep_alive()) {
            link.pinged = now;
            link.quic.ping();
        }
        for again in &mut link.again {
            if let Some(lost) = again.take_if(|p| p.until <= now) {
                // It is asked again, under another number.
                self.questions.retain(|q| Some(q.number) != lost.number);
                if let Some(verdict) = &mut link.verdict {
                    verdict.again = now;
                }
            }
        }
        let verdict = link.verdict.as_ref();
        if verdict.is_some_and(|v| v.ends.at.min(v.until) <= now) {
            return self.close(turn, at, Close::NotInForce, Why::NotInForce);
        }
        if link.asked.as_ref().is_some_and(|p| p.until <= now) {
            return self.close_with(turn, at, Reset::NoError.code(), Why::Unanswered);
        }
        let peer = link.node.and_then(|n| self.peers.get(&n));
        match link.limit(peer) {
            Some(limit) if limit <= now => {}
            _ => return,
        }
        match link.stage {
            Stage::Handshake => {
                let why = if link.came() == 0 {
                    Why::NoAnswer
                } else {
                    Why::TimedOut
                };
                self.close_with(turn, at, Reset::NoError.code(), why);
            }
            Stage::Greeted => self.close(turn, at, Close::Protocol, Why::Protocol),
            Stage::First => {
                self.close_with(turn, at, Reset::NoError.code(), Why::TimedOut);
            }
            Stage::Leaving => self.close(turn, at, Close::Duplicate, Why::Duplicate),
            Stage::Confirmed | Stage::Over => {}
        }
    }

    /// Hands out what may be asked now.
    fn ask(&mut self, now: u64) {
        if self.signing.is_some_and(|(_, until)| until <= now) {
            self.signing = None;
        }
        let news = self.news;
        for link in self.links.values_mut() {
            if link.stage == Stage::Over {
                continue;
            }
            link.renew(now, news);
            let Link {
                asked,
                again: [tree, date],
                verdict,
                ..
            } = link;
            let listings = verdict.as_ref().map(|v| &v.listings);
            for pending in [asked, tree, date].into_iter().flatten() {
                if pending.number.is_some() || pending.from > now {
                    continue;
                }
                let [of_tree, of_date] = news;
                let ask = match (&pending.want, listings) {
                    (Want::Date(_) | Want::DateAgain, _) => Ask::Date,
                    (Want::Tree(needs, ..), _) => Ask::Tree(Box::new(needs.listings())),
                    (Want::TreeAgain, Some(listings)) => Ask::Tree(Box::new(listings.clone())),
                    // Signatures take turns, below.
                    (Want::Signature(_) | Want::TreeAgain, _) => continue,
                };
                pending.news = match ask {
                    Ask::Date => of_date,
                    _ => of_tree,
                };
                self.last += 1;
                pending.number = Some(self.last);
                self.questions.push_back(Question {
                    number: self.last,
                    ask,
                });
            }
        }
        if self.signing.is_some() {
            return;
        }
        // The one that waits for the longest time.
        let waiting = self.links.values_mut().filter_map(|l| l.asked.as_mut());
        let waiting = waiting.filter(|p| p.number.is_none() && p.from <= now);
        let waiting = waiting.filter_map(|p| match p.want {
            Want::Signature(digest) => Some((p, digest)),
            _ => None,
        });
        if let Some((pending, digest)) = waiting.min_by_key(|(p, _)| p.until) {
            self.last += 1;
            pending.number = Some(self.last);
            self.signing = Some((self.last, now.saturating_add(SILENCE)));
            self.questions.push_back(Question {
                number: self.last,
                ask: Ask::Signature(digest),
            });
        }
    }

    /// The nodes that may be dialed, and from when. There are none while
    /// every place is taken.
    fn to_dial(&self, now: u64) -> impl Iterator<Item = (u64, ObjectId)> {
        let handshakes = || self.dialing();
        let may = self.local.is_some() && handshakes().count() < DIALED;
        let wanted = self.wanted.iter().filter(move |_| may);
        let wanted = wanted.filter(move |(node, d)| {
            let peer = self.peers.get(node);
            (d.held || d.until > now)
                && (peer.is_some() || self.peers.len() < PEERS)
                && !handshakes().any(|l| l.node == Some(**node))
        });
        wanted.filter_map(|(node, d)| {
            let standing = self.peers.get(node).and_then(|p| p.standing);
            let from = match standing.and_then(|at| self.links.get(&at)) {
                Some(link) => self.renews(*node, link)?,
                None => 0,
            };
            Some((d.from.max(from), *node))
        })
    }

    /// Whether this node has a later certificate than this one of its own.
    fn is_older(&self, own: Own) -> bool {
        let now = self.local.as_ref().map(|l| l.own);
        now.is_some_and(|n| n.id == own.id && n.shows > own.shows)
    }

    /// From when a peer is dialed though `standing` stands, since this node
    /// has a later certificate than it showed there. None: it isn't. That is
    /// so while the peer knows the new one from any other connection, which
    /// the other end may have begun.
    fn renews(&self, node: ObjectId, standing: &Link) -> Option<u64> {
        let local = self.local.as_ref()?;
        let own = standing.own?;
        if !self.is_older(own) {
            return None;
        }
        let of = |l: &&Link| l.node == Some(node) && l.stage != Stage::Over;
        let mut others = self.links.values().filter(of);
        if others.any(|l| l.own == Some(local.own)) {
            return None;
        }
        Some(local.since)
    }

    /// Dials whoever has waited for the longest time, while there are
    /// places.
    fn dial(&mut self, turn: &mut Turn<'_>) {
        // Every turn of the loop puts off or dials one of them.
        for _ in 0..WANTED {
            let Some((from, node)) = self.to_dial(turn.now).min() else {
                return;
            };
            if from > turn.now {
                return;
            }
            let found = turn.locator.candidates(node.authority(), turn.now);
            let Some(to) = found.map(|c| c.first()) else {
                self.failed(turn.now, node, Why::NoAddress);
                continue;
            };
            let Some(tls) = self.local.as_ref().map(|l| l.tls.clone()) else {
                return;
            };
            if self.open(turn, &tls, Some(node), to).is_none() {
                self.failed(turn.now, node, Why::Handshake);
            }
        }
    }

    /// Dials a node, or whoever is there for this node's first call.
    fn open(
        &mut self,
        turn: &mut Turn<'_>,
        tls: &T::Identity,
        node: Option<ObjectId>,
        to: Location,
    ) -> Option<LinkId> {
        let own = self.local.as_ref().map(|l| l.own);
        let own = own.filter(|_| node.is_some());
        let config = self.tls.client(tls, turn.seed(), &self.shared);
        let remote = SocketAddr::from((*to.ip(), to.port()));
        let at = turn.instant();
        let (at, quic): (_, Connection) =
            self.endpoint.connect(at, config, remote, NO_NAME).ok()?;
        let id = self.new_link();
        let mut link = Link::new(id, quic, own, true, node, turn.now);
        link.first = node.is_none();
        link.dialed_to = Some(to);
        self.links.insert(at.0, link);
        self.pump(turn, at.0);
        Some(id)
    }

    /// When [`Self::run`] has something to do, at the latest. None: nothing
    /// until something comes.
    pub fn wake(&mut self, now: u64) -> Option<u64> {
        let signing = self.signing.is_some();
        let mut first: Option<u64> = None;
        let mut at = |t: u64| first = Some(first.map_or(t, |f| f.min(t)));
        for link in self.links.values_mut() {
            if let Some(timer) = link.quic.poll_timeout() {
                at(count(timer));
            }
            if link.stage == Stage::Over {
                continue;
            }
            let held = link.node.and_then(|n| self.wanted.get(&n));
            let first = link.stage == Stage::First && link.dialed;
            if first || (link.stage == Stage::Confirmed && held.is_some_and(|d| d.held)) {
                at(link.pinged.saturating_add(keep_alive()));
            }
            let peer = link.node.and_then(|n| self.peers.get(&n));
            link.limit(peer).into_iter().for_each(&mut at);
            for pending in link.pending() {
                at(pending.until);
                // A signature that waits for its turn is seen to when the one
                // before it is there.
                let waits = signing && matches!(pending.want, Want::Signature(_));
                if pending.number.is_none() && !waits {
                    at(pending.from);
                }
            }
            if let Some(verdict) = &link.verdict {
                at(verdict.ends.at.min(verdict.until));
                let [tree, _] = &link.again;
                if tree.is_none() {
                    at(verdict.again);
                }
            }
        }
        if let Some((_, until)) = self.signing {
            at(until);
        }
        self.to_dial(now).for_each(|(from, _)| at(from));
        first
    }

    // ---- What goes out --------------------------------------------------------

    /// The next datagram to send, whose octets go into `buffer`, which is
    /// emptied first. The connections take turns.
    pub fn transmit(&mut self, now: u64, buffer: &mut Vec<u8>) -> Option<Outgoing> {
        buffer.clear();
        if let Some((to, octets)) = self.stateless.pop_front() {
            buffer.extend_from_slice(&octets);
            return Some(Outgoing { to, unproved: true });
        }
        let after = self.links.range(self.sent.saturating_add(1)..);
        let turns = after.chain(self.links.range(..=self.sent));
        for at in turns.map(|(at, _)| *at).collect::<Vec<_>>() {
            let Some(link) = self.links.get_mut(&at) else {
                continue;
            };
            if let Some(transmit) = link.quic.poll_transmit(instant(now), 1, buffer) {
                self.sent = at;
                return Some(Outgoing {
                    to: transmit.destination,
                    unproved: link.is_unproved(),
                });
            }
            if link.stage == Stage::Over {
                // It has said why it is over. Whatever still comes for it
                // gets a stateless reset.
                self.links.remove(&at);
                let _ = self
                    .endpoint
                    .handle_event(ConnectionHandle(at), EndpointEvent::drained());
            }
        }
        None
    }
}

/// An endpoint that has seen nothing, and what its handshakes share, with
/// seeds of their own.
fn fresh(tick: &Arc<Tick>, turn: &mut Turn<'_>) -> (Endpoint, Shared) {
    let config = config::endpoint(EndpointSeeds {
        generator: turn.seed(),
        connection_ids: turn.seed(),
        reset_key: turn.seed(),
    });
    let shared = Shared {
        tokens: Arc::new(EndpointKey::new(turn.seed())),
        clock: tick.clone(),
        transport: Arc::new(config::transport()),
    };
    (Endpoint::new(Arc::new(config), None, true, None), shared)
}

/// The places in [`Peers`]'s and a link's pairs for the tree and the date.
const TREE: usize = 0;
const DATE: usize = 1;

/// The name that quinn wants to have for a server. It is in no packet.
const NO_NAME: &str = "node.invalid";

fn keep_alive() -> u64 {
    u64::try_from(KEEP_ALIVE.as_nanos()).unwrap_or(u64::MAX)
}

/// When an answer that stands until `until` is renewed.
fn half(now: u64, until: u64) -> u64 {
    now.saturating_add((until.saturating_sub(now) / 2).max(AGAIN))
}

/// Where a datagram comes from, if a node can be there.
fn location(at: SocketAddr) -> Option<Location> {
    match at.ip() {
        IpAddr::V6(ip) => Location::new(ip, at.port()),
        IpAddr::V4(_) => None,
    }
}

/// The node that a chain is for, and which certificate it is, if it is one
/// that this node would let in itself. The dates have to fit together, but only the peers look at
/// today's.
fn own_of(who: &Credentials) -> Option<Own> {
    let chain = who.chain.iter().map(|c| Certificate::decode(c).ok());
    let chain = chain.collect::<Option<Vec<_>>>()?;
    let ends = chain.iter().map(|c| c.validity().not_after());
    let last = ends.min()?.min(who.root.validity().not_after());
    let issuers: Vec<&[u8]> = who.chain.iter().skip(1).map(Vec::as_slice).collect();
    let leaf = chain.first()?;
    let needs = validate(
        leaf,
        &issuers,
        &who.root,
        &who.realm,
        Purpose::RpcNode,
        last,
    )
    .ok()?;
    Some(Own {
        id: needs.lookup().principal.copied()?,
        shows: Shown::of(leaf),
    })
}

/// TLS's alert `access_denied`, which `aspis-quic` sends when its caller
/// refuses a peer's certificates.
fn refused() -> TransportErrorCode {
    TransportErrorCode::crypto(49)
}

/// Why quinn lost a connection.
fn why(reason: &ConnectionError, silent: bool) -> Why {
    match reason {
        ConnectionError::ApplicationClosed(close) => Why::Closed(close.error_code.into_inner()),
        ConnectionError::TimedOut if silent => Why::NoAnswer,
        ConnectionError::TimedOut | ConnectionError::Reset => Why::TimedOut,
        ConnectionError::ConnectionClosed(close) if close.error_code == refused() => Why::Refused,
        _ => Why::Handshake,
    }
}

/// The frame of a hello.
fn hello(holds: [u8; 16], mut id: [u8; 16]) -> Vec<u8> {
    // Never all zero.
    if let Some(last) = id.last_mut() {
        *last |= 1;
    }
    let mut octets = [0; LONGEST_HELLO];
    let mut body = [0; 16];
    let mut w = Writer::new(&mut body);
    let request = PeerRequest::PeerHello { holds };
    let mut done = request.encode(&mut w).is_ok();
    let mut w = Writer::new(&mut octets);
    let frame = Frame {
        caps: Caps::NONE,
        message: Message {
            head: Head::Request(RequestHead {
                info: Info::default(),
                method: request.method().number(),
                remaining: NonZeroU64::new(HELLO).unwrap_or(NonZeroU64::MIN),
                id: RequestId(id),
                session: 0,
                extensions: Extensions::default(),
            }),
            body: &body,
        },
    };
    done &= frame.encode(&mut w).is_ok();
    // Both have room. An empty frame would only end the connection.
    if done {
        w.written().to_vec()
    } else {
        Vec::new()
    }
}

/// The number in a hello's frame, if it is one.
fn read_hello(octets: &[u8]) -> Option<[u8; 16]> {
    let frame = Frame::decode(octets, 16).ok()?;
    let Head::Request(head) = frame.message.head else {
        return None;
    };
    if head.session != 0 || head.method != PeerMethod::PeerHello.number() {
        return None;
    }
    let caps = frame.caps.count();
    match PeerRequest::decode(PeerMethod::PeerHello, frame.message.body, caps) {
        Ok(PeerRequest::PeerHello { holds }) => Some(holds),
        _ => None,
    }
}

impl Link {
    /// Every question that isn't answered yet.
    fn pending(&self) -> impl Iterator<Item = &Pending> {
        self.asked.iter().chain(self.again.iter().flatten())
    }

    /// The tree and the date are due to be asked again, for a peer that is
    /// in: the tree when half of its answer's time is gone or when there is
    /// news of it, and the date each time that the tree is, and when there is
    /// news of the date.
    fn renew(&mut self, now: u64, [tree, date]: [u64; 2]) {
        let Some(verdict) = &mut self.verdict else {
            return;
        };
        let [tree_again, date_again] = &mut self.again;
        let [tree_asked, date_asked] = &mut verdict.asked;
        let again = |want, slot: &mut Option<Pending>, asked: &mut Option<u64>| {
            // News may come often, and each answer costs its server a while.
            let from = asked.map_or(now, |at| at.saturating_add(AGAIN).max(now));
            *asked = Some(from);
            *slot = Some(Pending {
                want,
                tls: [0; 32],
                number: None,
                news: 0,
                from,
                until: from.saturating_add(SILENCE),
            });
        };
        let of_tree = tree_again.is_none() && (verdict.again <= now || verdict.news < tree);
        if of_tree {
            again(Want::TreeAgain, tree_again, tree_asked);
        }
        if date_again.is_none() && (of_tree || verdict.ends.news < date) {
            again(Want::DateAgain, date_again, date_asked);
        }
    }

    /// Lets quinn do what is due. A timer may be set again for a time that
    /// has passed too: each of quinn's probes doubles the time to the next.
    fn time_passes(&mut self, now: u64) {
        for _ in 0..u64::BITS {
            if self.quic.poll_timeout().is_none_or(|t| count(t) > now) {
                break;
            }
            self.quic.handle_timeout(instant(now));
        }
    }

    /// When the stage that it is in is over.
    ///
    /// While another connection with the peer stands, a hello that is late
    /// is no fault. The two ends may have confirmed one each, and the
    /// network may have failed then. If each closed the other's, both would
    /// lose what they hold. So the idle timeout decides.
    fn limit(&self, peer: Option<&Peer>) -> Option<u64> {
        match self.stage {
            Stage::Greeted if peer.is_some_and(|p| p.standing.is_some()) => {
                Some(self.entered.saturating_add(LEAVING))
            }
            Stage::Handshake if self.dialed && self.came() == 0 => {
                Some(self.since.saturating_add(FIRST_ANSWER))
            }
            Stage::Handshake => Some(self.until),
            Stage::Greeted => Some(self.entered.saturating_add(HELLO)),
            Stage::Leaving => Some(self.entered.saturating_add(LEAVING)),
            Stage::First => Some(self.entered.saturating_add(FIRST_CALL)),
            Stage::Confirmed | Stage::Over => None,
        }
    }

    /// The number in the peer's hello, once it is whole. An error says that
    /// the peer sent something else.
    fn read_hello(&mut self) -> Result<Option<[u8; 16]>, ()> {
        let Some(id) = self.hello else {
            return Ok(None);
        };
        let mut stream = self.quic.recv_stream(id);
        let mut chunks = stream.read(true).map_err(drop)?;
        let whole = loop {
            let room = LONGEST_HELLO.saturating_sub(self.octets.len());
            match chunks.next(room.max(1)) {
                Ok(Some(chunk)) if chunk.bytes.len() <= room => {
                    self.octets.extend_from_slice(&chunk.bytes);
                }
                Ok(None) => break true,
                Err(ReadError::Blocked) => break false,
                Ok(Some(_)) | Err(ReadError::Reset(_)) => return Err(()),
            }
        };
        let _ = chunks.finalize();
        if !whole {
            return Ok(None);
        }
        let octets = core::mem::take(&mut self.octets);
        read_hello(&octets).map(Some).ok_or(())
    }

    /// Turns away every other stream of the peer's, since there are no calls
    /// yet. It says whether one was a second hello.
    fn turn_away(&mut self) -> bool {
        let rejected = VarInt::from_u32(Reset::Rejected.code() as u32);
        while let Some(id) = self.quic.streams().accept(Dir::Bi) {
            let _ = self.quic.recv_stream(id).stop(rejected);
            let _ = self.quic.send_stream(id).reset(rejected);
        }
        while let Some(id) = self.quic.streams().accept(Dir::Uni) {
            self.heads.push((id, HeadReader::new(crate::BODY_LIMIT)));
        }
        let mut again = false;
        let mut heads = core::mem::take(&mut self.heads);
        heads.retain_mut(|(id, head)| match read_head(&mut self.quic, *id, head) {
            Some(second) => {
                again |= second;
                let _ = self.quic.recv_stream(*id).stop(rejected);
                false
            }
            None => true,
        });
        self.heads = heads;
        again
    }
}

/// Whether a stream has a hello, once its frame's head is there.
fn read_head(quic: &mut Connection, id: StreamId, head: &mut HeadReader) -> Option<bool> {
    let mut stream = quic.recv_stream(id);
    let Ok(mut chunks) = stream.read(true) else {
        return Some(false);
    };
    let found = loop {
        match chunks.next(64) {
            Ok(Some(chunk)) => match head.read(&chunk.bytes) {
                Ok((_, None)) => {}
                Ok((_, Some(head))) => {
                    break Some(head.first().method == PeerMethod::PeerHello.number());
                }
                Err(_) => break Some(false),
            },
            Err(ReadError::Blocked) => break None,
            Ok(None) | Err(ReadError::Reset(_)) => break Some(false),
        }
    };
    let _ = chunks.finalize();
    found
}
