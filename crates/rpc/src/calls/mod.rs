// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Calls and binds between this node and others, over the connections of
//! [`crate::peers`] (ADR 0064, rules 12 and 13; ADR 0066, rule 4; ADR 0071,
//! rule 7; C29).
//!
//! [`Calls`] is a state machine. **It never waits.** A message of a local
//! client goes in ([`Calls::message`]), and so does what came of a [`Job`]
//! ([`Calls::done`]) and what [`Peers`] has to say ([`Calls::event`]).
//! [`Calls::run`] then does whatever can be done. What it may do at once to
//! capabilities goes through [`Local`], and what may wait comes out as a
//! numbered [`Job`] ([`Calls::job`]), whose result may come late or never.
//!
//! # Both ways
//!
//! - **A local client calls another node.** It has a badge of the engine's
//!   own endpoint: a *proxy*, for a session of the other node's (an
//!   *import*), or for the other node itself, whose session is 0. The
//!   message goes out on a stream of its own, and the answer comes back on
//!   it.
//! - **Another node calls a manager here.** It names an *export*: a session
//!   that a manager of this node gave for it. A worker makes the call. On
//!   session 0 there is this node's own interface, `aspis.rpc.node/1`,
//!   whose `bind` goes to the manager's grant for that peer.
//!
//! An import and an export belong to the peer, and not to a connection. So
//! they go on when another connection takes over, and end when either node
//! has lost what it held ([`Event::Ended`]).
//!
//! # Sessions that go with a message
//!
//! A request and a reply may carry up to 3 sessions, which stand in the frame
//! as descriptors ([`crate::cap`]):
//!
//! - **One of this node's** becomes an export. Its manager is told first
//!   that another node uses it (`session_exported`), by a worker, since that
//!   may wait.
//! - **One that the peer gave** goes back as its own export. The peer makes a
//!   new badge of it for whoever gets it.
//! - **One of a third node's** becomes an export as well, of this node's own
//!   badge for it. So calls on it come through here, as a chain.
//!
//! A bind capability never goes, and neither does anything of the kernel's.
//! The other way round, an export of the peer's becomes a badge for whoever
//! gets it here, as after a bind. `exports` says who closes what.
//!
//! # What a client may believe
//!
//! **`refused` and `unreachable` mean that this sending of the request ran
//! nothing.** Once quinn has the last octet of a request's frame, a lost
//! connection is `indeterminate`. Where a call can be, and what its client
//! hears if the connection ends there:
//!
//! | Where it is | The client hears |
//! |---|---|
//! | Here: it waits, or its frame isn't fully written | `unreachable` |
//! | The frame is written, and no answer has come | `indeterminate` |
//! | The other node has refused it before a worker had it | `refused` or `unreachable` |
//! | A worker has called the manager | `indeterminate` |
//! | The manager has answered | the answer, or `indeterminate` if that is lost |
//!
//! # What there may be of each
//!
//! [`limits`] has every number. Whatever the engine holds has an owner and
//! an end, and [`Calls::held`] counts all of it.

mod came;
mod exports;
pub mod first;
pub mod limits;
mod local;
mod out;
pub(crate) mod say;
mod stream;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use aspis_call::header::{Info, Message, RequestId};
use aspis_interfaces::aspis::bind::v1 as bind;
use aspis_object_id::{ObjectId, well_known};
use aspis_quic::quinn_proto::StreamId;
use idl_rt::cap::Rights;

pub use local::{Body, Brought, Done, End, Job, Lent, Local, Pass, What};

use crate::codes::Reset;
use crate::peer::PeerRequest;
use crate::peers::limits::PEERS;
use crate::peers::{Event, LinkId, Peers, Tls, Turn};
use came::{Came, Seat};
pub(crate) use exports::is_session;
use exports::{Export, Returned};
use limits::*;
use out::{Import, Kept, Out, Proxy};
use say::No;
use stream::Place;

/// The first badge of a proxy. Those below are for whoever owns the
/// endpoint, such as the one that only wakes it.
pub const FIRST_BADGE: u64 = 16;

/// Whose badges are limited together is said by a number, which the program
/// gives each client's grant. **Those from here on are the engine's own:**
/// for what peers have of third nodes, and for this node's managers, which
/// use other nodes' sessions as any client does.
pub const FIRST_OWN_GRANT: u32 = 0xFFFE_0000;
const MANAGERS: u32 = 0xFFFF_0000;
/// A manager that serves no peer, or a peer without a seat.
const OTHERS: u32 = u32::MAX;

/// Under which grant the manager at this place in the list of [`Served`] has
/// what other nodes pass it. When it ends, [`Calls::end_grant`] gives that
/// back.
pub fn grant_of_manager(served: usize) -> u32 {
    u32::try_from(served).map_or(OTHERS, |i| MANAGERS.saturating_add(i))
}

fn grant_of_peer(seat: usize) -> u32 {
    u32::try_from(seat).map_or(OTHERS, |i| FIRST_OWN_GRANT.saturating_add(i))
}

/// An interface that other nodes may bind here, and the grants for that at
/// its manager. **Each peer has one of its own,** since a manager keeps its
/// limits for each grant: so one peer can't use up what the others need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served<C> {
    pub interface: [u8; 32],
    /// By the peer's seat. Each is marked `remote` at the manager.
    pub grants: [Option<C>; PEERS],
}

/// A message that came to the engine's endpoint.
#[derive(Debug)]
pub struct Arrival<'a, L: Local> {
    pub badge: u64,
    pub octets: &'a [u8],
    /// What came with it.
    pub caps: &'a [Given<L::Cap>],
    pub reply: L::Reply,
}

/// A capability that came with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Given<C> {
    /// It is the engine's now.
    Cap(C),
    /// It is one of the engine's endpoint, which the kernel unwraps: its
    /// badge.
    Own(u64),
}

/// Deletes what came with a message that isn't taken.
fn delete_all<L: Local>(local: &mut L, caps: &[Given<L::Cap>]) {
    for cap in caps {
        if let Given::Cap(cap) = cap {
            local.delete(*cap);
        }
    }
}

/// Why there is no bind capability for a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoNode {
    /// It isn't another node's ID.
    NotANode,
    /// [`BINDS`] or [`BINDS_OF_GRANT`] are given.
    Full,
    /// The kernel has no room.
    NoRoom,
}

/// Whether this is the ID of a node, and not this one's.
pub fn is_other<T: Tls>(peers: &Peers<T>, node: &ObjectId) -> bool {
    let is_node = well_known::node_object(node.authority()).as_ref() == Some(node);
    is_node && peers.own().as_ref() != Some(node)
}

/// The octets that refuse a message for which there is no room.
pub(crate) fn no_room_for(message: &[u8]) -> Vec<u8> {
    let method = aspis_call::header::peek(message).map_or(0, |p| p.method);
    let no = No::no_memory(idl_rt::error::Outcome::Refused);
    say::message(&say::error_to(method), &no.envelope())
}

/// How this node stands with another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connected,
    Trying,
    Idle,
    NoAddress,
}

/// How often clients here asked again with the same request ID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Repeats {
    pub calls: u64,
    /// The longest time from when a request was first sent to such a repeat,
    /// in nanoseconds.
    pub after: u64,
}

/// The calls that another node answered, beside the round trip that was taken
/// off their deadlines ([`deadline::to_send`](crate::deadline::to_send)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trips {
    pub answered: u64,
    /// Those whose whole answer was there in less time than that round trip.
    /// A client with no more time than the round trip would have been
    /// refused, though the answer would have come.
    pub sooner: u64,
    /// By how much at most, in nanoseconds.
    pub by: u64,
}

/// How many of each thing the engine holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// Calls of local clients that wait, each with its reply object.
    pub waiting: usize,
    /// Calls that no client waits for, whose answer is still read.
    pub left: usize,
    /// Badges that local clients have, for sessions and for nodes.
    pub proxies: usize,
    pub binds: usize,
    pub imports: usize,
    pub exports: usize,
    /// Badges of peers' sessions that managers gave back to them.
    pub returned: usize,
    /// Calls of other nodes, up to when they have the whole answer.
    pub coming: usize,
    /// Peers' places with a long frame.
    pub places: usize,
    pub remembered: usize,
    /// Workers with a job.
    pub workers: usize,
    /// Sessions that wait to be closed, and messages to other nodes.
    pub closing: usize,
    pub notes: usize,
    /// Badges that are to be taken back.
    pub releases: usize,
    /// Other nodes' first calls, and this one's own: 1 of each at most.
    pub first: [usize; 2],
}

/// What stays of a request's header while it waits.
#[derive(Clone, Debug)]
struct Ask {
    info: Info,
    method: u16,
    id: RequestId,
    extensions: Vec<u8>,
}

/// A message between network servers that is to be sent, and that nobody
/// answers.
struct Note {
    node: ObjectId,
    request: PeerRequest,
    /// Where it was sent.
    on: Option<(LinkId, StreamId)>,
}

/// A worker's job.
#[derive(Clone, Debug)]
struct Busy<C> {
    number: u64,
    /// For whom: a peer, or a local client's grant.
    peer: Option<ObjectId>,
    grant: Option<u32>,
    /// What is deleted when the job is done.
    uses: Vec<C>,
    /// Exports that aren't closed before.
    exports: Vec<(ObjectId, u64)>,
    /// How often the session that it closes couldn't be closed before.
    tries: u32,
    /// It is for a node's first call.
    first: bool,
}

/// A session of this node's that is to be closed, and whose manager didn't
/// answer.
struct Unclosed<C> {
    cap: C,
    tries: u32,
    /// Not before this.
    from: u64,
}

impl<C> Default for Busy<C> {
    fn default() -> Busy<C> {
        Busy {
            number: 0,
            peer: None,
            grant: None,
            uses: Vec::new(),
            exports: Vec::new(),
            tries: 0,
            first: false,
        }
    }
}

/// The engine's calls.
pub struct Calls<L: Local> {
    served: Vec<Served<L::Cap>>,
    events: VecDeque<Event>,
    /// By badge.
    proxies: BTreeMap<u64, Proxy<L::Cap>>,
    /// By the node that serves it, and its number for it.
    imports: BTreeMap<(ObjectId, u64), Import>,
    outs: Vec<Out<L>>,
    kept: Vec<Kept>,
    /// By the node that uses it, and this node's number for it.
    exports: BTreeMap<(ObjectId, u64), Export<L::Cap>>,
    returned: Vec<Returned>,
    came: Vec<Came<L::Cap>>,
    first: first::First<L::Cap>,
    seats: [Seat; PEERS],
    workers: [Option<Busy<L::Cap>>; WORKERS],
    /// Sessions whose peer has gone or given them up.
    closing: VecDeque<L::Cap>,
    /// Those that are still open after that.
    unclosed: Vec<Unclosed<L::Cap>>,
    jobs: VecDeque<Job<L::Cap>>,
    notes: Vec<Note>,
    /// The one long frame that comes from each peer.
    places: BTreeMap<ObjectId, Place>,
    /// Badges that have ended, and that their clients still have. Whatever
    /// comes on one is refused.
    releases: VecDeque<L::Cap>,
    /// Streams of calls that have ended here.
    left: Vec<(LinkId, StreamId)>,
    /// Streams of other nodes' calls that get no answer, and why.
    resets_to_send: Vec<(LinkId, StreamId, Reset)>,
    /// When a peer last gave up calls that ran.
    resets: BTreeMap<ObjectId, VecDeque<u64>>,
    /// Peers that were said to be held.
    holds: BTreeSet<ObjectId>,
    /// Nodes that were said to be wanted.
    wants: BTreeSet<ObjectId>,
    /// The last badge, the last number of a job, and the last of whatever
    /// waits for its turn.
    badge: u64,
    number: u64,
    order: u64,
    repeats: Repeats,
    trips: Trips,
    /// Something was left for the next turn.
    later: bool,
    /// [`Calls::state`] may say something else than before.
    changed: bool,
}

impl<L: Local> Calls<L> {
    pub fn new<T: Tls>(peers: &mut Peers<T>, served: Vec<Served<L::Cap>>) -> Calls<L> {
        peers.take_calls();
        Calls {
            served,
            events: VecDeque::new(),
            proxies: BTreeMap::new(),
            imports: BTreeMap::new(),
            outs: Vec::new(),
            kept: Vec::new(),
            exports: BTreeMap::new(),
            returned: Vec::new(),
            came: Vec::new(),
            first: first::First::default(),
            seats: [Seat::default(); PEERS],
            workers: core::array::from_fn(|_| None),
            closing: VecDeque::new(),
            unclosed: Vec::new(),
            jobs: VecDeque::new(),
            notes: Vec::new(),
            places: BTreeMap::new(),
            releases: VecDeque::new(),
            left: Vec::new(),
            resets_to_send: Vec::new(),
            resets: BTreeMap::new(),
            holds: BTreeSet::new(),
            wants: BTreeSet::new(),
            badge: FIRST_BADGE,
            number: 0,
            order: 0,
            repeats: Repeats::default(),
            trips: Trips::default(),
            later: false,
            changed: false,
        }
    }

    fn next_order(&mut self) -> u64 {
        self.order += 1;
        self.order
    }

    // ---- What goes in ---------------------------------------------------------

    /// What the connections had to say. It is seen to before anything else
    /// in the next [`Calls::run`].
    pub fn event(&mut self, event: Event) {
        self.events.push_back(event);
    }

    /// Takes a message of a local client, or of anybody who has a badge.
    pub fn message(&mut self, now: u64, local: &mut L, m: Arrival<'_, L>) {
        let refuse = |local: &mut L, method, no: &No| {
            local.answer(
                m.reply,
                &say::message(&say::error_to(method), &no.envelope()),
                &[],
            );
            delete_all(local, m.caps);
        };
        let received = u8::try_from(m.caps.len()).unwrap_or(u8::MAX);
        let method = aspis_call::header::peek(m.octets).map_or(0, |p| p.method);
        let request = match Message::decode(m.octets) {
            Ok(Message::Request(request)) => request,
            Ok(Message::Cancel(cancel)) => {
                local.forget(m.reply);
                delete_all(local, m.caps);
                return self.cancel(now, local, m.badge, cancel.id);
            }
            Ok(Message::Response(_)) => return refuse(local, method, &No::malformed()),
            Err(e) => return refuse(local, method, &No::refused(e.rpc())),
        };
        let Some(proxy) = self.proxies.get(&m.badge) else {
            // It was sent just before the badge ended.
            let no = No::session_ended(idl_rt::error::Outcome::Refused);
            return refuse(local, method, &no);
        };
        if method >= aspis_call::protocol::FIRST {
            let session = proxy.session != 0;
            match self.of_the_protocol(local, m.badge, session, &request, received) {
                Ok(answer) => {
                    local.answer(m.reply, &answer.message, answer.cap.as_slice());
                    delete_all(local, m.caps);
                    if let Some(cap) = answer.cap {
                        local.delete(cap);
                    }
                    if answer.closes {
                        self.close_proxy(m.badge);
                    }
                }
                Err(no) => refuse(local, method, &no),
            }
            return;
        }
        if let Err(no) = self.begin(now, local, &m, &request, received) {
            refuse(local, method, &no);
        }
    }

    // ---- What a node's own programs may ask ------------------------------------

    /// Gives a client's grant a bind capability for a node, which is the
    /// caller's to pass on and to delete. The same grant gets the same badge
    /// for one node.
    pub fn node<T: Tls>(
        &mut self,
        peers: &Peers<T>,
        local: &mut L,
        grant: u32,
        node: ObjectId,
    ) -> Result<L::Cap, NoNode> {
        if !is_other(peers, &node) {
            return Err(NoNode::NotANode);
        }
        let binds = || self.proxies.values().filter(|p| p.session == 0);
        let same = |p: &&Proxy<L::Cap>| p.grant == grant && p.node == node;
        let kept = match binds().find(same) {
            Some(p) => p.kept,
            None => {
                let own = binds().filter(|p| p.grant == grant).count();
                if own >= BINDS_OF_GRANT || binds().count() >= BINDS {
                    return Err(NoNode::Full);
                }
                let badge = self.proxy(local, grant, node, 0).ok_or(NoNode::NoRoom)?;
                self.proxies.get(&badge).ok_or(NoNode::NoRoom)?.kept
            }
        };
        let rights = bind::META.session_rights;
        local.copy(kept, rights).ok_or(NoNode::NoRoom)
    }

    /// The client of a grant has ended: whatever it had goes.
    pub fn end_grant(&mut self, now: u64, local: &mut L, grant: u32) {
        // One that was a bind stays, until its session can be given back.
        let of = |o: &Out<L>| o.grant == grant && o.reply.is_some();
        while let Some(i) = self.outs.iter().position(of) {
            self.give_up(now, local, i);
        }
        // What its calls have passed is another's, if they ran. Until that is
        // known, nobody ends it.
        let mut goes = Vec::new();
        for out in self.outs.iter_mut().filter(|o| o.grant == grant) {
            out.ended = true;
            goes.extend(out.sent_back());
        }
        for badge in goes {
            if let Some(p) = self.proxies.get_mut(&badge) {
                p.grant = OTHERS;
            }
        }
        let of = |p: &Proxy<L::Cap>| p.grant == grant;
        let mut badges: Vec<u64> = Vec::new();
        badges.extend(self.proxies.iter().filter(|(_, p)| of(p)).map(|(b, _)| *b));
        for badge in badges {
            match self.chained(badge) {
                Some((node, export)) => self.export_stays(&node, export),
                None => self.close_proxy(badge),
            }
        }
        // Nobody asks again for what these would have had.
        self.kept.retain(|k| k.grant != grant);
        self.forget_imports(now, |i| i.grant == grant);
    }

    /// How this node stands with another.
    pub fn state<T: Tls>(&self, peers: &Peers<T>, turn: &Turn<'_>, node: &ObjectId) -> State {
        if peers.standing(node).is_some() {
            State::Connected
        } else if turn
            .locator
            .candidates(node.authority(), turn.now)
            .is_none()
        {
            State::NoAddress
        } else if peers.is_wanted(node, turn.now) {
            State::Trying
        } else {
            State::Idle
        }
    }

    /// Whether [`Calls::state`] may say something else than when this was
    /// last asked.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    // ---- What comes out -------------------------------------------------------

    /// The next job for a worker.
    pub fn job(&mut self) -> Option<Job<L::Cap>> {
        self.jobs.pop_front()
    }

    /// How often a client asked again so far.
    pub fn repeats(&self) -> Repeats {
        self.repeats
    }

    /// How long other nodes took to answer, so far.
    pub fn trips(&self) -> Trips {
        self.trips
    }

    /// How many of each thing there are.
    pub fn held(&self) -> Held {
        let binds = self.proxies.values().filter(|p| p.session == 0).count();
        Held {
            waiting: self.outs.iter().filter(|o| o.reply.is_some()).count(),
            left: self.outs.iter().filter(|o| o.reply.is_none()).count(),
            proxies: self.proxies.len() - binds,
            binds,
            imports: self.imports.len(),
            exports: self.exports.len(),
            returned: self.returned.len(),
            coming: self.came.len(),
            places: self.places.len(),
            remembered: self.kept.len(),
            workers: self.workers.iter().flatten().count(),
            closing: self.closing.len() + self.unclosed.len(),
            notes: self.notes.len(),
            releases: self.releases.len(),
            first: self.has_first().map(usize::from),
        }
    }

    // ---- A turn ----------------------------------------------------------------

    /// Does what can be done now, and copies at most [`PIECES`] pieces of
    /// long bodies. [`Peers`] has to have its own turn after it, since this
    /// asks for connections and gives quinn what is to be sent.
    pub fn run<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>, local: &mut L) {
        self.later = false;
        while let Some(event) = self.events.pop_front() {
            self.heard(peers, turn, local, event);
        }
        self.see_what_is_lost(peers, turn.now, local);
        let mut pieces = PIECES;
        self.read_requests(peers, turn, local, &mut pieces);
        self.read_answers(peers, turn, local, &mut pieces);
        self.stop_calls(peers);
        self.time_passes(peers, turn, local);
        self.start_work(turn.now, local);
        // After those of the peers, who are known.
        self.first_came(peers, turn, local, &mut pieces);
        self.first_goes_out(peers, turn, local, &mut pieces);
        self.open_streams(peers, turn, local);
        self.write_requests(peers, turn.now, local, &mut pieces);
        self.write_answers(peers, local, &mut pieces);
        self.send_notes(peers, turn);
        self.end_rapid_resets(peers, turn);
        for kept in self.releases.drain(..self.releases.len().min(RELEASES)) {
            local.release(kept);
        }
        self.later |= !self.releases.is_empty();
        self.hold(peers, turn.now);
    }

    fn heard<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        event: Event,
    ) {
        self.changed = true;
        match event {
            Event::Standing { node, .. } => {
                self.seat(&peers.roads(), node);
            }
            // Its calls wait for as long as they may. Whether anybody knows
            // where it is, is asked for each.
            Event::Unreachable { .. } => {}
            Event::First { link, over } => self.first_heard(link, over),
            Event::Ended { node } => {
                // An answer may still have come before.
                self.end_calls_to(peers, turn, local, node);
                self.end_imports_of(turn.now, local, node);
                self.end_exports_of(turn.now, local, node);
                self.notes.retain(|n| n.node != node);
                self.resets.remove(&node);
            }
        }
    }

    /// Ends what was on a connection that is over.
    fn see_what_is_lost<T: Tls>(&mut self, peers: &mut Peers<T>, now: u64, local: &mut L) {
        let roads = peers.roads();
        let open = |link: LinkId| roads.iter().any(|(l, _)| *l == link);
        self.lose_requests(peers, now, local, &open);
        self.lose_answers(now, local, &open);
        for note in &mut self.notes {
            // It may have come: the peer knows a number that has ended.
            if note.on.is_some_and(|(link, _)| !open(link)) {
                note.on = None;
            }
        }
    }

    fn time_passes<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>, local: &mut L) {
        let now = turn.now;
        self.requests_in_time(peers, now, local);
        self.answers_in_time(peers, now, local);
        self.kept.retain(|k| k.waiting || k.until > now);
        self.forget_exports(now, local);
        self.forget_imports(now, |_| false);
    }

    /// Sends what network servers tell each other.
    fn send_notes<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>) {
        // A node that has gone knows nothing of what was made for it since,
        // such as by a manager that was slow. It may never come again. One
        // that a call waits for hears of what goes with that.
        let outs = &self.outs;
        self.notes.retain(|note| {
            peers.numbers(&note.node).is_some() || outs.iter().any(|o| o.node == note.node)
        });
        self.notes.retain_mut(|note| {
            if let Some((link, stream)) = note.on {
                let Some(quic) = peers.quic(link) else {
                    return true;
                };
                return stream::fate(quic, stream) == stream::Fate::Sent;
            }
            let Some(link) = peers.standing(&note.node) else {
                return true;
            };
            if let Some(quic) = peers.quic(link) {
                note.on = came::note(quic, &note.request).map(|stream| (link, stream));
            }
            true
        });
        for (link, node) in peers.roads() {
            if self.notes.iter().filter(|n| n.node == node).count() > NOTES {
                peers.broke_a_rule(turn, link);
            }
        }
    }

    /// Says for whom a connection is to be kept: whoever something is held
    /// of, and whoever a call is at, either way. A call may take longer than
    /// a connection lasts on which nobody says anything.
    fn hold<T: Tls>(&mut self, peers: &mut Peers<T>, now: u64) {
        let mut holds = BTreeSet::new();
        holds.extend(self.imports.keys().map(|(node, _)| *node));
        holds.extend(self.exports.keys().map(|(node, _)| *node));
        let sent = self.outs.iter().filter(|o| o.needs_road());
        holds.extend(sent.map(|o| o.node));
        let served = self.came.iter().filter(|c| c.is_served());
        holds.extend(served.map(|c| c.node));
        for node in self.holds.difference(&holds) {
            let _ = peers.hold(*node, false);
        }
        for node in holds.difference(&self.holds) {
            // Nobody else is left to hold if there is no place for it.
            let _ = peers.hold(*node, true);
        }
        self.holds = holds;
        let changed = &mut self.changed;
        self.wants.retain(|node| {
            let still = peers.is_wanted(node, now);
            *changed |= !still;
            still
        });
    }

    /// When [`Calls::run`] has something to do, at the latest.
    pub fn wake(&self, now: u64) -> Option<u64> {
        if self.later || !self.events.is_empty() || !self.releases.is_empty() {
            return Some(now);
        }
        let outs = self.outs.iter().filter_map(Out::wake);
        let came = self.came.iter().filter_map(Came::wake);
        let places = self.places.values().filter(|p| !p.there);
        let places = places.map(|p| p.since.saturating_add(LONG_IN));
        let kept = self.kept.iter().filter(|k| !k.waiting).map(|k| k.until);
        let imports = self.imports.values().filter(|i| i.proxies == 0);
        let exports = self.exports.values().filter(|e| e.is_unsure());
        let all = outs.chain(came).chain(places).chain(kept);
        let all = all.chain(imports.map(|i| i.until));
        let all = all.chain(self.returned.iter().map(|r| r.until));
        // Whoever has a worker now wakes this when it is done.
        let unclosed = self.unclosed.iter().filter(|_| self.may_close_again());
        let all = all.chain(unclosed.map(|u| u.from));
        let all = all.chain(self.first_wake());
        all.chain(exports.map(|e| e.until)).min()
    }

    /// Makes a badge for a client, and keeps its capability.
    fn proxy(&mut self, local: &mut L, grant: u32, node: ObjectId, session: u64) -> Option<u64> {
        let badge = self.badge;
        let kept = local.mint(badge)?;
        // No badge is ever used again.
        self.badge = badge.checked_add(1)?;
        self.proxies.insert(
            badge,
            Proxy {
                grant,
                node,
                session,
                rights: Rights::NONE,
                kept,
            },
        );
        Some(badge)
    }
}
