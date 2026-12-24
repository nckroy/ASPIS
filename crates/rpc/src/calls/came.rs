// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's side: other nodes that call managers of this one.

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Answer, Cancel, Info, RequestId, ResponseHead};
use aspis_call::spill::SpillRef;
use aspis_interfaces::aspis::rpc::node::v1 as node_v1;
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{Connection, Dir, StreamId};
use idl_rt::{
    error::Outcome,
    rpc::v1::types::LimitKind,
    wire::{DecodeCx, Mode, Writer, decode_all},
};

use super::exports::is_session;
use super::limits::*;
use super::local::{Body, Done, End, Job, Local, Pass, What};
use super::say::{self, No};
use super::stream::{self, Fate, Frame, Read, Reading, Rest, Wrote};
use super::{Ask, Busy, Calls, Unclosed, grant_of_manager};
use crate::cap::{CapDesc, Caps};
use crate::codes::Reset;
use crate::frame::{FrameHead, Front};
use crate::message::{self, Head, RequestHead, Type};
use crate::peer::{PeerMethod, PeerRequest};
use crate::peers::{LinkId, Peers, Tls, Turn};
use crate::translate::{Place as To, request_in};
use crate::{Error, deadline};

/// A peer's own number among the managers' grants.
#[derive(Clone, Copy, Default)]
pub(super) struct Seat {
    owner: Option<ObjectId>,
    /// When it was given, in the order of all.
    since: u64,
}

impl Seat {
    pub(super) fn is_of(&self, node: &ObjectId) -> bool {
        self.owner == Some(*node)
    }
}

/// Whom a request goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Target {
    /// An export, by its number.
    Session(u64),
    /// The manager of the interface at this place in the list.
    Bind(usize),
}

/// A badge that a manager gets with a request.
#[derive(Clone, Copy)]
enum Badge {
    /// For a session of the peer's, which it counts.
    Import(u64),
    /// For one of a third node's, which came back.
    Chain(u64),
}

enum State<C> {
    Reading(Reading),
    /// A short request that waits for a worker.
    Queued {
        ask: Ask,
        target: Target,
        body: Vec<u8>,
        caps: Caps,
        until: u64,
    },
    /// A worker has it.
    Running {
        number: u64,
        id: RequestId,
        method: u16,
        target: Target,
        passes: Vec<Badge>,
        until: u64,
        /// The peer waits no more, or can't be told.
        left: bool,
    },
    Answer {
        frame: Frame<C>,
        /// The exports that it brings.
        gives: Vec<u64>,
        /// Since when a long one waits for its turn, in the order of all.
        order: u64,
        begun: bool,
        /// Until when a worker keeps a long one.
        until: u64,
    },
    /// The whole answer is with quinn.
    Sent {
        gives: Vec<u64>,
    },
}

/// A stream that a peer has opened.
pub(super) struct Came<C> {
    order: u64,
    /// None once its connection is over.
    link: Option<LinkId>,
    stream: StreamId,
    pub(super) node: ObjectId,
    /// When its first octets were looked at.
    since: u64,
    state: State<C>,
}

impl<C> Came<C> {
    /// It is a bind that a worker has.
    pub(super) fn binds(&self) -> bool {
        matches!(
            self.state,
            State::Running {
                target: Target::Bind(_),
                ..
            }
        )
    }

    /// A worker has the request with this ID, for this.
    fn runs(&self, of: RequestId, to: Target) -> bool {
        matches!(&self.state, State::Running { id, target, .. } if *id == of && *target == to)
    }

    /// It needs the connection that it came on.
    pub(super) fn is_served(&self) -> bool {
        let goes_on = matches!(
            self.state,
            State::Queued { .. } | State::Running { .. } | State::Answer { .. }
        );
        goes_on && self.link.is_some()
    }

    pub(super) fn wake(&self) -> Option<u64> {
        match &self.state {
            State::Queued { until, .. } => Some(*until),
            State::Running {
                until, left: false, ..
            } => Some(until.saturating_add(LATE)),
            State::Answer { frame, until, .. } if frame.is_long() => Some(*until),
            _ => None,
        }
    }

    /// The order of a long answer that hasn't begun.
    pub(super) fn waits_to_write(&self) -> Option<u64> {
        match &self.state {
            State::Answer {
                frame,
                order,
                begun: false,
                ..
            } if frame.is_long() => Some(*order),
            _ => None,
        }
    }
}

/// Whether a request came on this connection.
pub(super) fn live<C>(c: &Came<C>, link: LinkId) -> bool {
    c.link == Some(link)
}

/// Opens a stream for a message that nobody answers. None: not now.
pub(super) fn note(quic: &mut Connection, request: &PeerRequest) -> Option<StreamId> {
    let mut body = [0; 16];
    let mut w = Writer::new(&mut body);
    request.encode(&mut w).ok()?;
    let body = w.written();
    let front = stream::front(&Front {
        caps: Caps::NONE,
        head: Head::Request(RequestHead {
            info: Info::NONE,
            method: request.method().number(),
            remaining: NonZeroU64::new(deadline::DEFAULT)?,
            // Nobody remembers it.
            id: RequestId([0xFF; 16]),
            session: 0,
            extensions: Extensions::NONE,
        }),
        body: body.len(),
    })?;
    let octets = [front.as_slice(), body].concat();
    let stream = quic.streams().open(Dir::Uni)?;
    let mut to = quic.send_stream(stream);
    if to.write(&octets) == Ok(octets.len()) && to.finish().is_ok() {
        return Some(stream);
    }
    // Half of it is no use. The rest may have room later.
    stream::reset(quic, stream, Reset::Canceled);
    None
}

impl<L: Local> Calls<L> {
    // ---- What a peer sends -------------------------------------------------------

    /// Takes the streams that peers have opened, and reads them.
    pub(super) fn read_requests<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        pieces: &mut usize,
    ) {
        for (link, node) in peers.roads() {
            for dir in [Dir::Uni, Dir::Bi] {
                while let Some(stream) = peers.quic(link).and_then(|q| q.streams().accept(dir)) {
                    let order = self.next_order();
                    self.came.push(Came {
                        order,
                        link: Some(link),
                        stream,
                        node,
                        since: turn.now,
                        state: State::Reading(Reading::new()),
                    });
                }
            }
        }
        let reads = |c: &&Came<L::Cap>| matches!(c.state, State::Reading(_));
        let mut orders: Vec<u64> = self.came.iter().filter(reads).map(|c| c.order).collect();
        orders.sort_unstable();
        for order in orders {
            self.read_request(peers, turn, local, order, pieces);
        }
    }

    fn at(&self, order: u64) -> Option<usize> {
        self.came.iter().position(|c| c.order == order)
    }

    fn read_request<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        order: u64,
        pieces: &mut usize,
    ) {
        let Some(i) = self.at(order) else { return };
        let Some(came) = self.came.get_mut(i) else {
            return;
        };
        let (node, stream) = (came.node, came.stream);
        let (Some(link), State::Reading(reading)) = (came.link, &mut came.state) else {
            return;
        };
        let Some(quic) = peers.quic(link) else {
            return;
        };
        let one_way = stream.dir() == Dir::Uni;
        let mut place = self.places.remove(&node);
        let read = reading.read(quic, (link, stream), turn.now, &mut place, pieces);
        if let Some(place) = place {
            self.places.insert(node, place);
        }
        match read {
            Read::Blocked => {}
            Read::Later => self.later = true,
            Read::Short(_, octets) if one_way => {
                self.came.swap_remove(i);
                if self.told(turn.now, local, node, &octets).is_err() {
                    peers.broke_a_rule(turn, link);
                }
            }
            Read::Short(head, octets) => self.request(turn.now, local, order, &head, &octets),
            Read::Long(head) if !one_way => {
                let octets = self.places.remove(&node);
                let octets = octets.map(|p| p.octets).unwrap_or_default();
                self.request(turn.now, local, order, &head, &octets);
            }
            Read::Reset(_) | Read::Gone => {
                // It never was a request.
                stream::give_up(quic, stream, Reset::Rejected);
                self.free_place(&node, (link, stream));
                self.came.swap_remove(i);
            }
            Read::Bad(_) | Read::Long(_) if one_way => {
                // Nobody can be told, and what it said is lost.
                self.free_place(&node, (link, stream));
                self.came.swap_remove(i);
                peers.broke_a_rule(turn, link);
            }
            Read::Bad(e) => {
                stream::give_up(quic, stream, e.reset());
                self.free_place(&node, (link, stream));
                self.came.swap_remove(i);
            }
            Read::Long(_) => {}
        }
    }

    /// What a network server says without an answer. An error says that a
    /// working one can't have sent it.
    fn told(
        &mut self,
        now: u64,
        local: &mut L,
        node: ObjectId,
        octets: &[u8],
    ) -> Result<(), Error> {
        let message = crate::message::Message::decode(octets)?;
        let Head::Request(head) = message.head else {
            return Err(Error::Type);
        };
        if head.session != 0 {
            return Err(Error::Method);
        }
        let method = PeerMethod::from_number(head.method).ok_or(Error::Method)?;
        match PeerRequest::decode(method, message.body, 0)? {
            PeerRequest::ExportRelease { export, delta } => {
                self.released(local, &(node, export), delta)
            }
            PeerRequest::ExportEnded { export } => {
                self.import_ended(now, local, node, export);
                Ok(())
            }
            // A second hello, or a call.
            _ => Err(Error::Method),
        }
    }

    // ---- A request -----------------------------------------------------------------

    /// A whole request is there: its message.
    fn request(&mut self, now: u64, local: &mut L, order: u64, frame: &FrameHead, octets: &[u8]) {
        let method = frame.first().method;
        let is_long = frame.body_len() > SHORT;
        if let Err(no) = self.admit(now, local, order, frame, octets, is_long) {
            self.refuse(order, method, &no);
        }
    }

    fn admit(
        &mut self,
        now: u64,
        local: &mut L,
        order: u64,
        frame: &FrameHead,
        octets: &[u8],
        is_long: bool,
    ) -> Result<(), No> {
        let malformed = |e: Error| No::refused(e.rpc(crate::BODY_LIMIT));
        let came = self.at(order).and_then(|i| self.came.get(i));
        let Some((node, since)) = came.map(|c| (c.node, c.since)) else {
            return Ok(());
        };
        if frame.first().ty != Type::Request {
            return Err(malformed(Error::Type));
        }
        let (header, body) = octets
            .split_at_checked(frame.first().header())
            .ok_or_else(|| malformed(Error::Truncated))?;
        let head = RequestHead::decode(header).map_err(malformed)?;
        let caps = *frame.caps();
        for (place, cap) in caps.iter().enumerate() {
            match cap {
                CapDesc::Receiver { export, rights } => {
                    // Nothing is unwrapped that this peer wasn't given.
                    let given = self.session(&(node, export));
                    given
                        .filter(|_| is_session(Some(rights)))
                        .ok_or_else(|| malformed(Error::Capabilities))?;
                }
                CapDesc::Sender { export, rights } => {
                    // Nobody could call it.
                    if export == 0 || !is_session(Some(rights)) {
                        return Err(malformed(Error::Capabilities));
                    }
                }
                // C29b's.
                CapDesc::Memory { .. } => {
                    return Err(No::not_remotable(Outcome::Refused, place));
                }
            }
        }
        let target = self.target(node, &head, body)?;
        if !caps.is_empty() && matches!(target, Target::Bind(_)) {
            return Err(No::not_remotable(Outcome::Refused, 0));
        }
        let until = since.saturating_add(deadline::to_run(head.remaining));
        let ask = Ask {
            info: head.info,
            method: head.method,
            id: head.id,
            extensions: head.extensions.octets().to_vec(),
        };
        if self.runs(&node, head.id, target) {
            // As its manager would say (ADR 0071, rule 3). Two answers at once
            // would each bring its sessions, and nobody could say which of
            // them came first.
            return Err(No::overloaded(RETRY));
        }
        // The peer has given up whatever it sent with this ID before.
        self.drop_queued(node, head.id, target);
        let queued = self.came.iter().filter(|c| {
            let waits = matches!(c.state, State::Queued { .. });
            waits && c.node == node
        });
        let queued = queued.count();
        if is_long {
            let worker = self.worker_for(&node).filter(|_| queued == 0);
            let worker = worker.ok_or_else(|| No::overloaded(RETRY_LONG))?;
            return self.start(
                now,
                local,
                order,
                worker,
                &ask,
                target,
                (body, &caps),
                until,
            );
        }
        if queued >= QUEUED {
            return Err(No::overloaded(RETRY));
        }
        if let Some(i) = self.at(order)
            && let Some(came) = self.came.get_mut(i)
        {
            came.state = State::Queued {
                ask,
                target,
                body: body.to_vec(),
                caps,
                until,
            };
        }
        Ok(())
    }

    fn target(
        &mut self,
        node: ObjectId,
        head: &RequestHead<'_>,
        body: &[u8],
    ) -> Result<Target, No> {
        let method = head.method;
        if head.session != 0 {
            let ended = || No::session_ended(Outcome::Refused);
            let export = self.exports.get_mut(&(node, head.session));
            let export = export.filter(|e| !e.ended).ok_or_else(ended)?;
            if export.count == 0 {
                // So it did come.
                export.count = 1;
                export.unsure = export.unsure.saturating_sub(1);
            }
            if method >= aspis_call::protocol::FIRST {
                // A manager's runtime would believe that they come from its
                // client.
                return Err(No::no_such_method(method));
            }
            return Ok(Target::Session(head.session));
        }
        if method == PeerMethod::ExportRead.number() {
            // Memory of another node's is C29b's.
            return Err(No::not_remotable(Outcome::Refused, 0));
        }
        if method != node_v1::methods::bind::NUMBER {
            return Err(No::no_such_method(method));
        }
        // This node serves that interface, so it reads the body. The
        // manager gets the same octets.
        let mut cx = DecodeCx::new(node_v1::MINOR, Mode::Tolerant, 0);
        let bind = decode_all(body, &mut cx, node_v1::methods::bind::Request::decode);
        let bind = bind.map_err(|_| No::malformed())?;
        let mut served = self.served.iter();
        let i = served.position(|s| s.interface == bind.interface);
        i.map(Target::Bind).ok_or_else(No::no_such_object)
    }

    /// Whether a worker has this request of a peer's.
    pub(super) fn runs(&self, node: &ObjectId, id: RequestId, to: Target) -> bool {
        self.came.iter().any(|c| c.node == *node && c.runs(id, to))
    }

    /// An earlier sending of the same request that waits.
    fn drop_queued(&mut self, node: ObjectId, id: RequestId, to: Target) {
        let mut same = self.came.iter().filter(|c| c.node == node);
        let is = |s: &State<L::Cap>| {
            matches!(s, State::Queued { ask, target, .. }
                if ask.id == id && *target == to)
        };
        let same = same.find(|c| is(&c.state));
        if let Some((order, method)) = same.and_then(|c| match &c.state {
            State::Queued { ask, .. } => Some((c.order, ask.method)),
            _ => None,
        }) {
            self.refuse(order, method, &No::canceled(Outcome::Unreachable));
        }
    }

    /// A free worker, if this peer may have one more.
    fn worker_for(&self, node: &ObjectId) -> Option<usize> {
        let of = |b: &&Busy<L::Cap>| b.peer == Some(*node);
        if self.workers.iter().flatten().filter(of).count() >= WORKERS_OF_PEER {
            return None;
        }
        self.workers.iter().position(Option::is_none)
    }

    /// Gives workers what waits: sessions that are to be closed first, so
    /// that they are when the next peer has the seat.
    pub(super) fn start_work(&mut self, now: u64, local: &mut L) {
        while let Some(worker) = self.workers.iter().position(Option::is_none) {
            let Some(on) = self.closing.pop_front() else {
                break;
            };
            let busy = Busy {
                uses: vec![on],
                ..Busy::default()
            };
            self.assign(worker, busy, What::Close { on: vec![on] });
        }
        self.close_again(now);
        self.start_dups(now, local);
        loop {
            let queued = self.came.iter().filter_map(|c| match &c.state {
                State::Queued { .. } => Some((c.order, self.worker_for(&c.node)?)),
                _ => None,
            });
            let Some((order, worker)) = queued.min() else {
                return;
            };
            let state = self.at(order).and_then(|i| self.came.get_mut(i));
            let nothing = State::Sent { gives: Vec::new() };
            let state = state.map(|c| core::mem::replace(&mut c.state, nothing));
            let Some(State::Queued {
                ask,
                target,
                body,
                caps,
                until,
            }) = state
            else {
                return;
            };
            let body = (body.as_slice(), &caps);
            if let Err(no) = self.start(now, local, order, worker, &ask, target, body, until) {
                self.refuse(order, ask.method, &no);
            }
        }
    }

    pub(super) fn may_close_again(&self) -> bool {
        let mut busy = self.workers.iter().flatten();
        busy.all(|b| b.tries == 0) && self.workers.iter().any(Option::is_none)
    }

    /// Has the next session closed whose manager didn't answer before. One
    /// worker at most waits for such managers.
    fn close_again(&mut self, now: u64) {
        if !self.may_close_again() {
            return;
        }
        let Some(worker) = self.workers.iter().position(Option::is_none) else {
            return;
        };
        let due = self.unclosed.iter().enumerate();
        let due = due.filter(|(_, u)| u.from <= now);
        let Some((i, _)) = due.min_by_key(|(_, u)| u.from) else {
            return;
        };
        let Unclosed { cap, tries, .. } = self.unclosed.swap_remove(i);
        let busy = Busy {
            uses: vec![cap],
            tries,
            ..Busy::default()
        };
        self.assign(worker, busy, What::Close { on: vec![cap] });
    }

    /// Keeps a session that is still open, to close it later.
    fn still_open(&mut self, now: u64, local: &mut L, cap: L::Cap, tries: u32) {
        let wait = UNCLOSED_FROM.saturating_mul(1 << tries.min(16));
        self.unclosed.push(Unclosed {
            cap,
            tries: tries.saturating_add(1),
            from: now.saturating_add(wait.min(UNCLOSED_TO)),
        });
        if self.unclosed.len() > UNCLOSED {
            let all = self.unclosed.iter().enumerate();
            if let Some((i, _)) = all.max_by_key(|(_, u)| u.tries) {
                let gone = self.unclosed.swap_remove(i);
                local.delete(gone.cap);
            }
        }
    }

    /// Gives a job to a worker: its number.
    pub(super) fn assign(&mut self, worker: usize, busy: Busy<L::Cap>, what: What<L::Cap>) -> u64 {
        self.number += 1;
        let number = self.number;
        for of in &busy.exports {
            if let Some(e) = self.exports.get_mut(of) {
                e.calls += 1;
            }
        }
        if let Some(w) = self.workers.get_mut(worker) {
            *w = Some(Busy { number, ..busy });
        }
        self.jobs.push_back(Job {
            number,
            worker,
            what,
        });
        number
    }

    /// Under which grant a peer's manager has what it gets.
    pub(super) fn grant_of(&self, node: &ObjectId, target: Target) -> u32 {
        match target {
            Target::Bind(i) => grant_of_manager(i),
            Target::Session(export) => {
                let export = self.exports.get(&(*node, export));
                export.map_or(super::OTHERS, |e| e.manager)
            }
        }
    }

    /// What a manager gets for what a peer passes. None: there is no room,
    /// and nothing of it is left.
    #[allow(clippy::type_complexity)]
    fn unwrap(
        &mut self,
        local: &mut L,
        node: ObjectId,
        caps: &Caps,
        grant: u32,
    ) -> Option<(Vec<Pass<L::Cap>>, Vec<Badge>, Busy<L::Cap>)> {
        let mut all = Vec::new();
        let mut passes = Vec::new();
        let mut busy = Busy {
            peer: Some(node),
            ..Busy::default()
        };
        for cap in caps.iter() {
            let pass = match cap {
                CapDesc::Sender { export, rights } => {
                    let got = self.receive(local, grant, (node, export), rights);
                    got.map(|(badge, cap)| (cap, Some(Badge::Import(badge)), None))
                }
                CapDesc::Receiver { export, rights } => {
                    let of = (node, export);
                    let export = self.session(&of).map(|e| (e.cap, e.chain));
                    match export {
                        // This node's own badge, so no manager is asked.
                        Some((_, Some(badge))) => {
                            let got = self.dup(local, badge, rights).ok();
                            got.map(|(badge, cap)| (cap, Some(Badge::Chain(badge)), None))
                        }
                        Some((cap, None)) => {
                            busy.exports.push(of);
                            Some((cap, None, Some(rights)))
                        }
                        None => None,
                    }
                }
                CapDesc::Memory { .. } => None,
            };
            let Some((cap, passed, dup)) = pass else {
                self.not_run(&passes);
                busy.uses.iter().for_each(|c| local.delete(*c));
                return None;
            };
            if let Some(passed) = passed {
                passes.push(passed);
                busy.uses.push(cap);
            }
            all.push(Pass { cap, dup });
        }
        Some((all, passes, busy))
    }

    /// A request ran nothing. What it brought never came, as the peer sees
    /// it too.
    fn not_run(&mut self, passes: &[Badge]) {
        for passed in passes {
            if let Badge::Import(badge) = passed
                && let Some(p) = self.proxies.get(badge)
                && let Some(i) = self.imports.get_mut(&(p.node, p.session))
            {
                i.received = i.received.saturating_sub(1);
            }
        }
        self.not_kept(passes);
    }

    /// No manager has these badges.
    fn not_kept(&mut self, passes: &[Badge]) {
        for passed in passes {
            let (Badge::Import(badge) | Badge::Chain(badge)) = passed;
            self.close_proxy(*badge);
        }
    }

    /// Gives a request to a worker. An error says that the manager has seen
    /// nothing of it.
    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        now: u64,
        local: &mut L,
        order: u64,
        worker: usize,
        ask: &Ask,
        target: Target,
        (body, caps): (&[u8], &Caps),
        until: u64,
    ) -> Result<(), No> {
        let Some(i) = self.at(order) else {
            return Ok(());
        };
        if until <= now {
            return Err(No::deadline_passed(Outcome::Unreachable));
        }
        let node = match self.came.get(i) {
            Some(c) => c.node,
            None => return Ok(()),
        };
        let on = match target {
            Target::Session(export) => {
                let export = self.session(&(node, export));
                let export = export.ok_or_else(|| No::session_ended(Outcome::Refused))?;
                export.cap
            }
            Target::Bind(interface) => {
                if !self.admits_exports(&node, 1) {
                    return Err(No::limit(LimitKind::SESSIONS, EXPORTS.most));
                }
                let seat = self.seats.iter().position(|s| s.owner == Some(node));
                let served = self.served.get(interface);
                let grant = served.zip(seat).and_then(|(s, seat)| s.grants.get(seat));
                grant.copied().flatten().ok_or_else(No::no_such_object)?
            }
        };
        let senders = caps
            .iter()
            .filter(|c| matches!(c, CapDesc::Sender { .. }))
            .count();
        if !self.admits_imports(&node, senders) {
            return Err(No::limit(LimitKind::IMPORTS_PER_SESSION, IMPORTS.most));
        }
        let deadline = local.count_of(until);
        let head = RequestHead {
            info: ask.info,
            method: ask.method,
            remaining: NonZeroU64::MIN,
            id: ask.id,
            session: 0,
            extensions: Extensions::decode(&ask.extensions).unwrap_or(Extensions::NONE),
        };
        let (message, memory) = message_in(local, worker, &head, body, caps.count(), deadline)?;
        let grant = self.grant_of(&node, target);
        let Some((caps, passes, mut busy)) = self.unwrap(local, node, caps, grant) else {
            memory.into_iter().for_each(|m| local.delete(m));
            return Err(No::no_memory(Outcome::Refused));
        };
        busy.uses.extend(memory);
        if let Target::Session(export) = target {
            busy.exports.push((node, export));
        }
        let what = What::Call {
            on,
            message,
            caps,
            body: memory,
            deadline,
            peer: *node.as_octets(),
            bind: matches!(target, Target::Bind(_)),
        };
        let number = self.assign(worker, busy, what);
        if let Some(came) = self.came.get_mut(i) {
            came.state = State::Running {
                number,
                id: ask.id,
                method: ask.method,
                target,
                passes,
                until,
                left: false,
            };
        }
        Ok(())
    }

    // ---- What comes of a job ----------------------------------------------------------

    /// Takes what came of a job. One that nobody waits for any more is as
    /// welcome: its worker is free again.
    pub fn done(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        number: u64,
        done: impl Into<Done<L::Cap>>,
    ) {
        let Done { end, open } = done.into();
        let is = |w: &Option<Busy<L::Cap>>| w.as_ref().is_some_and(|b| b.number == number);
        let Some(worker) = self.workers.iter().position(is) else {
            // No job ends twice.
            return;
        };
        let busy = self.workers.get_mut(worker).and_then(Option::as_mut);
        let (uses, exports, tries) = busy.map_or_else(Default::default, |b| {
            (
                core::mem::take(&mut b.uses),
                core::mem::take(&mut b.exports),
                b.tries,
            )
        });
        // The worker's own that there was no room for before.
        let was_left = uses.is_empty() && matches!(end, End::Closed);
        let (ours, theirs): (Vec<_>, Vec<_>) = open.into_iter().partition(|c| uses.contains(c));
        let gone = uses.into_iter().filter(|c| !ours.contains(c));
        gone.for_each(|c| local.delete(c));
        for cap in ours {
            self.still_open(turn.now, local, cap, tries);
        }
        let mut open = Vec::new();
        for cap in theirs {
            match local.adopt(cap) {
                Some(cap) => self.still_open(turn.now, local, cap, 0),
                None => open.push(cap),
            }
        }
        let mut left = Vec::new();
        let end = match end {
            End::Answer {
                head,
                body,
                mut sessions,
            } => {
                left = self.adopt(local, sessions.iter_mut().map(|s| &mut s.cap));
                match left.is_empty() {
                    true => End::Answer {
                        head,
                        body,
                        sessions,
                    },
                    false => {
                        let no = No::no_memory(Outcome::Failed);
                        End::Error {
                            outcome: no.outcome,
                            error: no.error,
                            ended: false,
                            replayed: head.info.replayed(),
                        }
                    }
                }
            }
            End::Dups(mut caps) => {
                left = self.adopt(local, caps.iter_mut());
                match left.first() {
                    None => End::Dups(caps),
                    Some(first) => End::NoDup(*first),
                }
            }
            end => end,
        };
        match end {
            End::Marked { failed } => {
                self.free(worker);
                self.marked(turn.now, local, number, failed);
            }
            End::Dups(caps) => {
                self.free(worker);
                self.dupped(number, Ok(caps));
            }
            End::NoDup(cap) => {
                self.free(worker);
                self.dupped(number, Err(left.is_empty().then_some(cap)));
            }
            end => self.came_to(turn, local, number, worker, end),
        }
        // Not before what the job brought is seen to.
        exports.iter().for_each(|of| self.used(local, of));
        if !was_left {
            left.extend(open);
        }
        // It is free after an error, and has no more to do with them after an
        // answer that it still keeps. They are its manager's then, until the
        // grant ends.
        let is_free = self.workers.get(worker).is_some_and(Option::is_none);
        if !left.is_empty() && is_free {
            self.assign(worker, Busy::default(), What::Close { on: left });
        }
    }

    /// Takes the sessions that a worker has brought. If there is no room for
    /// one, all are closed: those that are left are the worker's to close.
    fn adopt<'c>(
        &mut self,
        local: &mut L,
        brought: impl Iterator<Item = &'c mut L::Cap>,
    ) -> Vec<L::Cap>
    where
        L::Cap: 'c,
    {
        let (mut ours, mut left) = (Vec::new(), Vec::new());
        for cap in brought {
            // After one that there is no room for, the others stay where they
            // are.
            let own = match left.is_empty() {
                true => local.adopt(*cap),
                false => None,
            };
            match own {
                Some(own) => {
                    *cap = own;
                    ours.push(own);
                }
                None => left.push(*cap),
            }
        }
        if !left.is_empty() {
            self.closing.extend(ours);
        }
        left
    }

    fn came_to(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        number: u64,
        worker: usize,
        end: End<L::Cap>,
    ) {
        let Some(end) = self.first_came_to(number, worker, end) else {
            return;
        };
        let running = |c: &&mut Came<L::Cap>| matches!(&c.state, State::Running { number: n, .. } if *n == number);
        let came = self.came.iter_mut().find(running);
        let found = came.and_then(|c| match &mut c.state {
            State::Running {
                id,
                method,
                target,
                passes,
                until,
                left,
                ..
            } => Some((
                (c.order, c.node, *id, *method),
                (*target, core::mem::take(passes), *until, *left),
            )),
            _ => None,
        });
        let Some(((order, node, id, method), (target, passes, until, left))) = found else {
            self.free(worker);
            return self.drop_sessions(end);
        };
        if let Target::Session(export) = target
            && matches!(end, End::Error { ended: true, .. })
        {
            self.export_is_gone(local, &(node, export));
        }
        // Whose the badges are that came with the request. After a repeat,
        // the manager has those of the first one.
        let (outcome, replayed) = match &end {
            End::Error {
                outcome, replayed, ..
            } => (Some(*outcome), *replayed),
            End::Answer { head, body, .. } => (outcome_of(head, body), head.info.replayed()),
            _ => (None, false),
        };
        if matches!(outcome, Some(Outcome::Refused | Outcome::Unreachable)) {
            self.not_run(&passes);
        } else if replayed {
            self.not_kept(&passes);
        }
        let mut caps = Caps::NONE;
        let (head, body, long) = match end {
            End::Error { outcome, error, .. } => {
                let no = No::new(outcome, error);
                (say::error_to(method), no.envelope(), None)
            }
            End::Answer {
                head,
                body,
                sessions,
            } => {
                let of = (node, id, until);
                match self.give_sessions(turn, local, of, target, replayed, &sessions) {
                    Ok(given) => {
                        caps = given;
                        match body {
                            Body::Short(body) => (head, body, None),
                            Body::Long(len) => (head, Vec::new(), Some(len)),
                        }
                    }
                    Err(no) => (say::error_to(method), no.envelope(), None),
                }
            }
            _ => {
                self.free(worker);
                self.abandon(order, Reset::Abandoned);
                return;
            }
        };
        let gives = gives(&caps);
        if left {
            self.free(worker);
            self.lose(&node, &gives);
            self.abandon(order, Reset::Abandoned);
            return;
        }
        let Some(frame) = frame(&head, &body, caps, long.map(|n| (worker, n))) else {
            // It is one that no frame can hold, though the method ran.
            self.free(worker);
            self.lose(&node, &gives);
            return self.refuse(order, method, &No::internal(Outcome::Failed));
        };
        if long.is_none() {
            self.free(worker);
        }
        let until = turn.now.saturating_add(LONG_OUT);
        self.answer(order, frame, gives, until);
    }

    pub(super) fn free(&mut self, worker: usize) {
        if let Some(w) = self.workers.get_mut(worker) {
            *w = None;
        }
    }

    /// Sessions came for nobody.
    fn drop_sessions(&mut self, end: End<L::Cap>) {
        if let End::Answer { sessions, .. } = end {
            self.closing.extend(sessions.iter().map(|s| s.cap));
        }
    }

    /// The answer that brought these may not have reached anybody.
    fn lose(&mut self, node: &ObjectId, gives: &[u64]) {
        for export in gives {
            self.not_taken(node, *export, 0);
        }
    }

    fn answer(&mut self, order: u64, frame: Frame<L::Cap>, gives: Vec<u64>, until: u64) {
        let turn = self.next_order();
        if let Some(i) = self.at(order)
            && let Some(came) = self.came.get_mut(i)
        {
            came.state = State::Answer {
                frame,
                gives,
                order: turn,
                begun: false,
                until,
            };
        }
    }

    /// Answers a request with an error of this node's.
    fn refuse(&mut self, order: u64, method: u16, no: &No) {
        let head = say::error_to(method);
        let front = stream::front(&Front {
            caps: Caps::NONE,
            head: Head::Answer(head),
            body: no.envelope().len(),
        });
        if let Some(front) = front {
            let frame = Frame::new(front, &no.envelope(), Rest::None, 0);
            // It is short.
            self.answer(order, frame, Vec::new(), u64::MAX);
        }
    }

    /// Forgets a stream, and says why nobody answers.
    fn abandon(&mut self, order: u64, why: Reset) {
        let Some(i) = self.at(order) else { return };
        let came = self.came.swap_remove(i);
        if let Some(link) = came.link {
            self.resets_to_send.push((link, came.stream, why));
        }
    }

    pub(super) fn end_exports_of(&mut self, now: u64, local: &mut L, node: ObjectId) {
        // Nothing of it goes on, whatever connection it came on.
        self.lose_where(now, local, &|c| c.node == node);
        let of = self.exports.keys().filter(|(n, _)| *n == node);
        for of in of.copied().collect::<Vec<_>>() {
            self.close_export(local, &of);
        }
        let mut badges = Vec::new();
        for r in self.returned.extract_if(.., |r| r.is_to(&node)) {
            badges.push(r.badge());
        }
        badges.into_iter().for_each(|b| self.close_proxy(b));
    }

    // ---- Seats -----------------------------------------------------------------------------

    /// Gives a peer a seat: the one it had, a free one, or that of whoever
    /// has been away for the longest time.
    pub(super) fn seat(&mut self, roads: &[(LinkId, ObjectId)], node: ObjectId) {
        if self.seats.iter().any(|s| s.owner == Some(node)) {
            return;
        }
        let here = |s: &Seat| s.owner.is_some_and(|o| roads.iter().any(|(_, n)| *n == o));
        let since = self.next_order();
        let free = self.seats.iter_mut().filter(|s| !here(s));
        let seat = free.min_by_key(|s| (s.owner.is_some(), s.since));
        // There are as many as there can be peers.
        if let Some(seat) = seat {
            *seat = Seat {
                owner: Some(node),
                since,
            };
        }
    }

    // ---- A turn ------------------------------------------------------------------------------

    pub(super) fn lose_answers(&mut self, now: u64, local: &mut L, open: &dyn Fn(LinkId) -> bool) {
        self.lose_where(now, local, &|c| c.link.is_some_and(|l| !open(l)));
    }

    /// Ends requests whose peer can't be told anything any more.
    fn lose_where(&mut self, now: u64, local: &mut L, lost: &dyn Fn(&Came<L::Cap>) -> bool) {
        let mut orders: Vec<u64> = Vec::new();
        orders.extend(self.came.iter().filter(|c| lost(c)).map(|c| c.order));
        for order in orders {
            let Some(i) = self.at(order) else { continue };
            let Some(came) = self.came.get_mut(i) else {
                continue;
            };
            let link = came.link.take();
            let (node, stream) = (came.node, came.stream);
            match &came.state {
                State::Running { .. } => self.call_off(now, local, order),
                State::Answer { frame, gives, .. } => {
                    let (worker, gives) = (worker_of(frame), gives.clone());
                    if let Some(worker) = worker {
                        self.free(worker);
                    }
                    self.lose(&node, &gives);
                    self.came.swap_remove(i);
                }
                State::Sent { gives } => {
                    let gives = gives.clone();
                    self.lose(&node, &gives);
                    self.came.swap_remove(i);
                }
                State::Reading(_) | State::Queued { .. } => {
                    self.came.swap_remove(i);
                }
            }
            if let Some(link) = link {
                self.free_place(&node, (link, stream));
            }
        }
    }

    /// Nobody waits any more for a call that a worker makes. The manager is
    /// told, and the worker stays with it until it answers. The manager of a
    /// third node's session is this engine itself, which gives up its own call
    /// there.
    fn call_off(&mut self, now: u64, local: &mut L, order: u64) {
        let Some(i) = self.at(order) else { return };
        let Some(came) = self.came.get_mut(i) else {
            return;
        };
        let node = came.node;
        let State::Running {
            id,
            method,
            target,
            left,
            ..
        } = &mut came.state
        else {
            return;
        };
        if core::mem::replace(left, true) {
            return;
        }
        let (id, method, target) = (*id, *method, *target);
        let on = match target {
            Target::Session(export) => {
                let export = self.exports.get(&(node, export));
                if let Some(badge) = export.and_then(|e| e.chain) {
                    return self.cancel(now, local, badge, id);
                }
                export.map(|e| e.cap)
            }
            Target::Bind(interface) => {
                let seat = self.seats.iter().position(|s| s.owner == Some(node));
                let served = self.served.get(interface).zip(seat);
                served.and_then(|(s, seat)| s.grants.get(seat).copied().flatten())
            }
        };
        let mut octets = [0; Cancel::LEN];
        let mut w = Writer::new(&mut octets);
        let info = Info::NONE;
        let cancel = Cancel { info, method, id };
        if let Some(on) = on
            && cancel.encode(&mut w).is_ok()
        {
            local.send(on, w.written());
        }
    }

    pub(super) fn answers_in_time<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        now: u64,
        local: &mut L,
    ) {
        for (link, stream, why) in self.resets_to_send.drain(..) {
            if let Some(quic) = peers.quic(link) {
                stream::give_up(quic, stream, why);
            }
        }
        // A peer that has given up its calls.
        let mut gone = Vec::new();
        for came in &self.came {
            let is_ours = matches!(came.state, State::Queued { .. } | State::Running { .. });
            let quic = came.link.filter(|_| is_ours).and_then(|l| peers.quic(l));
            if quic.is_some_and(|q| stream::fate(q, came.stream) != Fate::Sent) {
                gone.push(came.order);
            }
        }
        for order in gone {
            let came = self.at(order).and_then(|i| self.came.get(i));
            let Some((node, state)) = came.map(|c| (c.node, &c.state)) else {
                continue;
            };
            match state {
                State::Running { left: false, .. } => {
                    self.call_off(now, local, order);
                    let resets = self.resets.entry(node).or_default();
                    resets.push_back(now);
                    while resets.len() > RESETS {
                        resets.pop_front();
                    }
                }
                State::Queued { .. } => self.abandon(order, Reset::Rejected),
                _ => {}
            }
        }
        let late = |c: &&Came<L::Cap>| match c.state {
            State::Queued { until, .. } => until <= now,
            State::Running {
                until, left: false, ..
            } => until.saturating_add(LATE) <= now,
            State::Answer {
                ref frame, until, ..
            } => frame.is_long() && until <= now,
            _ => false,
        };
        let late: Vec<u64> = self.came.iter().filter(late).map(|c| c.order).collect();
        for order in late {
            let came = self.at(order).and_then(|i| self.came.get(i));
            let Some((state, link, stream)) = came.map(|c| (&c.state, c.link, c.stream)) else {
                continue;
            };
            if let State::Queued { ask, .. } = state {
                let method = ask.method;
                self.refuse(order, method, &No::deadline_passed(Outcome::Unreachable));
                continue;
            }
            if let Some(quic) = link.and_then(|l| peers.quic(l)) {
                stream::give_up(quic, stream, Reset::Abandoned);
            }
            if let State::Answer { frame, gives, .. } = state {
                // Its peer doesn't read it, and the worker is wanted.
                let (worker, gives) = (worker_of(frame), gives.clone());
                worker.into_iter().for_each(|w| self.free(w));
                if let Some(i) = self.at(order) {
                    let came = self.came.swap_remove(i);
                    self.lose(&came.node, &gives);
                }
                continue;
            }
            self.call_off(now, local, order);
        }
        // A long request that takes its peer's place for too long.
        let slow = self.came.iter().find(|c| {
            let place = self.places.get(&c.node);
            let place = place.filter(|p| c.link == Some(p.of.0) && c.stream == p.of.1);
            place.is_some_and(|p| !p.there && p.since.saturating_add(LONG_IN) <= now)
        });
        if let Some((order, node, of)) =
            slow.and_then(|c| Some((c.order, c.node, (c.link?, c.stream))))
        {
            self.free_place(&node, of);
            if let Some(quic) = peers.quic(of.0) {
                stream::give_up(quic, of.1, Reset::Rejected);
            }
            if let Some(i) = self.at(order) {
                self.came.swap_remove(i);
            }
        }
    }

    /// Ends the connection of a peer that gives up call after call.
    pub(super) fn end_rapid_resets<T: Tls>(&mut self, peers: &mut Peers<T>, turn: &mut Turn<'_>) {
        let many = |r: &alloc::collections::VecDeque<u64>| {
            let first = r
                .front()
                .is_some_and(|t| *t > turn.now.saturating_sub(RESETS_IN));
            r.len() >= RESETS && first
        };
        let mut bad = Vec::new();
        bad.extend(self.resets.iter().filter(|(_, r)| many(r)).map(|(n, _)| *n));
        for node in bad {
            self.resets.remove(&node);
            for (link, _) in peers.roads().into_iter().filter(|(_, n)| *n == node) {
                peers.broke_a_rule(turn, link);
            }
        }
    }

    /// Whether a long answer is being written on a connection.
    pub(super) fn is_answering(&self, link: LinkId) -> bool {
        self.came.iter().filter(|c| live(c, link)).any(|c| {
            matches!(&c.state, State::Answer { frame, begun: true, .. }
                if frame.is_long() && !frame.whole)
        })
    }

    pub(super) fn write_answers<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        local: &mut L,
        pieces: &mut usize,
    ) {
        // Each connection's next long one may begin.
        let long = self.came.iter();
        let long = long.filter_map(|c| Some((c.waits_to_write()?, c.link?)));
        let mut long: Vec<(u64, LinkId)> = long.collect();
        long.sort_unstable();
        for (turn, link) in long {
            if self.is_busy(link) {
                continue;
            }
            for came in &mut self.came {
                if let State::Answer { order, begun, .. } = &mut came.state
                    && *order == turn
                {
                    *begun = true;
                }
            }
        }
        let mut free = Vec::new();
        let mut lost = Vec::new();
        self.came.retain_mut(|came| {
            let Some(quic) = came.link.and_then(|l| peers.quic(l)) else {
                return true;
            };
            let node = came.node;
            if let State::Sent { gives } = &mut came.state {
                return match stream::fate(quic, came.stream) {
                    Fate::Sent => true,
                    Fate::Taken => false,
                    Fate::Refused => {
                        stream::reset(quic, came.stream, Reset::Canceled);
                        lost.push((node, core::mem::take(gives)));
                        false
                    }
                };
            }
            let State::Answer {
                frame,
                gives,
                begun,
                ..
            } = &mut came.state
            else {
                return true;
            };
            if frame.is_long() && !*begun {
                // Its caller may have given it up.
                if stream::fate(quic, came.stream) == Fate::Sent {
                    return true;
                }
                stream::reset(quic, came.stream, Reset::Canceled);
                free.extend(worker_of(frame));
                lost.push((node, core::mem::take(gives)));
                return false;
            }
            match frame.write(quic, came.stream, local, pieces) {
                Wrote::Whole => {
                    free.extend(worker_of(frame));
                    let gives = core::mem::take(gives);
                    came.state = State::Sent { gives };
                    true
                }
                Wrote::Blocked => true,
                Wrote::Later => {
                    self.later = true;
                    true
                }
                Wrote::Stopped | Wrote::Gone | Wrote::Unread => {
                    stream::reset(quic, came.stream, Reset::Abandoned);
                    free.extend(worker_of(frame));
                    lost.push((node, core::mem::take(gives)));
                    false
                }
            }
        });
        for worker in free {
            self.free(worker);
            // Somebody may wait for it.
            self.later = true;
        }
        for (node, gives) in lost {
            self.lose(&node, &gives);
        }
    }
}

pub(super) fn worker_of<C>(frame: &Frame<C>) -> Option<usize> {
    match frame.rest {
        Rest::Worker(worker) => Some(worker),
        _ => None,
    }
}

/// The exports that an answer brings.
fn gives(caps: &Caps) -> Vec<u64> {
    let gives = caps.iter().filter_map(|c| match c {
        CapDesc::Sender { export, .. } => Some(export),
        _ => None,
    });
    gives.collect()
}

/// The outcome of an error that a manager answers with. None: it is a reply,
/// or its first octet says nothing.
fn outcome_of(head: &ResponseHead, body: &Body) -> Option<Outcome> {
    match body {
        Body::Short(body) if head.answer == Answer::Error => message::error_outcome(body),
        _ => None,
    }
}

pub(super) fn frame<C: Copy>(
    head: &ResponseHead,
    body: &[u8],
    caps: Caps,
    long: Option<(usize, usize)>,
) -> Option<Frame<C>> {
    let len = long.map_or(body.len(), |(_, n)| n);
    if len > crate::BODY_LIMIT as usize {
        return None;
    }
    let front = stream::front(&Front {
        caps,
        head: Head::Answer(*head),
        body: len,
    })?;
    Some(match long {
        None => Frame::new(front, body, Rest::None, 0),
        Some((worker, n)) => Frame::new(front, &[], Rest::Worker(worker), n),
    })
}

/// The message that a worker sends to a manager of this node, and the memory
/// object of a body that spilled. Without `caps` capabilities, which the
/// worker adds.
pub(super) fn message_in<L: Local>(
    local: &mut L,
    worker: usize,
    head: &RequestHead<'_>,
    body: &[u8],
    caps: u8,
    deadline: u64,
) -> Result<(Vec<u8>, Option<L::Cap>), No> {
    let internal = || No::internal(Outcome::Refused);
    let count = NonZeroU64::new(deadline).ok_or_else(internal)?;
    let incoming = request_in(head, body.len(), caps, count);
    let incoming = incoming.map_err(|e| No::refused(e.rpc(crate::BODY_LIMIT)))?;
    let mut octets = [0; aspis_call::MAX_INLINE];
    let mut w = Writer::new(&mut octets);
    let memory = match incoming.place {
        To::Inline => {
            incoming.encode(&mut w, None).map_err(|_| internal())?;
            w.put(body).map_err(|_| internal())?;
            None
        }
        To::Spilled => {
            let at = SpillRef {
                offset: 0,
                length: body.len() as u64,
            };
            incoming.encode(&mut w, Some(&at)).map_err(|_| internal())?;
            Some(local.fill(worker, body).ok_or_else(internal)?)
        }
    };
    Ok((w.written().to_vec(), memory))
}
