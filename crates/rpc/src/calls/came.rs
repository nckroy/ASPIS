// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's side: other nodes that call managers of this one.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Cancel, Info, RequestId, ResponseHead};
use aspis_call::spill::SpillRef;
use aspis_interfaces::aspis::rpc::node::v1 as node_v1;
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{Connection, Dir, StreamId};
use idl_rt::{
    cap::Rights,
    error::Outcome,
    rpc::v1::types::LimitKind,
    wire::{DecodeCx, Mode, Writer, decode_all},
};

use super::limits::*;
use super::local::{Body, End, Job, Local, What};
use super::say::{self, No};
use super::stream::{self, Fate, Frame, Read, Reading, Rest, Wrote};
use super::{Ask, Busy, Calls};
use crate::cap::{CapDesc, Caps};
use crate::codes::Reset;
use crate::frame::{FrameHead, Front};
use crate::message::{Head, RequestHead, Type};
use crate::peer::{PeerMethod, PeerRequest};
use crate::peers::limits::SECOND;
use crate::peers::{LinkId, Peers, Tls, Turn};
use crate::translate::{Place as To, request_in};
use crate::{Error, deadline};

/// A session of this node's that a peer may call.
pub(super) struct Export<C> {
    cap: C,
    rights: Rights,
    /// How often it was sent, less what was given back.
    count: u32,
    /// How often it was sent beside that, and may not have come.
    unsure: u32,
    /// The bind that brought it. A repeat brings the same badge, and mustn't
    /// make a second export of it.
    by: RequestId,
    /// Until when it stays when it may be that nobody has it. The peer may
    /// ask once more.
    pub(super) until: u64,
    /// Workers that call it now.
    calls: usize,
    /// It is closed when they are done.
    ended: bool,
}

impl<C> Export<C> {
    /// It goes after a while.
    pub(super) fn is_unsure(&self) -> bool {
        self.count == 0 && !self.ended
    }
}

/// A peer's own number among the managers' grants.
#[derive(Clone, Copy, Default)]
pub(super) struct Seat {
    owner: Option<ObjectId>,
    /// When it was given, in the order of all.
    since: u64,
}

/// Whom a request goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// An export, by its number.
    Session(u64),
    /// The manager of the interface at this place in the list.
    Bind(usize),
}

enum State<C> {
    Reading(Reading),
    /// A short request that waits for a worker.
    Queued {
        ask: Ask,
        target: Target,
        body: Vec<u8>,
        until: u64,
    },
    /// A worker has it.
    Running {
        number: u64,
        id: RequestId,
        method: u16,
        target: Target,
        until: u64,
        /// The peer waits no more, or can't be told.
        left: bool,
    },
    Answer {
        frame: Frame<C>,
        /// The export that it brings.
        gives: Option<u64>,
        /// Since when a long one waits for its turn, in the order of all.
        order: u64,
        begun: bool,
    },
    /// The whole answer is with quinn.
    Sent {
        gives: Option<u64>,
    },
}

/// A stream that a peer has opened.
pub(super) struct Came<C> {
    order: u64,
    /// None once its connection is over.
    link: Option<LinkId>,
    stream: StreamId,
    node: ObjectId,
    /// When its first octets were looked at.
    since: u64,
    state: State<C>,
}

impl<C> Came<C> {
    pub(super) fn wake(&self) -> Option<u64> {
        match &self.state {
            State::Queued { until, .. } => Some(*until),
            State::Running {
                until, left: false, ..
            } => Some(until.saturating_add(LATE)),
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
            PeerRequest::ExportRelease { export, delta } => self.released(&(node, export), delta),
            PeerRequest::ExportEnded { export } => {
                self.import_ended(now, local, node, export);
                Ok(())
            }
            // A second hello, or a call.
            _ => Err(Error::Method),
        }
    }

    fn released(&mut self, of: &(ObjectId, u64), delta: u32) -> Result<(), Error> {
        let Some(export) = self.exports.get_mut(of).filter(|e| !e.ended) else {
            // It has ended here, and the peer didn't know that yet.
            return Ok(());
        };
        let more = delta.saturating_sub(export.count);
        export.unsure = export.unsure.checked_sub(more).ok_or(Error::Delta)?;
        export.count = export.count.saturating_sub(delta);
        let by = export.by;
        if export.count == 0 && export.unsure == 0 && !self.asks_again(&of.0, by) {
            self.close_export(of);
        }
        Ok(())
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
        for cap in frame.caps().iter() {
            if let CapDesc::Receiver { export, .. } = cap
                && self.session(&(node, export)).is_none()
            {
                // Nothing is unwrapped that this peer wasn't given.
                return Err(malformed(Error::Capabilities));
            }
        }
        if !frame.caps().is_empty() {
            return Err(No::not_remotable(Outcome::Refused));
        }
        let target = self.target(node, &head, body)?;
        let until = since.saturating_add(deadline::to_run(head.remaining));
        let ask = Ask {
            info: head.info,
            method: head.method,
            id: head.id,
            extensions: head.extensions.octets().to_vec(),
        };
        // The peer has given up whatever it sent with this ID before.
        self.drop_queued(node, head.id);
        let queued = self.came.iter().filter(|c| {
            let waits = matches!(c.state, State::Queued { .. });
            waits && c.node == node
        });
        let queued = queued.count();
        if is_long {
            let worker = self.worker_for(&node).filter(|_| queued == 0);
            let worker = worker.ok_or_else(|| No::overloaded(RETRY_LONG))?;
            return self.start(now, local, order, worker, &ask, target, body, until);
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
                until,
            };
        }
        Ok(())
    }

    fn session(&self, of: &(ObjectId, u64)) -> Option<&Export<L::Cap>> {
        self.exports.get(of).filter(|e| !e.ended)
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
            return Err(No::not_remotable(Outcome::Refused));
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

    /// An earlier request of the same peer with this ID that waits.
    fn drop_queued(&mut self, node: ObjectId, id: RequestId) {
        let mut same = self.came.iter().filter(|c| c.node == node);
        let same = same.find(|c| matches!(&c.state, State::Queued { ask, .. } if ask.id == id));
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
            self.assign(worker, None, What::Close { on }, Some(on));
        }
        loop {
            let queued = self.came.iter().filter_map(|c| match &c.state {
                State::Queued { .. } => Some((c.order, self.worker_for(&c.node)?)),
                _ => None,
            });
            let Some((order, worker)) = queued.min() else {
                return;
            };
            let state = self.at(order).and_then(|i| self.came.get_mut(i));
            let nothing = State::Sent { gives: None };
            let state = state.map(|c| core::mem::replace(&mut c.state, nothing));
            let Some(State::Queued {
                ask,
                target,
                body,
                until,
            }) = state
            else {
                return;
            };
            if let Err(no) = self.start(now, local, order, worker, &ask, target, &body, until) {
                self.refuse(order, ask.method, &no);
            }
        }
    }

    fn assign(
        &mut self,
        worker: usize,
        peer: Option<ObjectId>,
        what: What<L::Cap>,
        uses: Option<L::Cap>,
    ) -> u64 {
        self.number += 1;
        let number = self.number;
        if let Some(w) = self.workers.get_mut(worker) {
            *w = Some(Busy { number, peer, uses });
        }
        self.jobs.push_back(Job {
            number,
            worker,
            what,
        });
        number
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
        body: &[u8],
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
        let (on, bind) = match target {
            Target::Session(export) => {
                let export = self.session(&(node, export));
                let export = export.ok_or_else(|| No::session_ended(Outcome::Refused))?;
                (export.cap, None)
            }
            Target::Bind(interface) => {
                if !self.admits_export(&node) {
                    return Err(No::limit(LimitKind::SESSIONS, EXPORTS.most));
                }
                let seat = self.seats.iter().position(|s| s.owner == Some(node));
                let served = self.served.get(interface);
                let grant = served.zip(seat).and_then(|(s, seat)| s.grants.get(seat));
                let grant = grant.copied().flatten().ok_or_else(No::no_such_object)?;
                (grant, Some(*node.as_octets()))
            }
        };
        let internal = || No::internal(Outcome::Refused);
        let deadline = local.count_of(until);
        let head = RequestHead {
            info: ask.info,
            method: ask.method,
            remaining: NonZeroU64::MIN,
            id: ask.id,
            session: 0,
            extensions: Extensions::decode(&ask.extensions).unwrap_or(Extensions::NONE),
        };
        let count = NonZeroU64::new(deadline).ok_or_else(internal)?;
        let incoming = request_in(&head, body.len(), 0, count);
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
        let what = What::Call {
            on,
            message: w.written().to_vec(),
            body: memory,
            deadline,
            bind,
        };
        if let Target::Session(export) = target
            && let Some(export) = self.exports.get_mut(&(node, export))
        {
            export.calls += 1;
        }
        let number = self.assign(worker, Some(node), what, memory);
        if let Some(came) = self.came.get_mut(i) {
            came.state = State::Running {
                number,
                id: ask.id,
                method: ask.method,
                target,
                until,
                left: false,
            };
        }
        Ok(())
    }

    // ---- What comes of a job ----------------------------------------------------------

    /// Takes what came of a job. One that nobody waits for any more is as
    /// welcome: its worker is free again.
    pub fn done(&mut self, turn: &mut Turn<'_>, local: &mut L, number: u64, mut end: End<L::Cap>) {
        let is = |w: &Option<Busy<L::Cap>>| w.as_ref().is_some_and(|b| b.number == number);
        let Some(worker) = self.workers.iter().position(is) else {
            // No job ends twice.
            return;
        };
        let busy = self.workers.get_mut(worker).and_then(Option::as_mut);
        if let Some(used) = busy.and_then(|b| b.uses.take()) {
            local.delete(used);
        }
        if let End::Answer {
            session: Some(session),
            ..
        } = &mut end
        {
            let brought = *session;
            let Some(ours) = local.adopt(brought) else {
                let no = No::no_memory(Outcome::Failed);
                let no = End::Error {
                    outcome: no.outcome,
                    error: no.error,
                    ended: false,
                };
                self.came_to(turn, local, number, worker, no);
                // An error leaves the worker free.
                self.assign(worker, None, What::Close { on: brought }, None);
                return;
            };
            *session = ours;
        }
        self.came_to(turn, local, number, worker, end);
    }

    fn came_to(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        number: u64,
        worker: usize,
        end: End<L::Cap>,
    ) {
        let running = |c: &&Came<L::Cap>| matches!(&c.state, State::Running { number: n, .. } if *n == number);
        let came = self.came.iter().find(running);
        let found = came.and_then(|c| match c.state {
            State::Running {
                id,
                method,
                target,
                until,
                left,
                ..
            } => Some((c.order, c.node, id, method, target, until, left)),
            _ => None,
        });
        let Some((order, node, id, method, target, until, left)) = found else {
            self.free(worker);
            return self.drop_session(end);
        };
        if let Target::Session(export) = target {
            let of = (node, export);
            if let Some(e) = self.exports.get_mut(&of) {
                e.calls = e.calls.saturating_sub(1);
                if e.ended && e.calls == 0 {
                    self.close_export(&of);
                }
            }
            if matches!(end, End::Error { ended: true, .. }) {
                self.export_is_gone(&of);
            }
        }
        let mut gives = None;
        let (head, body, long) = match end {
            End::Error { outcome, error, .. } => {
                let no = No::new(outcome, error);
                (say::error_to(method), no.envelope(), None)
            }
            End::Answer {
                head,
                body,
                session,
            } => {
                let mut long = None;
                let body = match body {
                    Body::Short(body) => body,
                    Body::Long(len) => {
                        long = Some(len);
                        Vec::new()
                    }
                };
                if let Some(cap) = session {
                    // Its manager keeps the answer for a moment longer than
                    // the call's time.
                    let until = until.saturating_add(SECOND);
                    match self.export(turn, local, node, cap, id, until) {
                        Some(export) => {
                            gives = Some(export);
                            (head, body, long)
                        }
                        None => {
                            let no = No::no_memory(Outcome::Failed);
                            (say::error_to(method), no.envelope(), None)
                        }
                    }
                } else {
                    (head, body, long)
                }
            }
            End::Lost | End::Closed => {
                self.free(worker);
                self.abandon(order, Reset::Abandoned);
                return;
            }
        };
        if left {
            self.free(worker);
            self.not_taken(&node, gives);
            self.abandon(order, Reset::Abandoned);
            return;
        }
        let answer = self.frame(&node, &head, &body, gives, long.map(|n| (worker, n)));
        let Some(frame) = answer else {
            // It is one that no frame can hold, though the method ran.
            self.free(worker);
            self.not_taken(&node, gives);
            return self.refuse(order, method, &No::internal(Outcome::Failed));
        };
        if long.is_none() {
            self.free(worker);
        }
        self.answer(order, frame, gives);
    }

    fn free(&mut self, worker: usize) {
        if let Some(w) = self.workers.get_mut(worker) {
            *w = None;
        }
    }

    /// A session came for nobody.
    fn drop_session(&mut self, end: End<L::Cap>) {
        if let End::Answer {
            session: Some(cap), ..
        } = end
        {
            self.closing.push_back(cap);
        }
    }

    fn frame(
        &self,
        node: &ObjectId,
        head: &ResponseHead,
        body: &[u8],
        gives: Option<u64>,
        long: Option<(usize, usize)>,
    ) -> Option<Frame<L::Cap>> {
        let mut caps = Caps::NONE;
        if let Some(export) = gives {
            let rights = self.exports.get(&(*node, export))?.rights;
            caps.push(CapDesc::Sender { export, rights })?;
        }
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

    fn answer(&mut self, order: u64, frame: Frame<L::Cap>, gives: Option<u64>) {
        let turn = self.next_order();
        if let Some(i) = self.at(order)
            && let Some(came) = self.came.get_mut(i)
        {
            came.state = State::Answer {
                frame,
                gives,
                order: turn,
                begun: false,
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
            self.answer(order, frame, None);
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

    // ---- Exports ------------------------------------------------------------------------

    fn admits_export(&self, node: &ObjectId) -> bool {
        // A bind that runs may bring one, and so has a place.
        let count = |of: &ObjectId| {
            let binds = self.came.iter().filter(|c| {
                let bind = Target::Bind(0);
                let same =
                    |t: &Target| core::mem::discriminant(t) == core::mem::discriminant(&bind);
                c.node == *of && matches!(&c.state, State::Running { target, .. } if same(target))
            });
            binds.count() + self.exports.keys().filter(|(n, _)| n == of).count()
        };
        let mut nodes: Vec<ObjectId> = self.exports.keys().map(|(n, _)| *n).collect();
        nodes.extend(self.came.iter().map(|c| c.node));
        nodes.sort_unstable();
        nodes.dedup();
        EXPORTS.admits(count(node), nodes.iter().map(count))
    }

    /// Gives a session to a peer: its number there. None: it is no session,
    /// and has gone.
    fn export(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        node: ObjectId,
        cap: L::Cap,
        by: RequestId,
        until: u64,
    ) -> Option<u64> {
        let mut same = self.exports.iter_mut();
        let same = same.find(|((n, _), e)| *n == node && e.by == by && !e.ended);
        if let Some(((_, export), e)) = same {
            // The manager has answered a repeat with the same badge.
            e.count = e.count.saturating_add(1);
            e.until = until;
            let export = *export;
            local.delete(cap);
            return Some(export);
        }
        let Some(rights) = local.rights(cap) else {
            local.delete(cap);
            return None;
        };
        let export = loop {
            let mut octets = [0; 8];
            (turn.random)(&mut octets);
            let export = u64::from_be_bytes(octets);
            if export != 0 && !self.exports.contains_key(&(node, export)) {
                break export;
            }
        };
        let export_of = Export {
            cap,
            // With read, the peer could receive on it.
            rights: rights.missing_from(Rights::READ),
            count: 1,
            unsure: 0,
            by,
            until,
            calls: 0,
            ended: false,
        };
        self.exports.insert((node, export), export_of);
        Some(export)
    }

    /// The answer that brought an export may not have reached anybody.
    fn not_taken(&mut self, node: &ObjectId, gives: Option<u64>) {
        let export = gives.and_then(|g| self.exports.get_mut(&(*node, g)));
        if let Some(export) = export {
            export.count = export.count.saturating_sub(1);
            export.unsure = export.unsure.saturating_add(1);
        }
    }

    /// Whether a worker has the bind that brought an export once more. Its
    /// answer brings the same session, which mustn't be closed meanwhile.
    fn asks_again(&self, node: &ObjectId, by: RequestId) -> bool {
        self.came.iter().any(|c| {
            let same = matches!(&c.state, State::Running { id, target: Target::Bind(_), .. }
                if *id == by);
            same && c.node == *node
        })
    }

    /// Has a session closed, when no worker calls it any more.
    fn close_export(&mut self, of: &(ObjectId, u64)) {
        let Some(export) = self.exports.get_mut(of) else {
            return;
        };
        export.ended = true;
        if export.calls == 0 {
            self.closing.push_back(export.cap);
            self.exports.remove(of);
        }
    }

    /// Its manager doesn't know it any more. The peer hears of it.
    fn export_is_gone(&mut self, of: &(ObjectId, u64)) {
        if self.session(of).is_none() {
            return;
        }
        self.close_export(of);
        self.notes.push(super::Note {
            node: of.0,
            request: PeerRequest::ExportEnded { export: of.1 },
            on: None,
        });
    }

    pub(super) fn forget_exports(&mut self, now: u64) {
        let old = |e: &Export<L::Cap>| e.is_unsure() && e.until <= now;
        let old = self.exports.iter().filter(|(_, e)| old(e));
        for ((node, export), by) in old.map(|(of, e)| (*of, e.by)).collect::<Vec<_>>() {
            if self.asks_again(&node, by) {
                if let Some(e) = self.exports.get_mut(&(node, export)) {
                    e.until = now.saturating_add(SECOND);
                }
                continue;
            }
            // If the peer has it after all, it hears that it has ended.
            self.export_is_gone(&(node, export));
        }
    }

    pub(super) fn end_exports_of(&mut self, local: &mut L, node: ObjectId) {
        // Nothing of it goes on, whatever connection it came on.
        self.lose_where(local, &|c| c.node == node);
        let of = self.exports.keys().filter(|(n, _)| *n == node);
        for of in of.copied().collect::<Vec<_>>() {
            self.close_export(&of);
        }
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

    pub(super) fn lose_answers(&mut self, local: &mut L, open: &dyn Fn(LinkId) -> bool) {
        self.lose_where(local, &|c| c.link.is_some_and(|l| !open(l)));
    }

    /// Ends requests whose peer can't be told anything any more.
    fn lose_where(&mut self, local: &mut L, lost: &dyn Fn(&Came<L::Cap>) -> bool) {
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
                State::Running { .. } => self.call_off(local, order),
                State::Answer { frame, gives, .. } => {
                    let (worker, gives) = (worker_of(frame), *gives);
                    if let Some(worker) = worker {
                        self.free(worker);
                    }
                    self.not_taken(&node, gives);
                    self.came.swap_remove(i);
                }
                State::Sent { gives } => {
                    let gives = *gives;
                    self.not_taken(&node, gives);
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
    /// told, and the worker stays with it until it answers.
    fn call_off(&mut self, local: &mut L, order: u64) {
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
            Target::Session(export) => self.exports.get(&(node, export)).map(|e| e.cap),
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
                    self.call_off(local, order);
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
            self.call_off(local, order);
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
            if let State::Sent { gives } = &came.state {
                return match stream::fate(quic, came.stream) {
                    Fate::Sent => true,
                    Fate::Taken => false,
                    Fate::Refused => {
                        stream::reset(quic, came.stream, Reset::Canceled);
                        lost.push((node, *gives));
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
                return false;
            }
            match frame.write(quic, came.stream, local, pieces) {
                Wrote::Whole => {
                    free.extend(worker_of(frame));
                    came.state = State::Sent { gives: *gives };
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
                    lost.push((node, *gives));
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
            self.not_taken(&node, gives);
        }
    }
}

fn worker_of<C>(frame: &Frame<C>) -> Option<usize> {
    match frame.rest {
        Rest::Worker(worker) => Some(worker),
        _ => None,
    }
}
