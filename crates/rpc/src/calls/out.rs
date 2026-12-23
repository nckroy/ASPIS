// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The caller's side: local clients that call other nodes.

use alloc::vec;
use alloc::vec::Vec;

use aspis_call::extension::Extensions;
use aspis_call::header::{Answer, Request, RequestId, ResponseHead};
use aspis_call::protocol::{ProtocolMethod, ProtocolReply, ProtocolRequest};
use aspis_call::spill::SpillRef;
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{Dir, StreamId};
use aspis_startup_block::SPAWN_TAG;
use idl_rt::{
    cap::Rights,
    error::Outcome,
    rpc::v1::types::{IndeterminateCause, LimitKind, UnreachableCause},
    view::Unknown,
    wire::Writer,
};

use super::came::live;
use super::limits::*;
use super::local::{Lent, Local};
use super::say::{self, No};
use super::stream::{self, Frame, Read, Reading, Rest, Wrote};
use super::{Arrival, Ask, Calls, Note};
use crate::cap::{CapDesc, Caps};
use crate::codes::{Reset, after_loss, after_reset};
use crate::frame::{FrameHead, Front};
use crate::message::{self, Head, MAX_EXTENSIONS, RequestHead};
use crate::peer::PeerRequest;
use crate::peers::{LinkId, Peers, Tls, Turn};
use crate::translate::{AnswerError, answer_in};
use crate::{BODY_LIMIT, Error, deadline};

/// A badge of the engine's endpoint that a local client has.
pub(super) struct Proxy<C> {
    /// Whose it is.
    pub(super) grant: u32,
    pub(super) node: ObjectId,
    /// The other node's number for the session, or 0 for the node itself.
    pub(super) session: u64,
    /// With which it is given away.
    pub(super) rights: Rights,
    /// This node's own copy, from which every other derives.
    pub(super) kept: C,
}

/// A session of another node's.
pub(super) struct Import {
    /// How often the other node sent it.
    pub(super) received: u32,
    /// The badges for it.
    pub(super) proxies: usize,
    /// Until when it stays with none. A client that didn't get the answer
    /// may ask for it once more.
    pub(super) until: u64,
    /// The client that asked for it last.
    pub(super) grant: u32,
}

/// A request ID, and what a repeat of it needs.
pub(super) struct Kept {
    pub(super) grant: u32,
    id: RequestId,
    /// The same for each repeat.
    deadline: u64,
    /// It is forgotten then.
    pub(super) until: u64,
    /// One that was sent may have run, and nobody has heard how it ended.
    unaccounted: bool,
    /// A call has it now.
    pub(super) waiting: bool,
}

/// Where a request's body is before quinn has it.
enum Source<C> {
    Short(Vec<u8>),
    Memory(C, u64),
    /// quinn has it.
    Sent,
}

/// A request that went out, or is going.
struct Road<C> {
    link: LinkId,
    stream: StreamId,
    frame: Frame<C>,
    reading: Reading,
    /// The other node reads no more of it.
    cut: bool,
    /// The whole answer is here.
    answered: bool,
}

/// A call that waits for its answer.
pub(super) struct Out<L: Local> {
    order: u64,
    /// None once its client has given it up. It is a bind then, and its
    /// answer is read all the same: the other node believes that this one
    /// has whatever its QUIC has acknowledged, and so would keep a session
    /// that nobody has.
    pub(super) reply: Option<L::Reply>,
    pub(super) grant: u32,
    badge: u64,
    node: ObjectId,
    session: u64,
    ask: Ask,
    body: Source<L::Cap>,
    /// The body's octets.
    len: usize,
    since: u64,
    deadline: u64,
    road: Option<Road<L::Cap>>,
    /// It waits for a connection.
    dials: bool,
    /// When a buffer for its answer may be free.
    lend: Option<u64>,
}

impl<L: Local> Out<L> {
    fn is_long(&self) -> bool {
        self.len > SHORT
    }

    /// The other node may have the whole request.
    fn is_written(&self) -> bool {
        self.road.as_ref().is_some_and(|r| r.frame.whole)
    }

    /// When it is over, whatever comes.
    fn end(&self) -> u64 {
        let more = if self.reply.is_some() { 0 } else { LEFT };
        self.deadline.saturating_add(more)
    }

    pub(super) fn wake(&self) -> u64 {
        let dial = self.since.saturating_add(DIAL_WAIT);
        let dial = self.dials.then_some(dial);
        let first = dial.into_iter().chain(self.lend);
        first.fold(self.end(), u64::min)
    }
}

/// What the engine answers itself, on a proxy.
pub(super) struct Own<C> {
    pub(super) message: Vec<u8>,
    /// A copy to give away.
    pub(super) cap: Option<C>,
    /// The badge ends with it.
    pub(super) closes: bool,
}

/// How a call ended, as far as its request ID goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ran {
    No,
    Perhaps,
}

impl From<Outcome> for Ran {
    fn from(o: Outcome) -> Ran {
        match o {
            Outcome::Refused | Outcome::Unreachable => Ran::No,
            Outcome::Failed | Outcome::Indeterminate => Ran::Perhaps,
        }
    }
}

impl<L: Local> Calls<L> {
    // ---- A client's message ---------------------------------------------------

    /// Answers a method of the protocol's own. None of them crosses.
    pub(super) fn of_the_protocol(
        &mut self,
        local: &mut L,
        badge: u64,
        is_session: bool,
        request: &Request<'_>,
        received: u8,
    ) -> Result<Own<L::Cap>, No> {
        let number = request.head.method;
        let method = ProtocolMethod::from_number(number).filter(|_| is_session);
        let method = method.ok_or_else(|| No::no_such_method(number))?;
        let caps = request.own_caps(received);
        let caps = caps.map_err(|e| No::refused(e.rpc()))?;
        let body = request.body.inline();
        let parsed = ProtocolRequest::decode(method, body, caps);
        parsed.map_err(|e| No::refused(e.rpc()))?;
        let (reply, cap) = match method {
            ProtocolMethod::SessionDup => {
                let unknown = Unknown::default();
                let cap = self.dup(local, badge)?;
                (ProtocolReply::Capability { unknown }, Some(cap))
            }
            // A session that another node's client uses is remote where it
            // lives, so there is nobody to tell.
            ProtocolMethod::SessionClose | ProtocolMethod::SessionExported => {
                (ProtocolReply::Empty, None)
            }
            ProtocolMethod::StreamNext
            | ProtocolMethod::StreamClose
            | ProtocolMethod::StreamReady => return Err(No::no_such_stream()),
        };
        let mut octets = [0; 16];
        let mut w = Writer::new(&mut octets);
        // An index and an empty tail.
        let _ = reply.encode(&mut w);
        let head = ResponseHead {
            answer: Answer::Reply { stream: false },
            ..say::error_to(number)
        };
        Ok(Own {
            message: say::message(&head, w.written()),
            cap,
            closes: method == ProtocolMethod::SessionClose,
        })
    }

    /// Another badge for the same session.
    fn dup(&mut self, local: &mut L, badge: u64) -> Result<L::Cap, No> {
        let refused = || No::no_memory(Outcome::Refused);
        let p = self.proxies.get(&badge).ok_or_else(refused)?;
        let (grant, node, session, rights) = (p.grant, p.node, p.session, p.rights);
        if !self.admits_import(&node) {
            return Err(No::limit(LimitKind::BADGES_PER_SESSION, IMPORTS.most));
        }
        let new = self.proxy(local, grant, node, session);
        let new = new.ok_or_else(refused)?;
        let cap = self.give(local, new, rights);
        if cap.is_none() {
            self.close_proxy(new);
        }
        cap.ok_or_else(refused)
    }

    /// A copy of a new badge's capability, to give away.
    fn give(&mut self, local: &mut L, badge: u64, rights: Rights) -> Option<L::Cap> {
        let p = self.proxies.get_mut(&badge)?;
        p.rights = rights;
        let import = self.imports.get_mut(&(p.node, p.session))?;
        import.proxies += 1;
        import.grant = p.grant;
        local.copy(p.kept, rights)
    }

    /// Whether there is room for one more session of this node's.
    fn admits_import(&self, node: &ObjectId) -> bool {
        // A call on the node itself may bring one, and so has a place.
        let count = |of: &ObjectId| {
            let binds = self.outs.iter().filter(|o| o.session == 0 && o.node == *of);
            let badges = self.proxies.values();
            let badges = badges.filter(|p| p.session != 0 && p.node == *of);
            let none = self
                .imports
                .iter()
                .filter(|((n, _), i)| n == of && i.proxies == 0);
            binds.count() + badges.count() + none.count()
        };
        let mut nodes: Vec<ObjectId> = self.imports.keys().map(|(node, _)| *node).collect();
        nodes.extend(self.outs.iter().filter(|o| o.session == 0).map(|o| o.node));
        nodes.sort_unstable();
        nodes.dedup();
        IMPORTS.admits(count(node), nodes.iter().map(count))
    }

    /// Takes a call. An error says why not, and then nothing of it is kept.
    pub(super) fn begin(
        &mut self,
        now: u64,
        local: &mut L,
        m: &Arrival<'_, L>,
        request: &Request<'_>,
        received: u8,
    ) -> Result<(), No> {
        let head = &request.head;
        let refused = |e: Error| No::refused(e.rpc(BODY_LIMIT));
        let ended = || No::session_ended(Outcome::Refused);
        let proxy = self.proxies.get(&m.badge).ok_or_else(ended)?;
        let (grant, node, session) = (proxy.grant, proxy.node, proxy.session);
        if head.id == RequestId::KERNEL {
            return Err(refused(Error::RequestId));
        }
        if head.id.0.starts_with(&SPAWN_TAG) {
            // Every node's first processes have the same (ADR 0071,
            // Consequences).
            return Err(No::unreachable(UnreachableCause::NO_ROUTE));
        }
        let own = request.own_caps(received);
        if own.map_err(|e| No::refused(e.rpc()))? > 0 {
            return Err(No::not_remotable(Outcome::Unreachable));
        }
        if head.extensions.octets().len() > MAX_EXTENSIONS {
            return Err(refused(Error::HeaderFull));
        }
        let len = match request.body.spill() {
            None => request.body.inline().len(),
            Some(s) => usize::try_from(s.length).unwrap_or(usize::MAX),
        };
        if len > BODY_LIMIT as usize {
            return Err(refused(Error::TooLarge));
        }

        let given = (head.deadline != 0).then(|| local.time_of(head.deadline));
        let known = self.kept.iter();
        let known = known
            .clone()
            .position(|k| k.grant == grant && k.id == head.id);
        let before = known.and_then(|i| self.kept.get(i));
        let waiting = before.is_some_and(|k| k.waiting);
        let until = match (given, before) {
            (Some(given), _) => given,
            (None, Some(k)) => k.deadline,
            (None, None) => now.saturating_add(deadline::DEFAULT),
        };
        if waiting {
            return self.again(local, m, head.method, len);
        }
        if until <= now {
            return Err(No::deadline_passed(Outcome::Unreachable));
        }
        let waits = self.outs.iter().filter(|o| o.reply.is_some());
        let of_grant = waits.clone().filter(|o| o.grant == grant).count();
        if waits.count() >= WAITING || of_grant >= WAITING_OF_GRANT {
            return Err(No::overloaded(RETRY));
        }
        if known.is_none() {
            let own = self.kept.iter().filter(|k| k.grant == grant);
            if own.clone().count() >= REMEMBERED {
                let oldest = own.filter(|k| !k.waiting).map(|k| k.until).min();
                let wait = oldest.map_or(RETRY, |t| t.saturating_sub(now));
                return Err(No::overloaded(wait.max(1)));
            }
        }
        if session == 0 && !self.admits_import(&node) {
            // Before anything is sent, since the other node can't take back
            // what it has done.
            return Err(No::limit(LimitKind::IMPORTS_PER_SESSION, IMPORTS.most));
        }
        let body = match request.body.spill() {
            None => Source::Short(request.body.inline().to_vec()),
            Some(at) => {
                let from = m.caps.last().copied().flatten();
                let from = from.ok_or_else(|| refused(Error::Capabilities))?;
                if len > SHORT {
                    Source::Memory(from, at.offset)
                } else {
                    let mut octets = vec![0; len];
                    if !local.fetch(from, at.offset, &mut octets) {
                        return Err(No::malformed());
                    }
                    local.delete(from);
                    Source::Short(octets)
                }
            }
        };
        // It is taken from here on.
        match known.and_then(|i| self.kept.get_mut(i)) {
            Some(k) => k.waiting = true,
            None => self.kept.push(Kept {
                grant,
                id: head.id,
                deadline: until,
                // A client that gave a deadline doesn't ask after it.
                until: given.unwrap_or(now.saturating_add(REMEMBERS)),
                unaccounted: false,
                waiting: true,
            }),
        }
        let order = self.next_order();
        self.outs.push(Out {
            order,
            reply: Some(m.reply),
            grant,
            badge: m.badge,
            node,
            session,
            ask: Ask {
                info: head.info,
                method: head.method,
                id: head.id,
                extensions: head.extensions.octets().to_vec(),
            },
            body,
            len,
            since: now,
            deadline: until,
            road: None,
            dials: false,
            lend: None,
        });
        Ok(())
    }

    /// A repeat of a call that still waits here. Its client has given the
    /// first one up, whatever became of it, and gets the answer in its
    /// place. So nothing is sent twice.
    fn again(
        &mut self,
        local: &mut L,
        m: &Arrival<'_, L>,
        method: u16,
        len: usize,
    ) -> Result<(), No> {
        let id = aspis_call::header::Message::decode(m.octets);
        let id = id.ok().and_then(|m| match m {
            aspis_call::header::Message::Request(r) => Some(r.head.id),
            _ => None,
        });
        let same = |o: &&mut Out<L>| {
            let is_it = Some(o.ask.id) == id && o.badge == m.badge && o.reply.is_some();
            is_it && o.ask.method == method && o.len == len
        };
        // Another request with the ID of this one is a client's mistake.
        let out = self.outs.iter_mut().find(same).ok_or_else(No::malformed)?;
        let before = out.reply.replace(m.reply);
        let no = No::canceled(Outcome::Indeterminate);
        let no = say::message(&say::error_to(method), &no.envelope());
        if let Some(before) = before {
            local.answer(before, &no, None);
        }
        m.caps.iter().flatten().for_each(|c| local.delete(*c));
        Ok(())
    }

    /// The client has given a call up.
    pub(super) fn cancel(&mut self, now: u64, local: &mut L, badge: u64, id: RequestId) {
        let of = |o: &Out<L>| o.badge == badge && o.ask.id == id && o.reply.is_some();
        if let Some(i) = self.outs.iter().position(of) {
            self.give_up(now, local, i);
        }
    }

    pub(super) fn give_up(&mut self, now: u64, local: &mut L, i: usize) {
        let outcome = after_loss(self.outs.get(i).is_some_and(Out::is_written));
        self.leave(now, local, i, &No::canceled(outcome));
    }

    /// Answers a client before its call has an answer.
    fn leave(&mut self, now: u64, local: &mut L, i: usize, no: &No) {
        let Some(out) = self.outs.get_mut(i) else {
            return;
        };
        if out.session != 0 || !out.is_written() || out.reply.is_none() {
            return self.tell(now, local, i, no);
        }
        let head = say::error_to(out.ask.method);
        let message = say::message(&head, &no.envelope());
        let reply = out.reply.take();
        let taken = reply.is_some_and(|reply| local.answer(reply, &message, None));
        let (grant, id, node) = (out.grant, out.ask.id, out.node);
        self.account(now, grant, id, no.outcome.into(), taken);
        let left = self.outs.iter().enumerate();
        let left = left.filter(|(_, o)| o.node == node && o.reply.is_none());
        if left.clone().count() > LEFT_OF_NODE
            && let Some((oldest, _)) = left.min_by_key(|(_, o)| o.order)
        {
            self.end(local, oldest);
        }
    }

    // ---- How a call ends --------------------------------------------------------

    /// Ends a call with an error of this node's.
    fn tell(&mut self, now: u64, local: &mut L, i: usize, no: &No) {
        let Some(out) = self.end(local, i) else {
            return;
        };
        let Some(reply) = out.reply else {
            return;
        };
        let head = say::error_to(out.ask.method);
        let message = say::message(&head, &no.envelope());
        let taken = local.answer(reply, &message, None);
        self.account(now, out.grant, out.ask.id, no.outcome.into(), taken);
    }

    /// Takes a call out of the table, and leaves its stream, its place and
    /// its body.
    fn end(&mut self, local: &mut L, i: usize) -> Option<Out<L>> {
        if i >= self.outs.len() {
            return None;
        }
        let out = self.outs.swap_remove(i);
        if let Source::Memory(cap, _) = out.body {
            local.delete(cap);
        }
        if let Some(road) = &out.road {
            if !(road.answered && road.frame.whole) {
                self.left.push((road.link, road.stream));
            }
            self.free_place(&out.node, (road.link, road.stream));
        }
        Some(out)
    }

    /// Gives a peer's place back, if this stream has it.
    pub(super) fn free_place(&mut self, node: &ObjectId, of: (LinkId, StreamId)) {
        if self.places.get(node).is_some_and(|p| p.of == of) {
            self.places.remove(node);
        }
    }

    /// Sees to what is remembered of a request ID whose call has ended.
    fn account(&mut self, now: u64, grant: u32, id: RequestId, ran: Ran, taken: bool) {
        let of = |k: &Kept| k.grant == grant && k.id == id;
        let Some(i) = self.kept.iter().position(of) else {
            return;
        };
        let Some(k) = self.kept.get_mut(i) else {
            return;
        };
        k.waiting = false;
        // An answer that the client has spends the ID, unless it says that
        // nothing ran and an earlier one may have.
        let keep = match ran {
            Ran::Perhaps => !taken,
            Ran::No => k.unaccounted,
        };
        k.unaccounted |= ran == Ran::Perhaps;
        if !keep || k.until <= now {
            self.kept.swap_remove(i);
        }
    }

    // ---- Badges and imports -------------------------------------------------------

    /// A client has closed a badge, or is gone.
    pub(super) fn close_proxy(&mut self, badge: u64) {
        let Some(proxy) = self.proxies.remove(&badge) else {
            return;
        };
        self.releases.push_back(proxy.kept);
        if let Some(import) = self.imports.get_mut(&(proxy.node, proxy.session)) {
            import.proxies = import.proxies.saturating_sub(1);
            if import.proxies == 0 {
                import.until = 0;
            }
        }
    }

    /// Gives back the imports that nobody has any more.
    pub(super) fn forget_imports(&mut self, now: u64, also: impl Fn(&Import) -> bool) {
        let notes = &mut self.notes;
        self.imports.retain(|(node, export), i| {
            let stays = i.proxies > 0 || (i.until > now && !also(i));
            if !stays {
                notes.push(Note {
                    node: *node,
                    request: PeerRequest::ExportRelease {
                        export: *export,
                        delta: i.received,
                    },
                    on: None,
                });
            }
            stays
        });
    }

    /// A session of another node's has ended there.
    pub(super) fn import_ended(&mut self, now: u64, local: &mut L, node: ObjectId, export: u64) {
        if self.imports.remove(&(node, export)).is_none() {
            // It was given back at the same time.
            return;
        }
        let of = |p: &Proxy<L::Cap>| p.node == node && p.session == export;
        let mut badges: Vec<u64> = Vec::new();
        badges.extend(self.proxies.iter().filter(|(_, p)| of(p)).map(|(b, _)| *b));
        for badge in badges {
            self.close_proxy(badge);
        }
        let waits = |o: &Out<L>| o.node == node && o.session == export && o.road.is_none();
        while let Some(i) = self.outs.iter().position(waits) {
            self.tell(now, local, i, &No::session_ended(Outcome::Unreachable));
        }
    }

    pub(super) fn end_imports_of(&mut self, now: u64, local: &mut L, node: ObjectId) {
        let of = self.imports.keys().filter(|(n, _)| *n == node);
        for (_, export) in of.copied().collect::<Vec<_>>() {
            self.import_ended(now, local, node, export);
        }
    }

    // ---- A turn --------------------------------------------------------------------

    /// Ends what was sent to a peer on whatever it had before.
    pub(super) fn end_calls_to<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        node: ObjectId,
    ) {
        let mut orders: Vec<u64> = Vec::new();
        let sent = self
            .outs
            .iter()
            .filter(|o| o.node == node && o.road.is_some());
        orders.extend(sent.map(|o| o.order));
        for order in orders {
            self.last_look(peers, turn.now, local, order);
        }
    }

    pub(super) fn lose_requests<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        now: u64,
        local: &mut L,
        open: &dyn Fn(LinkId) -> bool,
    ) {
        let is_lost = |o: &Out<L>| o.road.as_ref().is_some_and(|r| !open(r.link));
        let mut orders: Vec<u64> = Vec::new();
        orders.extend(self.outs.iter().filter(|o| is_lost(o)).map(|o| o.order));
        for order in orders {
            self.last_look(peers, now, local, order);
        }
    }

    /// The connection of a call is over. The answer may have come before.
    fn last_look<T: Tls>(&mut self, peers: &mut Peers<T>, now: u64, local: &mut L, order: u64) {
        let find = |c: &Self| c.outs.iter().position(|o| o.order == order);
        if let Some(i) = find(self) {
            // A window has no more than this.
            let mut pieces = usize::MAX;
            self.read_answer(peers, now, local, i, &mut pieces);
        }
        if let Some(i) = find(self) {
            self.lost(now, local, i);
        }
    }

    fn lost(&mut self, now: u64, local: &mut L, i: usize) {
        let no = if self.outs.get(i).is_some_and(Out::is_written) {
            No::indeterminate(IndeterminateCause::CONNECTION_LOST)
        } else {
            No::unreachable(UnreachableCause::CONNECTION_FAILED)
        };
        self.tell(now, local, i, &no);
    }

    pub(super) fn read_answers<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
        pieces: &mut usize,
    ) {
        let sent = self.outs.iter().filter(|o| o.road.is_some());
        let mut orders: Vec<u64> = sent.map(|o| o.order).collect();
        orders.sort_unstable();
        for order in orders {
            if let Some(i) = self.outs.iter().position(|o| o.order == order) {
                self.read_answer(peers, turn.now, local, i, pieces);
            }
        }
    }

    fn read_answer<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        now: u64,
        local: &mut L,
        i: usize,
        pieces: &mut usize,
    ) {
        let Some(out) = self.outs.get_mut(i) else {
            return;
        };
        let node = out.node;
        let written = out.is_written();
        let Some(road) = &mut out.road else {
            return;
        };
        let Some(quic) = peers.quic(road.link) else {
            return;
        };
        let mut place = self.places.remove(&node);
        let of = (road.link, road.stream);
        let read = road.reading.read(quic, of, now, &mut place, pieces);
        if let Some(place) = place {
            self.places.insert(node, place);
        }
        let no = match read {
            Read::Blocked => return,
            Read::Later => {
                self.later = true;
                return;
            }
            Read::Short(head, octets) => {
                road.answered = true;
                let body = octets.get(ResponseHead::OCTETS..).unwrap_or(&[]).to_vec();
                return self.answered(now, local, i, &head, Some(body));
            }
            Read::Long(head) => {
                road.answered = true;
                return self.answered(now, local, i, &head, None);
            }
            Read::Bad(e) => not_taken(e),
            // It can't be: this end alone would have done that.
            Read::Gone => return self.lost(now, local, i),
            Read::Reset(code) => match (after_reset(code, written), Reset::from_code(code)) {
                (Outcome::Refused, Some(Reset::TooLarge)) => {
                    No::refused(Error::TooLarge.rpc(BODY_LIMIT))
                }
                (Outcome::Refused, _) => No::malformed(),
                (Outcome::Unreachable, Some(Reset::Rejected)) => {
                    No::unreachable(UnreachableCause::MANAGER_NOT_RUNNING)
                }
                (_, Some(Reset::Abandoned)) => No::indeterminate(IndeterminateCause::ABANDONED),
                _ => return self.lost(now, local, i),
            },
        };
        self.tell(now, local, i, &no);
    }

    /// A whole answer has come: its body, unless that is in the peer's
    /// place.
    fn answered(
        &mut self,
        now: u64,
        local: &mut L,
        i: usize,
        frame: &FrameHead,
        body: Option<Vec<u8>>,
    ) {
        let Some(out) = self.outs.get(i) else {
            return;
        };
        let (node, method, is_bind) = (out.node, out.ask.method, out.session == 0);
        match self.check(method, is_bind, frame, body.as_deref()) {
            Err(e) => {
                // What it brought is given back.
                for cap in frame.caps().iter() {
                    if let CapDesc::Sender { export, .. } = cap
                        && !self.imports.contains_key(&(node, export))
                    {
                        let request = PeerRequest::ExportRelease { export, delta: 1 };
                        let on = None;
                        self.notes.push(Note { node, request, on });
                    }
                }
                self.tell(now, local, i, &not_taken(e));
            }
            Ok((head, ran)) => match body {
                Some(body) => self.pass_short(now, local, i, &head, &body, frame.caps(), ran),
                None => self.pass_long(now, local, i, &head, frame.body_len()),
            },
        }
    }

    /// Whether this is an answer that a local client can get.
    fn check(
        &self,
        method: u16,
        is_bind: bool,
        frame: &FrameHead,
        body: Option<&[u8]>,
    ) -> Result<(ResponseHead, Ran), Error> {
        let first = frame.first();
        let message::Type::Answer(answer) = first.ty else {
            return Err(Error::Type);
        };
        if first.method != method {
            return Err(Error::Method);
        }
        let caps = frame.caps();
        let ran = match answer {
            Answer::Reply { stream: false } => Ran::Perhaps,
            // Its first octet says whether the method ran, and all of it
            // goes on as it came.
            Answer::Error => {
                let outcome = message::error_outcome(body.ok_or(Error::NoSpill)?);
                outcome.ok_or(Error::Truncated)?.into()
            }
            _ => return Err(Error::Type),
        };
        let is_reply = matches!(answer, Answer::Reply { .. });
        let mut sessions = caps.iter();
        let fits = match (sessions.next(), sessions.next()) {
            (None, _) => !(is_reply && is_bind),
            (Some(CapDesc::Sender { export, .. }), None) => {
                is_reply && is_bind && export != 0 && body.is_some()
            }
            _ => false,
        };
        if !fits {
            return Err(Error::Capabilities);
        }
        let head = ResponseHead {
            answer,
            info: first.info,
            method,
        };
        answer_in(&head, frame.body_len(), caps.count())?;
        Ok((head, ran))
    }

    #[allow(clippy::too_many_arguments)]
    fn pass_short(
        &mut self,
        now: u64,
        local: &mut L,
        i: usize,
        head: &ResponseHead,
        body: &[u8],
        caps: &Caps,
        ran: Ran,
    ) {
        let Some(out) = self.end(local, i) else {
            return;
        };
        let mut given = None;
        let mut cap = None;
        let mut message = say::message(head, body);
        if let Some(CapDesc::Sender { export, rights }) = caps.iter().next() {
            // The ID is remembered until then, if the client doesn't get
            // it, and so is the session.
            let kept = self.kept.iter();
            let mut kept = kept.filter(|k| k.grant == out.grant && k.id == out.ask.id);
            let until = kept.next().map_or(0, |k| k.until);
            let import = self.imports.entry((out.node, export)).or_insert(Import {
                received: 0,
                proxies: 0,
                until,
                grant: out.grant,
            });
            import.received = import.received.saturating_add(1);
            import.until = until;
            let badge = out.reply.is_some();
            let badge = badge.then(|| self.proxy(local, out.grant, out.node, export));
            let badge = badge.flatten();
            given = badge.map(|b| (b, (out.node, export), until));
            cap = badge.and_then(|b| self.give(local, b, rights));
            if cap.is_none() {
                // It ran, and there is no room for what it gave.
                let no = No::no_memory(Outcome::Failed);
                message = say::message(&say::error_to(head.method), &no.envelope());
            }
        }
        let taken = out.reply.is_some_and(|r| local.answer(r, &message, cap));
        if let Some(cap) = cap {
            local.delete(cap);
        }
        if let Some((badge, of, until)) = given.filter(|_| cap.is_none() || !taken) {
            self.close_proxy(badge);
            // Its client may ask once more, with the same ID.
            if let Some(import) = self.imports.get_mut(&of).filter(|_| cap.is_some()) {
                import.until = until;
            }
        }
        if out.reply.is_some() {
            self.account(now, out.grant, out.ask.id, ran, taken);
        }
    }

    /// The answer's body is in the peer's place, and goes to one of the
    /// buffers for local clients.
    fn pass_long(&mut self, now: u64, local: &mut L, i: usize, head: &ResponseHead, len: usize) {
        let Some(out) = self.outs.get_mut(i) else {
            return;
        };
        if out.lend.is_some_and(|t| t > now) {
            return;
        }
        let place = self.places.get(&out.node);
        let body = place.and_then(|p| p.octets.get(ResponseHead::OCTETS..));
        let lent = match body {
            Some(body) if body.len() == len => local.lend(body, now),
            _ => Lent::Never,
        };
        let cap = match lent {
            Lent::Here(cap) => cap,
            Lent::Until(until) => {
                // The place stays taken meanwhile, and so do the frames
                // behind it.
                out.lend = Some(until.max(now.saturating_add(1)));
                return;
            }
            Lent::Never => return self.tell(now, local, i, &No::internal(Outcome::Failed)),
        };
        let Some(out) = self.end(local, i) else {
            return;
        };
        let at = SpillRef {
            offset: 0,
            length: len as u64,
        };
        let mut octets = [0; ResponseHead::OCTETS + SpillRef::LEN];
        let mut w = Writer::new(&mut octets);
        // It has room, and a body of this length spills.
        let _ = head.encode(&mut w, Some(&at));
        let taken = out
            .reply
            .is_some_and(|r| local.answer(r, w.written(), Some(cap)));
        local.delete(cap);
        self.account(now, out.grant, out.ask.id, Ran::Perhaps, taken);
    }

    pub(super) fn requests_in_time<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        now: u64,
        local: &mut L,
    ) {
        let slow = |c: &Self, o: &Out<L>| {
            let of = o.road.as_ref().map(|r| (r.link, r.stream));
            let place = c.places.get(&o.node).filter(|p| Some(p.of) == of);
            place.is_some_and(|p| !p.there && p.since.saturating_add(LONG_IN) <= now)
        };
        while let Some(i) = self.outs.iter().position(|o| slow(self, o)) {
            self.tell(now, local, i, &not_taken(Error::Truncated));
        }
        while let Some(i) = self.outs.iter().position(|o| o.end() <= now) {
            let outcome = after_loss(self.outs.get(i).is_some_and(Out::is_written));
            self.leave(now, local, i, &No::deadline_passed(outcome));
        }
        self.leave_streams(peers);
    }

    /// Tells the other nodes of the streams that nobody waits on here.
    pub(super) fn leave_streams<T: Tls>(&mut self, peers: &mut Peers<T>) {
        for (link, stream) in self.left.drain(..) {
            if let Some(quic) = peers.quic(link) {
                // Both are over already after a whole answer, and then this
                // does nothing.
                stream::give_up(quic, stream, Reset::Canceled);
            }
        }
    }

    /// Opens a stream for each call that may have one.
    pub(super) fn open_streams<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        turn: &mut Turn<'_>,
        local: &mut L,
    ) {
        let now = turn.now;
        let waits = self.outs.iter().filter(|o| o.road.is_none());
        let mut orders: Vec<u64> = waits.map(|o| o.order).collect();
        orders.sort_unstable();
        for order in orders {
            let Some(i) = self.outs.iter().position(|o| o.order == order) else {
                continue;
            };
            let Some(out) = self.outs.get(i) else {
                continue;
            };
            let (since, until) = (out.since, out.deadline);
            let node = out.node;
            let standing = peers.standing(&node);
            if let Some(out) = self.outs.get_mut(i) {
                out.dials = standing.is_none();
            }
            let Some(link) = standing else {
                let known = turn.locator.candidates(node.authority(), now).is_some();
                let end = since.saturating_add(DIAL_WAIT);
                if known && now < end {
                    self.changed |= self.wants.insert(node);
                    let _ = peers.want(node, end.min(until));
                    continue;
                }
                let cause = if known {
                    UnreachableCause::CONNECTION_FAILED
                } else {
                    UnreachableCause::LOCATION_UNKNOWN
                };
                self.tell(now, local, i, &No::unreachable(cause));
                continue;
            };
            let Some(out) = self.outs.get(i) else {
                continue;
            };
            if out.is_long() {
                let sent = |o: &&Out<L>| o.node == node && o.is_long() && o.road.is_some();
                let sent = self.outs.iter().filter(sent).count();
                if sent >= LONG_UNANSWERED || self.is_busy(link) || self.is_behind(link, order) {
                    continue;
                }
            }
            let Some(quic) = peers.quic(link) else {
                continue;
            };
            let left = out.deadline.saturating_sub(now);
            let round_trip = u64::try_from(quic.rtt().as_nanos()).unwrap_or(u64::MAX);
            let Some(remaining) = deadline::to_send(left, round_trip) else {
                self.tell(now, local, i, &No::deadline_passed(Outcome::Unreachable));
                continue;
            };
            let head = RequestHead {
                info: out.ask.info,
                method: out.ask.method,
                remaining,
                id: out.ask.id,
                session: out.session,
                // They were some when the message came.
                extensions: Extensions::decode(&out.ask.extensions).unwrap_or(Extensions::NONE),
            };
            let front = stream::front(&Front {
                caps: Caps::NONE,
                head: Head::Request(head),
                body: out.len,
            });
            let Some(front) = front else {
                self.tell(now, local, i, &No::malformed());
                continue;
            };
            let Some(stream) = quic.streams().open(Dir::Bi) else {
                // The peer lets this node open no more for now.
                continue;
            };
            let frame = match &out.body {
                Source::Short(body) => Frame::new(front, body, Rest::None, 0),
                Source::Memory(cap, offset) => {
                    Frame::new(front, &[], Rest::Memory(*cap, *offset), out.len)
                }
                Source::Sent => continue,
            };
            if let Some(out) = self.outs.get_mut(i) {
                out.road = Some(Road {
                    link,
                    stream,
                    frame,
                    reading: Reading::new(),
                    cut: false,
                    answered: false,
                });
            }
        }
    }

    /// Whether a long frame is being written on a connection.
    pub(super) fn is_busy(&self, link: LinkId) -> bool {
        let writes = |o: &Out<L>| {
            let road = o.road.as_ref().filter(|r| r.link == link && !r.cut);
            road.is_some_and(|r| r.frame.is_long() && !r.frame.whole)
        };
        self.outs.iter().any(writes) || self.is_answering(link)
    }

    pub(super) fn write_requests<T: Tls>(
        &mut self,
        peers: &mut Peers<T>,
        now: u64,
        local: &mut L,
        pieces: &mut usize,
    ) {
        let mut unread = Vec::new();
        for out in &mut self.outs {
            let Some(road) = out.road.as_mut().filter(|r| !r.frame.whole && !r.cut) else {
                continue;
            };
            let Some(quic) = peers.quic(road.link) else {
                continue;
            };
            match road.frame.write(quic, road.stream, local, pieces) {
                Wrote::Whole => {
                    if let Source::Memory(cap, _) = out.body {
                        local.delete(cap);
                    }
                    out.body = Source::Sent;
                }
                Wrote::Blocked => {}
                Wrote::Later => self.later = true,
                Wrote::Stopped | Wrote::Gone => {
                    // It has refused the call, and its answer says so.
                    road.cut = true;
                    stream::reset(quic, road.stream, Reset::Canceled);
                }
                Wrote::Unread => unread.push(out.order),
            }
        }
        for order in unread {
            if let Some(i) = self.outs.iter().position(|o| o.order == order) {
                // The other node never has the whole of it.
                self.tell(now, local, i, &No::malformed());
            }
        }
        self.leave_streams(peers);
    }

    /// Whether a long answer has waited for longer than the call `order`.
    fn is_behind(&self, link: LinkId, order: u64) -> bool {
        let answers = self.came.iter().filter(|c| live(c, link));
        answers
            .filter_map(|c| c.waits_to_write())
            .any(|o| o < order)
    }
}

/// The answer came, and no client can have it.
fn not_taken(e: Error) -> No {
    let (outcome, error) = AnswerError::NotTaken(e).report();
    No::new(outcome, error)
}
