// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The caller's side: local clients that call other nodes.

use alloc::collections::BTreeMap;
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
use super::exports::{By, New, Of, is_session};
use super::limits::*;
use super::local::{Lent, Local, What};
use super::say::{self, No};
use super::stream::{self, Frame, Read, Reading, Rest, Wrote};
use super::{Arrival, Ask, Busy, Calls, Given, Note, OTHERS, delete_all};
use crate::cap::{CapDesc, Caps};
use crate::codes::{Reset, after_loss, after_reset};
use crate::frame::{FrameHead, Front};
use crate::message::{self, Head, MAX_EXTENSIONS, RequestHead};
use crate::peer::PeerRequest;
use crate::peers::limits::SECOND;
use crate::peers::{LinkId, Peers, Tls, Turn};
use crate::translate::{AnswerError, answer_in};
use crate::{BODY_LIMIT, Error, deadline};

/// The four rights there are.
const ALL_RIGHTS: Rights = Rights(0x0F);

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
    /// When it was first sent. The other node runs a call for
    /// [`deadline::LONGEST`] at most, whatever time its client has, and its
    /// manager remembers it for no longer. So a repeat after that would run
    /// once more.
    first: Option<u64>,
    /// The exports that it brought, by their places. A repeat names the same,
    /// even if they have ended since: its manager looks at none of them.
    brought: Vec<Option<(u64, Rights)>>,
    /// A call has it now.
    pub(super) waiting: bool,
}

/// A session that a call passes, before it is sent.
#[derive(Clone, Copy, Debug)]
pub(super) enum Passed<C> {
    /// Of a manager of this node's, which is told first.
    Ours(C),
    /// Of a third node's: a capability of this node's badge for it.
    Chain(C, u64),
    /// Of the same node's: this node's badge for it.
    Back(u64),
    /// An earlier sending of this call exported it, with these rights.
    Again(u64, Rights),
}

/// One that was sent.
#[derive(Clone, Copy, Debug)]
enum Sent {
    Export(u64),
    /// This node's badge for a session that went back.
    Back(u64),
}

/// An answer that has come, up to when its client has it.
struct Come<C> {
    head: ResponseHead,
    ran: Ran,
    caps: Caps,
    /// None: it is in the peer's place.
    body: Option<Vec<u8>>,
    len: usize,
    dups: Dups<C>,
}

/// Sessions of this node's that came back. Their managers make a new badge
/// of each, for the client.
enum Dups<C> {
    /// They wait for a worker.
    Wanted(Vec<(u64, Rights)>),
    /// It has this job.
    Asked(u64),
    /// In their order, or why the client gets none.
    Here(Result<Vec<C>, No>),
}

/// A session for a client.
struct Got<C> {
    cap: C,
    /// This node's badge for it, if it is another node's.
    badge: Option<u64>,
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
    /// When it was sent, and the round trip that was taken off its deadline.
    sent: (u64, u64),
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
    pub(super) node: ObjectId,
    session: u64,
    ask: Ask,
    body: Source<L::Cap>,
    /// The body's octets.
    len: usize,
    since: u64,
    deadline: u64,
    /// Its client has more time than that, and no repeat may come later.
    is_last: bool,
    /// Its client's grant has ended.
    pub(super) ended: bool,
    /// What it passes and hasn't sent, and the job that tells its managers.
    pub(super) passes: Vec<Passed<L::Cap>>,
    marks: Option<u64>,
    /// What it has sent.
    sent: Vec<Sent>,
    road: Option<Road<L::Cap>>,
    come: Option<Come<L::Cap>>,
    /// It waits for a connection.
    dials: bool,
    /// When a buffer for its answer may be free.
    lend: Option<u64>,
    /// Nobody waits any more, and the other node wasn't told yet.
    stops: Option<Stop>,
}

impl<L: Local> Out<L> {
    fn is_long(&self) -> bool {
        self.len > SHORT
    }

    /// The other node may have the whole request.
    fn is_written(&self) -> bool {
        self.road.as_ref().is_some_and(|r| r.frame.whole)
    }

    /// A client waits for an answer that has to come on a connection.
    pub(super) fn needs_road(&self) -> bool {
        self.road.is_some() && self.reply.is_some()
    }

    /// This node's badges for the sessions that it has sent back to where
    /// they are from.
    pub(super) fn sent_back(&self) -> impl Iterator<Item = u64> {
        self.sent.iter().filter_map(|s| match s {
            Sent::Back(badge) => Some(*badge),
            Sent::Export(_) => None,
        })
    }

    /// What its client hears when its time is over.
    fn too_late(&self, outcome: Outcome) -> No {
        match self.is_last {
            // An earlier sending may have run, and nobody will ever know.
            true => No::indeterminate(IndeterminateCause::ABANDONED),
            false => No::deadline_passed(outcome),
        }
    }

    /// Its client has waited for long enough.
    fn is_late(&self, now: u64) -> bool {
        self.reply.is_some() && self.deadline <= now
    }

    pub(super) fn wake(&self) -> Option<u64> {
        if self.reply.is_none() {
            return self.stops.map(|_| 0);
        }
        let dial = self.since.saturating_add(DIAL_WAIT);
        let dial = self.dials.then_some(dial);
        let first = dial.into_iter().chain(self.lend);
        Some(first.fold(self.deadline, u64::min))
    }
}

/// What the other node is asked to do for a call that nobody waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// Not to begin it.
    Request,
    /// Not to go on with it, either.
    Call,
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
    Yes,
    Perhaps,
}

impl From<Outcome> for Ran {
    fn from(o: Outcome) -> Ran {
        match o {
            Outcome::Refused | Outcome::Unreachable => Ran::No,
            Outcome::Failed => Ran::Yes,
            Outcome::Indeterminate => Ran::Perhaps,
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
                let (_, cap) = self.dup(local, badge, ALL_RIGHTS)?;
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

    /// Another badge for the same session, with these rights at most.
    pub(super) fn dup(
        &mut self,
        local: &mut L,
        badge: u64,
        most: Rights,
    ) -> Result<(u64, L::Cap), No> {
        let refused = || No::no_memory(Outcome::Refused);
        let p = self.proxies.get(&badge).ok_or_else(refused)?;
        let (grant, of, rights) = (p.grant, (p.node, p.session), p.rights);
        if !self.admits_imports(&of.0, 1) {
            return Err(No::limit(LimitKind::BADGES_PER_SESSION, IMPORTS.most));
        }
        let rights = Rights(rights.bits() & most.bits());
        self.badge_for(local, grant, of, rights).ok_or_else(refused)
    }

    /// A new badge for an import that there is, and its capability to give
    /// away. None: there is no room.
    fn badge_for(
        &mut self,
        local: &mut L,
        grant: u32,
        (node, session): (ObjectId, u64),
        rights: Rights,
    ) -> Option<(u64, L::Cap)> {
        let new = self.proxy(local, grant, node, session)?;
        let cap = self.give(local, new, rights);
        if cap.is_none() {
            self.close_proxy(new);
        }
        cap.map(|cap| (new, cap))
    }

    /// Counts a session that the other node has sent.
    fn count_import(&mut self, of: (ObjectId, u64), grant: u32, until: u64) {
        let import = self.imports.entry(of).or_insert(Import {
            received: 0,
            proxies: 0,
            until,
            grant,
        });
        import.received = import.received.saturating_add(1);
        import.until = import.until.max(until);
    }

    /// Takes a session that came with a request, for a manager of this
    /// node's. None: there is no room, and it is as if it hadn't come.
    pub(super) fn receive(
        &mut self,
        local: &mut L,
        grant: u32,
        of: (ObjectId, u64),
        rights: Rights,
    ) -> Option<(u64, L::Cap)> {
        self.count_import(of, grant, 0);
        let got = self.badge_for(local, grant, of, rights);
        if let Some(import) = self.imports.get_mut(&of).filter(|_| got.is_none()) {
            import.received = import.received.saturating_sub(1);
        }
        got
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

    /// Whether there is room for so many more sessions of a node's.
    pub(super) fn admits_imports(&self, node: &ObjectId, more: usize) -> bool {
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
        let own = count(node);
        (own..own.saturating_add(more)).all(|own| {
            let all = nodes.iter().filter(|n| *n != node).map(count);
            IMPORTS.admits(own, all.chain([own]))
        })
    }

    /// A free worker, if one more may work for this node's clients, and for
    /// the client of this grant.
    fn worker_for_client(&self, grant: u32) -> Option<usize> {
        let of = |b: &&Busy<L::Cap>| b.grant.is_some();
        let busy = self.workers.iter().flatten().filter(of);
        let own = busy.clone().filter(|b| b.grant == Some(grant)).count();
        if busy.count() >= WORKERS_OF_CLIENTS || own >= WORKERS_OF_GRANT {
            return None;
        }
        self.workers.iter().position(Option::is_none)
    }

    /// Whether one more call may wait for this node. One that answers nothing
    /// leaves places for the others.
    fn admits_call(&self, node: &ObjectId) -> bool {
        let waits = self.outs.iter().filter(|o| o.reply.is_some());
        let mut each: BTreeMap<ObjectId, usize> = BTreeMap::new();
        waits.for_each(|o| *each.entry(o.node).or_default() += 1);
        let own = each.get(node).copied().unwrap_or(0);
        CALLS.admits(own, each.into_values())
    }

    /// Looks at what a call passes, and does nothing to it yet.
    fn passes(
        &mut self,
        local: &mut L,
        node: ObjectId,
        (grant, id): (u32, RequestId),
        caps: &[Given<L::Cap>],
    ) -> Result<Vec<Passed<L::Cap>>, No> {
        let before = self.kept.iter();
        let mut before = before.filter(|k| k.grant == grant && k.id == id);
        let before = before.next().map_or(Vec::new(), |k| k.brought.clone());

        let mut passes = Vec::new();
        for (place, cap) in caps.iter().enumerate() {
            let no = || No::not_remotable(Outcome::Unreachable, place);
            let there = || {
                let export = self.exported(&node, by(grant, id, place))?;
                let rights = self.session(&(node, export))?.rights;
                Some((export, rights))
            };
            let again = before.get(place).copied().flatten().or_else(there);
            passes.push(match *cap {
                // Its own node may have closed it in the meantime.
                Given::Cap(_) if let Some((export, rights)) = again => {
                    Passed::Again(export, rights)
                }
                Given::Own(badge) => {
                    // A bind capability is for its own client.
                    let p = self.proxies.get(&badge).filter(|p| p.session != 0);
                    let p = p.ok_or_else(no)?;
                    match again {
                        _ if p.node == node => Passed::Back(badge),
                        Some((export, rights)) => Passed::Again(export, rights),
                        // The capability is made when the call is taken.
                        None => Passed::Chain(p.kept, badge),
                    }
                }
                Given::Cap(cap) if !is_session(local.rights(cap)) => return Err(no()),
                Given::Cap(cap) => Passed::Ours(cap),
            });
        }
        let new = |p: &&Passed<L::Cap>| matches!(p, Passed::Ours(_) | Passed::Chain(..));
        let new = passes.iter().filter(new).count();
        if !self.admits_exports(&node, new) {
            return Err(No::limit(LimitKind::SESSIONS, EXPORTS.most));
        }
        Ok(passes)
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
        let own = own.map_err(|e| No::refused(e.rpc()))?;
        if own > 0 && session == 0 {
            return Err(No::not_remotable(Outcome::Unreachable, 0));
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
        if let Some(k) = before {
            let after = k.first.map_or(0, |t| now.saturating_sub(t));
            self.repeats.calls += 1;
            self.repeats.after = self.repeats.after.max(after);
        }
        // A repeat gets no new time (ADR 0071, rule 5): its manager forgets the
        // first one when the time of that is over.
        let until = match (given, before) {
            (Some(given), Some(k)) => given.min(k.deadline),
            (Some(given), None) => given,
            (None, Some(k)) => k.deadline,
            (None, None) => now.saturating_add(deadline::DEFAULT),
        };
        // And from when an earlier one that may have run isn't remembered any
        // more, none is sent.
        let sent = before.filter(|k| k.unaccounted).and_then(|k| k.first);
        let last = sent.map(|t| t.saturating_add(deadline::LONGEST));
        let is_last = last.is_some_and(|t| t < until);
        if waiting {
            return self.again(local, m, head.method, len);
        }
        if until <= now {
            return Err(No::deadline_passed(Outcome::Unreachable));
        }
        if last.is_some_and(|t| t <= now) {
            return Err(No::indeterminate(IndeterminateCause::ABANDONED));
        }
        let until = last.map_or(until, |t| t.min(until));
        let caps = m.caps.get(..own.into()).unwrap_or(&[]);
        let mut passes = self.passes(local, node, (grant, head.id), caps)?;
        let waits = self.outs.iter().filter(|o| o.reply.is_some());
        let of_grant = waits.clone().filter(|o| o.grant == grant).count();
        if waits.count() >= WAITING || of_grant >= WAITING_OF_GRANT || !self.admits_call(&node) {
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
        if session == 0 && !self.admits_imports(&node, 1) {
            // Before anything is sent, since the other node can't take back
            // what it has done.
            return Err(No::limit(LimitKind::IMPORTS_PER_SESSION, IMPORTS.most));
        }
        let ours = passes.iter().filter_map(|p| match p {
            Passed::Ours(cap) => Some(*cap),
            _ => None,
        });
        let ours: Vec<L::Cap> = ours.collect();
        let worker = match ours.is_empty() {
            true => None,
            false => {
                let worker = self.worker_for_client(grant);
                Some(worker.ok_or_else(|| No::overloaded(RETRY))?)
            }
        };
        let body = match request.body.spill() {
            None => Source::Short(request.body.inline().to_vec()),
            Some(at) => {
                let Some(Given::Cap(from)) = m.caps.last().copied() else {
                    return Err(refused(Error::Capabilities));
                };
                if len > SHORT {
                    Source::Memory(from, at.offset)
                } else {
                    let mut octets = vec![0; len];
                    if !local.fetch(from, at.offset, &mut octets) {
                        return Err(No::malformed());
                    }
                    Source::Short(octets)
                }
            }
        };
        let mut made = Vec::new();
        for pass in &mut passes {
            let Passed::Chain(cap, badge) = pass else {
                continue;
            };
            let rights = self.proxies.get(badge).map_or(Rights::NONE, |p| p.rights);
            let Some(own) = local.copy(*cap, rights) else {
                made.into_iter().for_each(|c| local.delete(c));
                return Err(No::no_memory(Outcome::Refused));
            };
            made.push(own);
            *cap = own;
        }
        // It is taken from here on.
        for (i, cap) in m.caps.iter().enumerate() {
            let kept = match passes.get(i) {
                Some(Passed::Ours(_)) => true,
                Some(_) => false,
                None => matches!(body, Source::Memory(..)),
            };
            if let Given::Cap(cap) = cap
                && !kept
            {
                local.delete(*cap);
            }
        }
        let marks = worker.map(|worker| {
            let busy = Busy {
                grant: Some(grant),
                ..Busy::default()
            };
            let what = What::Mark {
                caps: ours,
                peer: *node.as_octets(),
                deadline: local.count_of(until.min(now.saturating_add(MARK))),
            };
            self.assign(worker, busy, what)
        });
        match known.and_then(|i| self.kept.get_mut(i)) {
            Some(k) => k.waiting = true,
            None => self.kept.push(Kept {
                grant,
                id: head.id,
                deadline: until,
                // A client that gave a deadline doesn't ask after it.
                until: given.unwrap_or(now.saturating_add(REMEMBERS)),
                unaccounted: false,
                first: None,
                brought: Vec::new(),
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
            is_last,
            ended: false,
            passes,
            marks,
            sent: Vec::new(),
            road: None,
            come: None,
            dials: false,
            lend: None,
            stops: None,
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
            local.answer(before, &no, &[]);
        }
        delete_all(local, m.caps);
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
        self.leave(now, local, i, &No::canceled(outcome), true);
    }

    /// Answers a client before its call has an answer. That is still read,
    /// since it may bring sessions, which somebody has to give back.
    ///
    /// The request isn't sent again if it was lost. By then the client may
    /// have asked once more, and the manager may have forgotten the first one.
    /// If the client has given the call up, its manager is told so, too. When
    /// the time is over, the other node ends the call itself. A bind isn't
    /// stopped: its answer always brings a session.
    fn leave(&mut self, now: u64, local: &mut L, i: usize, no: &No, stops: bool) {
        let Some(out) = self.outs.get_mut(i) else {
            return;
        };
        if !out.is_written() || out.reply.is_none() {
            return self.tell(now, local, i, no);
        }
        let stops = stops && out.session != 0;
        out.stops = Some(if stops { Stop::Call } else { Stop::Request });
        if let Some(road) = &mut out.road {
            // Others may have the place.
            let mut place = self.places.remove(&out.node);
            if road.reading.skip((road.link, road.stream), &mut place) {
                // What is still to come of it needn't.
                out.stops = Some(Stop::Call);
            }
            if let Some(place) = place {
                self.places.insert(out.node, place);
            }
        }
        let head = say::error_to(out.ask.method);
        let message = say::message(&head, &no.envelope());
        let reply = out.reply.take();
        let taken = reply.is_some_and(|reply| local.answer(reply, &message, &[]));
        let (grant, id, node) = (out.grant, out.ask.id, out.node);
        self.account(now, grant, id, no.outcome.into(), taken);
        let left = self.outs.iter().enumerate();
        let left = left.filter(|(_, o)| o.node == node && o.reply.is_none());
        if left.clone().count() > LEFT_OF_NODE
            && let Some((oldest, _)) = left.min_by_key(|(_, o)| o.order)
        {
            // What it brings isn't given back before the other node ends the
            // session.
            let no = No::canceled(Outcome::Indeterminate);
            self.tell(now, local, oldest, &no);
        }
    }

    /// Tells the other nodes of the calls that nobody waits for. Each then
    /// says that nothing comes any more, or its answer was on the way.
    pub(super) fn stop_calls<T: Tls>(&mut self, peers: &mut Peers<T>) {
        for out in &mut self.outs {
            let Some((stop, road)) = out.stops.take().zip(out.road.as_ref()) else {
                continue;
            };
            let Some(quic) = peers.quic(road.link) else {
                continue;
            };
            // If all of it is there, this does nothing.
            stream::reset(quic, road.stream, Reset::Canceled);
            if stop == Stop::Call {
                stream::ask_to_stop(quic, road.stream, Reset::Canceled);
            }
        }
    }

    // ---- How a call ends --------------------------------------------------------

    /// Ends a call with an error of this node's.
    fn tell(&mut self, now: u64, local: &mut L, i: usize, no: &No) {
        let Some(mut out) = self.end(local, i) else {
            return;
        };
        let ran = no.outcome.into();
        let Some(reply) = out.reply else {
            return self.settle(local, &mut out, ran, false);
        };
        let head = say::error_to(out.ask.method);
        let message = say::message(&head, &no.envelope());
        let taken = local.answer(reply, &message, &[]);
        self.settle(local, &mut out, ran, taken);
        self.account(now, out.grant, out.ask.id, ran, taken);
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
        // What wasn't sent is still its client's.
        let caps = out.passes.iter().filter_map(|p| match p {
            Passed::Ours(cap) | Passed::Chain(cap, _) => Some(*cap),
            _ => None,
        });
        let mut busy = self.workers.iter_mut().flatten();
        match busy.find(|b| Some(b.number) == out.marks) {
            // A worker has them.
            Some(busy) => busy.uses.extend(caps),
            None => caps.for_each(|c| local.delete(c)),
        }
        if let Some(Come {
            dups: Dups::Here(Ok(caps)),
            ..
        }) = &out.come
        {
            self.closing.extend(caps);
        }
        if let Some(road) = &out.road {
            if !(road.answered && road.frame.whole) {
                self.left.push((road.link, road.stream));
            }
            self.free_place(&out.node, (road.link, road.stream));
        }
        Some(out)
    }

    /// Says whose the sessions are that a call passed, once it has ended.
    fn settle(&mut self, local: &mut L, out: &mut Out<L>, ran: Ran, heard: bool) {
        // A client that wasn't told that nothing ran leaves them alone.
        let ran = match ran {
            Ran::No if !heard => Ran::Perhaps,
            ran => ran,
        };
        let node = out.node;
        let mut kept = self.kept.iter();
        let kept = kept.find(|k| k.grant == out.grant && k.id == out.ask.id);
        // A moment later than a repeat can come: none is sent after its ID is
        // forgotten, or this long after the first. If the client has ended,
        // none comes at all, but the other node may have it, and use it.
        let until = kept.as_ref().map_or(out.deadline, |k| k.until);
        let begun = out.since.saturating_add(DIAL_WAIT);
        let first = kept.and_then(|k| k.first).unwrap_or(begun);
        let until = until.min(first.saturating_add(deadline::LONGEST));
        let until = until.saturating_add(SECOND);
        for (place, sent) in out.sent.drain(..).enumerate() {
            match (sent, ran) {
                (Sent::Export(export), Ran::No) => {
                    self.take_back(local, &node, export, !out.ended);
                }
                (Sent::Export(export), Ran::Yes) => self.export_stays(&node, export),
                (Sent::Export(export), Ran::Perhaps) => self.not_taken(&node, export, until),
                // It is still the client's, if there is one.
                (Sent::Back(badge), Ran::No) if out.ended => self.close_proxy(badge),
                (Sent::Back(_), Ran::No) => {}
                // The other node has made one of its own of it.
                (Sent::Back(badge), Ran::Yes) => self.close_proxy(badge),
                (Sent::Back(badge), Ran::Perhaps) => {
                    self.goes_back(badge, node, by(out.grant, out.ask.id, place), until);
                }
            }
        }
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
            Ran::Yes | Ran::Perhaps => !taken,
            Ran::No => k.unaccounted,
        };
        k.unaccounted |= ran != Ran::No;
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
            if !stays && i.received > 0 {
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
        self.chains_are_gone(local, &badges);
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
            .filter(|o| o.node == node && o.road.is_some() && o.come.is_none());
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
        // An answer that is here is passed on, whatever becomes of the
        // connection.
        let is_lost =
            |o: &Out<L>| o.come.is_none() && o.road.as_ref().is_some_and(|r| !open(r.link));
        let mut orders: Vec<u64> = Vec::new();
        orders.extend(self.outs.iter().filter(|o| is_lost(o)).map(|o| o.order));
        for order in orders {
            self.last_look(peers, now, local, order);
        }
    }

    /// The connection of a call is over. The answer may have come before.
    fn last_look<T: Tls>(&mut self, peers: &mut Peers<T>, now: u64, local: &mut L, order: u64) {
        let find = |c: &Self| c.outs.iter().position(|o| o.order == order);
        // A window has no more than this.
        let mut pieces = usize::MAX;
        if let Some(i) = find(self) {
            self.read_answer(peers, now, local, i, &mut pieces);
        }
        // A long one may be there and wait for its place. The other node
        // knows that it has come.
        if let Some(i) = find(self)
            && self.outs.get(i).is_some_and(|o| o.reply.is_some())
        {
            let no = self.why_lost(i);
            self.leave(now, local, i, &no, false);
            if let Some(i) = find(self) {
                self.read_answer(peers, now, local, i, &mut pieces);
            }
        }
        if let Some(i) = find(self) {
            self.lost(now, local, i);
        }
    }

    fn why_lost(&self, i: usize) -> No {
        if self.outs.get(i).is_some_and(Out::is_written) {
            No::indeterminate(IndeterminateCause::CONNECTION_LOST)
        } else {
            No::unreachable(UnreachableCause::CONNECTION_FAILED)
        }
    }

    fn lost(&mut self, now: u64, local: &mut L, i: usize) {
        let no = self.why_lost(i);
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
        if self.outs.get(i).is_some_and(|o| o.come.is_some()) {
            return self.pass(now, local, i);
        }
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
        let mut read = road.reading.read(quic, of, now, &mut place, pieces);
        if out.reply.is_none() && road.reading.skip(of, &mut place) {
            // What is still to come of it needn't.
            stream::ask_to_stop(quic, of.1, Reset::Canceled);
            read = road.reading.read(quic, of, now, &mut place, pieces);
        }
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
        if let Some(road) = &out.road {
            let (sent, round_trip) = road.sent;
            let by = round_trip.saturating_sub(now.saturating_sub(sent));
            self.trips.answered += 1;
            self.trips.sooner += u64::from(by > 0);
            self.trips.by = self.trips.by.max(by);
        }
        let (node, grant, is_bind) = (out.node, out.grant, out.session == 0);
        let checked = self.check(node, out.ask.method, is_bind, frame, body.as_deref());
        let mut kept = self.kept.iter();
        let kept = kept.find(|k| k.grant == grant && k.id == out.ask.id);
        let new = frame.caps().iter();
        let new = new.filter(|c| matches!(c, CapDesc::Sender { .. })).count();
        // A bind has the place of one already.
        let fits = is_bind || self.admits_imports(&node, new);
        // If the client doesn't get the answer, it may ask once more until
        // its ID is forgotten, and so the sessions stay. Those of an answer
        // that nobody can have are given back.
        let kept = kept.filter(|_| checked.is_ok() && fits);
        let until = kept.map_or(0, |k| k.until);
        let mut back = Vec::new();
        for cap in frame.caps().iter() {
            match cap {
                CapDesc::Sender { export, .. } => {
                    self.count_import((node, export), grant, until);
                }
                CapDesc::Receiver { export, rights } => back.push((export, rights)),
                CapDesc::Memory { .. } => {}
            }
        }
        let (head, ran) = match checked {
            Ok(ok) => ok,
            Err(e) => return self.tell(now, local, i, &not_taken(e)),
        };
        // Those of third nodes need no manager, and nobody wants those of a
        // call that was given up.
        let has_client = self.outs.get(i).is_some_and(|o| o.reply.is_some());
        back.retain(|(export, _)| {
            let export = self.session(&(node, *export));
            has_client && export.is_some_and(|e| e.chain.is_none())
        });
        let dups = match (fits, back.is_empty()) {
            // It ran, and there is no room for what it gave.
            (false, _) => Dups::Here(Err(No::no_memory(Outcome::Failed))),
            (_, true) => Dups::Here(Ok(Vec::new())),
            _ => Dups::Wanted(back),
        };
        if let Some(out) = self.outs.get_mut(i) {
            out.come = Some(Come {
                head,
                ran,
                caps: *frame.caps(),
                len: frame.body_len(),
                body,
                dups,
            });
        }
        self.pass(now, local, i);
    }

    /// Whether this is an answer that a local client can get.
    fn check(
        &self,
        node: ObjectId,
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
            Answer::Reply { stream: false } => Ran::Yes,
            // Its first octet says whether the method ran, and all of it
            // goes on as it came.
            Answer::Error => {
                let outcome = message::error_outcome(body.ok_or(Error::NoSpill)?);
                outcome.ok_or(Error::Truncated)?.into()
            }
            _ => return Err(Error::Type),
        };
        let is_reply = matches!(answer, Answer::Reply { .. });
        let is_one = |cap: &CapDesc| match *cap {
            CapDesc::Sender { export, rights } => export != 0 && is_session(Some(rights)),
            // Only what this node has given to that one.
            CapDesc::Receiver { export, rights } => {
                !is_bind && is_session(Some(rights)) && self.session(&(node, export)).is_some()
            }
            CapDesc::Memory { .. } => false,
        };
        let fits = match (is_reply, is_bind) {
            (true, true) => caps.count() == 1 && body.is_some(),
            (true, false) => true,
            (false, _) => caps.is_empty(),
        } && caps.iter().all(|c| is_one(&c));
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

    /// Has workers ask for new badges of the sessions that came back.
    pub(super) fn start_dups(&mut self, now: u64, local: &mut L) {
        let mut orders: Vec<u64> = Vec::new();
        let waits = |o: &&Out<L>| {
            let come = o.come.as_ref();
            come.is_some_and(|c| matches!(c.dups, Dups::Wanted(_)))
        };
        orders.extend(self.outs.iter().filter(waits).map(|o| o.order));
        orders.sort_unstable();
        for order in orders {
            let Some(i) = self.outs.iter().position(|o| o.order == order) else {
                continue;
            };
            let Some(out) = self.outs.get(i) else {
                continue;
            };
            let Some(Come {
                dups: Dups::Wanted(wanted),
                ..
            }) = &out.come
            else {
                continue;
            };
            let Some(worker) = self.worker_for_client(out.grant) else {
                continue;
            };
            let node = out.node;
            let caps = wanted.iter().map(|(export, rights)| {
                let export = self.session(&(node, *export))?;
                Some((export.cap, *rights))
            });
            let caps: Option<Vec<_>> = caps.collect();
            let exports = wanted.iter().map(|(e, _)| (node, *e)).collect();
            let dups = match caps {
                // It ended in the meantime.
                None => Dups::Here(Err(No::not_remotable(Outcome::Failed, 0))),
                Some(caps) => {
                    let until = out.deadline.min(now.saturating_add(MARK));
                    let busy = Busy {
                        grant: Some(out.grant),
                        exports,
                        ..Busy::default()
                    };
                    let deadline = local.count_of(until);
                    let number = self.assign(worker, busy, What::Dup { caps, deadline });
                    Dups::Asked(number)
                }
            };
            self.later |= matches!(dups, Dups::Here(_));
            if let Some(come) = self.outs.get_mut(i).and_then(|o| o.come.as_mut()) {
                come.dups = dups;
            }
        }
    }

    /// The new badges are there. An error is the session that has none, or
    /// none if there was no room.
    pub(super) fn dupped(&mut self, number: u64, got: Result<Vec<L::Cap>, Option<L::Cap>>) {
        let of = |o: &&mut Out<L>| {
            let come = o.come.as_ref();
            come.is_some_and(|c| matches!(c.dups, Dups::Asked(n) if n == number))
        };
        let Some(out) = self.outs.iter_mut().find(of) else {
            self.closing.extend(got.into_iter().flatten());
            return;
        };
        let node = out.node;
        let Some(come) = &mut out.come else { return };
        let exports = &self.exports;
        let at = |cap: L::Cap| {
            let is = |c: CapDesc| {
                let export = exports.get(&(node, c.export()));
                matches!(c, CapDesc::Receiver { .. }) && export.is_some_and(|e| e.cap == cap)
            };
            come.caps.iter().position(is).unwrap_or(0)
        };
        come.dups = Dups::Here(got.map_err(|cap| match cap {
            Some(cap) => No::not_remotable(Outcome::Failed, at(cap)),
            None => No::no_memory(Outcome::Failed),
        }));
    }

    /// The managers know of the sessions that a call passes. If one can't be
    /// told, the call isn't sent.
    pub(super) fn marked(&mut self, now: u64, local: &mut L, number: u64, failed: Option<L::Cap>) {
        let of = |o: &Out<L>| o.marks == Some(number);
        let Some(i) = self.outs.iter().position(of) else {
            return;
        };
        let Some(out) = self.outs.get_mut(i) else {
            return;
        };
        out.marks = None;
        if let Some(failed) = failed {
            let is = |p: &Passed<L::Cap>| matches!(p, Passed::Ours(cap) if *cap == failed);
            let place = out.passes.iter().position(is).unwrap_or(0);
            self.tell(
                now,
                local,
                i,
                &No::not_remotable(Outcome::Unreachable, place),
            );
        }
    }

    /// Gives a client the answer that has come, once everything is there.
    fn pass(&mut self, now: u64, local: &mut L, i: usize) {
        let Some(out) = self.outs.get(i) else {
            return;
        };
        let Some(come) = &out.come else { return };
        let dups = match &come.dups {
            Dups::Here(Ok(dups)) => dups.clone(),
            Dups::Here(Err(no)) => {
                let no = no.clone();
                return self.tell(now, local, i, &no);
            }
            _ => return,
        };
        let (head, ran, caps, len) = (come.head, come.ran, come.caps, come.len);
        let mut memory = None;
        let message = match &come.body {
            Some(body) => say::message(&head, body),
            None if out.reply.is_none() => Vec::new(),
            // It goes to one of the buffers for local clients.
            None => {
                if out.lend.is_some_and(|t| t > now) {
                    return;
                }
                let place = self.places.get(&out.node);
                let body = place.and_then(|p| p.octets.get(ResponseHead::OCTETS..));
                let lent = match body {
                    Some(body) if body.len() == len => local.lend(body, now),
                    _ => Lent::Never,
                };
                memory = match lent {
                    Lent::Here(cap) => Some(cap),
                    Lent::Until(until) => {
                        // The place stays taken meanwhile, and so do the
                        // frames behind it.
                        if let Some(out) = self.outs.get_mut(i) {
                            out.lend = Some(until.max(now.saturating_add(1)));
                        }
                        return;
                    }
                    Lent::Never => {
                        return self.tell(now, local, i, &No::internal(Outcome::Failed));
                    }
                };
                let at = SpillRef {
                    offset: 0,
                    length: len as u64,
                };
                let mut octets = [0; ResponseHead::OCTETS + SpillRef::LEN];
                let mut w = Writer::new(&mut octets);
                // It has room, and a body of this length spills.
                let _ = head.encode(&mut w, Some(&at));
                w.written().to_vec()
            }
        };
        if let Some(come) = self.outs.get_mut(i).and_then(|o| o.come.as_mut()) {
            // They are this function's from here on.
            come.dups = Dups::Here(Ok(Vec::new()));
        }
        let Some(mut out) = self.end(local, i) else {
            return;
        };
        let mut dups = dups.into_iter();
        let mut got = Vec::new();
        let mut full = false;
        for cap in caps.iter() {
            // One that its client has given up is only counted.
            if out.reply.is_none() {
                break;
            }
            let of = (out.node, cap.export());
            let one = match cap {
                CapDesc::Sender { rights, .. } => self.badge_for(local, out.grant, of, rights),
                CapDesc::Receiver { rights, .. } => match self.session(&of).and_then(|e| e.chain) {
                    Some(badge) => self.dup(local, badge, rights).ok(),
                    None => {
                        got.extend(dups.next().map(|cap| Got { cap, badge: None }));
                        continue;
                    }
                },
                CapDesc::Memory { .. } => None,
            };
            match one {
                Some((badge, cap)) => got.push(Got {
                    cap,
                    badge: Some(badge),
                }),
                None => full = true,
            }
        }
        let all: Vec<L::Cap> = got.iter().map(|g| g.cap).chain(memory).collect();
        let taken = match out.reply {
            None => false,
            Some(reply) if full => {
                // It ran, and there is no room for what it gave.
                let no = No::no_memory(Outcome::Failed);
                let message = say::message(&say::error_to(head.method), &no.envelope());
                local.answer(reply, &message, &[])
            }
            Some(reply) => local.answer(reply, &message, &all),
        };
        memory.into_iter().for_each(|cap| local.delete(cap));
        let has = taken && !full;
        for one in got {
            match one.badge {
                // Its manager made it for this client.
                None if !has => self.closing.push_back(one.cap),
                badge => {
                    local.delete(one.cap);
                    badge
                        .filter(|_| !has)
                        .into_iter()
                        .for_each(|b| self.close_proxy(b));
                }
            }
        }
        self.closing.extend(dups);
        self.settle(local, &mut out, ran, taken);
        if out.reply.is_some() {
            if full || !taken {
                self.kept_imports(&out, &caps, !full);
            }
            self.account(now, out.grant, out.ask.id, ran, taken);
        }
    }

    /// Nobody has got the sessions that came with an answer. The client may
    /// ask once more, with the same ID, if it `may`.
    fn kept_imports(&mut self, out: &Out<L>, caps: &Caps, may: bool) {
        let mut kept = self.kept.iter();
        let kept = kept.find(|k| k.grant == out.grant && k.id == out.ask.id);
        let until = kept.filter(|_| may).map_or(0, |k| k.until);
        for cap in caps.iter() {
            if let Some(import) = self.imports.get_mut(&(out.node, cap.export()))
                && matches!(cap, CapDesc::Sender { .. })
                && import.proxies == 0
            {
                import.until = until;
            }
        }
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
            // Its place is free then.
            self.leave(now, local, i, &not_taken(Error::Truncated), true);
        }
        while let Some(i) = self.outs.iter().position(|o| o.is_late(now)) {
            let outcome = after_loss(self.outs.get(i).is_some_and(Out::is_written));
            let Some(no) = self.outs.get(i).map(|o| o.too_late(outcome)) else {
                break;
            };
            self.leave(now, local, i, &no, false);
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
        let waits = |o: &&Out<L>| o.road.is_none() && o.marks.is_none();
        let waits = self.outs.iter().filter(waits);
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
                let waits = |o: &Out<L>| o.road.is_some() && o.reply.is_some();
                let sent = |o: &&Out<L>| o.node == node && o.is_long() && waits(o);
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
                let no = out.too_late(Outcome::Unreachable);
                self.tell(now, local, i, &no);
                continue;
            };
            let caps = out.passes.iter().map(|p| match *p {
                // It has a number once it is sent.
                Passed::Ours(_) | Passed::Chain(..) => Some(None),
                Passed::Back(badge) => {
                    let p = self.proxies.get(&badge)?;
                    let (export, rights) = (p.session, p.rights);
                    Some(Some(CapDesc::Receiver { export, rights }))
                }
                Passed::Again(..) => Some(None),
            });
            let caps: Vec<Option<Option<CapDesc>>> = caps.collect();
            if let Some(place) = caps.iter().position(Option::is_none) {
                // It has ended while the call waited.
                self.tell(
                    now,
                    local,
                    i,
                    &No::not_remotable(Outcome::Unreachable, place),
                );
                continue;
            }
            let Some(stream) = quic.streams().open(Dir::Bi) else {
                // The peer lets this node open no more for now.
                continue;
            };
            let (ask, session, len) = (out.ask.clone(), out.session, out.len);
            let grant = out.grant;
            let Some(out) = self.outs.get_mut(i) else {
                continue;
            };
            let passes = core::mem::take(&mut out.passes);
            let mut known = Caps::NONE;
            let mut sent = Vec::new();
            for (place, (pass, desc)) in passes.into_iter().zip(caps).enumerate() {
                let new = |cap, chain| New {
                    cap,
                    chain,
                    by: by(grant, ask.id, place),
                    again: false,
                    until: 0,
                    manager: OTHERS,
                };
                let desc = match pass {
                    Passed::Ours(cap) => self.export(turn, local, node, new(cap, None)),
                    Passed::Chain(cap, badge) => {
                        self.export(turn, local, node, new(cap, Some(badge)))
                    }
                    Passed::Again(export, rights) => {
                        let there = self.export_again(&node, export, 0);
                        // If it has ended, the other node gives it back, and
                        // nothing is counted for it here.
                        there.or(Some(CapDesc::Sender { export, rights }))
                    }
                    Passed::Back(_) => desc.flatten(),
                };
                sent.push(match pass {
                    Passed::Back(badge) => Sent::Back(badge),
                    _ => Sent::Export(desc.map_or(0, |d| d.export())),
                });
                // There are 3 at most.
                let _ = desc.and_then(|d| known.push(d));
            }
            let whole = usize::from(known.count()) == sent.len();
            let mut kept = self.kept.iter_mut();
            if let Some(k) = kept.find(|k| k.grant == grant && k.id == ask.id) {
                k.first = k.first.or(Some(now));
                let brought = known.iter().map(|d| match d {
                    CapDesc::Sender { export, rights } => Some((export, rights)),
                    _ => None,
                });
                k.brought = brought.collect();
            }
            let head = RequestHead {
                info: ask.info,
                method: ask.method,
                remaining,
                id: ask.id,
                session,
                // They were some when the message came.
                extensions: Extensions::decode(&ask.extensions).unwrap_or(Extensions::NONE),
            };
            let front = stream::front(&Front {
                caps: known,
                head: Head::Request(head),
                body: len,
            });
            let front = front.filter(|_| whole);
            if let Some(out) = self.outs.get_mut(i) {
                out.sent = sent;
            }
            let Some(front) = front else {
                self.left.push((link, stream));
                self.tell(now, local, i, &No::malformed());
                continue;
            };
            let Some(out) = self.outs.get(i) else {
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
                    sent: (now, round_trip),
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

/// What brought a session that a call passes.
fn by(grant: u32, id: RequestId, place: usize) -> By {
    let of = Of::Request(grant);
    By { id, place, of }
}

/// The answer came, and no client can have it.
fn not_taken(e: Error) -> No {
    let (outcome, error) = AnswerError::NotTaken(e).report();
    No::new(outcome, error)
}
