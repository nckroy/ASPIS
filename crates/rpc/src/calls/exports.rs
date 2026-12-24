// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sessions of this node's that others may call, and whose they are.
//!
//! **A badge has one owner, who closes it.** A session that a client passes
//! stays its own until the call has run. Then it is the other node's, which
//! gives it back by a release, and this node closes it. If nothing ran, this
//! node only deletes its copy: the client closes its badge, or sends it
//! again.
//!
//! **Both ends count.** An export's count is how often it was sent, less what
//! was given back, and the other node's import counts how often it came. A
//! request that ran nothing counts at neither end. So a release of more than
//! was sent can only come from a node that doesn't work.

use alloc::vec::Vec;

use aspis_call::header::RequestId;
use aspis_object_id::ObjectId;
use idl_rt::{cap::Rights, error::Outcome};

use super::came::Target;
use super::limits::*;
use super::local::{Brought, Local};
use super::say::No;
use super::{Calls, OTHERS, grant_of_peer};
use crate::cap::{CapDesc, Caps};
use crate::peer::PeerRequest;
use crate::peers::Turn;
use crate::peers::limits::SECOND;
use crate::{Error, calls::out::Passed};

/// How often a number is drawn for an export before one is taken that isn't
/// random. Two draws in a row that can't be used mean that there are no random
/// octets.
const DRAWS: usize = 4;

/// What brought an export. A repeat brings the same badge in the same place,
/// and mustn't make a second export of it.
///
/// **An ID says nothing by itself.** It is its client's, for one session, and
/// a peer may give any number to any request. So this says whose it is, and
/// whoever asks has to know that it is a repeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct By {
    pub(super) id: RequestId,
    pub(super) place: usize,
    pub(super) of: Of,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Of {
    /// A request of the local client that has this grant.
    Request(u32),
    /// The answer to a request of the peer's, to this.
    Answer(Target),
}

/// A session of this node's that a peer may call.
pub(super) struct Export<C> {
    pub(super) cap: C,
    pub(super) rights: Rights,
    /// How often it was sent, less what was given back.
    pub(super) count: u32,
    /// How often it was sent beside that, and may not have come.
    pub(super) unsure: u32,
    /// None: another message with the same ID has brought another since.
    by: Option<By>,
    /// Until when it stays when it may be that nobody has it. The peer may
    /// ask once more.
    pub(super) until: u64,
    /// Jobs that use it now.
    pub(super) calls: usize,
    /// It is closed when they are done.
    pub(super) ended: bool,
    /// Its client still has it, so it isn't closed.
    lent: bool,
    /// It is a third node's session: this node's own badge for that.
    pub(super) chain: Option<u64>,
    /// Under which grant its manager has what it gets from other nodes.
    pub(super) manager: u32,
}

impl<C> Export<C> {
    /// It goes after a while.
    pub(super) fn is_unsure(&self) -> bool {
        self.count == 0 && !self.ended
    }
}

/// A session that is to be exported.
pub(super) struct New<C> {
    pub(super) cap: C,
    pub(super) chain: Option<u64>,
    pub(super) by: By,
    /// This message was sent before.
    pub(super) again: bool,
    pub(super) until: u64,
    pub(super) manager: u32,
}

/// A badge of a peer's session that a manager gave back to that peer. It
/// stays for as long as the manager may give the same one again.
pub(super) struct Returned {
    badge: u64,
    node: ObjectId,
    by: By,
    pub(super) until: u64,
}

impl Returned {
    pub(super) fn is_to(&self, node: &ObjectId) -> bool {
        self.node == *node
    }

    pub(super) fn badge(&self) -> u64 {
        self.badge
    }
}

impl<L: Local> Calls<L> {
    /// An export that a peer may use.
    pub(super) fn session(&self, of: &(ObjectId, u64)) -> Option<&Export<L::Cap>> {
        self.exports.get(of).filter(|e| !e.ended)
    }

    /// The export that an earlier sending of the same message made.
    pub(super) fn exported(&self, node: &ObjectId, by: By) -> Option<u64> {
        let mut all = self.exports.iter();
        let same = all.find(|((n, _), e)| n == node && e.by == Some(by) && !e.ended);
        same.map(|((_, export), _)| *export)
    }

    /// The export of a session that an answer brings `again`, if it is still
    /// that of the same third node's session, or of none.
    fn given_before(
        &self,
        node: &ObjectId,
        by: By,
        chain: Option<u64>,
        again: bool,
    ) -> Option<u64> {
        let export = self.exported(node, by).filter(|_| again)?;
        let is = self.session(&(*node, export));
        is.filter(|e| e.chain == chain).map(|_| export)
    }

    /// Whether a peer may have so many more exports.
    pub(super) fn admits_exports(&self, node: &ObjectId, more: usize) -> bool {
        // A bind that runs may bring one, and a call that waits brings what
        // it passes. So those have a place.
        let count = |of: &ObjectId| {
            let binds = self.came.iter().filter(|c| c.node == *of && c.binds());
            let outs = self.outs.iter().filter(|o| o.node == *of);
            let passes = outs.flat_map(|o| &o.passes);
            let new = passes.filter(|p| matches!(p, Passed::Ours(_) | Passed::Chain(..)));
            let has = self.exports.keys().filter(|(n, _)| n == of);
            binds.count() + new.count() + has.count()
        };
        let mut nodes: Vec<ObjectId> = self.exports.keys().map(|(n, _)| *n).collect();
        nodes.extend(self.came.iter().map(|c| c.node));
        nodes.extend(self.outs.iter().map(|o| o.node));
        nodes.sort_unstable();
        nodes.dedup();
        let own = count(node);
        (own..own.saturating_add(more)).all(|own| {
            let all = nodes.iter().filter(|n| *n != node).map(count);
            EXPORTS.admits(own, all.chain([own]))
        })
    }

    /// Gives a session to a peer: its number there, and with which rights.
    /// None: it is no session, and has gone.
    pub(super) fn export(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        node: ObjectId,
        new: New<L::Cap>,
    ) -> Option<CapDesc> {
        if let Some(export) = self.given_before(&node, new.by, new.chain, new.again) {
            local.delete(new.cap);
            return self.export_again(&node, export, new.until);
        }
        let Some(rights) = local.rights(new.cap) else {
            local.delete(new.cap);
            return None;
        };
        // With read, the peer could receive on it.
        let rights = rights.missing_from(Rights::READ);
        let export = self.number(turn, &node);
        // From here on, a repeat brings this one.
        for ((n, _), e) in &mut self.exports {
            if *n == node && e.by == Some(new.by) {
                e.by = None;
            }
        }
        let e = Export {
            cap: new.cap,
            rights,
            count: 1,
            unsure: 0,
            by: Some(new.by),
            until: new.until,
            calls: 0,
            ended: false,
            lent: false,
            chain: new.chain,
            manager: new.manager,
        };
        self.exports.insert((node, export), e);
        Some(CapDesc::Sender { export, rights })
    }

    /// A number for a new export, which this peer has for no other.
    ///
    /// The random octets may have run out in the middle of a turn. Then they
    /// are all the same, and any number will do, since nothing of that turn
    /// leaves the node ([`Turn::random`]). So this takes a free one after a
    /// few draws, and never waits for better octets.
    fn number(&self, turn: &mut Turn<'_>, node: &ObjectId) -> u64 {
        let is_free = |n: &u64| *n != 0 && !self.exports.contains_key(&(*node, *n));
        let drawn = (0..DRAWS).find_map(|_| {
            let mut octets = [0; 8];
            (turn.random)(&mut octets);
            Some(u64::from_be_bytes(octets)).filter(is_free)
        });
        // There are few exports, so one of the first numbers is free.
        drawn.or_else(|| (1..).find(is_free)).unwrap_or(u64::MAX)
    }

    /// Sends an export once more.
    pub(super) fn export_again(
        &mut self,
        node: &ObjectId,
        export: u64,
        until: u64,
    ) -> Option<CapDesc> {
        let e = self.exports.get_mut(&(*node, export));
        let e = e.filter(|e| !e.ended)?;
        e.count = e.count.saturating_add(1);
        e.until = e.until.max(until);
        let rights = e.rights;
        Some(CapDesc::Sender { export, rights })
    }

    /// What brought this export may not have reached anybody.
    pub(super) fn not_taken(&mut self, node: &ObjectId, export: u64, until: u64) {
        if let Some(e) = self.exports.get_mut(&(*node, export)) {
            e.count = e.count.saturating_sub(1);
            e.unsure = e.unsure.saturating_add(1);
            e.until = e.until.max(until);
        }
    }

    /// The request that brought this export ran nothing, so its client still
    /// has the badge, if the client `is_there`. After one that has ended, a
    /// third node's session is this node's to close.
    pub(super) fn take_back(
        &mut self,
        local: &mut L,
        node: &ObjectId,
        export: u64,
        is_there: bool,
    ) {
        let of = (*node, export);
        let Some(e) = self.exports.get_mut(&of).filter(|e| !e.ended) else {
            return;
        };
        if e.count > 0 {
            e.count -= 1;
        } else {
            e.unsure = e.unsure.saturating_sub(1);
        }
        if e.count == 0 && e.unsure == 0 {
            e.lent = is_there || e.chain.is_none();
            self.close_export(local, &of);
        }
    }

    /// The request that brought this export ran, so it is the peer's.
    pub(super) fn export_stays(&mut self, node: &ObjectId, export: u64) {
        let chain = self.session(&(*node, export)).and_then(|e| e.chain);
        // Its client may end, and it goes on.
        let grant = self.peer_grant(node);
        if let Some(p) = chain.and_then(|badge| self.proxies.get_mut(&badge)) {
            p.grant = grant;
        }
    }

    /// The peers' exports of a third node's session, by this node's badge for
    /// it.
    pub(super) fn chained(&self, badge: u64) -> Option<(ObjectId, u64)> {
        let mut all = self.exports.iter();
        let is = all.find(|(_, e)| e.chain == Some(badge) && !e.ended);
        is.map(|(of, _)| *of)
    }

    /// Under which grant a peer uses the sessions of third nodes.
    fn peer_grant(&self, node: &ObjectId) -> u32 {
        let seat = self.seats.iter().position(|s| s.is_of(node));
        seat.map_or(OTHERS, grant_of_peer)
    }

    /// A peer gives exports back. An error says that it had fewer.
    pub(super) fn released(
        &mut self,
        local: &mut L,
        of: &(ObjectId, u64),
        delta: u32,
    ) -> Result<(), Error> {
        let Some(export) = self.exports.get_mut(of).filter(|e| !e.ended) else {
            // It has ended here, and the peer didn't know that yet.
            return Ok(());
        };
        let more = delta.saturating_sub(export.count);
        export.unsure = export.unsure.checked_sub(more).ok_or(Error::Delta)?;
        export.count = export.count.saturating_sub(delta);
        let by = export.by;
        if export.count == 0 && export.unsure == 0 && !self.asks_again(&of.0, by) {
            self.close_export(local, of);
        }
        Ok(())
    }

    /// Whether a worker has the request once more whose answer brought an
    /// export. It brings the same session, which mustn't be closed
    /// meanwhile.
    fn asks_again(&self, node: &ObjectId, by: Option<By>) -> bool {
        let Some(By {
            id,
            of: Of::Answer(to),
            ..
        }) = by
        else {
            return false;
        };
        self.runs(node, id, to)
    }

    /// Has a session closed, when no job uses it any more.
    pub(super) fn close_export(&mut self, local: &mut L, of: &(ObjectId, u64)) {
        let Some(export) = self.exports.get_mut(of) else {
            return;
        };
        export.ended = true;
        if export.calls > 0 {
            return;
        }
        let (cap, lent, chain) = (export.cap, export.lent, export.chain);
        self.exports.remove(of);
        match chain {
            // The badge is this node's own to close.
            Some(badge) => {
                local.delete(cap);
                if !lent {
                    self.close_proxy(badge);
                }
            }
            None if lent => local.delete(cap),
            None => self.closing.push_back(cap),
        }
    }

    /// A job is done that used this export.
    pub(super) fn used(&mut self, local: &mut L, of: &(ObjectId, u64)) {
        if let Some(e) = self.exports.get_mut(of) {
            e.calls = e.calls.saturating_sub(1);
            if e.ended && e.calls == 0 {
                self.close_export(local, of);
            }
        }
    }

    /// Its manager doesn't know it any more. The peer hears of it.
    pub(super) fn export_is_gone(&mut self, local: &mut L, of: &(ObjectId, u64)) {
        if self.session(of).is_none() {
            return;
        }
        self.close_export(local, of);
        self.notes.push(super::Note {
            node: of.0,
            request: PeerRequest::ExportEnded { export: of.1 },
            on: None,
        });
    }

    /// Third nodes' sessions have ended that peers have from here.
    pub(super) fn chains_are_gone(&mut self, local: &mut L, badges: &[u64]) {
        let on = |e: &Export<L::Cap>| e.chain.is_some_and(|b| badges.contains(&b));
        let of = self.exports.iter().filter(|(_, e)| on(e));
        for of in of.map(|(of, _)| *of).collect::<Vec<_>>() {
            self.export_is_gone(local, &of);
        }
    }

    pub(super) fn forget_exports(&mut self, now: u64, local: &mut L) {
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
            self.export_is_gone(local, &(node, export));
        }
        let old = self.returned.extract_if(.., |r| r.until <= now);
        for badge in old.map(|r| r.badge).collect::<Vec<_>>() {
            self.close_proxy(badge);
        }
    }

    // ---- What a manager answers with ---------------------------------------------

    /// Gives a peer the sessions of an answer: what stands for them in it. If
    /// one of them can't go, none does, and all are closed.
    pub(super) fn give_sessions(
        &mut self,
        turn: &mut Turn<'_>,
        local: &mut L,
        (node, id, until): (ObjectId, RequestId, u64),
        target: Target,
        again: bool,
        sessions: &[Brought<L::Cap>],
    ) -> Result<Caps, No> {
        let by = |place| By {
            id,
            place,
            of: Of::Answer(target),
        };
        let mut new = 0_usize;
        let mut no = None;
        for (place, s) in sessions.iter().enumerate() {
            let goes = match s.own {
                // A bind capability is for its own client.
                Some(badge) => self.proxies.get(&badge).is_some_and(|p| p.session != 0),
                None => is_session(local.rights(s.cap)),
            };
            if !goes {
                no = no.or(Some(No::not_remotable(Outcome::Failed, place)));
            }
            let own = s.own.and_then(|badge| self.proxies.get(&badge));
            let back = own.is_some_and(|p| p.node == node);
            let before = self.given_before(&node, by(place), s.own, again);
            new += usize::from(!back && before.is_none());
        }
        // A bind has the place of one.
        let has = usize::from(matches!(target, Target::Bind(_)));
        if no.is_none() && !self.admits_exports(&node, new.saturating_sub(has)) {
            no = Some(No::no_memory(Outcome::Failed));
        }
        if let Some(no) = no {
            self.closing.extend(sessions.iter().map(|s| s.cap));
            return Err(no);
        }
        // Its manager keeps the answer for a moment longer than the call's
        // time.
        let until = until.saturating_add(SECOND);
        let manager = self.grant_of(&node, target);
        let mut caps = Caps::NONE;
        for (place, s) in sessions.iter().enumerate() {
            let by = by(place);
            let own = s.own.and_then(|badge| self.proxies.get(&badge));
            let desc = match own {
                Some(p) if p.node == node => {
                    let (export, rights) = (p.session, p.rights);
                    local.delete(s.cap);
                    if let Some(badge) = s.own {
                        self.goes_back(badge, node, by, until);
                    }
                    Some(CapDesc::Receiver { export, rights })
                }
                _ => {
                    let new = New {
                        cap: s.cap,
                        chain: s.own,
                        by,
                        again,
                        until,
                        manager,
                    };
                    let desc = self.export(turn, local, node, new);
                    if let Some(CapDesc::Sender { export, .. }) = desc {
                        self.export_stays(&node, export);
                    }
                    desc
                }
            };
            // There are 3 at most, and each has its rights.
            let _ = desc.and_then(|d| caps.push(d));
        }
        Ok(caps)
    }

    /// Keeps the badge of a peer's session that has gone back to it, for as
    /// long as whoever gave it may do that again.
    pub(super) fn goes_back(&mut self, badge: u64, node: ObjectId, by: By, until: u64) {
        let same = |r: &&mut Returned| r.badge == badge && r.node == node && r.by == by;
        match self.returned.iter_mut().find(same) {
            Some(r) => r.until = r.until.max(until),
            None => self.returned.push(Returned {
                badge,
                node,
                by,
                until,
            }),
        }
    }
}

/// Whether something with these rights is a session that somebody may call. To
/// the kernel a call is a message that brings a reply object, which one of two
/// rights allows. Without them a session couldn't even be closed.
pub(crate) fn is_session(rights: Option<Rights>) -> bool {
    let calls = Rights::GRANT.union(Rights::GRANT_REPLY).bits();
    rights.is_some_and(|r| r.contains(Rights::WRITE) && r.bits() & calls != 0)
}
