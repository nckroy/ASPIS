// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Worker`]: one job of a thread that calls this node's managers for
//! other nodes.
//!
//! It may wait, for as long as the job says and a little more: the mark and
//! each close have a limit of their own.

use alloc::{vec, vec::Vec};
use core::cell::RefCell;

use aspis_call::{
    MAX_INLINE,
    client::{ClientChannel, Stopped, Transport},
    header::{Answer, Body as Octets, Message},
    spill::SpillRef,
    stream::StreamOpen,
};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Wire};
use idl_rt::{
    cap::Rights,
    channel::{CapOps, Deadline},
    error::{Outcome, RpcError},
    meta::Kind,
    rpc::v1::types::{IndeterminateCause, UnreachableCause},
};

use super::{Ask, ENGINE_ANSWERS, ask::Whose};
use crate::calls::limits::{MARK, PIECE, SHORT};
use crate::calls::say::No;
use crate::calls::{Body, Brought, Done, End, Pass, What, is_session};
use crate::message;

/// The slots that a worker's thread needs: for the sessions of an answer, the
/// new badges that went with its request, and what the next call brings. The
/// engine empties those of sessions that couldn't be closed.
pub const SLOTS: u64 = 10;

/// What a worker's thread works with.
#[derive(Debug)]
pub struct Worker<'a, K: Kernel> {
    /// With [`SLOTS`] of the thread's own.
    caller: Caller<'a, K>,
    copier: K::Copier,
    /// The engine's endpoint, under the badge [`ASKS`](super::ASKS).
    engine: CSlot,
    /// The slots of the sessions that the last job brought. The engine
    /// empties them before the next one, unless it had no room.
    brought: Vec<CSlot>,
    /// Those of sessions that this job should have closed, and that may still
    /// be open. The engine takes them in the same way.
    open: RefCell<Vec<CSlot>>,
    /// So many octets of a long answer are in the room.
    wrote: usize,
}

/// Where the badges are that a worker made for a manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// The manager has them.
    Yes,
    /// It hasn't, and they are closed.
    No,
}

impl<'a, K: Kernel> Worker<'a, K> {
    /// `copier` copies as many octets as [`PIECE`] at once.
    pub fn new(caller: Caller<'a, K>, copier: K::Copier, engine: CSlot) -> Self {
        Worker {
            caller,
            copier,
            engine,
            brought: Vec::new(),
            open: RefCell::new(Vec::new()),
            wrote: 0,
        }
    }

    /// Does one job. A long answer is in `room` afterwards, from its start.
    /// After any other end there is nothing of this job in it. Without a room
    /// no long answer can be taken.
    pub fn run(&mut self, what: &What<CSlot>, room: Option<&K::Window>) -> Done<CSlot> {
        let last = core::mem::take(&mut self.brought);
        if let What::Close { on } = what {
            for cap in last.iter().filter(|c| !on.contains(c)) {
                self.discard(*cap);
            }
            let mut open = Vec::new();
            for cap in on {
                let is_own = last.contains(cap);
                if !self.channel(*cap).session_close() {
                    open.push(*cap);
                    self.brought.extend(is_own.then_some(*cap));
                } else if is_own {
                    self.discard(*cap);
                }
            }
            let end = End::Closed;
            return Done { end, open };
        }
        last.into_iter().for_each(|c| self.discard(c));
        let end = self.does(what, room);
        let is_long = matches!(
            &end,
            End::Answer {
                body: Body::Long(_),
                ..
            }
        );
        if let Some(room) = room
            && !is_long
        {
            self.wipe(room);
        }
        self.wrote = 0;
        let open = self.open.take();
        self.brought.extend(&open);
        Done { end, open }
    }

    fn does(&mut self, what: &What<CSlot>, room: Option<&K::Window>) -> End<CSlot> {
        match what {
            What::Call { .. } => self.call(what, room),
            What::Mark {
                caps,
                peer,
                deadline,
            } => {
                let until = self.soon(*deadline);
                let mut caps = caps.iter();
                let failed = caps.find(|c| !self.mark(**c, *peer, until));
                End::Marked {
                    failed: failed.copied(),
                }
            }
            What::Dup { caps, deadline } => {
                let until = self.soon(*deadline);
                let mut all = Vec::new();
                for (cap, rights) in caps {
                    let Some(new) = self.dup(*cap, *rights, until) else {
                        self.close(&all);
                        return End::NoDup(*cap);
                    };
                    all.push(new);
                }
                self.brought.clone_from(&all);
                End::Dups(all)
            }
            What::Close { .. } => End::Closed,
        }
    }

    fn call(&mut self, what: &What<CSlot>, room: Option<&K::Window>) -> End<CSlot> {
        let What::Call {
            on,
            message,
            caps,
            body,
            deadline,
            peer,
            bind,
        } = what
        else {
            return End::Closed;
        };
        let made = match self.make(caps, *deadline) {
            Ok(made) => made,
            Err(place) => {
                return error(No::not_remotable(Outcome::Unreachable, place), false);
            }
        };
        let mut wire = Wire::new(&self.caller);
        let mut made_it = made.iter().copied();
        let passes = caps.iter().map(|p| match p.dup {
            None => Some(p.cap),
            Some(_) => made_it.next(),
        });
        let mut all = [None; 3];
        for (to, cap) in all.iter_mut().zip(passes.chain([*body])) {
            *to = cap;
        }
        let came = match wire.call(on, message, &all, Some(*deadline)) {
            Ok(n) => n,
            Err(s) => {
                let end = stopped(s, *bind);
                let ran = match &end {
                    End::Error { outcome, .. } => has_run(*outcome),
                    _ => true,
                };
                self.done_with(&made, if ran { Taken::Yes } else { Taken::No });
                return end;
            }
        };
        let octets = wire.answer().to_vec();
        let Ok(Message::Response(answer)) = Message::decode(&octets) else {
            // Nobody can say what the manager did.
            for i in 0..came {
                self.give_back(&mut wire, i);
            }
            self.done_with(&made, Taken::Yes);
            return End::Lost;
        };
        let replayed = answer.head.info.replayed();
        let ran = match answer.head.answer {
            Answer::Error => message::error_outcome(answer.body.inline()).is_none_or(has_run),
            _ => true,
        };
        let taken = ran && !replayed;
        self.done_with(&made, if taken { Taken::Yes } else { Taken::No });
        let (own, body) = match answer.body {
            Octets::Inline(b) => (came, Ok(Body::Short(b.to_vec()))),
            Octets::Spilled(at) => {
                let own = came.saturating_sub(1);
                let from = wire.take(own);
                (own, self.copy(from, &at, *deadline, room))
            }
        };
        let is_stream = answer.head.answer == Answer::Reply { stream: true };
        if is_stream {
            // It isn't passed on yet, so nobody pulls from it.
            let mut prefix = [0; StreamOpen::LEN];
            let begin = match (&body, room) {
                (Ok(Body::Short(b)), _) => b.as_slice(),
                (Ok(Body::Long(_)), Some(room)) => {
                    // It has more than this, or the ID is 0, which is none.
                    self.caller.kernel.read(room, 0, &mut prefix);
                    &prefix
                }
                _ => &[],
            };
            if let Ok((open, _)) = StreamOpen::decode(begin) {
                self.channel(*on).stream_close(open.stream);
            }
        }
        // The first thing that keeps all of it here.
        let mut no = is_stream.then_some(0);
        for i in 0..own {
            let is = wire.identify(i);
            let is = is.is_some_and(|i| i.kind == Kind::Endpoint && is_session(Some(i.rights)));
            if !is {
                no = no.or(Some(usize::from(i)));
            }
        }
        let body = match body {
            Ok(body) if no.is_none() => body,
            body => {
                for i in 0..own {
                    self.give_back(&mut wire, i);
                }
                let no = No::not_remotable(Outcome::Failed, no.unwrap_or(0));
                return body
                    .err()
                    .unwrap_or_else(|| again(error(no, false), replayed));
            }
        };
        let caps: Vec<CSlot> = (0..own).filter_map(|i| wire.take(i)).collect();
        let sessions = match self.name(&caps, *peer, *deadline) {
            Ok(sessions) => sessions,
            Err(no) => {
                self.close(&caps);
                return again(error(no, false), replayed);
            }
        };
        self.brought = caps;
        End::Answer {
            head: answer.head,
            body,
            sessions,
        }
    }

    /// Makes the badges that a manager gets of sessions that came back. An
    /// error is the place of the one that can't be had.
    fn make(&self, caps: &[Pass<CSlot>], deadline: u64) -> Result<Vec<CSlot>, usize> {
        // For all of them together.
        let until = self.soon(deadline);
        let mut made = Vec::new();
        for (place, pass) in caps.iter().enumerate() {
            let Some(rights) = pass.dup else { continue };
            let Some(new) = self.dup(pass.cap, rights, until) else {
                self.close(&made);
                return Err(place);
            };
            made.push(new);
        }
        Ok(made)
    }

    fn done_with(&self, made: &[CSlot], taken: Taken) {
        match taken {
            Taken::Yes => made.iter().for_each(|c| self.discard(*c)),
            Taken::No => self.close(made),
        }
    }

    /// Finds out whose sessions these are, and tells the managers of this
    /// node's that `peer` uses them from now on.
    fn name(
        &self,
        caps: &[CSlot],
        peer: [u8; 32],
        deadline: u64,
    ) -> Result<Vec<Brought<CSlot>>, No> {
        if caps.is_empty() {
            return Ok(Vec::new());
        }
        let whose = self.whose(caps);
        let whose = whose.ok_or_else(|| No::internal(Outcome::Failed))?;
        // For all of them together.
        let until = self.soon(deadline);
        let mut all = Vec::new();
        for (place, (cap, badge)) in caps.iter().zip(whose).enumerate() {
            let own = Some(badge).filter(|b| *b != 0);
            // One of another node's is remote where it lives.
            if own.is_none() && !self.mark(*cap, peer, until) {
                return Err(No::not_remotable(Outcome::Failed, place));
            }
            all.push(Brought { cap: *cap, own });
        }
        Ok(all)
    }

    /// Asks the engine which of these are badges of its own endpoint. None:
    /// it doesn't answer.
    fn whose(&self, caps: &[CSlot]) -> Option<[u64; 3]> {
        let (k, timing) = (&self.caller.kernel, &self.caller.timing);
        let until = k.now().saturating_add(timing.counts(ENGINE_ANSWERS));
        let caps = core::array::from_fn(|i| caps.get(i).copied());
        let mut wire = Wire::new(&self.caller);
        let ask = Ask::Whose.encode();
        wire.call(&self.engine, &ask, &caps, Some(until)).ok()?;
        Whose::decode(wire.answer()).map(|w| w.0)
    }

    /// A new badge of a session, with these rights at most.
    fn dup(&self, session: CSlot, rights: Rights, until: u64) -> Option<CSlot> {
        let mut channel = self.channel(session);
        let new = channel.dup(&session, Deadline::At(until)).ok()?;
        let less = channel.attenuate(&new, rights).ok();
        drop(channel);
        match less {
            // They are one badge.
            Some(_) => self.discard(new),
            None => self.close(&[new]),
        }
        less
    }

    /// Closes sessions that are this thread's, and empties their slots. The
    /// engine gets those that may still be open.
    fn close(&self, caps: &[CSlot]) {
        for cap in caps {
            if self.channel(*cap).session_close() {
                self.discard(*cap);
            } else {
                self.open.borrow_mut().push(*cap);
            }
        }
    }

    /// The limit of what is asked of managers beside the call, from now on.
    fn soon(&self, deadline: u64) -> u64 {
        let (k, timing) = (&self.caller.kernel, &self.caller.timing);
        k.now().saturating_add(timing.counts(MARK)).min(deadline)
    }

    /// Copies an answer's body from the manager's memory.
    fn copy(
        &mut self,
        from: Option<CSlot>,
        at: &SpillRef,
        until: u64,
        room: Option<&K::Window>,
    ) -> Result<Body, End<CSlot>> {
        // It isn't there if the manager left it out.
        let from = from.ok_or(End::Lost)?;
        let copied = self.copy_from(from, at, until, room);
        self.discard(from);
        copied
    }

    fn copy_from(
        &mut self,
        from: CSlot,
        at: &SpillRef,
        until: u64,
        room: Option<&K::Window>,
    ) -> Result<Body, End<CSlot>> {
        let len = usize::try_from(at.length).unwrap_or(usize::MAX);
        let k = &self.caller.kernel;
        let mut go_on = || k.now() < until;
        let mut copy = |from_octet: usize, out: &mut [u8]| {
            let offset = at.offset.checked_add(from_octet as u64);
            let offset = offset.ok_or(End::Lost)?;
            let r = k.copy_out(&mut self.copier, from, offset, out, &mut go_on);
            r.map_err(|_| End::Lost)
        };
        let mut piece = vec![0; len.min(PIECE)];
        if len <= SHORT {
            copy(0, &mut piece)?;
            return Ok(Body::Short(piece));
        }
        let none = || error(No::internal(Outcome::Failed), false);
        let room = room.ok_or_else(none)?;
        while self.wrote < len {
            let n = piece.len().min(len - self.wrote);
            let Some(piece) = piece.get_mut(..n) else {
                return Err(none());
            };
            copy(self.wrote, piece)?;
            if !k.write(room, self.wrote as u64, piece) {
                return Err(none());
            }
            self.wrote += n;
        }
        Ok(Body::Long(len))
    }

    /// Writes zeros over what this job has left in the room.
    fn wipe(&self, room: &K::Window) {
        let zeros = [0; 512];
        for at in (0..self.wrote).step_by(zeros.len()) {
            let n = zeros.len().min(self.wrote - at);
            let zeros = zeros.get(..n).unwrap_or(&[]);
            self.caller.kernel.write(room, at as u64, zeros);
        }
    }

    /// Tells a session's manager which node uses it from now on. False: it
    /// can't be told.
    fn mark(&self, session: CSlot, peer: [u8; 32], until: u64) -> bool {
        let until = Deadline::At(until);
        self.channel(session).session_exported(peer, until).is_ok()
    }

    /// Closes a session that isn't passed on, or deletes what is none.
    fn give_back(&self, wire: &mut Wire<'a, K>, i: u8) {
        let is = wire.identify(i);
        let Some(cap) = wire.take(i) else { return };
        // One that nobody can call can't be closed either.
        let is_one = is.is_some_and(|i| i.kind == Kind::Endpoint && is_session(Some(i.rights)));
        match is_one {
            true => self.close(&[cap]),
            false => self.discard(cap),
        }
    }

    fn channel(&self, session: CSlot) -> ClientChannel<Wire<'a, K>, MAX_INLINE> {
        let timing = self.caller.timing;
        // The minor matters to no method of the protocol's own.
        ClientChannel::new(Wire::new(&self.caller), session, 0, timing)
    }

    fn discard(&self, slot: CSlot) {
        self.caller.space.discard(&self.caller.kernel, slot);
    }
}

fn error(no: No, ended: bool) -> End<CSlot> {
    End::Error {
        outcome: no.outcome,
        error: no.error,
        ended,
        replayed: false,
    }
}

/// The manager had run it before, if so.
fn again(end: End<CSlot>, was: bool) -> End<CSlot> {
    match end {
        End::Error {
            outcome,
            error,
            ended,
            ..
        } => End::Error {
            outcome,
            error,
            ended,
            replayed: was,
        },
        end => end,
    }
}

/// Whether a manager may have what came with a call that ended so.
fn has_run(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::Failed | Outcome::Indeterminate)
}

/// What a call that got no answer means to its caller at the other node.
fn stopped(s: Stopped, bind: bool) -> End<CSlot> {
    let no = match s {
        Stopped::TimedOutBefore => No::deadline_passed(Outcome::Unreachable),
        Stopped::CanceledBefore => No::canceled(Outcome::Unreachable),
        Stopped::TimedOutAfter | Stopped::CanceledAfter => return End::Lost,
        // Its sessions went with it.
        Stopped::ServerExited => {
            return error(No::indeterminate(IndeterminateCause::SERVER_EXITED), true);
        }
        Stopped::Other(e) => match (e.outcome, e.error) {
            (Outcome::Indeterminate, _) => return End::Lost,
            // The grant is gone, and the manager with it.
            (Outcome::Unreachable, _) if bind => {
                No::unreachable(UnreachableCause::MANAGER_NOT_RUNNING)
            }
            (outcome @ Outcome::Unreachable, e @ RpcError::SessionEnded(_)) => {
                return error(No::new(outcome, e), true);
            }
            (outcome, e) => No::new(outcome, e),
        },
    };
    error(no, false)
}
