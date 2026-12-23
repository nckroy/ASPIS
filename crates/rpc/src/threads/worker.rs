// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Worker`]: one job of a thread that calls this node's managers for
//! other nodes.
//!
//! It may wait, for as long as the job says and a little more: the mark and
//! each close have a limit of their own.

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
    channel::Deadline,
    error::{Outcome, RpcError},
    meta::Kind,
    rpc::v1::types::{IndeterminateCause, UnreachableCause},
};

use crate::calls::limits::{MARK, SHORT};
use crate::calls::say::No;
use crate::calls::{Body, End, What};

/// What a worker's thread works with.
#[derive(Debug)]
pub struct Worker<'a, K: Kernel> {
    /// With slots of the thread's own.
    caller: Caller<'a, K>,
    copier: K::Copier,
    /// The slot of the session that the last job brought. The engine empties
    /// it before the next one, unless it had no room.
    brought: Option<CSlot>,
}

impl<'a, K: Kernel> Worker<'a, K> {
    /// `copier` copies as many octets as the room has that jobs are done
    /// with, at once.
    pub fn new(caller: Caller<'a, K>, copier: K::Copier) -> Self {
        Worker {
            caller,
            copier,
            brought: None,
        }
    }

    /// Does one job. A long answer is in `room` afterwards, from its start.
    pub fn run(&mut self, what: &What<CSlot>, room: &mut [u8]) -> End<CSlot> {
        let last = self.brought.take();
        let is_last = |on: &CSlot| last == Some(*on);
        if let What::Close { on } = what {
            if !is_last(on) {
                last.into_iter().for_each(|s| self.discard(s));
            }
            self.channel(*on).session_close();
            if is_last(on) {
                self.discard(*on);
            }
            return End::Closed;
        }
        last.into_iter().for_each(|s| self.discard(s));
        self.call(what, room)
    }

    fn call(&mut self, what: &What<CSlot>, room: &mut [u8]) -> End<CSlot> {
        let What::Call {
            on,
            message,
            body,
            deadline,
            bind,
        } = what
        else {
            return End::Closed;
        };
        let mut wire = Wire::new(&self.caller);
        let caps = [*body, None, None];
        let came = match wire.call(on, message, &caps, Some(*deadline)) {
            Ok(n) => n,
            Err(s) => return stopped(s, bind.is_some()),
        };
        let octets = wire.answer().to_vec();
        let Ok(Message::Response(answer)) = Message::decode(&octets) else {
            // Nobody can say what the manager did.
            for i in 0..came {
                self.give_back(&mut wire, i);
            }
            return End::Lost;
        };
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
            let begin = match &body {
                Ok(Body::Short(b)) => b.as_slice(),
                Ok(Body::Long(_)) => room,
                Err(_) => &[],
            };
            if let Ok((open, _)) = StreamOpen::decode(begin) {
                self.channel(*on).stream_close(open.stream);
            }
        }
        let is_session = |w: &mut Wire<'a, K>| {
            let is = w.identify(0);
            is.is_some_and(|i| i.kind == Kind::Endpoint)
        };
        let mut session = None;
        if let Some(peer) = bind
            && own == 1
            && !is_stream
            && body.is_ok()
            && is_session(&mut wire)
        {
            session = wire.take(0).filter(|s| self.mark(*s, *peer, *deadline));
        }
        let refused = is_stream || (own > 0 && session.is_none());
        for i in 0..own {
            self.give_back(&mut wire, i);
        }
        let body = match body {
            Ok(body) => body,
            Err(end) => return end,
        };
        if refused {
            return error(No::not_remotable(Outcome::Failed), false);
        }
        self.brought = session;
        End::Answer {
            head: answer.head,
            body,
            session,
        }
    }

    /// Copies an answer's body from the manager's memory.
    fn copy(
        &mut self,
        from: Option<CSlot>,
        at: &SpillRef,
        until: u64,
        room: &mut [u8],
    ) -> Result<Body, End<CSlot>> {
        // It isn't there if the manager left it out.
        let from = from.ok_or(End::Lost)?;
        let len = usize::try_from(at.length).unwrap_or(usize::MAX);
        let k = &self.caller.kernel;
        let copied = match room.get_mut(..len) {
            None => Err(error(No::internal(Outcome::Failed), false)),
            Some(out) => {
                let mut go_on = || k.now() < until;
                let r = k.copy_out(&mut self.copier, from, at.offset, out, &mut go_on);
                let short = || Body::Short(out.to_vec());
                let body = || {
                    if len <= SHORT {
                        short()
                    } else {
                        Body::Long(len)
                    }
                };
                r.map(|()| body()).map_err(|_| End::Lost)
            }
        };
        self.discard(from);
        copied
    }

    /// Tells a session's manager which node uses it from now on. False: it
    /// can't be told, and the session is closed.
    fn mark(&self, session: CSlot, peer: [u8; 32], deadline: u64) -> bool {
        let (k, timing) = (&self.caller.kernel, &self.caller.timing);
        let until = k.now().saturating_add(timing.counts(MARK));
        let until = Deadline::At(until.min(deadline));
        let mut channel = self.channel(session);
        if channel.session_exported(peer, until).is_ok() {
            return true;
        }
        channel.session_close();
        drop(channel);
        self.discard(session);
        false
    }

    /// Closes a session that isn't passed on, or deletes what is none.
    fn give_back(&self, wire: &mut Wire<'a, K>, i: u8) {
        let is = wire.identify(i);
        let Some(cap) = wire.take(i) else { return };
        if is.is_some_and(|i| i.kind == Kind::Endpoint) {
            self.channel(cap).session_close();
        }
        self.discard(cap);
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
    }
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
