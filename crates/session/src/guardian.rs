// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Guardian`], the thread that keeps a passive server going (ADR 0051,
//! rule 3; ADR 0056, rule 3; `specs/PassiveGuardian.tla`).
//!
//! A passive server, the **worker**, runs on its caller's scheduling context.
//! A caller may leave in the middle of a request, or run out of budget there,
//! and the worker then stands still with the request half done. The guardian
//! is another thread of the same process, with a context of its own, and
//! holds one **spare** context for the worker. The kernel sends it a fault
//! each time the worker stops, on the worker's timeout endpoint, which
//! nothing else can reach:
//!
//! | Fault | Meaning | What the guardian does |
//! |---|---|---|
//! | Context withdrawn | The caller left | Counts a rescue, binds the spare, and replies. The worker finishes the request |
//! | Timeout, and the spare isn't bound to the worker | The caller's budget ran out, in the request or as it came | Deletes the worker's reply object, which gives the caller its context back and ends its call, and makes a new one in the same slot. The next fault is the first row's |
//! | Timeout, and the spare was bound | The spare's budget ran out | Binds the spare again, and replies. The worker goes on at the next refill |
//!
//! The worker gives the spare up by itself, at its next receive on its
//! calls-only endpoint.
//!
//! **It asks the kernel whose budget ran out**, by unbinding. The fault says
//! only the badge of the context, which whoever configured that context
//! chose, so a client could make its own look like the spare. The kernel
//! says `invalid_argument` when nothing is bound, and of a good capability
//! for no other reason. Any other error is a bug.
//!
//! **The start is the same loop.** The worker runs on the spare from its
//! first instruction, and may use its budget up before it receives. So the
//! guardian answers faults from the moment that it resumes the worker, and
//! [`Guardian::run_until_started`] returns once the worker says that it has
//! got to its first receive: by a plain send to the same endpoint, on a badge
//! of its own ([`STARTED`]). A fault that comes before [`Guardian::run`]
//! waits in the endpoint's queue.
//!
//! **Its work is bounded.** It has one wait, and makes at most five kernel
//! calls for each fault. It takes no lock and never calls the worker, so
//! nothing that the worker does can hold it up.
//!
//! **What a program sets up**, in the thread that is to be the guardian,
//! which has the process's highest priority:
//!
//! 1. The worker's thread, not yet resumed, and the spare, configured by
//!    whoever holds scheduling control and bound to it.
//! 2. The timeout endpoint, which isn't marked calls-only. A copy on the badge
//!    [`FAULTS`], with the write and grant-reply rights, is set as the
//!    worker's timeout endpoint. One on [`STARTED`], with the write right, is
//!    the worker's, for [`Server::start_passive`](crate::Server::start_passive).
//! 3. The worker's reply object, from an untyped piece that nothing else is
//!    ever made from. So the piece is free again as soon as the object is
//!    deleted. The kernel's smallest piece is a page.
//! 4. A reply object of the guardian's own.
//!
//! A guardian has no timeout endpoint itself. When its budget runs out it
//! waits for the refill.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::header::Message;
use aspis_interfaces::aspis::kernel::{
    endpoint::v1 as endpoint, fault::v1 as fault, thread::v1 as thread, untyped::v1 as untyped,
};
use aspis_rt::{
    ipc::Delivered,
    kernel::{Endpoint, SchedContext, Thread, Untyped},
    slots::CSlot,
    untyped::Object,
};
use idl_rt::{
    error::{CallError, ErrorKind, RpcError},
    kernel::Slot,
    wire::{DecodeCx, Mode, decode_all},
};

use crate::kernel::{Kernel, RecvError, Rt, recv_result};

/// The badge that the worker's faults come on.
pub const FAULTS: u64 = 1;
/// The badge that the worker's "started" comes on.
pub const STARTED: u64 = 2;

/// Why the guardian's wait brought nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unheard {
    TimedOut,
    Failed(RecvError),
}

/// Why the spare couldn't be unbound from the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unbound {
    /// The worker has no context of its own: it runs on its caller's.
    NotBound,
    /// Anything else, which is a bug.
    Other,
}

/// The kernel operations of a guardian. Each is one kernel call, but for
/// `now`, which is none.
pub trait Guards {
    /// The node's virtual count.
    fn now(&self) -> u64;
    /// Answers the fault that the reply object holds, if it holds one, and
    /// receives.
    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        deadline: Option<u64>,
    ) -> Result<Delivered, Unheard>;
    /// Binds a context to a thread that has none. False when the kernel
    /// refused.
    fn bind(&self, thread: Thread, context: SchedContext) -> bool;
    /// Unbinds the thread's own context.
    fn unbind(&self, thread: Thread) -> Result<(), Unbound>;
    /// Deletes a reply object, whose call ends "object destroyed". False when
    /// the kernel refused.
    fn delete_reply(&self, reply: CSlot) -> bool;
    /// Makes a reply object in an empty slot, from a piece that nothing is
    /// made from now. False when the kernel refused.
    fn make_reply(&self, piece: Untyped, to: CSlot) -> bool;
}

/// What a guardian works with (module docs).
#[derive(Debug, Clone, Copy)]
pub struct Charge<'s> {
    /// The timeout endpoint, with the read right.
    pub endpoint: CSlot,
    /// The guardian's own reply object.
    pub reply: CSlot,
    /// The worker's thread, with the write right.
    pub worker: Thread,
    pub spare: SchedContext,
    /// The slot of the worker's reply object, and the piece it is made from.
    pub worker_reply: CSlot,
    pub piece: Untyped,
    /// The count of rescues, for the program to show. It only ever grows, and
    /// nothing depends on it.
    pub rescues: &'s AtomicU64,
}

/// Why a guardian stopped. The worker may stand still for good, so the
/// process ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unguarded {
    /// The worker didn't get to its first receive in time.
    NotStarted,
    /// The guardian's wait failed.
    Receive(RecvError),
    /// A message that is neither of the worker's two faults, nor its first
    /// "started".
    Message {
        badge: u64,
    },
    /// The kernel refused one of these, which is a bug.
    Bind,
    Unbind,
    Delete,
    Make,
}

/// What came on the timeout endpoint.
enum Heard {
    Started,
    Withdrawn,
    Timeout,
}

/// The guardian of one worker (module docs).
#[derive(Debug)]
pub struct Guardian<'s, K> {
    kernel: K,
    charge: Charge<'s>,
}

impl<'s, K: Guards> Guardian<'s, K> {
    pub fn new(kernel: K, charge: Charge<'s>) -> Self {
        Guardian { kernel, charge }
    }

    /// Guards the worker, which was just resumed, until it says that it
    /// starts. `deadline` is that of the whole start, a count.
    pub fn run_until_started(&mut self, deadline: u64) -> Result<(), Unguarded> {
        loop {
            // A worker that only ever faults has a fault queued by now, which
            // the kernel would deliver however late it is.
            if self.kernel.now() >= deadline {
                return Err(Unguarded::NotStarted);
            }
            match self.hear(Some(deadline))? {
                Heard::Started => return Ok(()),
                h => self.answer(h)?,
            }
        }
    }

    /// Guards the worker for good. Returns only why it can't.
    pub fn run(&mut self) -> Unguarded {
        loop {
            let r = match self.hear(None) {
                Ok(h) => self.answer(h),
                Err(e) => Err(e),
            };
            if let Err(e) = r {
                return e;
            }
        }
    }

    /// The one wait. It answers the last fault first, so the worker goes on.
    fn hear(&mut self, deadline: Option<u64>) -> Result<Heard, Unguarded> {
        let c = &self.charge;
        let d = match self.kernel.reply_recv(c.endpoint, c.reply, deadline) {
            Ok(d) => d,
            Err(Unheard::TimedOut) => return Err(Unguarded::NotStarted),
            Err(Unheard::Failed(e)) => return Err(Unguarded::Receive(e)),
        };
        let heard = match d.badge {
            STARTED => Some(Heard::Started),
            FAULTS => fault_of(d.data.as_slice()),
            _ => None,
        };
        heard.ok_or(Unguarded::Message { badge: d.badge })
    }

    /// Does what a fault asks for. The next [`Guardian::hear`] answers it.
    fn answer(&mut self, h: Heard) -> Result<(), Unguarded> {
        let (k, c) = (&self.kernel, &self.charge);
        match h {
            Heard::Withdrawn => {
                c.rescues.fetch_add(1, Ordering::Relaxed);
                self.lend()
            }
            Heard::Timeout => match k.unbind(c.worker) {
                Ok(()) => self.lend(),
                Err(Unbound::NotBound) if !k.delete_reply(c.worker_reply) => Err(Unguarded::Delete),
                Err(Unbound::NotBound) if !k.make_reply(c.piece, c.worker_reply) => {
                    Err(Unguarded::Make)
                }
                Err(Unbound::NotBound) => Ok(()),
                Err(Unbound::Other) => Err(Unguarded::Unbind),
            },
            Heard::Started => Err(Unguarded::Message { badge: STARTED }),
        }
    }

    fn lend(&self) -> Result<(), Unguarded> {
        let bound = self.kernel.bind(self.charge.worker, self.charge.spare);
        bound.then_some(()).ok_or(Unguarded::Bind)
    }
}

/// Which of the timeout endpoint's two faults a message is. What it says of
/// the thread and of the context isn't used.
fn fault_of(octets: &[u8]) -> Option<Heard> {
    let Ok(Message::Request(r)) = Message::decode(octets) else {
        return None;
    };
    let mut cx = DecodeCx::new(fault::MINOR, Mode::Tolerant, 0);
    let body = r.body.inline();
    match r.head.method {
        fault::methods::timeout::NUMBER => {
            decode_all(body, &mut cx, |r, cx| {
                fault::methods::timeout::Request::decode(r, cx).map(|_| ())
            })
            .ok()?;
            Some(Heard::Timeout)
        }
        fault::methods::context_withdrawn::NUMBER => {
            decode_all(body, &mut cx, |r, cx| {
                fault::methods::context_withdrawn::Request::decode(r, cx).map(|_| ())
            })
            .ok()?;
            Some(Heard::Withdrawn)
        }
        _ => None,
    }
}

/// What `thread/unbind_context` came to.
pub fn unbind_result(
    r: Result<(), CallError<'static, thread::errors::Error<'static>>>,
) -> Result<(), Unbound> {
    r.map_err(|e| match e.kind {
        ErrorKind::App(thread::errors::Error::InvalidArgument(_)) => Unbound::NotBound,
        _ => Unbound::Other,
    })
}

impl Guards for Rt {
    fn now(&self) -> u64 {
        Kernel::now(self)
    }

    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        deadline: Option<u64>,
    ) -> Result<Delivered, Unheard> {
        // The kernel reads nothing of a fault's answer, and a fault brings no
        // capability.
        let answer = endpoint::plain::Message::default();
        let on = Endpoint::from(Slot(on.address));
        let r = endpoint::Calls::reply_recv(&on, Slot(reply.address), &answer, &[], deadline);
        if let Err(e) = &r
            && matches!(e.kind, ErrorKind::Rpc(RpcError::DeadlinePassed(_)))
        {
            return Err(Unheard::TimedOut);
        }
        recv_result(r).map_err(Unheard::Failed)
    }

    fn bind(&self, thread: Thread, context: SchedContext) -> bool {
        thread::Calls::bind_context(&thread, context.slot()).is_ok()
    }

    fn unbind(&self, thread: Thread) -> Result<(), Unbound> {
        unbind_result(thread::Calls::unbind_context(&thread))
    }

    fn delete_reply(&self, reply: CSlot) -> bool {
        Kernel::delete(self, reply)
    }

    fn make_reply(&self, piece: Untyped, to: CSlot) -> bool {
        let reply = Object::Reply;
        untyped::Calls::retype(
            &piece,
            reply.kind(),
            reply.size_arg(),
            Slot(to.root),
            to.node_index,
            to.node_depth,
            to.offset,
            1,
        )
        .is_ok()
    }
}
