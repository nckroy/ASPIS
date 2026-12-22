// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Server`], an active server's loop: it receives a message, has
//! `aspis_call::server::Core` say what to answer, and answers.
//!
//! **Who owns the loop.** [`Server::run`] serves until something stops it.
//! A server that must act between messages calls [`Server::turn`] in a loop
//! of its own, and reaches the core and the port through [`Server::split`]:
//! to end the sessions of a process that died, for one. An eventcount bound
//! to the server's thread wakes it, as a [`Turn::Advance`].
//!
//! **Nobody waits while the program does its own work.** `turn` has answered
//! when it returns. `run` answers and receives in one kernel call where it
//! can, which saves one for each plain answer. It can't for an answer that
//! brings capabilities, whose copies it deletes afterwards, or for one that
//! is kept for a retry: the one call doesn't say whether the caller got it.
//!
//! **An answer is confirmed** when the kernel says that the caller's wait
//! ended with it. The core then forgets it. When nobody waited, the core
//! keeps it, since the caller may send the request again. An answer that
//! isn't kept is lost then, and the loop closes the new badges of other
//! servers' sessions that it was to give, since nobody has them.
//!
//! **Time passes only when a message comes.** An idle server ends no idle
//! stream and drops no old answer.
//!
//! **The end of a stream isn't part of a request.** A message may end other
//! clients' streams, so `Source::ended` runs without the deadline of the
//! request that came. A call that it makes needs one of its own, or a server
//! that never answers holds this one up for good.
//!
//! **Bodies stay in the message**, until C18 adds long messages. A server
//! doesn't start with a method that may need more
//! ([`NotServing::MaySpill`]). It takes no faults either: a message from the
//! kernel that it leaves unanswered stops it ([`Stop::Held`]).

use aspis_call::{
    MAX_INLINE,
    authorize::{Authorizer, Objects},
    header::{Message, ResponseHead},
    limits::{Limits, Served},
    port::{ALL_RIGHTS, Port},
    server::{Action, Config, Core, Host, Incoming, LongRoom, Outgoing, Service},
    session::NotStarted,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_rt::{ipc::Delivered, slots::CSlot};
use idl_rt::{
    cap::Rights,
    channel::{Request, Responder},
    meta::{Identity, InterfaceMeta, Kind, MethodMeta},
};

use crate::{
    kernel::{Kernel, RecvError, ReplyError},
    port::ServerPort,
    transport::Caller,
};

/// The slots that the runtime itself needs, of [`Limits::runtime_slots`]:
/// three to receive in, three for the answers to calls of its own, three for
/// the copies an answer carries, and the reply object's.
pub const RUNTIME_SLOTS: u16 = 10;

/// The interface of a reply object.
const REPLY: &str = "aspis.kernel.reply";

/// The octets before the entries of a stream's batch, which count them.
const BATCH_HEAD: u64 = 4;

/// What a server is made of.
#[derive(Debug, Clone, Copy)]
pub struct Parts {
    /// The endpoint, unbadged and with every right. Nothing tells the
    /// server when it has a badge, until it can't make a session.
    pub endpoint: CSlot,
    /// A reply object, with grant, that nobody else uses.
    pub reply: CSlot,
    pub limits: Limits,
    /// Unlike that of any earlier run on the same endpoint.
    pub epoch: u16,
    pub served: &'static [Served],
}

/// Why a server didn't start. Nothing was received, and it holds nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotServing {
    /// What the core refuses.
    Core(NotStarted),
    /// The endpoint's slot holds no endpoint.
    Endpoint,
    /// The endpoint capability lacks these rights. The badges made from it
    /// would lack them too, and the first close would fail.
    EndpointRights(Rights),
    /// The reply object's slot holds no reply object.
    Reply,
    /// A message of this method, one way or the other, may need a memory
    /// object.
    MaySpill {
        interface: &'static str,
        major: u16,
        method: u16,
    },
    /// The limits keep the runtime itself fewer than [`RUNTIME_SLOTS`].
    RuntimeSlots,
    /// The thread has fewer free slots than the limits count on.
    Slots { need: u64, have: u64 },
}

/// What a turn did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// A message came, and whoever waited for its answer has it.
    Message,
    /// The eventcount bound to the thread has reached this count.
    Advance(u64),
    /// The server serves no more.
    Stop(Stop),
}

/// Why a server stopped. Nobody waits for its answer, but for `Held`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The thread was canceled. It may go on.
    Canceled,
    /// The endpoint was destroyed, or whoever gave the server its capability
    /// took it back.
    EndpointGone,
    /// A message from the kernel, such as a fault, waits for an answer that
    /// the server doesn't have. The reply object holds it, and nothing can
    /// be received. The thread that it is about waits until the reply object
    /// goes, with the server's process if not before.
    Held,
    /// The kernel refused what it never refuses a server that started: a
    /// bug. The reply object was deleted, so that nobody waits on it.
    Broken,
}

/// An active server, of one thread. Its tables are `aspis_call::server::
/// Core`'s, in the same order: `G` grants, `A` accounts, `N` badges, `S`
/// streams, `CELLS` cached answers and `MARKS` one-way requests.
///
/// **It is big.** With the tables that `Limits::DEFAULT` needs, the core
/// takes 167 to 193 KB, and [`Server::start`] returns it by value, so the
/// compiler may keep a second copy on the stack for a moment. A main thread
/// has 256 KiB of stack, unless its program asks for more. So a server with
/// the default tables asks for a larger stack, or takes smaller tables: 35
/// to 42 KB for one with a few clients.
///
/// Dropping one gives its receive slots back. The sessions stay, with the
/// slots that they keep: a program that goes on ends them first.
#[derive(Debug)]
pub struct Server<
    's,
    K: Kernel,
    U,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> {
    core: Core<CSlot, U, G, A, N, S, CELLS, MARKS>,
    port: ServerPort<'s, K>,
    reply: CSlot,
    /// The last message was left unanswered, so the reply object may hold it.
    held: bool,
}

impl<
    's,
    K: Kernel,
    U: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> Server<'s, K, U, G, A, N, S, CELLS, MARKS>
{
    /// Checks what the server is made of, and starts it. `caller` is what
    /// the thread's calls are made with: the server makes some of its own,
    /// for the sessions of other servers that its replies share.
    pub fn start(p: Parts, caller: &Caller<'s, K>, authorizer: U) -> Result<Self, NotServing> {
        let k = &caller.kernel;
        match k.identify(p.endpoint) {
            Some(Identity {
                kind: Kind::Endpoint,
                rights,
                ..
            }) => match ALL_RIGHTS.missing_from(rights) {
                Rights::NONE => {}
                missing => return Err(NotServing::EndpointRights(missing)),
            },
            _ => return Err(NotServing::Endpoint),
        }
        let reply = match k.identify(p.reply) {
            Some(Identity {
                kind: Kind::Object(REPLY),
                rights,
                ..
            }) => rights,
            _ => return Err(NotServing::Reply),
        };
        for s in p.served {
            if let Some(m) = s.meta.methods_at(s.highest_minor).find(|m| may_spill(m)) {
                return Err(NotServing::MaySpill {
                    interface: s.meta.name,
                    major: s.meta.major,
                    method: m.number,
                });
            }
        }
        let l = &p.limits;
        if l.runtime_slots < RUNTIME_SLOTS {
            return Err(NotServing::RuntimeSlots);
        }
        // What clients may fill, and the runtime's own. The reply object has
        // its slot already.
        let need = u64::from(l.slots.saturating_sub(l.runtime_slots) + RUNTIME_SLOTS - 1);
        let have = caller.space.available();
        if have < need {
            return Err(NotServing::Slots { need, have });
        }
        let config = Config {
            limits: p.limits,
            timing: caller.timing,
            epoch: p.epoch,
            served: p.served,
            receive: ALL_RIGHTS,
            reply,
            takes_faults: false,
        };
        let core = Core::start(&config, authorizer).map_err(NotServing::Core)?;
        let receive = caller.space.arrivals();
        let receive = receive.ok_or(NotServing::Slots { need, have })?;
        Ok(Server {
            core,
            port: ServerPort::new(caller, p.endpoint, receive),
            reply: p.reply,
            held: false,
        })
    }

    /// The core, and the port that most of its operations take: to issue
    /// sessions, and to end them.
    #[allow(clippy::type_complexity)]
    pub fn split(
        &mut self,
    ) -> (
        &mut Core<CSlot, U, G, A, N, S, CELLS, MARKS>,
        &ServerPort<'s, K>,
    ) {
        (&mut self.core, &self.port)
    }

    /// Receives one message or one advance, and answers it in full. `buf`
    /// holds the answer, and has room for [`MAX_INLINE`] octets.
    pub fn turn<V: Service<CSlot>>(&mut self, svc: &mut V, buf: &mut [u8]) -> Turn {
        let d = match self.recv() {
            Ok(d) => d,
            Err(stop) => return Turn::Stop(stop),
        };
        if d.advance {
            return Turn::Advance(d.badge);
        }
        let end = match self.message(svc, &d, buf) {
            Action::Answer(a) => self.answer(a),
            Action::Nothing | Action::Hold { .. } => Ok(()),
        };
        end.map_or_else(Turn::Stop, |()| Turn::Message)
    }

    /// Serves until something stops it. It does nothing with an advance: a
    /// server that has an eventcount bound to its thread uses
    /// [`Server::turn`]. `buf` is as for that.
    pub fn run<V: Service<CSlot>>(&mut self, svc: &mut V, buf: &mut [u8]) -> Stop {
        match self.serve(svc, buf) {
            Ok(never) => match never {},
            Err(stop) => stop,
        }
    }

    fn serve<V: Service<CSlot>>(
        &mut self,
        svc: &mut V,
        buf: &mut [u8],
    ) -> Result<core::convert::Infallible, Stop> {
        let mut d = self.recv()?;
        loop {
            if d.advance {
                d = self.recv()?;
                continue;
            }
            d = match self.message(svc, &d, buf) {
                Action::Answer(a) if a.confirm.is_none() && a.caps.iter().all(Option::is_none) => {
                    let (on, slots) = (self.port.endpoint(), self.port.receive());
                    let k = self.port.kernel();
                    // A cancel, or the endpoint's end, finds it receiving:
                    // the answer went before.
                    let r = k.reply_recv(on, self.reply, a.octets, &slots);
                    // An endpoint capability that went while the method ran
                    // is found before anything is sent. The caller still
                    // waits.
                    if r == Err(RecvError::NoCapability) {
                        self.answer(a)?;
                    }
                    self.received(r)?
                }
                Action::Answer(a) => {
                    self.answer(a)?;
                    self.recv()?
                }
                Action::Nothing | Action::Hold { .. } => self.recv()?,
            };
        }
    }

    fn recv(&mut self) -> Result<Delivered, Stop> {
        let (on, slots) = (self.port.endpoint(), self.port.receive());
        let r = self.port.kernel().recv(on, self.reply, &slots);
        self.received(r)
    }

    fn received(&mut self, r: Result<Delivered, RecvError>) -> Result<Delivered, Stop> {
        let held = core::mem::take(&mut self.held);
        r.map_err(|e| match e {
            RecvError::Canceled => {
                // It is still held, if it was: nothing was received.
                self.held = held;
                Stop::Canceled
            }
            RecvError::EndpointGone => Stop::EndpointGone,
            RecvError::Busy if held => {
                self.held = true;
                Stop::Held
            }
            // Only the endpoint's is anybody else's to take.
            RecvError::NoCapability
                if self.port.kernel().identify(self.port.endpoint()).is_none() =>
            {
                Stop::EndpointGone
            }
            RecvError::NoCapability | RecvError::Busy | RecvError::Other => self.broken(),
        })
    }

    /// Has the core take a message, while the thread serves its deadline.
    fn message<'b, V: Service<CSlot>>(
        &mut self,
        svc: &mut V,
        d: &Delivered,
        buf: &'b mut [u8],
    ) -> Action<'b, CSlot> {
        debug_assert!(buf.len() >= MAX_INLINE, "no room for an answer");
        let (caps, count) = self.port.begin(d);
        let octets = d.data.as_slice();
        let deadline = match Message::decode(octets) {
            Ok(Message::Request(r)) => Some(r.head.deadline).filter(|d| *d != 0),
            _ => None,
        };
        let m = Incoming {
            badge: d.badge,
            octets,
            caps: caps.get(..count).unwrap_or(&[]),
            long: LongRoom::none(),
        };
        let kernel = self.port.kernel();
        let serving = kernel.serve(deadline);
        let mut svc = Apart { svc, kernel };
        let action = self.core.on_message(&mut svc, &self.port, m, buf);
        drop(serving);
        if matches!(action, Action::Hold { .. }) {
            // The next receive finds out whether the reply object holds the
            // message. One that was sent one-way holds nothing.
            self.core.released_held();
            self.held = true;
        }
        action
    }

    /// Answers, and learns whether the caller has the answer.
    fn answer(&mut self, a: Outgoing<'_, CSlot>) -> Result<(), Stop> {
        let k = self.port.kernel();
        let r = k.reply(self.reply, a.octets, &a.caps);
        if let (Ok(()), Some(t)) = (r, a.confirm) {
            self.core.confirmed(t, &self.port);
        }
        // The caller has its own, or nobody has. The badges that are nobody's
        // then are closed.
        let nobodys = if r == Err(ReplyError::NoCaller) {
            a.dups
        } else {
            0
        };
        for (i, c) in a.caps.into_iter().enumerate() {
            match c {
                Some(c) if nobodys & 1 << i != 0 => self.port.close(c),
                Some(c) => self.port.delete(c),
                None => {}
            }
        }
        match r {
            // A one-way message, or a caller that stopped waiting.
            Ok(()) | Err(ReplyError::NoCaller) => Ok(()),
            Err(ReplyError::Other) => Err(self.broken()),
        }
    }

    /// Lets go of a call that can't be answered, whose caller learns that
    /// the server is gone.
    fn broken(&mut self) -> Stop {
        let deleted = self.port.kernel().delete(self.reply);
        debug_assert!(deleted, "the kernel didn't delete the reply object");
        Stop::Broken
    }
}

/// A service, as the core has it for one message. A stream that ends then may
/// be another client's, and its end is told once. So what the service does
/// about it isn't part of the request, and doesn't have its deadline (ADR
/// 0071, rule 6).
struct Apart<'v, 'k, V, K> {
    svc: &'v mut V,
    kernel: &'k K,
}

impl<V: Source, K: Kernel> Source for Apart<'_, '_, V, K> {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        self.svc.pull(cookie, after, out)
    }

    fn ended(&mut self, cookie: u64) {
        let _none = self.kernel.serve(None);
        self.svc.ended(cookie);
    }
}

impl<V: Service<CSlot>, K: Kernel> Service<CSlot> for Apart<'_, '_, V, K> {
    fn objects(&self) -> &dyn Objects {
        self.svc.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.svc.dispatch(host, served, req, resp);
    }

    fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
        self.svc.kernel_interface(value)
    }

    fn kernel(
        &mut self,
        value: u64,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.svc.kernel(value, req, resp);
    }
}

/// Whether a message of the method's may need a memory object: its request,
/// its reply, or a stream item too long for a batch of one.
fn may_spill(m: &MethodMeta) -> bool {
    let room = (MAX_INLINE - ResponseHead::OCTETS) as u64 - BATCH_HEAD;
    m.request.may_spill
        || m.reply.is_some_and(|r| r.may_spill)
        || m.stream.is_some_and(|s| s.entry_max > room)
}
