// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Server`], an active server's loop: it receives a message, has
//! `aspis_call::server::Core` say what to answer, and answers. And
//! [`Passive`], the loop of a server that runs on its callers' time, which
//! has a section of its own below.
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
//! is kept for a retry: the one call doesn't say whether the caller got it,
//! but for a passive server.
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
//! **Long messages** need [`Parts::long`]. The server copies a long request
//! before it reads anything of it, and lends a long answer in one of its
//! buffers, which it takes back later. The core refuses `overloaded` what has
//! no buffer, before the method runs (`aspis_call::loans`). So with a floor
//! of 2, a client that uses two sessions at once never waits for one. A
//! server doesn't start with a method that needs more than it has
//! ([`NotServing::NoRoom`]), nor with limits that let it keep a long answer
//! for a retry, which would need memory of its own
//! ([`NotServing::KeptLong`]).
//!
//! **A server that acts at times of its own** calls [`Server::turn_until`]
//! with the time of the next.
//!
//! **A server whose authorizer takes credentials**
//! ([`Authorizer::word`](aspis_call::authorize::Authorizer::word)) ends
//! sessions by itself, some of them while no message comes. So it doesn't use
//! [`Server::run`], but waits until [`Server::tend`] has something to do
//! again:
//!
//! ```text
//! loop {
//!     let due = server.tend(svc);
//!     match server.turn_until(svc, buf, due) { ... }
//! }
//! ```
//!
//! A message that waits comes before the next piece, so clients get their
//! turns while there is much to do. A bind with tokens is longer than a
//! message, so such a server needs [`Parts::long`] with room for one. A
//! passive server can't take credentials.
//!
//! **Ending a session is the kernel's work**, a little for each copy that its
//! client made. A server that must answer meanwhile has another thread do it
//! ([`Server::hand_releases`]).
//!
//! It takes no faults: a message from the kernel that it leaves unanswered
//! stops it ([`Stop::Held`]).
//!
//! **A passive server** ([`Server::start_passive`]; ADR 0051, rule 3) has no
//! scheduling context while it waits, and runs on its caller's. So its
//! endpoint is marked calls-only, where no message comes without a context,
//! and a [`Guardian`](crate::guardian::Guardian), another thread of the
//! process, lends it one when a caller leaves in the middle of a request. It
//! follows `specs/PassiveGuardian.tla`, and differs in four ways:
//!
//! - **It always answers with `reply_recv`.** An answer gives the caller its
//!   context back, so a thread that only replied would never get to its next
//!   receive. The copies of an answer's capabilities are deleted at the start
//!   of the turn after it, on the next caller's time.
//! - **`reply_recv` says whether an answer arrived**, as it doesn't on an
//!   endpoint without the mark. When the caller has left, nobody gets the
//!   answer: the call says "no caller" and receives nothing
//!   ([`RecvError::NoCaller`]). The server is on the spare then, since that
//!   caller took its own context along, so it goes on to a plain receive,
//!   which gives the spare up. The answer is kept for the retry. After
//!   anything else the answer arrived, and is forgotten.
//! - **It has no long messages and no one-way methods**, and
//!   [`Server::start_passive`] refuses an interface that has them.
//! - **It calls no other server.** It would wait there on its caller's time,
//!   and for good if the other never answers. The port refuses the session of
//!   another server's in an answer, which would take a call. A method must
//!   make none either, which nothing checks.
//!
//! **Nothing ends the wait of an idle passive server.** Its thread has no
//! context while it receives, and the end of the wait brings none. So when
//! the thread is canceled there, or its endpoint is destroyed, it is ready
//! and never runs: [`Passive::run`] doesn't return, and the guardian hears
//! nothing, since no fault is sent. Whoever wants the server gone ends its
//! process, through its job.

use aspis_call::{
    MAX_INLINE,
    accounts::Payer,
    authorize::{Authorizer, Objects},
    badge::Badge,
    client::Stopped,
    header::{Message, ResponseHead},
    limits::{Caching, Limits, Served, Table, caching},
    loans::{Loan, MAX_LOANS},
    port::{ALL_RIGHTS, Port},
    server::{Action, Config, Core, Host, Incoming, LongRoom, Outgoing, Service},
    session::{Lookup, NotStarted},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::bind::v1 as bind;
use aspis_rt::{ipc::Delivered, slots::CSlot};
use idl_rt::{
    cap::Rights,
    channel::{Request, Responder},
    meta::{Identity, InterfaceMeta, Kind, MethodMeta},
};

use crate::{
    buffer::Buffer,
    kernel::{Kernel, RecvError, ReplyError},
    port::ServerPort,
    release::{Bounds, Releases},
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
#[derive(Debug)]
pub struct Parts<'l, 'b, K: Kernel> {
    /// The endpoint, unbadged and with every right. Nothing tells the
    /// server when it has a badge, until it can't make a session.
    pub endpoint: CSlot,
    /// A reply object, with grant, that nobody else uses.
    pub reply: CSlot,
    pub limits: Limits,
    /// Unlike that of any earlier run on the same endpoint.
    pub epoch: u16,
    pub served: &'static [Served],
    /// For messages longer than the kernel's.
    pub long: Option<LongParts<'l, 'b, K>>,
}

/// What a server's long messages need. The program's memory, all but the
/// copier, which goes with the server. A kind of message that no method has
/// needs nothing: `room` may be empty, or `buffers` and `loans`.
#[derive(Debug)]
pub struct LongParts<'l, 'b, K: Kernel> {
    pub copier: K::Copier,
    /// Where a long request's body is copied to. As long as the longest that
    /// a method takes.
    pub room: &'l mut [u8],
    /// Each as long as the longest body that a method answers or a stream
    /// gives. They have their slots already.
    pub buffers: &'l mut [Buffer<'b, K>],
    /// One for each buffer. The server starts with all of them free.
    pub loans: &'l mut [Loan],
    /// How many buffers there are, how many each client's account keeps, and
    /// the most that one may have. A floor of 2, with some for all to share,
    /// is a good start.
    pub shares: Table,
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
    /// This method has messages longer than the server has room for.
    NoRoom {
        interface: &'static str,
        major: u16,
        method: u16,
        needs: LongNeeds,
    },
    /// The buffers' [`shares`](LongParts::shares) don't fit: their total isn't
    /// the number of buffers and of loans, or is over 255 or under what is
    /// kept for the clients, or the floor is over the maximum, or it is 0 and
    /// an answer may need a buffer.
    Shares,
    /// The limits let an account keep long answers, and the server has no
    /// memory to keep one in.
    KeptLong,
    /// The limits keep the runtime itself fewer than [`RUNTIME_SLOTS`].
    RuntimeSlots,
    /// The thread has fewer free slots than the limits count on, and than
    /// the badges that wait to be released may hold
    /// ([`Server::hand_releases`]).
    Slots { need: u64, have: u64 },
    /// A passive server's endpoint isn't marked calls-only, so any client
    /// could leave the server without a scheduling context for good. Whoever
    /// makes the endpoint marks it, before it copies the capability.
    NotCallsOnly,
    /// This method is one-way, and a passive server can't be sent to.
    OneWay {
        interface: &'static str,
        major: u16,
        method: u16,
    },
    /// A passive server was given [`Parts::long`], which it has no use for.
    LongParts,
    /// A passive server's authorizer takes credentials. They are longer than
    /// a message, and its sessions would never end by themselves.
    Credentials,
    /// The ring for the badges to release has no more places than the server
    /// has badges.
    Releases { places: usize, badges: usize },
}

/// What [`NotServing::NoRoom`] says is too short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongNeeds {
    /// The room, or the copier, for a request of this many octets.
    Request(u64),
    /// A buffer, for an answer or a stream's batch of this many.
    Answer(u64),
}

/// What a turn did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// A message came, and whoever waited for its answer has it.
    Message,
    /// The eventcount bound to the thread has reached this count.
    Advance(u64),
    /// The deadline came first ([`Server::turn_until`]).
    TimedOut,
    /// The server serves no more.
    Stop(Stop),
}

/// Why a server stopped. Nobody waits for its answer, but for `Held` and
/// `NoRoom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The thread was canceled. It may go on. A passive server says so only of
    /// a cancel that finds it on a context, not of one while it is idle
    /// (module docs).
    Canceled,
    /// The endpoint was destroyed, or whoever gave the server its capability
    /// took it back. A passive server finds that out only while it is on a
    /// context: the end of the endpoint that it waits on idle leaves it
    /// without one (module docs).
    EndpointGone,
    /// A message from the kernel, such as a fault, waits for an answer that
    /// the server doesn't have. The reply object holds it, and nothing can
    /// be received. The thread that it is about waits until the reply object
    /// goes, with the server's process if not before.
    Held,
    /// The memory for the answer is too short for the server's longest
    /// ([`Server::turn`]). Nothing was received, and it may go on with more.
    NoRoom,
    /// The kernel refused what it never refuses a server that started: a
    /// bug. The reply object was deleted, so that nobody waits on it.
    Broken,
    /// A passive server couldn't tell its guardian that it starts. Nothing
    /// was received.
    NoGuardian,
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
/// to 42 KB for one with a few clients. The room for long messages is the
/// program's, and counts too if it is on the stack.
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
    /// The room for long requests, and who has the port's buffers.
    long: LongRoom<'s>,
    /// The octets of the longest answer, its header included.
    longest: usize,
    /// The octets of an answer that fills the shortest buffer, or a message.
    most: usize,
    /// The free slots that it counted on when it started, less those that it
    /// receives in.
    slots: u64,
    /// Whose the last message was.
    payer: Option<Payer>,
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
    ///
    /// Its endpoint isn't marked calls-only: the first receive on one takes
    /// the receiver's own scheduling context, for a passive server.
    pub fn start(
        p: Parts<'s, '_, K>,
        caller: &Caller<'s, K>,
        authorizer: U,
    ) -> Result<Self, NotServing> {
        Server::make(p, caller, authorizer, false)
    }

    /// Checks what a passive server is made of (module docs), and starts it.
    /// The thread that runs it is a [`Guardian`](crate::guardian::Guardian)'s
    /// worker. `started` is the guardian's timeout endpoint, on the badge that
    /// says that the worker starts, with the write right.
    pub fn start_passive(
        p: Parts<'s, '_, K>,
        caller: &Caller<'s, K>,
        authorizer: U,
        started: CSlot,
    ) -> Result<Passive<'s, K, U, G, A, N, S, CELLS, MARKS>, NotServing> {
        if p.long.is_some() {
            return Err(NotServing::LongParts);
        }
        if authorizer.word().is_some() {
            return Err(NotServing::Credentials);
        }
        for s in p.served {
            if let Some(m) = s.meta.methods_at(s.highest_minor).find(|m| m.oneway) {
                return Err(NotServing::OneWay {
                    interface: s.meta.name,
                    major: s.meta.major,
                    method: m.number,
                });
            }
        }
        Ok(Passive {
            server: Server::make(p, caller, authorizer, true)?,
            started: Some(started),
        })
    }

    fn make(
        p: Parts<'s, '_, K>,
        caller: &Caller<'s, K>,
        authorizer: U,
        passive: bool,
    ) -> Result<Self, NotServing> {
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
        if passive && k.calls_only(p.endpoint) != Some(true) {
            return Err(NotServing::NotCallsOnly);
        }
        let reply = match k.identify(p.reply) {
            Some(Identity {
                kind: Kind::Object(REPLY),
                rights,
                ..
            }) => rights,
            _ => return Err(NotServing::Reply),
        };
        let l = &p.limits;
        let (longest, most) = check_long(k, &p, authorizer.word().is_some())?;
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
        let receive = caller.space.arrivals(&caller.kernel);
        let receive = receive.ok_or(NotServing::Slots { need, have })?;
        let (copier, buffers, long): (_, &[Buffer<'_, K>], _) = match p.long {
            Some(l) => {
                // An earlier server's loans are over: its clients are.
                l.loans.fill(Loan::Free);
                let room = LongRoom {
                    room: l.room,
                    loans: l.loans,
                    shares: l.shares,
                };
                (Some(l.copier), l.buffers, room)
            }
            None => (None, &[], LongRoom::none()),
        };
        Ok(Server {
            core,
            port: ServerPort::new(caller, p.endpoint, receive, copier, buffers, passive),
            reply: p.reply,
            held: false,
            long,
            longest,
            most,
            slots: need.saturating_sub(receive.len() as u64),
            payer: None,
        })
    }

    /// Has another thread release the badges that end from now on: the one
    /// that has the other half of the ring ([`crate::release`]).
    ///
    /// The ring has more places than the server's `N` badges. As many as it
    /// has more may wait before the server refuses to make a new badge, and
    /// each keeps its slot meanwhile, so the thread has that many free slots
    /// besides those of the limits. Those that the ring keeps for the server's
    /// own badges ([`Bounds`]) are among them, and not all. It is called before the server issues or
    /// serves anything.
    pub fn hand_releases(
        &mut self,
        mut releases: Releases<'s>,
        bounds: Bounds,
    ) -> Result<(), NotServing> {
        let places = releases.places();
        let most = match places.checked_sub(N) {
            Some(n) if n as u64 > bounds.own => n as u64,
            _ => return Err(NotServing::Releases { places, badges: N }),
        };
        let (need, have) = (self.slots.saturating_add(most), self.port.free_slots());
        if have < need {
            return Err(NotServing::Slots { need, have });
        }
        releases.bound(most, bounds);
        self.port.hand_releases(releases);
        Ok(())
    }

    /// Has the authorizer do one piece of what is due, and says when the next
    /// is ([`Core::tend`]; module docs).
    pub fn tend<V: Service<CSlot>>(&mut self, svc: &mut V) -> Option<u64> {
        self.core.tend(svc, &self.port)
    }

    /// Whose account the last turn's message was charged to, though it may
    /// have been refused, or not even readable: a grant's holder for a bind.
    /// None after a turn that brought no message, and for one from the
    /// kernel or under a badge that has ended, which are nobody's.
    pub fn last_payer(&self) -> Option<Payer> {
        self.payer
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

    /// Receives one message or one advance, and answers it in full.
    ///
    /// `buf` holds the answer. It has room for [`MAX_INLINE`] octets, and for
    /// the longest answer that goes in a buffer, with its header. With less
    /// it receives nothing ([`Stop::NoRoom`]).
    pub fn turn<V: Service<CSlot>>(&mut self, svc: &mut V, buf: &mut [u8]) -> Turn {
        self.turn_until(svc, buf, None)
    }

    /// [`Server::turn`], which ends with [`Turn::TimedOut`] once the node's
    /// virtual count reaches `deadline` and nothing has come. A message or an
    /// advance that waits already comes first, even when that is past. The
    /// deadline is for the wait alone: a method takes as long as it takes.
    ///
    /// The server's endpoint isn't one for calls only: the kernel refuses a
    /// deadline there, and the server breaks ([`Stop::Broken`]).
    pub fn turn_until<V: Service<CSlot>>(
        &mut self,
        svc: &mut V,
        buf: &mut [u8],
        deadline: Option<u64>,
    ) -> Turn {
        self.payer = None;
        let buf = match self.room(buf) {
            Ok(b) => b,
            Err(stop) => return Turn::Stop(stop),
        };
        let d = match self.recv(deadline) {
            Ok(Some(d)) => d,
            Ok(None) => return Turn::TimedOut,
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
        let buf = self.room(buf)?;
        let mut d = self.next()?;
        loop {
            if d.advance {
                d = self.next()?;
                continue;
            }
            d = match self.message(svc, &d, buf) {
                Action::Answer(a) if a.confirm.is_none() && a.caps.iter().all(Option::is_none) => {
                    let (on, slots) = (self.port.endpoint(), self.port.receive());
                    let k = self.port.kernel();
                    // A cancel, or the endpoint's end, finds it receiving:
                    // the answer went before.
                    let r = k.reply_recv(on, self.reply, a.octets, &a.caps, &slots);
                    // An endpoint capability that went while the method ran
                    // is found before anything is sent. The caller still
                    // waits.
                    if r == Err(RecvError::NoCapability) {
                        self.answer(a)?;
                    }
                    match self.received(r)? {
                        Some(d) => d,
                        // It had no deadline to pass.
                        None => return Err(self.broken()),
                    }
                }
                Action::Answer(a) => {
                    self.answer(a)?;
                    self.next()?
                }
                Action::Nothing | Action::Hold { .. } => self.next()?,
            };
        }
    }

    /// As much of the answer's memory as the core may fill: no batch is then
    /// too long for a buffer.
    fn room<'b>(&self, buf: &'b mut [u8]) -> Result<&'b mut [u8], Stop> {
        if buf.len() < self.longest {
            return Err(Stop::NoRoom);
        }
        let n = buf.len().min(self.most);
        buf.get_mut(..n).ok_or(Stop::NoRoom)
    }

    /// None: the deadline came first.
    fn recv(&mut self, deadline: Option<u64>) -> Result<Option<Delivered>, Stop> {
        let (on, slots) = (self.port.endpoint(), self.port.receive());
        let r = self.port.kernel().recv(on, self.reply, &slots, deadline);
        self.received(r)
    }

    /// Waits for as long as it takes. A receive with no deadline has none to
    /// pass, so a kernel that says one did is broken.
    fn next(&mut self) -> Result<Delivered, Stop> {
        match self.recv(None)? {
            Some(d) => Ok(d),
            None => Err(self.broken()),
        }
    }

    fn received(&mut self, r: Result<Delivered, RecvError>) -> Result<Option<Delivered>, Stop> {
        self.port.take_back();
        let held = core::mem::take(&mut self.held);
        // The kernel looks at the reply object before it waits, so a receive
        // that timed out had a free one.
        if r == Err(RecvError::TimedOut) {
            return Ok(None);
        }
        r.map(Some).map_err(|e| match e {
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
            // "No caller" is an answer's, on an endpoint with the mark, which
            // [`Passive`] sees to.
            RecvError::NoCapability
            | RecvError::NoCaller
            | RecvError::Busy
            | RecvError::TimedOut
            | RecvError::Other => self.broken(),
        })
    }

    fn payer_of(&self, badge: Badge) -> Option<Payer> {
        let r = self.core.registry();
        match r.lookup(badge) {
            Lookup::Session(id) => r.session(id).map(|s| s.payer),
            Lookup::Grant(id) => Some(r.payer_of(id)),
            Lookup::Kernel(_) | Lookup::Ended(_) => None,
        }
    }

    /// Has the core take a message, while the thread serves its deadline.
    fn message<'b, V: Service<CSlot>>(
        &mut self,
        svc: &mut V,
        d: &Delivered,
        buf: &'b mut [u8],
    ) -> Action<'b, CSlot> {
        // Before the core has it: a close ends its own session.
        self.payer = self.payer_of(Badge(d.badge));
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
            long: LongRoom {
                room: self.long.room,
                loans: self.long.loans,
                shares: self.long.shares,
            },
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
            Ok(()) => Ok(()),
            // A one-way message, or a caller that stopped waiting.
            Err(ReplyError::NoCaller) => {
                self.core.unheard(a.confirm);
                Ok(())
            }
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

/// A passive server (module docs). It has a [`Server`]'s tables, and the same
/// is true of its size and of dropping it.
#[derive(Debug)]
pub struct Passive<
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
    server: Server<'s, K, U, G, A, N, S, CELLS, MARKS>,
    /// None once the guardian has been told.
    started: Option<CSlot>,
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
> Passive<'s, K, U, G, A, N, S, CELLS, MARKS>
{
    /// As [`Server::split`], for what is done before the first receive: the
    /// server has the spare's time for it, and no other.
    #[allow(clippy::type_complexity)]
    pub fn split(
        &mut self,
    ) -> (
        &mut Core<CSlot, U, G, A, N, S, CELLS, MARKS>,
        &ServerPort<'s, K>,
    ) {
        self.server.split()
    }

    /// Tells the guardian that the worker starts, once, and serves until
    /// something stops it. `buf` holds the answers, [`MAX_INLINE`] octets. It
    /// is zeroed before each, so no answer shows what an earlier one held.
    ///
    /// It doesn't return when an idle server's thread is canceled, or its
    /// endpoint destroyed: the thread has no context to return on (module
    /// docs).
    pub fn run<V: Service<CSlot>>(&mut self, svc: &mut V, buf: &mut [u8]) -> Stop {
        match self.serve(svc, buf) {
            Ok(never) => match never {},
            Err(stop) => stop,
        }
    }

    fn say_started(&mut self) -> Result<(), Stop> {
        let Some(on) = self.started else {
            return Ok(());
        };
        let k = self.server.port.kernel();
        match k.send(on, &[], &[None; 3], None) {
            Ok(()) => {
                self.started = None;
                Ok(())
            }
            Err(Stopped::CanceledBefore) => Err(Stop::Canceled),
            Err(_) => Err(Stop::NoGuardian),
        }
    }

    fn serve<V: Service<CSlot>>(
        &mut self,
        svc: &mut V,
        buf: &mut [u8],
    ) -> Result<core::convert::Infallible, Stop> {
        let buf = self.server.room(buf)?;
        self.say_started()?;
        let mut d = self.server.next()?;
        loop {
            if d.advance {
                d = self.server.next()?;
                continue;
            }
            buf.fill(0);
            let Action::Answer(a) = self.server.message(svc, &d, buf) else {
                // Only a plain send or a message of the kernel's goes without
                // an answer, and neither comes on this endpoint.
                return Err(self.server.broken());
            };
            let (on, slots) = (self.server.port.endpoint(), self.server.port.receive());
            let k = self.server.port.kernel();
            let r = k.reply_recv(on, self.server.reply, a.octets, &a.caps, &slots);

            // The turn of the next request, and what is left of the last.
            let arrived = matches!(
                r,
                Ok(_) | Err(RecvError::Canceled | RecvError::EndpointGone)
            );
            if let Some(t) = a.confirm
                && arrived
            {
                self.server.core.confirmed(t, &self.server.port);
            }
            for c in a.caps.into_iter().flatten() {
                self.server.port.delete(c);
            }
            let next = match r {
                // On the spare, which this receive gives up.
                Err(RecvError::NoCaller) => {
                    self.server.core.unheard(a.confirm);
                    Some(self.server.next()?)
                }
                Err(RecvError::NoCapability) => {
                    // Nothing was sent, and the caller still waits. A plain
                    // reply would take the server's last time with it, and
                    // its program would never hear why it stopped. So the
                    // call ends with its reply object, and the guardian lends
                    // the time for the rest.
                    let _ = self.server.broken();
                    self.server.received(r)?
                }
                _ => self.server.received(r)?,
            };
            d = match next {
                Some(d) => d,
                // It had no deadline to pass.
                None => return Err(self.server.broken()),
            };
        }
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

    fn copies_are_loans(&self) -> bool {
        self.svc.copies_are_loans()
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

/// Checks that a server has room for its long messages. Returns the octets
/// of its longest answer and those of the longest it may write, both with the
/// header, and both a message's at least.
fn check_long<K: Kernel>(
    k: &K,
    p: &Parts<'_, '_, K>,
    credentials: bool,
) -> Result<(usize, usize), NotServing> {
    if p.limits.spilled_per_account != 0 {
        return Err(NotServing::KeptLong);
    }
    let long = p.long.as_ref();
    let room = long.map_or(0, |l| k.longest(&l.copier).min(l.room.len() as u64));
    let shortest = long.and_then(|l| l.buffers.iter().map(Buffer::len).min());
    let shortest = shortest.unwrap_or(0);
    let mut longest = 0;
    // The binds, which no server names among what it serves. Their answers are
    // short.
    let too_long = |m: &&MethodMeta| credentials && m.request.may_spill && m.request.max > room;
    if let Some(m) = bind::META.methods.iter().find(too_long) {
        return Err(NotServing::NoRoom {
            interface: bind::META.name,
            major: bind::META.major,
            method: m.number,
            needs: LongNeeds::Request(m.request.max),
        });
    }
    for s in p.served {
        for m in s.meta.methods_at(s.highest_minor) {
            let no_room = |needs| NotServing::NoRoom {
                interface: s.meta.name,
                major: s.meta.major,
                method: m.number,
                needs,
            };
            if m.request.may_spill && m.request.max > room {
                return Err(no_room(LongNeeds::Request(m.request.max)));
            }
            let n = lent_most(m);
            if n > shortest {
                return Err(no_room(LongNeeds::Answer(n)));
            }
            longest = longest.max(n);
        }
    }
    if let Some(l) = long {
        let (n, t) = (l.buffers.len(), &l.shares);
        // The server's own account keeps none.
        let kept = (u32::from(p.limits.accounts()) - 1) * u32::from(t.floor);
        if n > MAX_LOANS
            || usize::from(t.total) != n
            || l.loans.len() != n
            || u32::from(t.total) < kept
            || t.floor > t.max
            || (t.floor == 0 && longest > 0)
        {
            return Err(NotServing::Shares);
        }
    }
    let whole = |body: u64| {
        let body = usize::try_from(body).unwrap_or(usize::MAX);
        MAX_INLINE.max(ResponseHead::OCTETS.saturating_add(body))
    };
    Ok((whole(longest), whole(shortest)))
}

/// The octets of the longest body that a method lends: its reply's, or a
/// stream's batch of one entry. 0 when none needs a buffer. A long reply that
/// is kept for a retry isn't lent, and the core refuses to start with one.
fn lent_most(m: &MethodMeta) -> u64 {
    let inline = (MAX_INLINE - ResponseHead::OCTETS) as u64;
    let reply = m
        .reply
        .filter(|r| r.may_spill && caching(m) == Caching::Nothing);
    let batch = m.stream.map(|s| s.entry_max.saturating_add(BATCH_HEAD));
    let batch = batch.filter(|n| *n > inline);
    reply.map_or(0, |r| r.max).max(batch.unwrap_or(0))
}
