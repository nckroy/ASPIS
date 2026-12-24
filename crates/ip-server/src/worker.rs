// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one worker, which owns the stack, the driver's side and the clients'
//! side, and its loop.
//!
//! **A turn, and then the wire.** [`serve()`] waits for one of four things:
//! a client's message, an advance of the driver's eventcount, the time that
//! [`Worker::due`] gives, or the end. After a message or a timeout the
//! worker ticks the stack, looks at the driver if that is due, and does one
//! round of the wire if the driver said that there is something. A round is
//! one `sent`, one `receive`, and what up to [`ROUND`](link::ROUND)
//! frames ask for. The next rounds take the rest of that answer, one after
//! each turn. So a flood of messages doesn't keep the wire waiting, nor a
//! flood of frames the clients.
//!
//! **An advance only sets a flag.** The next turn's time is then over
//! already, so the turn gives a message that waits, or a timeout. But if
//! both are there, an advance comes before a message (ADR 0053, rule 5). A
//! driver that advances again before each turn would keep every client
//! waiting. So [`ADVANCES`] in a row get a round of the wire, and after
//! [`FLOOD`] times as many the driver is lost, and its eventcount unbound.
//!
//! **The driver can keep the worker busy,** if it advances after each
//! answer. The clients are served all the same.
//!
//! **It rests only with an empty hand:** when a `receive` gave nothing and
//! every receive slot is the driver's again. It asks how the link is then,
//! since a change of that may be why the driver advanced.
//!
//! **After a restore of the node** its random octets may be another machine's
//! too. So each wake and each request asks for that first
//! ([`Machine::fresh`]). Without new octets the stack hears that the link is
//! down, and nothing goes out. With them it hears that the link is up again,
//! and checks every address anew. A copy of a machine also gets another
//! secret for its addresses, a new stack, and no flows. A flow whose port is
//! random opens only once there are new octets.

use core::net::Ipv6Addr;

use aspis_call::{
    authorize::Objects,
    server::{Host, Service},
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    net::udp::v1::{
        self as udp, consts,
        errors::{Error as Named, detail},
        methods::{open, receive, send, sent, state},
        types,
    },
};
use aspis_net::{
    Keep, Mac, Stack,
    addresses::DNS_SERVERS,
    flows::Opened,
    policy::{Kind, Row, row},
    stack::{AddressState, Config, Headers, Inbound, Line, Out, Outbound, Refused, Sent, Session},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, lifecycle::Idle};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Array, Seq, Unknown},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer},
};

use crate::{
    clients::{BATCH, Came, Clients, EACH_WAY, Error},
    draws::{self, REST_MS},
    link::{self, FRAME, Frame, Limits, Link, TOUCHES},
    machine::{Flow, Fresh, Machine, Note},
    serving::{Itself, LIFECYCLE},
    small::{Chain, List},
};

/// So many advances in a row get a round of the wire, with no message and no
/// timeout between them.
pub const ADVANCES: u32 = 40;
/// After so many times [`ADVANCES`] in a row the driver is lost. An honest
/// one advances once for a frame or a change of the link, and all that
/// happens while the worker is busy is one advance. So it always leaves a
/// gap.
pub const FLOOD: u32 = 3;
/// How often the stack is ticked in one turn, at most. What is due then
/// still comes in the next.
pub const TICKS: u32 = 20;
/// How often the stack may hear news after one call. Each sends a few
/// frames, during which the driver can be lost, and once more is enough.
const NEWS: u32 = 4;
/// The most answers of the driver's that hold frames from before a change of
/// the link.
const STALE: usize = (link::SLOTS_MAX as usize).div_ceil(link::BATCH);

/// What ended a turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Woken {
    /// A client's message was served. [`Worker::drop_ended`] comes before
    /// this is said.
    Message,
    /// The driver's eventcount advanced.
    Advance,
    /// The time that [`Worker::due`] gave came.
    TimedOut,
    /// The server serves no more.
    Stopped,
}

/// What was lost, for a line in the log or a test. A count stops at its
/// highest value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Counts {
    /// At the driver's side.
    pub link: link::Counts,
    /// Datagrams that came for a client with no slot free.
    pub undelivered: u32,
    /// In the stack.
    pub stack: aspis_net::stack::Counts,
}

/// Everything but the stack, which calls it ([`Out`]).
struct Side<'c, K: Kernel, M: Machine> {
    machine: M,
    link: Link<'c, K, M>,
    clients: Clients<M::Flow>,
    /// A datagram's data on its way out, and then its frame.
    data: [u8; FRAME],
    frame: [u8; FRAME],
}

impl<K: Kernel, M: Machine> Out for Side<'_, K, M> {
    fn frame(&mut self, frame: &[u8]) {
        if let Some(slot) = self.link.room(&mut self.machine) {
            self.link.put(&mut self.machine, slot, frame);
        }
    }

    fn datagram(&mut self, session: Session, slot: u16, headers: &Headers) {
        let length = self.clients.read(session, slot, &mut self.data);
        self.clients.done(session, slot);
        let data = length.and_then(|n| self.data.get(..n));
        let Some(n) = data.and_then(|data| headers.write(&mut self.frame, data)) else {
            return;
        };
        if let Some(to) = self.link.room(&mut self.machine) {
            let frame = self.frame.get(..n).unwrap_or_default();
            self.link.put(&mut self.machine, to, frame);
        }
    }

    fn given_up(&mut self, session: Session, slot: u16) {
        self.clients.done(session, slot);
    }

    fn deliver(&mut self, session: Session, datagram: &Inbound<'_>) {
        self.clients.deliver(session, datagram);
    }

    fn keep(&mut self, keep: &Keep) {
        self.machine.keep(keep);
    }

    fn log(&mut self, line: Line) {
        self.machine.log(Note::Stack(line));
    }
}

/// The octets of a list in an answer: its elements borrow, so they can't be
/// kept beside what they borrow from.
struct Octets<const N: usize> {
    all: [u8; N],
    len: usize,
}

impl<const N: usize> Octets<N> {
    const NONE: Self = Octets {
        all: [0; N],
        len: 0,
    };

    /// Writes a list's elements.
    fn fill(&mut self, write: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) {
        let mut w = Writer::new(&mut self.all);
        // Too little room would be a mistake of ours, and gives an empty
        // list.
        self.len = match write(&mut w) {
            Ok(()) => w.len(),
            Err(_) => 0,
        };
    }

    fn reader(&self) -> Reader<'_> {
        Reader::new(self.all.get(..self.len).unwrap_or_default())
    }
}

fn own() -> DecodeCx {
    DecodeCx::new(udp::MINOR, Mode::Tolerant, 0)
}

/// A datagram and an address on the wire.
const DATAGRAM: usize = 2 + 2 + 16 + 2 + 16 + 1 + 1;
const ADDRESS: usize = 16 + 1;
const ADDRESSES: usize = consts::MAX_ADDRESSES as usize;
const NAMES: usize = consts::MAX_DNS as usize;
/// A list's count.
const HEAD: usize = 4;

/// The worker (module docs).
pub struct Worker<'c, K: Kernel, M: Machine> {
    stack: Stack,
    config: Config,
    /// The operator's name servers, for a stack that takes this one's place.
    set: [Option<Ipv6Addr>; DNS_SERVERS],
    side: Side<'c, K, M>,
    /// None after a restore, until there are new octets.
    chain: Option<Chain>,
    /// When to ask for them again.
    ask_at: u64,
    /// The driver may have something.
    flag: bool,
    /// Advances since the last message or timeout.
    advances: u32,
    /// The generation that the clients heard of, and what comes on top of
    /// this stack's. So it never goes back when a stack takes another's
    /// place.
    generation: u64,
    before: u64,
    usable: bool,
    /// The role of the session whose request is served.
    role: Option<u32>,
    /// Frames that came.
    came: [[u8; FRAME]; TOUCHES as usize],
    // What the last answer gave.
    datagrams: Octets<{ HEAD + BATCH * DATAGRAM }>,
    addresses: Octets<{ HEAD + ADDRESSES * ADDRESS }>,
    names: Octets<{ HEAD + NAMES * 16 }>,
    free: List<u16, BATCH>,
    results: [types::SendResult; BATCH],
}

impl<'c, K: Kernel, M: Machine> Worker<'c, K, M> {
    /// A worker with no driver yet, which it looks for in its first turn.
    ///
    /// `grant` is the bind grant on the driver, and stays the caller's.
    /// `keep` is the record that the last run left. `random` is 32 octets
    /// from the entropy service. The next come from [`Machine::fresh`], when
    /// the node was restored since these were drawn.
    pub fn new(
        caller: &Caller<'c, K>,
        grant: CSlot,
        config: Config,
        keep: Option<Keep>,
        random: &[u8; 32],
        mut machine: M,
    ) -> Self {
        let mut chain = Chain::new(random);
        let first_run = keep.is_none();
        let stack = Stack::new(config, keep, &chain.draw());
        if first_run {
            machine.keep(stack.keep());
        }
        Worker {
            generation: stack.generation(),
            before: 0,
            stack,
            config,
            set: [None; DNS_SERVERS],
            side: Side {
                machine,
                link: Link::new(caller, grant),
                clients: Clients::new(),
                data: [0; FRAME],
                frame: [0; FRAME],
            },
            chain: Some(chain),
            ask_at: 0,
            flag: false,
            advances: 0,
            usable: false,
            role: None,
            came: [[0; FRAME]; TOUCHES as usize],
            datagrams: Octets::NONE,
            addresses: Octets::NONE,
            names: Octets::NONE,
            free: List::new(),
            results: [types::SendResult::ACCEPTED; BATCH],
        }
    }

    /// Sets the operator's name servers ([`Stack::name_servers`]). A program
    /// calls it before its first turn.
    pub fn name_servers(&mut self, servers: [Option<Ipv6Addr>; DNS_SERVERS]) {
        self.set = servers;
        self.stack.name_servers(servers);
    }

    /// How long the driver may take, in place of [`Limits::default`]. A program
    /// calls it before its first turn.
    pub fn limits(&mut self, limits: Limits) {
        self.side.link.limits = limits;
    }

    /// When a turn must end at the latest, in the clock's counts. It is past
    /// when there is something to do.
    pub fn due(&self) -> u64 {
        if self.flag {
            return 0;
        }
        // The stack does nothing without random octets, not even what is due.
        let own = match self.chain {
            Some(_) => self.stack.next(),
            None => Some(self.ask_at),
        };
        let link = self.side.link.due();
        own.map_or(link, |at| at.min(link))
    }

    /// Does what a turn's end asks for.
    pub fn woken(&mut self, why: Woken) {
        match why {
            Woken::Stopped => return,
            Woken::Advance => {
                self.flag = true;
                self.advances += 1;
                if !self.advances.is_multiple_of(ADVANCES) {
                    return;
                }
            }
            Woken::Message | Woken::TimedOut => self.advances = 0,
        }
        // Before the driver's time begins: it isn't the driver's fault when
        // this takes long.
        self.refresh();
        self.side.link.wakes(false);
        if self.advances >= FLOOD * ADVANCES {
            self.advances = 0;
            self.side.link.floods(&mut self.side.machine);
            self.hear();
        }
        self.tick();
        self.look();
        if self.flag {
            self.round();
        }
        self.ends();
        self.side.link.tidy();
    }

    /// Takes the flow away from each client whose session has ended: what it
    /// was lent goes, and what it had sent and still waits is forgotten.
    /// `knows` says whether a badge is still anyone's
    /// ([`Core::knows`](aspis_call::server::Core::knows)).
    ///
    /// Nothing tells a service that a session ended, and any message may end
    /// some. So the turn calls this after each, before it gives
    /// [`Woken::Message`]. Else a client whose access was taken away would go
    /// on reading what comes for its port.
    pub fn drop_ended(&mut self, knows: impl Fn(Session) -> bool) {
        for session in self.side.clients.sessions().into_iter().flatten() {
            if !knows(session) {
                self.stack.close(session);
                self.side.clients.close(session);
            }
        }
    }

    /// What was lost.
    pub fn counts(&self) -> Counts {
        Counts {
            link: self.side.link.counts,
            undelivered: self.side.clients.lost,
            stack: self.stack.counts().clone(),
        }
    }

    /// Its stack.
    #[cfg(feature = "testing")]
    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// Its machine.
    #[cfg(feature = "testing")]
    pub fn machine(&mut self) -> &mut M {
        &mut self.side.machine
    }

    /// Whether it holds receive slots of the driver's, or knows of something
    /// to do there.
    #[cfg(feature = "testing")]
    pub fn is_busy(&self) -> bool {
        self.flag || !self.side.link.holds_nothing()
    }

    /// Whether every slot and every datagram that waits is in one place.
    #[cfg(feature = "testing")]
    pub fn audit(&self) -> Result<(), &'static str> {
        self.stack.audit()?;
        self.side.link.audit()?;
        self.side.clients.audit()
    }

    fn now(&self) -> u64 {
        self.side.link.caller.kernel.now()
    }

    // ---- A restore -----------------------------------------------------

    /// Asks whether the node was restored, and does what follows. Afterwards
    /// there is a chain, or nothing goes out.
    fn refresh(&mut self) {
        if self.chain.is_none() && self.now() < self.ask_at {
            return;
        }
        let start = self.now();
        match self.side.machine.fresh() {
            // After "not yet" this would say nothing about the old octets, so
            // they stay away.
            Fresh::Same if self.chain.is_some() => {}
            Fresh::Same | Fresh::NotYet => {
                let now = self.now();
                let least = self.side.link.caller.timing.counts(REST_MS * 1_000_000);
                let rest = draws::rest(now.saturating_sub(start), least);
                self.ask_at = now.saturating_add(rest);
                if self.chain.take().is_some() {
                    self.falls();
                    self.side.machine.log(Note::NoRandom);
                }
            }
            Fresh::Drawn { octets, copied } => {
                let mut chain = Chain::new(&octets);
                self.falls();
                if copied {
                    self.starts_over(&mut chain);
                }
                self.chain = Some(chain);
                self.side.machine.log(Note::Restored { copied });
                // The stack hears of it at the turn's end, as of all news.
                self.side.link.again();
            }
        }
    }

    /// The stack hears that the link is down. So it forgets what it has asked
    /// the network, and with that every random number.
    fn falls(&mut self) {
        let now = self.now();
        self.stack.link(false, Mac([0; 6]), 0, now, &mut self.side);
    }

    /// Another stack takes the place of this one, with a secret of its own.
    /// No client has a flow then.
    fn starts_over(&mut self, chain: &mut Chain) {
        self.drop_ended(|_| false);
        self.before = self.reached().saturating_add(1);
        self.stack = Stack::new(self.config, None, &chain.draw());
        self.stack.name_servers(self.set);
        self.side.machine.keep(self.stack.keep());
    }

    /// The generation, as clients see it.
    fn reached(&self) -> u64 {
        self.before.saturating_add(self.stack.generation())
    }

    // ---- The stack -----------------------------------------------------

    /// Serves the stack's timers that are due.
    fn tick(&mut self) {
        for _ in 0..TICKS {
            let now = self.now();
            if self.stack.next().is_none_or(|at| at > now) {
                return;
            }
            self.refresh();
            let Some(chain) = &mut self.chain else {
                return;
            };
            let random = chain.draw();
            let more = self.stack.tick(now, &random, &mut self.side);
            self.hear();
            if !more {
                return;
            }
        }
    }

    /// Tells the stack what became of the link. It is told after a call, and
    /// not within one.
    fn hear(&mut self) {
        for _ in 0..STALE {
            if !self.side.link.is_stale() {
                break;
            }
            // What is there came before the change. The stack asks the
            // network anew after that, and must see the answers.
            self.side.link.receive(&mut self.side.machine);
        }
        // The slots go back with the next round. If there are none, there is
        // nothing to do: a driver whose link changes at each look would else
        // keep the worker at it without end.
        self.flag |= !self.side.link.holds_nothing();
        for _ in 0..NEWS {
            let Some(news) = self.side.link.news() else {
                return;
            };
            let now = self.now();
            if news.fell || news.now.is_none() {
                self.stack.link(false, Mac([0; 6]), 0, now, &mut self.side);
            }
            // Without random octets the link stays down, and `refresh` says
            // later how it is.
            if let Some(f) = news.now
                && self.chain.is_some()
            {
                self.stack
                    .link(f.up, f.mac, f.max_frame, now, &mut self.side);
            }
        }
    }

    // ---- The driver ----------------------------------------------------

    /// Asks the driver how the link is, or looks for a driver, if that is
    /// due.
    fn look(&mut self) {
        if self.now() < self.side.link.due() {
            return;
        }
        if self.side.link.is_open() {
            self.side.link.info(&mut self.side.machine);
        } else if self.side.link.attempt(&mut self.side.machine) {
            // Frames may be there already.
            self.flag = true;
        }
        self.hear();
    }

    /// One round of the wire.
    fn round(&mut self) {
        let side = &mut self.side;
        if side.link.has_frames() {
            // They have waited since the last turn, and the link may have
            // changed since.
            side.link.info(&mut side.machine);
        } else {
            if side.link.has_sent() {
                side.link.sent(&mut side.machine);
            }
            side.link.receive(&mut side.machine);
        }
        let came = side.link.next_frames();
        if side.link.holds_nothing() {
            // It rests from here. A driver that was lost comes back with a
            // flag of its own.
            self.flag = false;
            side.link.info(&mut side.machine);
        }
        for some in came.as_slice().chunks(usize::from(TOUCHES)) {
            self.frames(some);
        }
        self.hear();
    }

    /// Copies a few frames, and then looks at them.
    fn frames(&mut self, some: &[Frame]) {
        let mut lengths = [None; TOUCHES as usize];
        for ((frame, to), length) in some.iter().zip(&mut self.came).zip(&mut lengths) {
            *length = self.side.link.copy(&mut self.side.machine, frame, to);
        }
        if self.side.link.is_stale() {
            // Those that were copied before that was seen are old too.
            self.side.link.skips(lengths.iter().flatten().count());
            return;
        }
        for (n, length) in lengths.into_iter().enumerate() {
            let now = self.now();
            let frame = self.came.get(n).zip(length).and_then(|(f, n)| f.get(..n));
            if let Some(frame) = frame {
                self.stack.frame(frame, now, &mut self.side);
                self.hear();
            }
        }
    }

    /// The end of a turn, or of a client's request: the frames that were
    /// written go out, and everybody hears what is new.
    fn ends(&mut self) {
        self.side.link.flush(&mut self.side.machine);
        self.hear();
        let generation = self.reached();
        if core::mem::replace(&mut self.generation, generation) != generation {
            self.side.clients.changed();
        }
        self.side.clients.tell();
        let usable = self.is_usable();
        if core::mem::replace(&mut self.usable, usable) != usable {
            self.side.machine.usable(usable);
        }
    }

    /// Whether others can be reached: from an address that a router or an
    /// operator gave, or from the link-local one if there is no router.
    fn is_usable(&self) -> bool {
        let alone = self.stack.is_alone();
        self.stack.is_up()
            && self.stack.addresses().any(|(ip, state)| {
                let used = matches!(state, AddressState::Preferred | AddressState::Deprecated);
                used && (alone || !ip.is_unicast_link_local())
            })
    }
}

/// One turn and what follows it. `turn` serves the clients until a message
/// was served, the driver's eventcount advanced, or the count that it is
/// given came. After a message it calls [`Worker::drop_ended`]. False when
/// the server serves no more.
pub fn once<'c, K: Kernel, M: Machine>(
    worker: &mut Worker<'c, K, M>,
    turn: &mut impl FnMut(&mut Worker<'c, K, M>, u64) -> Woken,
) -> bool {
    let due = worker.due();
    let why = turn(worker, due);
    worker.woken(why);
    why != Woken::Stopped
}

/// Serves until the server stops ([`once`]).
pub fn serve<'c, K: Kernel, M: Machine>(
    worker: &mut Worker<'c, K, M>,
    mut turn: impl FnMut(&mut Worker<'c, K, M>, u64) -> Woken,
) {
    while once(worker, &mut turn) {}
}

// ---- The clients' requests ---------------------------------------------

/// It has no streams.
impl<K: Kernel, M: Machine> Source for Worker<'_, K, M> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl<K: Kernel, M: Machine> Service<CSlot> for Worker<'_, K, M> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == LIFECYCLE {
            // It asks for nothing of the network, and is answered at once. It
            // has nothing to finish either: what the next run is to know is in
            // the keep memory after each change.
            return lifecycle::dispatch(&mut Idle, req, resp);
        }
        self.role = host.session().role;
        self.refresh();
        self.side.link.wakes(true);
        // The client may be the first to see that a timer is due.
        self.tick();
        self.ends();
        udp::dispatch(self, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Named<'a>>>;

fn fail<'a>(e: Error) -> Fail<'a, Named<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match e {
        Error::NotAllowed => Named::NotAllowed(detail::NotAllowed { unknown_ }),
        Error::BadSlot => Named::BadSlot(detail::BadSlot { unknown_ }),
        Error::BadLength => Named::BadLength(detail::BadLength { unknown_ }),
        Error::NotOpen => Named::NotOpen(detail::NotOpen { unknown_ }),
    })
}

/// Whether the server spends less on finding this datagram's receiver. Of a
/// flow for strangers it always does, whatever the client says of it.
fn is_unproved(row: &Row, said: bool) -> bool {
    row.stranger || said
}

/// The shortest datagram of a kind: a segment has its header.
fn shortest(kind: Kind) -> u16 {
    match kind {
        Kind::Datagrams => 0,
        Kind::Segments => 20,
    }
}

fn result(sent: Sent) -> types::SendResult {
    match sent {
        Sent::Out | Sent::Parked => types::SendResult::ACCEPTED,
        Sent::Refused(why) => match why {
            Refused::NotOpen | Refused::NotAllowed => types::SendResult::NOT_ALLOWED,
            Refused::TooLong => types::SendResult::TOO_LONG,
            Refused::NoRoute => types::SendResult::NO_ROUTE,
            Refused::NoAddress => types::SendResult::NO_ADDRESS,
            Refused::Unreachable => types::SendResult::UNREACHABLE,
        },
    }
}

/// An address of a request.
fn address(ip: &types::Ip<'_>) -> Ipv6Addr {
    let mut octets = [0; 16];
    for (to, from) in octets.iter_mut().zip(ip.iter()) {
        *to = from;
    }
    octets.into()
}

fn ip(octets: &[u8; 16]) -> types::Ip<'_> {
    Array(Seq::Slice(octets))
}

fn encode_addresses(
    w: &mut Writer<'_>,
    all: impl Iterator<Item = (Ipv6Addr, AddressState)> + Clone,
) -> Result<(), EncodeError> {
    let all = all.take(ADDRESSES);
    w.u32(all.clone().count() as u32)?;
    for (address, state) in all {
        types::OwnAddress {
            address: ip(&address.octets()),
            state: match state {
                AddressState::Tentative => types::AddressState::TENTATIVE,
                AddressState::Preferred => types::AddressState::PREFERRED,
                AddressState::Deprecated => types::AddressState::DEPRECATED,
                AddressState::Failed => types::AddressState::FAILED,
            },
        }
        .encode(w, &EncodeCx::ANY)?;
    }
    Ok(())
}

fn encode_names(
    w: &mut Writer<'_>,
    all: impl Iterator<Item = Ipv6Addr> + Clone,
) -> Result<(), EncodeError> {
    let all = all.take(NAMES);
    w.u32(all.clone().count() as u32)?;
    for name in all {
        for octet in name.octets() {
            w.u8(octet)?;
        }
    }
    Ok(())
}

fn encode_datagrams(w: &mut Writer<'_>, came: &[Came]) -> Result<(), EncodeError> {
    w.u32(came.len() as u32)?;
    for c in came {
        types::Datagram {
            slot: c.slot,
            length: c.length,
            remote: ip(&c.remote),
            remote_port: c.remote_port,
            local: ip(&c.local),
            ecn: c.ecn,
            unproved: false,
        }
        .encode(w, &EncodeCx::ANY)?;
    }
    Ok(())
}

/// A badge is a session here ([`LIMITS`](crate::serving::LIMITS)), and none
/// comes twice in a run.
impl<K: Kernel, M: Machine> udp::Server for Worker<'_, K, M> {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: state::Request<'a>,
    ) -> Answer<'a, state::Reply<'a>> {
        let stack = &self.stack;
        self.addresses.fill(|w| {
            // The iterators can't be cloned as they are.
            let all = List::<_, ADDRESSES>::of(stack.addresses().map(Some));
            encode_addresses(w, all.as_slice().iter().copied().flatten())
        });
        self.names.fill(|w| {
            let all = List::<_, NAMES>::of(stack.dns_servers().map(Some));
            encode_names(w, all.as_slice().iter().copied().flatten())
        });
        let addresses = Seq::decode(
            &mut self.addresses.reader(),
            &mut own(),
            consts::MAX_ADDRESSES,
            types::OwnAddress::decode,
        );
        let dns = Seq::decode(
            &mut self.names.reader(),
            &mut own(),
            consts::MAX_DNS,
            |r, cx| Array::<_, 16>::decode(r, cx, |r, _| r.u8()),
        );
        Ok(state::Reply {
            generation: self.reached(),
            link_up: self.stack.is_up(),
            max_payload: u16::try_from(self.stack.max_payload()).unwrap_or(u16::MAX),
            addresses: addresses.unwrap_or_default(),
            dns: dns.unwrap_or_default(),
            unknown_: Unknown::default(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: open::Request<'a>,
    ) -> Answer<'a, open::Reply<'a, CapArg<'a, CSlot>>> {
        // The chain gives octets only where they are needed.
        let is_random = self.role.and_then(row).is_some_and(Row::is_random);
        let opened = if is_random {
            let Some(chain) = &mut self.chain else {
                // Any port now would be one that a copy of this machine has.
                let e = RpcError::Overloaded(rpc::Overloaded {
                    unknown_: Unknown::default(),
                });
                let left = self.ask_at.saturating_sub(self.now());
                let left = self.side.link.caller.timing.nanoseconds(left);
                return Err(Fail::rpc(e).after(left));
            };
            let random = chain.draw();
            self.stack.open_random(self.role, cx.badge, &random)
        } else {
            self.stack.open(self.role, cx.badge)
        };
        let Some(Opened { row, port, .. }) = opened else {
            return Err(fail(Error::NotAllowed));
        };
        let Side {
            machine, clients, ..
        } = &mut self.side;
        let lent = clients.open(row, cx.badge, |place| machine.flow(place));
        let Some(lent) = lent else {
            // The stack gives rows of the table only.
            return Err(Fail::rpc(RpcError::Internal(rpc::Internal {
                unknown_: Unknown::default(),
            })));
        };
        let (datagrams, events) = lent.lend();
        Ok(open::Reply {
            datagrams: CapArg::Share(datagrams),
            events: CapArg::Share(events),
            receive_slots: EACH_WAY as u16,
            send_slots: EACH_WAY as u16,
            port,
            unknown_: Unknown::default(),
        })
    }

    fn receive<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: receive::Request<'a>,
    ) -> Answer<'a, receive::Reply<'a>> {
        let clients = &mut self.side.clients;
        let came = clients.receive(cx.badge, req.give_back.iter());
        let came = came.map_err(fail)?;
        clients.tell();
        self.datagrams
            .fill(|w| encode_datagrams(w, came.as_slice()));
        let datagrams = Seq::decode(
            &mut self.datagrams.reader(),
            &mut own(),
            consts::MAX_BATCH,
            types::Datagram::decode,
        );
        Ok(receive::Reply {
            datagrams: datagrams.unwrap_or_default(),
            unknown_: Unknown::default(),
        })
    }

    fn send<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: send::Request<'a>,
    ) -> Answer<'a, send::Reply<'a>> {
        let session = cx.badge;
        let named = List::<_, BATCH>::of(req.datagrams.iter().map(|d| (d.slot, d.length)));
        let checked = self.side.clients.check(session, named.as_slice());
        checked.map_err(fail)?;
        let row = self.stack.flow(session);
        let row = row.ok_or_else(|| fail(Error::NotOpen))?;
        let least = shortest(row.kind);
        if named.as_slice().iter().any(|(_, length)| *length < least) {
            return Err(fail(Error::BadLength));
        }
        let mut results = [types::SendResult::ACCEPTED; BATCH];
        let mut taken = 0;
        for (d, to) in req.datagrams.iter().zip(&mut results) {
            let datagram = Outbound {
                slot: d.slot,
                length: d.length,
                remote: address(&d.remote),
                remote_port: d.remote_port,
                local: address(&d.local),
                ecn: d.ecn & 3,
                unproved: is_unproved(row, d.unproved),
            };
            self.side.clients.hand(session, d.slot, d.length);
            let now = self.side.link.caller.kernel.now();
            let sent = self.stack.send(session, &datagram, now, &mut self.side);
            if matches!(sent, Sent::Refused(_)) {
                self.side.clients.refused(session, d.slot);
            }
            *to = result(sent);
            taken += 1;
            self.hear();
        }
        self.ends();
        self.results = results;
        let results = self.results.get(..usize::from(taken)).unwrap_or_default();
        Ok(send::Reply {
            taken,
            results: Seq::Slice(results),
            unknown_: Unknown::default(),
        })
    }

    fn sent<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: sent::Request<'a>,
    ) -> Answer<'a, sent::Reply<'a>> {
        self.free = self.side.clients.sent(cx.badge).map_err(fail)?;
        self.side.clients.tell();
        Ok(sent::Reply {
            free: Seq::Slice(self.free.as_slice()),
            unknown_: Unknown::default(),
        })
    }
}
