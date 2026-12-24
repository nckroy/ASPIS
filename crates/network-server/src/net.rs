// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Net`], what the thread does that alone calls the IP server
//! (`aspis.net.udp/1`): it carries datagrams between two [rings](crate::rings)
//! and the flow's slots.
//!
//! **A call to the IP server may take seconds** (ADR 0089, rule 18), so the
//! engine never makes one. Meanwhile its datagrams wait in the ring, and what
//! no longer fits there is lost, as on any network. QUIC sends it again.
//!
//! **One [`Net::round`] is a look at everything, and one wait.** It reads both
//! eventcounts, does what there is to do, and then waits past what it read. So
//! it misses nothing, and there is no way round the wait, whatever the IP
//! server answers. If something is left, the wait ends at once.
//!
//! **The flow is opened again** when the session or the flow is gone, when an
//! answer makes no sense or doesn't come, and when the network's `generation`
//! is another: at once, then after 100 ms, 200 ms and so on up to
//! [`LONGEST_MS`]. A flow that was good for [`GOOD_MS`] starts from the
//! beginning. What was under way in the old one is lost.
//!
//! **A session is given up only once it has ended,** and that is what a call
//! on it says. The IP server allows few of them (`aspis_ip_server::serving`),
//! and one that doesn't answer hears of no close either. If each stall cost a session,
//! a few of them would keep this node off the network for good. An `open` on
//! the old session takes the flow over just as well.
//!
//! **A datagram that finds no place in the ring stays in the IP server's
//! slot,** until the engine has taken some out. With every slot full, the IP
//! server drops what comes.
//!
//! **The flow's memory is the IP server's, and goes with it.** A touch after
//! that ends this process. So it is touched only after a call that the IP
//! server has answered in the same round, as the IP server does it with its
//! driver's. No call can close that gap. It only makes it short.

use core::net::Ipv6Addr;

use aspis_interfaces::aspis::net::udp::v1::{
    self as udp, consts,
    errors::Error,
    methods::{open, receive, send, sent, state},
    types::{Datagram, SendResult},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, NotBound, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, Outcome, RpcError},
    view::{Array, Seq, Unknown},
};

use crate::rings::{OCTETS, Reader, Remote, Writer};

/// The most slots of a kind that the IP server may give. It gives 32.
pub const SLOTS: usize = 32;
/// The most that one call names.
const BATCH: usize = consts::MAX_BATCH as usize;
const SLOT: usize = consts::SLOT_SIZE as usize;
const _: () = assert!(SLOT == OCTETS);

/// How long a call may take. The IP server may have a few requests before
/// this one, and each may wait for its driver.
pub const CALL_MS: u64 = 30_000;
/// The waits between the attempts to open the flow, after the first, which
/// comes at once.
pub const FIRST_MS: u64 = 100;
/// See [`FIRST_MS`].
pub const LONGEST_MS: u64 = 5_000;
/// So long a flow has to last before an attempt comes at once again.
pub const GOOD_MS: u64 = 5_000;
/// How often it looks, with nothing to do, whether the flow is still there: a
/// wait set says nothing of an eventcount that is gone.
pub const LOOK_MS: u64 = 5_000;
/// How often the network's state is asked for at most, when the IP server
/// has other news.
pub const STATE_MS: u64 = 1_000;
/// When the IP server looked at none of the datagrams, they are offered
/// again after this.
pub const OFFER_MS: u64 = 100;

/// What the program does for it.
pub trait Host {
    /// The flow's memory, mapped, and its eventcount.
    type Flow;
    /// Takes both capabilities. None if they are of no use, and then they
    /// are gone.
    fn attach(&mut self, memory: CSlot, events: CSlot, octets: usize) -> Option<Self::Flow>;
    fn detach(&mut self, flow: Self::Flow);
    /// Copies out of the flow's memory. False: it isn't as long.
    fn read(&mut self, flow: &Self::Flow, at: usize, to: &mut [u8]) -> bool;
    fn write(&mut self, flow: &Self::Flow, at: usize, from: &[u8]) -> bool;
    /// The count of the flow's eventcount. None once it is gone.
    fn events(&self, flow: &Self::Flow) -> Option<u64>;
    /// That of this thread's own, which the engine advances.
    fn bell(&self) -> u64;
    /// Waits until the bell's count is over `bell`, the flow's over its
    /// number, or the node's count at `until`.
    fn wait(&mut self, bell: u64, flow: Option<(&Self::Flow, u64)>, until: u64);
    /// There is something in the engine's ring.
    fn wake_engine(&mut self);
    /// What the log may say. It must not wait.
    fn note(&mut self, note: Note);
}

/// What has happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// There is a flow, on this port.
    Open { port: u16 },
    /// There is none any more.
    Lost(Lost),
}

/// Why there is no flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// The IP server gave no session, or it has ended.
    Session,
    /// A call got no answer that says what came of it, mostly since none came
    /// in time.
    NoAnswer,
    /// The session has no flow, or another took it over.
    NotOpen,
    /// The network is another.
    Moved,
    /// An answer that can't be.
    Wrong,
}

impl Lost {
    fn of(e: &CallError<'_, Error<'_>>) -> Lost {
        match e.app() {
            Some(Error::NotOpen(_)) => Lost::NotOpen,
            Some(_) => Lost::Wrong,
            None => match e.rpc() {
                Some(RpcError::SessionEnded(_)) => Lost::Session,
                _ => Lost::NoAnswer,
            },
        }
    }
}

/// A few of something, in their order.
#[derive(Clone, Copy, Debug)]
struct List<T, const N: usize> {
    all: [Option<T>; N],
    len: usize,
}

impl<T: Copy, const N: usize> List<T, N> {
    const fn new() -> Self {
        List {
            all: [None; N],
            len: 0,
        }
    }
    fn len(&self) -> usize {
        self.len
    }
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// False when it is full.
    fn push(&mut self, what: T) -> bool {
        let Some(place) = self.all.get_mut(self.len) else {
            return false;
        };
        *place = Some(what);
        self.len += 1;
        true
    }
    /// Takes the first.
    fn take(&mut self) -> Option<T> {
        let first = self.all.first_mut()?.take()?;
        self.all.rotate_left(1);
        self.len -= 1;
        Some(first)
    }
    fn iter(&self) -> impl Iterator<Item = T> {
        self.all.iter().map_while(|t| *t)
    }
}

/// A datagram in a slot.
#[derive(Clone, Copy, Debug)]
struct Filled {
    slot: u16,
    length: u16,
    remote: Remote,
}

/// Who has a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Server,
    Us,
}

struct Open<F> {
    flow: F,
    /// When it was opened.
    since: u64,
    /// The count of its events when they were last looked at. None: never.
    seen: Option<u64>,
    generation: u64,
    /// When `generation` was asked for.
    asked: u64,
    first_to_send: u16,
    receives: u16,
    sends: u16,
    of: [Of; 2 * SLOTS],
    /// Those that came, and wait for a place in the ring.
    came: List<Filled, SLOTS>,
    give_back: List<u16, SLOTS>,
    /// The empty slots to send with.
    free: List<u16, SLOTS>,
    /// Those that the IP server hasn't looked at yet.
    ready: List<Filled, SLOTS>,
    /// How many it is still sending.
    out: u16,
    /// It had as much to give as one answer holds.
    has_more: bool,
}

/// The thread's work (module docs).
pub struct Net<'a, 'r, K: Kernel, H: Host> {
    caller: Caller<'a, K>,
    grant: CSlot,
    label: &'static str,
    to_engine: Writer<'r>,
    from_engine: Reader<'r>,
    pub host: H,
    client: Option<udp::Client<Session<'a, K>>>,
    open: Option<Open<H::Flow>>,
    /// Before this count the flow isn't opened again.
    again: u64,
    /// The wait after the next failure, in milliseconds.
    pause: u64,
    /// The log knows that there is no flow.
    said: bool,
    octets: [u8; OCTETS],
}

impl<'a, 'r, K: Kernel, H: Host> Net<'a, 'r, K, H> {
    /// Through the grant on `aspis.net.udp/1` in this slot. `to_engine` is
    /// the ring for what comes, and `from_engine` that for what goes.
    pub fn new(
        caller: Caller<'a, K>,
        grant: CSlot,
        label: &'static str,
        to_engine: Writer<'r>,
        from_engine: Reader<'r>,
        host: H,
    ) -> Self {
        Net {
            caller,
            grant,
            label,
            to_engine,
            from_engine,
            host,
            client: None,
            open: None,
            again: 0,
            pause: 0,
            said: false,
            octets: [0; OCTETS],
        }
    }

    /// Whether there is a flow.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    fn now(&self) -> u64 {
        self.caller.kernel.now()
    }

    fn counts(&self, ms: u64) -> u64 {
        self.caller.timing.counts(ms.saturating_mul(1_000_000))
    }

    /// The limit of a call that begins now.
    fn limit(&self) -> CallOptions {
        let at = self.now().saturating_add(self.counts(CALL_MS));
        CallOptions::new(Until::At(at).deadline())
    }

    /// Does what there is to do, and waits until there may be more (module
    /// docs).
    pub fn round(&mut self) {
        let bell = self.host.bell();
        if self.open.is_none() && self.now() >= self.again {
            match self.begin() {
                Ok((open, port)) => {
                    self.open = Some(open);
                    self.said = false;
                    self.host.note(Note::Open { port });
                }
                Err(why) => self.lose(why),
            }
        }
        let is_left = match self.exchange() {
            Ok(is_left) => is_left,
            Err(why) => {
                self.lose(why);
                Left::Nothing
            }
        };
        let now = self.now();
        let Some(open) = &self.open else {
            return self.host.wait(bell, None, self.again);
        };
        let until = now.saturating_add(match is_left {
            Left::Work => 0,
            Left::Offer => self.counts(OFFER_MS),
            Left::Nothing => self.counts(LOOK_MS),
        });
        let seen = open.seen.unwrap_or(0);
        self.host.wait(bell, Some((&open.flow, seen)), until);
    }

    /// There is no flow any more, or still none.
    fn lose(&mut self, why: Lost) {
        let now = self.now();
        if let Some(open) = self.open.take() {
            if now.saturating_sub(open.since) >= self.counts(GOOD_MS) {
                self.pause = 0;
            }
            self.host.detach(open.flow);
        }
        if why == Lost::Session {
            self.client = None;
        }
        self.again = now.saturating_add(self.counts(self.pause));
        self.pause = (2 * self.pause).clamp(FIRST_MS, LONGEST_MS);
        if !self.said {
            self.said = true;
            self.host.note(Note::Lost(why));
        }
        // What the engine has sent meanwhile would be old when there is a
        // flow again.
        while self.from_engine.take(&mut self.octets).is_some() {}
    }

    /// Opens the flow, on a session that is bound if there is none. If the
    /// one that was there has ended, another is bound at once.
    fn begin(&mut self) -> Result<(Open<H::Flow>, u16), Lost> {
        let had = self.client.is_some();
        match self.opens() {
            Err(Lost::Session) if had => {
                self.client = None;
                self.opens()
            }
            r => r,
        }
    }

    fn opens(&mut self) -> Result<(Open<H::Flow>, u16), Lost> {
        let opts = self.limit();
        if self.client.is_none() {
            let until = Until::At(self.now().saturating_add(self.counts(CALL_MS)));
            let mut binder = Binder::new(&self.caller, self.grant);
            let bound = binder.bind(&Want::all(&udp::META, self.label), until);
            let channel = bound.map_err(|e| match e {
                NotBound::Call(e) if is_unanswered(&e) => Lost::NoAnswer,
                _ => Lost::Session,
            })?;
            self.client = Some(udp::Client { channel });
        }
        let client = self.client.as_mut().ok_or(Lost::Session)?;
        let r = client.open(&opts, open::Request { unknown_: u() });
        let WithCaps { reply, mut caps } = r.map_err(|e| Lost::of(&e))?;
        let (memory, events) = (caps.take(reply.datagrams), caps.take(reply.events));
        let (receives, sends) = (reply.receive_slots, reply.send_slots);
        let port = reply.port;
        let is_right = |n: u16| (1..=SLOTS).contains(&usize::from(n));
        let flow = match (memory, events) {
            (Some(m), Some(e)) if is_right(receives) && is_right(sends) => {
                let octets = usize::from(receives + sends) * SLOT;
                self.host.attach(m, e, octets).ok_or(Lost::Wrong)?
            }
            (m, e) => {
                for cap in [m, e].into_iter().flatten() {
                    self.caller.space.discard(&self.caller.kernel, cap);
                }
                return Err(Lost::Wrong);
            }
        };
        let since = self.caller.kernel.now();
        let mut of = [Of::Server; 2 * SLOTS];
        let mut free = List::new();
        for slot in receives..receives + sends {
            if let Some(of) = of.get_mut(usize::from(slot)) {
                *of = Of::Us;
            }
            free.push(slot);
        }
        let mut open = Open {
            flow,
            since,
            seen: None,
            generation: 0,
            asked: since,
            first_to_send: receives,
            receives,
            sends,
            of,
            came: List::new(),
            give_back: List::new(),
            free,
            ready: List::new(),
            out: 0,
            has_more: true,
        };
        match generation(client, &opts) {
            Ok(g) => open.generation = g,
            Err(why) => {
                self.host.detach(open.flow);
                return Err(why);
            }
        }
        Ok((open, port))
    }

    /// Carries what there is, both ways.
    fn exchange(&mut self) -> Result<Left, Lost> {
        let opts = self.limit();
        let (now, state) = (self.now(), self.counts(STATE_MS));
        let (Some(open), Some(client)) = (&mut self.open, &mut self.client) else {
            return Ok(Left::Nothing);
        };
        // Whether the session is gone too, the next `open` will say.
        let events = self.host.events(&open.flow).ok_or(Lost::NotOpen)?;
        let has_news = open.seen != Some(events);
        open.seen = Some(events);
        // What the advance was for, as far as is known.
        let mut is_explained = false;
        // Whether the IP server has answered in this round.
        let mut is_there = false;

        // What has come. Each call gives slots back, too.
        let can_go_on = !open.came.is_empty() && self.to_engine.room() > 0;
        if has_news || open.has_more || !open.give_back.is_empty() || can_go_on {
            let n = open.receive(client, &opts)?;
            (is_there, is_explained) = (true, n > 0);
            let mut is_any = false;
            while self.to_engine.room() > 0
                && let Some(d) = open.came.take()
            {
                let to = self.octets.get_mut(..usize::from(d.length));
                let to = to.ok_or(Lost::Wrong)?;
                let at = usize::from(d.slot) * SLOT;
                if !self.host.read(&open.flow, at, to) {
                    return Err(Lost::Wrong);
                }
                // There is room, and it is no longer than a place.
                is_any |= self.to_engine.put(&d.remote, to).is_ok();
                open.give_back.push(d.slot);
            }
            if is_any {
                self.host.wake_engine();
            }
        }

        // The slots that are free again, when they are needed or may be what
        // the news was about.
        let is_short = open.free.is_empty() && !self.from_engine.is_empty();
        if open.out > 0 && (is_short || has_news && !is_explained) {
            is_explained |= open.sent(client, &opts)? > 0;
            is_there = true;
        }

        // What is to go. The memory is touched after an answer of this round,
        // and `sent` gives one if nothing else has.
        let has_any = !self.from_engine.is_empty() && !open.free.is_empty();
        if has_any && open.ready.len() < BATCH && !is_there {
            is_explained |= open.sent(client, &opts)? > 0;
        }
        while open.ready.len() < BATCH
            && !open.free.is_empty()
            && let Some((remote, len)) = self.from_engine.take(&mut self.octets)
        {
            let slot = open.free.take().ok_or(Lost::Wrong)?;
            let from = self.octets.get(..len).unwrap_or_default();
            if !self.host.write(&open.flow, usize::from(slot) * SLOT, from) {
                return Err(Lost::Wrong);
            }
            open.ready.push(Filled {
                slot,
                length: u16::try_from(len).unwrap_or(0),
                remote,
            });
        }
        let taken = match open.ready.is_empty() {
            true => 0,
            false => open.send(client, &opts)?,
        };

        let is_old = now.saturating_sub(open.asked) >= state;
        if has_news && (!is_explained || is_old) {
            open.asked = now;
            if generation(client, &opts)? != open.generation {
                return Err(Lost::Moved);
            }
        }

        let comes = open.has_more || !open.give_back.is_empty();
        let comes = comes || !open.came.is_empty() && self.to_engine.room() > 0;
        let goes = !self.from_engine.is_empty() && !open.free.is_empty();
        Ok(if comes || goes && (taken > 0 || open.ready.is_empty()) {
            Left::Work
        } else if !open.ready.is_empty() {
            Left::Offer
        } else {
            Left::Nothing
        })
    }
}

/// What a round has left to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    Nothing,
    Work,
    /// The IP server looked at no datagram.
    Offer,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Whether nobody can say what came of a call, or it wasn't even begun in
/// its time.
fn is_unanswered<E>(e: &CallError<'_, E>) -> bool {
    let is_late = matches!(e.rpc(), Some(RpcError::DeadlinePassed(_)));
    is_late || e.outcome == Outcome::Indeterminate
}

fn generation<K: Kernel>(
    client: &mut udp::Client<Session<'_, K>>,
    opts: &CallOptions,
) -> Result<u64, Lost> {
    let r = client.state(opts, state::Request { unknown_: u() });
    r.map(|s| s.generation).map_err(|e| Lost::of(&e))
}

impl<F> Open<F> {
    /// Changes who has a slot. It must be the other's now, and of the right
    /// kind.
    fn moves(&mut self, slot: u16, sends: bool, to: Of) -> Result<(), Lost> {
        let all = self.receives + self.sends;
        let is_kind = slot < all && (slot >= self.first_to_send) == sends;
        let of = self.of.get_mut(usize::from(slot));
        let of = of.filter(|of| is_kind && **of != to).ok_or(Lost::Wrong)?;
        *of = to;
        Ok(())
    }

    /// Gives slots back, and takes what came. How many came.
    fn receive<K: Kernel>(
        &mut self,
        client: &mut udp::Client<Session<'_, K>>,
        opts: &CallOptions,
    ) -> Result<usize, Lost> {
        let (mut back, mut n) = ([0; BATCH], 0);
        for to in &mut back {
            let Some(slot) = self.give_back.take() else {
                break;
            };
            self.moves(slot, false, Of::Server)?;
            *to = slot;
            n += 1;
        }
        let request = receive::Request {
            give_back: Seq::Slice(back.get(..n).unwrap_or_default()),
            unknown_: u(),
        };
        let r = client.receive(opts, request).map_err(|e| Lost::of(&e))?;
        let mut n = 0;
        for d in r.datagrams.iter() {
            self.moves(d.slot, false, Of::Us)?;
            let mut address = [0; 16];
            for (to, from) in address.iter_mut().zip(d.remote.0.iter()) {
                *to = from;
            }
            self.came.push(Filled {
                slot: d.slot,
                length: d.length,
                remote: Remote {
                    address: Ipv6Addr::from(address),
                    port: d.remote_port,
                    unproved: false,
                },
            });
            n += 1;
        }
        self.has_more = n >= BATCH;
        Ok(n)
    }

    /// Takes back the slots that the IP server is done with. How many.
    fn sent<K: Kernel>(
        &mut self,
        client: &mut udp::Client<Session<'_, K>>,
        opts: &CallOptions,
    ) -> Result<usize, Lost> {
        let r = client.sent(opts, sent::Request { unknown_: u() });
        let r = r.map_err(|e| Lost::of(&e))?;
        let mut n = 0;
        for slot in r.free.iter() {
            self.moves(slot, true, Of::Us)?;
            self.free.push(slot);
            self.out = self.out.saturating_sub(1);
            n += 1;
        }
        Ok(n)
    }

    /// Offers what is ready. How many the IP server looked at. One that it
    /// didn't take is lost, and its slot is free.
    fn send<K: Kernel>(
        &mut self,
        client: &mut udp::Client<Session<'_, K>>,
        opts: &CallOptions,
    ) -> Result<usize, Lost> {
        const ANY: [u8; 16] = Ipv6Addr::UNSPECIFIED.octets();
        let mut to = [ANY; BATCH];
        for (to, d) in to.iter_mut().zip(self.ready.iter()) {
            *to = d.remote.address.octets();
        }
        let mut all: [Datagram<'_>; BATCH] = core::array::from_fn(|_| Datagram {
            slot: 0,
            length: 0,
            remote: Array(Seq::Slice(&ANY)),
            remote_port: 0,
            local: Array(Seq::Slice(&ANY)),
            ecn: 0,
            unproved: false,
        });
        let mut n = 0;
        for ((d, to), from) in all.iter_mut().zip(&to).zip(self.ready.iter()) {
            d.slot = from.slot;
            d.length = from.length;
            d.remote = Array(Seq::Slice(to));
            d.remote_port = from.remote.port;
            d.unproved = from.remote.unproved;
            n += 1;
        }
        let request = send::Request {
            datagrams: Seq::Slice(all.get(..n).unwrap_or_default()),
            unknown_: u(),
        };
        let r = client.send(opts, request).map_err(|e| Lost::of(&e))?;
        let taken = usize::from(r.taken);
        if taken > n || r.results.iter().count() != taken {
            return Err(Lost::Wrong);
        }
        for result in r.results.iter() {
            let d = self.ready.take().ok_or(Lost::Wrong)?;
            if result == SendResult::ACCEPTED {
                self.moves(d.slot, true, Of::Server)?;
                self.out += 1;
            } else {
                self.free.push(d.slot);
            }
        }
        Ok(taken)
    }
}
