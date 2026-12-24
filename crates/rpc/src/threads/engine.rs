// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Engine`]: one turn of the engine's thread, and [`Hands`], what it does
//! to its own node.

use alloc::{vec, vec::Vec};
use core::net::SocketAddr;

use aspis_call::limits::Timing;
use aspis_net::locator::Locator;
use aspis_rt::{ipc::Delivered, slots::CSlot};
use aspis_session::{Buffer, Kernel, Space, kernel::ReplyError};
use idl_rt::{cap::Rights, error::LocalError, meta::Kind};

use super::{
    ASKS, Ask,
    ask::{NotFirst, Told, Whose},
    turn,
};
use crate::calls::first::NoFirst;
use crate::calls::limits::{FIRST_REQUEST, PIECE, WAITING, WORKERS};
use crate::calls::{
    self, Arrival, Body, Calls, Done, End, FIRST_BADGE, Given, Job, Lent, Local, Served, What,
};
use crate::peers::{Answer, Outgoing, Peers, Question, Tls, Turn, tls::THREE};

/// A nanosecond's parts of a second.
const NANOSECONDS: u128 = 1_000_000_000;

/// What [`Peers`] and [`Calls`] get for one step.
macro_rules! a_turn {
    ($now:expr, $locator:expr, $outside:expr) => {
        &mut Turn {
            now: $now,
            random: &mut |out: &mut [u8]| $outside.random(out),
            locator: &mut $locator,
        }
    };
}

/// What the engine reaches beside its endpoint. **None of it waits.**
/// Whoever leaves something there for the engine wakes it. `W` is a window
/// onto memory of the process's.
pub trait Outside<W> {
    /// Octets of the entropy service's ([`Turn::random`]). It has no error.
    /// One that has none left gives anything, sends nothing of this turn
    /// from then on, and has the engine forget what it made of them
    /// ([`Engine::forget`]) before its next turn.
    fn random(&mut self, out: &mut [u8]);
    /// The next datagram that came, in the place of what `buffer` holds, and
    /// where it is from.
    fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr>;
    fn transmit(&mut self, to: &Outgoing, datagram: &[u8]);
    /// Something that takes a while to answer: a signature, the date, or
    /// what the tree says.
    fn ask(&mut self, question: Question);
    /// An answer, under its question's number.
    fn answer(&mut self) -> Option<(u64, Answer)>;
    /// Gives a job to its worker, which has none, with the room for a long
    /// answer. The room comes back with the result, so that never two threads
    /// touch it at once. None: the memory can't be used any more.
    fn assign(&mut self, job: Job<CSlot>, room: Option<W>);
    /// What came of a job.
    fn result(&mut self) -> Option<Back<W>>;
}

/// What a worker gives back.
#[derive(Debug)]
pub struct Back<W> {
    pub worker: usize,
    /// The job's.
    pub number: u64,
    pub done: Done<CSlot>,
    pub room: Option<W>,
}

/// What the engine's thread has of its own node. All of it is there before
/// the first message.
#[derive(Debug)]
pub struct Parts<'a, K: Kernel> {
    pub kernel: K,
    /// The thread's slots: one for each badge, export, waiting body and
    /// session that is to be closed.
    pub space: &'a Space,
    pub timing: Timing,
    /// The endpoint, unbadged and with every right.
    pub endpoint: CSlot,
    /// Three empty slots to receive in.
    pub receive: [CSlot; 3],
    /// Reply objects: one for each call that waits, and one to receive with.
    pub replies: Vec<CSlot>,
    /// Copies as much as [`calls::limits::PIECE`] at once.
    pub copier: K::Copier,
    /// Memory for the long answers of local clients, which they share. The
    /// answer to a first call goes to the main thread this way too, and has
    /// up to [`calls::limits::FIRST_ANSWER`] octets.
    pub answers: Vec<Buffer<'a, K>>,
    /// Memory for the long requests of other nodes, and for the long answers
    /// to them: one for each worker.
    pub requests: Vec<Buffer<'a, K>>,
    /// The eventcount of `aspis.rpc.peers/1.wait_points`.
    pub changed: CSlot,
}

/// How many reply objects the engine needs.
pub const REPLIES: usize = WAITING + 1;

/// The engine's [`Local`].
#[derive(Debug)]
pub struct Hands<'a, K: Kernel> {
    has: Parts<'a, K>,
    /// Until when each of the buffers for answers is lent.
    loans: Vec<u64>,
}

impl<K: Kernel> Hands<'_, K> {
    fn now(&self) -> u64 {
        self.time(self.has.kernel.now())
    }

    fn hz(&self) -> u128 {
        self.has.timing.hz.max(1).into()
    }

    fn time(&self, count: u64) -> u64 {
        let ns = u128::from(count) * NANOSECONDS / self.hz();
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    fn discard(&self, slot: CSlot) {
        self.has.space.discard(&self.has.kernel, slot);
    }

    /// Has `f` put a capability into a slot of the thread's.
    fn with_slot(&self, f: impl FnOnce(&K, CSlot) -> Result<(), LocalError>) -> Option<CSlot> {
        let to = self.has.space.alloc()?;
        if f(&self.has.kernel, to).is_ok() {
            return Some(to);
        }
        self.discard(to);
        None
    }

    /// Answers a call. True: whoever waited has it.
    fn reply(&mut self, to: CSlot, message: &[u8], caps: &[CSlot]) -> bool {
        let caps = core::array::from_fn(|i| caps.get(i).copied());
        let r = self.has.kernel.reply(to, message, &caps);
        if r == Err(ReplyError::Other) {
            // It still holds the call, so nothing is received with it again.
            debug_assert!(false, "the kernel didn't take an answer");
            return false;
        }
        self.has.replies.push(to);
        r.is_ok()
    }

    /// The room that goes with a job: the memory that a long request of it is
    /// in. The manager of this job can read there what it answers itself, and
    /// that of an earlier one can't any more: either the request's own
    /// [`Local::fill`] took the memory back, or it is taken back here.
    fn lend_room(&self, job: &Job<CSlot>) -> Option<K::Window> {
        let buffer = self.has.requests.get(job.worker)?;
        let has_body = matches!(&job.what, What::Call { body: Some(_), .. });
        (has_body || buffer.take_back())
            .then(|| buffer.lend_window())
            .flatten()
    }

    fn return_room(&self, worker: usize, room: Option<K::Window>, done: &Done<CSlot>) {
        let used = match &done.end {
            End::Answer {
                body: Body::Long(n),
                ..
            } => *n as u64,
            // The worker leaves nothing there.
            _ => 0,
        };
        if let (Some(buffer), Some(room)) = (self.has.requests.get(worker), room) {
            buffer.return_window(room, used);
        }
    }
}

impl<K: Kernel> Local for Hands<'_, K> {
    type Cap = CSlot;
    type Reply = CSlot;

    fn count_of(&self, now: u64) -> u64 {
        let count = u128::from(now) * self.hz() / NANOSECONDS;
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    fn time_of(&self, count: u64) -> u64 {
        self.time(count)
    }

    fn mint(&mut self, badge: u64) -> Option<CSlot> {
        self.with_slot(|k, to| k.mint(self.has.endpoint, to, badge))
    }

    fn copy(&mut self, cap: CSlot, rights: Rights) -> Option<CSlot> {
        self.with_slot(|k, to| k.copy(cap, to, rights))
    }

    fn release(&mut self, kept: CSlot) {
        let k = &self.has.kernel;
        // In this order: nobody can send under the badge any more when what
        // is queued under it goes.
        let done = k.revoke(kept) && k.cancel_badged_sends(kept);
        debug_assert!(done, "the kernel didn't take back a badge");
        self.discard(kept);
    }

    fn delete(&mut self, cap: CSlot) {
        self.discard(cap);
    }

    fn adopt(&mut self, brought: CSlot) -> Option<CSlot> {
        self.has.space.keep(&self.has.kernel, brought).ok()
    }

    fn rights(&mut self, cap: CSlot) -> Option<Rights> {
        let is = self.has.kernel.identify(cap)?;
        (is.kind == Kind::Endpoint).then_some(is.rights)
    }

    fn answer(&mut self, to: CSlot, message: &[u8], caps: &[CSlot]) -> bool {
        self.reply(to, message, caps)
    }

    fn forget(&mut self, reply: CSlot) {
        // One who sent this as a call reads an answer that is none.
        self.reply(reply, &[], &[]);
    }

    fn send(&mut self, on: CSlot, message: &[u8]) {
        self.has.kernel.nb_send(on, message);
    }

    fn fetch(&mut self, from: CSlot, offset: u64, out: &mut [u8]) -> bool {
        let (k, copier) = (&self.has.kernel, &mut self.has.copier);
        k.copy_out(copier, from, offset, out, &mut || true).is_ok()
    }

    fn lend(&mut self, body: &[u8], now: u64) -> Lent<CSlot> {
        let octets = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let timing = &self.has.timing;
        let until = now.saturating_add(timing.nanoseconds(timing.loan(octets)));
        for (buffer, loan) in self.has.answers.iter().zip(&mut self.loans) {
            if *loan > now {
                continue;
            }
            if !buffer.take_back() {
                // Somebody may read it for good, so it holds nothing more.
                *loan = u64::MAX;
                continue;
            }
            let Ok(cap) = buffer.put(body) else {
                return Lent::Never;
            };
            *loan = until;
            return Lent::Here(cap);
        }
        let first = self.loans.iter().filter(|t| **t != u64::MAX).min();
        first.map_or(Lent::Never, |t| Lent::Until(*t))
    }

    fn fill(&mut self, worker: usize, body: &[u8]) -> Option<CSlot> {
        self.has.requests.get(worker)?.put(body).ok()
    }

    fn read(&mut self, worker: usize, offset: usize, out: &mut [u8]) -> bool {
        let from = self.has.requests.get(worker);
        from.is_some_and(|b| b.read(offset as u64, out))
    }
}

/// The engine: every table is its own, and one thread's.
pub struct Engine<'a, K: Kernel, T: Tls> {
    /// The connections. Whoever changes the credentials, or hears that the
    /// tree or the date changed, tells them here.
    pub peers: Peers<T>,
    /// Where the other nodes are.
    pub locator: Locator,
    calls: Calls<Hands<'a, K>>,
    hands: Hands<'a, K>,
    /// A datagram's octets.
    octets: Vec<u8>,
}

impl<'a, K: Kernel, T: Tls> Engine<'a, K, T> {
    /// `served` has the grants for other nodes, whose capabilities stay
    /// where they are. None: a part is missing.
    pub fn new(
        has: Parts<'a, K>,
        mut peers: Peers<T>,
        locator: Locator,
        served: Vec<Served<CSlot>>,
    ) -> Option<Self> {
        if has.replies.len() < REPLIES || has.requests.len() < WORKERS {
            return None;
        }
        let loans = has.answers.iter().map(|_| 0).collect();
        Some(Engine {
            calls: Calls::new(&mut peers, served),
            peers,
            locator,
            hands: Hands { has, loans },
            octets: Vec::new(),
        })
    }

    /// What the thread receives with next: the endpoint, a reply object
    /// that is free, and three slots that are empty. None once the kernel
    /// has kept every reply object, which it never does.
    pub fn receives(&self) -> Option<(CSlot, CSlot, [CSlot; 3])> {
        let has = &self.hands.has;
        has.replies.last().map(|r| (has.endpoint, *r, has.receive))
    }

    /// The session of `aspis.ca/1` for other nodes' first calls
    /// ([`Calls::serve_first_calls`]), on a node that is the realm's CA.
    pub fn serve_first_calls(&mut self, session: Option<CSlot>) {
        self.calls.serve_first_calls(session);
    }

    /// How often this node's clients asked again so far.
    pub fn repeats(&self) -> calls::Repeats {
        self.calls.repeats()
    }

    /// How long other nodes took to answer so far, beside the round trip.
    pub fn trips(&self) -> calls::Trips {
        self.calls.trips()
    }

    /// How many of each thing it holds.
    pub fn held(&self) -> calls::Held {
        self.calls.held()
    }

    /// One turn, with what [`Engine::receives`]'s receive brought, if it
    /// brought anything. It returns the count at which the next turn is due
    /// at the latest. One that has passed says that something was left.
    pub fn turn(
        &mut self,
        got: Option<&Delivered>,
        outside: &mut impl Outside<K::Window>,
    ) -> Option<u64> {
        let now = self.hands.now();
        // An advance only wakes it.
        if let Some(d) = got.filter(|d| !d.advance) {
            self.message(now, d, outside);
        }
        let Engine {
            peers,
            locator,
            calls,
            hands,
            octets,
        } = self;
        let mut left = false;
        let mut n = 0;
        while n < turn::IN
            && let Some(from) = outside.receive(octets)
        {
            n += 1;
            let turn = a_turn!(now, *locator, outside);
            peers.receive(turn, from, octets);
        }
        left |= n == turn::IN;
        let mut n = 0;
        while n < turn::ANSWERS
            && let Some((number, answer)) = outside.answer()
        {
            n += 1;
            let turn = a_turn!(now, *locator, outside);
            peers.answer(turn, number, answer);
        }
        left |= n == turn::ANSWERS;
        let mut n = 0;
        while n < turn::RESULTS
            && let Some(result) = outside.result()
        {
            n += 1;
            let Back { number, done, .. } = result;
            hands.return_room(result.worker, result.room, &done);
            let turn = a_turn!(now, *locator, outside);
            calls.done(turn, hands, number, done);
        }
        left |= n == turn::RESULTS;
        while let Some(event) = peers.event() {
            calls.event(event);
        }
        let turn = a_turn!(now, *locator, outside);
        calls.run(peers, turn, hands);
        peers.run(turn);
        // What these bring about is for the next turn, which is due at once.
        while let Some(event) = peers.event() {
            calls.event(event);
        }
        while let Some(question) = peers.question() {
            outside.ask(question);
        }
        while let Some(job) = calls.job() {
            let room = hands.lend_room(&job);
            outside.assign(job, room);
        }
        if calls.take_changed() {
            let advanced = hands.has.kernel.advance(hands.has.changed);
            debug_assert!(advanced, "the eventcount is gone");
        }
        let mut n = 0;
        while n < turn::OUT
            && let Some(to) = peers.transmit(now, octets)
        {
            n += 1;
            outside.transmit(&to, octets);
        }
        left |= n == turn::OUT;
        if left {
            return Some(hands.has.kernel.now());
        }
        let due = [calls.wake(now), peers.wake(now)];
        let due = due.into_iter().flatten().min()?;
        Some(hands.has.timing.counts(due))
    }

    /// Forgets every connection without a word to the peers
    /// ([`Peers::forget`]): the node was restored from a snapshot, or there
    /// were no random octets. The next turn ends the calls that were on them.
    pub fn forget(&mut self, outside: &mut impl Outside<K::Window>) {
        let now = self.hands.now();
        self.peers.forget(a_turn!(now, self.locator, outside));
    }

    fn message(&mut self, now: u64, d: &Delivered, outside: &mut impl Outside<K::Window>) {
        let has = &mut self.hands.has;
        let Some(reply) = has.replies.pop() else {
            return;
        };
        let octets = d.data.as_slice();
        let count = usize::from(d.transferred).min(has.receive.len());
        if d.badge < FIRST_BADGE {
            if d.badge == ASKS {
                self.asked(now, d, reply, outside);
            } else {
                self.hands.forget(reply);
            }
            // None of the process's own messages brings a capability to keep.
            let has = &self.hands.has;
            for slot in has.receive.iter().take(count) {
                has.kernel.delete(*slot);
            }
            return;
        }
        // What came is moved out of the slots, which the next message needs.
        let mut caps = [Given::Own(0); 3];
        let mut there = true;
        let mut slots = has.receive.iter();
        let badges = d
            .badges
            .as_slice()
            .iter()
            .copied()
            .chain(core::iter::repeat(0));
        for (i, (cap, badge)) in caps.iter_mut().zip(badges).enumerate().take(count) {
            if d.unwrapped & (1 << i) != 0 {
                *cap = Given::Own(badge);
                continue;
            }
            // The kernel fills the slots in order.
            let Some(slot) = slots.next() else { break };
            match has.space.keep(&has.kernel, *slot) {
                Ok(kept) => *cap = Given::Cap(kept),
                Err(_) => {
                    has.kernel.delete(*slot);
                    there = false;
                }
            }
        }
        if !there {
            for cap in caps {
                if let Given::Cap(cap) = cap {
                    self.hands.discard(cap);
                }
            }
            let no = calls::no_room_for(octets);
            self.hands.reply(reply, &no, &[]);
            return;
        }
        let m = Arrival {
            badge: d.badge,
            octets,
            caps: caps.get(..count).unwrap_or(&[]),
            reply,
        };
        self.calls.message(now, &mut self.hands, m);
    }

    /// Answers another thread.
    fn asked(
        &mut self,
        now: u64,
        d: &Delivered,
        reply: CSlot,
        outside: &mut impl Outside<K::Window>,
    ) {
        let (peers, hands) = (&mut self.peers, &mut self.hands);
        let mut given = None;
        let told = match Ask::decode(d.data.as_slice()) {
            Some(Ask::Node { grant, node }) => match self.calls.node(peers, hands, grant, node) {
                Ok(cap) => {
                    given = Some(cap);
                    Told::Here
                }
                Err(no) => Told::No(no),
            },
            Some(Ask::State { node }) if calls::is_other(peers, &node) => {
                let turn = a_turn!(now, self.locator, outside);
                Told::Is(self.calls.state(peers, turn, &node))
            }
            Some(Ask::State { .. }) => Told::No(calls::NoNode::NotANode),
            Some(Ask::EndGrant { grant }) => {
                self.calls.end_grant(now, hands, grant);
                let turn = a_turn!(now, self.locator, outside);
                self.calls.end_first_of(peers, turn, grant);
                Told::Done
            }
            Some(Ask::Whose) => {
                let mut whose = Whose([0; 3]);
                let badges = whose.0.iter_mut().zip(d.badges.as_slice());
                badges.for_each(|(to, badge)| *to = *badge);
                hands.reply(reply, &whose.encode(), &[]);
                return;
            }
            Some(Ask::FirstChain { grant, to }) => {
                let turn = a_turn!(now, self.locator, outside);
                let three = self.calls.first_chain(peers, turn, grant, to);
                let parts = three.map(|three| {
                    let parts = core::array::from_fn(|i| {
                        let length = three.get(i).map_or(0, Vec::len);
                        u32::try_from(length).unwrap_or(u32::MAX)
                    });
                    (false, parts, three.concat())
                });
                self.lends(now, parts, &mut given)
            }
            Some(Ask::FirstCall { grant, length }) => {
                let turn = a_turn!(now, self.locator, outside);
                let [from, ..] = hands.has.receive;
                let here = d.transferred > 0 && d.unwrapped & 1 == 0;
                let request = || {
                    let length = usize::try_from(length).ok()?;
                    let fits = here && length <= FIRST_REQUEST as usize;
                    let mut body = fits.then(|| vec![0; length])?;
                    let mut at = 0;
                    let whole = body.chunks_mut(PIECE).all(|part| {
                        let there = hands.fetch(from, at, part);
                        at = at.saturating_add(part.len() as u64);
                        there
                    });
                    whole.then_some(body)
                };
                let got = self.calls.first_call(peers, turn, grant, request);
                let answer = got.map(|got| {
                    let length = u32::try_from(got.body.len()).unwrap_or(u32::MAX);
                    (got.failed, [length, 0, 0], got.body.to_vec())
                });
                self.lends(now, answer, &mut given)
            }
            None => return hands.forget(reply),
        };
        let hands = &mut self.hands;
        hands.reply(reply, &told.encode(), given.as_slice());
        if let Some(cap) = given {
            hands.delete(cap);
        }
    }

    /// Lends another thread what there is for its first call.
    fn lends(
        &mut self,
        now: u64,
        what: Result<(bool, [u32; THREE], Vec<u8>), NoFirst>,
        given: &mut Option<CSlot>,
    ) -> Told {
        let (failed, parts, octets) = match what {
            Ok(there) => there,
            // One that is no reason says that the engine itself is at fault.
            Err(no) => {
                let no = NotFirst::of(no);
                return no.map_or(Told::No(calls::NoNode::NoRoom), Told::First);
            }
        };
        match self.hands.lend(&octets, now) {
            Lent::Here(cap) => {
                *given = Some(cap);
                Told::Lent { failed, parts }
            }
            Lent::Until(at) => {
                self.calls.first_waits(at);
                Told::First(NotFirst::NotYet)
            }
            Lent::Never => Told::No(calls::NoNode::NoRoom),
        }
    }
}
