// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the engine asks of its own node: [`Local`] for what is done at once,
//! and [`Job`] for what may wait.

use alloc::vec::Vec;
use core::fmt::Debug;

use aspis_call::header::ResponseHead;
use idl_rt::{
    cap::Rights,
    error::{Outcome, RpcError},
};

/// What the engine may do to capabilities, messages and memory of its own
/// node. **None of it waits for anybody.**
pub trait Local {
    /// A capability, by its address in the process.
    type Cap: Copy + Eq + Debug;
    /// Where a caller waits for its answer: a reply object. The engine gives
    /// each back once, with [`Local::answer`] or [`Local::forget`].
    type Reply: Copy + Debug;

    /// A value of the kernel's count, from nanoseconds of the engine's.
    fn count_of(&self, now: u64) -> u64;
    /// And back.
    fn time_of(&self, count: u64) -> u64;

    /// Makes a capability of the engine's own endpoint with this badge and
    /// every right, which stays here. None: there is no room.
    fn mint(&mut self, badge: u64) -> Option<Self::Cap>;
    /// Makes a copy with those of `rights` that the capability has.
    fn copy(&mut self, cap: Self::Cap, rights: Rights) -> Option<Self::Cap>;
    /// Takes back every copy of a badge that [`Local::mint`] made, and the
    /// messages that are queued under it, and deletes it.
    fn release(&mut self, kept: Self::Cap);
    /// Deletes one capability.
    fn delete(&mut self, cap: Self::Cap);
    /// Moves a session that a worker has brought to where the engine keeps
    /// its own. None: there is no room, and the worker still has it.
    fn adopt(&mut self, brought: Self::Cap) -> Option<Self::Cap>;
    /// The rights of an endpoint capability. None for anything else.
    fn rights(&mut self, cap: Self::Cap) -> Option<Rights>;

    /// Answers a caller, with a copy of each of `caps`, of which there are 3
    /// at most. True says that the caller has it. False: it was no call, or
    /// nobody waits any more.
    fn answer(&mut self, to: Self::Reply, message: &[u8], caps: &[Self::Cap]) -> bool;
    /// Gives back what no answer goes to.
    fn forget(&mut self, reply: Self::Reply);
    /// Sends one way, if somebody receives there just now.
    fn send(&mut self, on: Self::Cap, message: &[u8]);

    /// Copies octets out of a client's memory object. False: they aren't
    /// there.
    fn fetch(&mut self, from: Self::Cap, offset: u64, out: &mut [u8]) -> bool;
    /// Puts a body into one of the buffers for local clients, and gives a
    /// capability to read it, which is the engine's to delete.
    fn lend(&mut self, body: &[u8], now: u64) -> Lent<Self::Cap>;
    /// The same, into the buffer of a worker's requests. Nobody else uses
    /// it, and its last loan is over.
    fn fill(&mut self, worker: usize, body: &[u8]) -> Option<Self::Cap>;
    /// Copies octets of the long answer that a worker has brought.
    fn read(&mut self, worker: usize, offset: usize, out: &mut [u8]) -> bool;
}

/// What became of a body for a local client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent<C> {
    Here(C),
    /// Every buffer is on loan, the first until this.
    Until(u64),
    /// It can't be done.
    Never,
}

/// Work for a thread that may wait. Its result comes back under its number,
/// late or never.
///
/// **A worker deletes nothing that a job names.** The engine does, once the
/// result is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job<C> {
    pub number: u64,
    /// Which thread: below [`WORKERS`](super::limits::WORKERS).
    pub worker: usize,
    pub what: What<C>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What<C> {
    /// Call a manager with this message, once.
    Call {
        on: C,
        message: Vec<u8>,
        /// What the message names, in its order.
        caps: Vec<Pass<C>>,
        /// The memory object of a body that spilled.
        body: Option<C>,
        /// A value of the kernel's count.
        deadline: u64,
        /// The node that asks. Whatever session comes goes there.
        peer: [u8; 32],
        /// It is a bind.
        bind: bool,
    },
    /// Tell each session's manager that this node uses it from now on.
    Mark {
        caps: Vec<C>,
        peer: [u8; 32],
        deadline: u64,
    },
    /// Make a new badge of each session, with these rights at most.
    Dup {
        caps: Vec<(C, Rights)>,
        deadline: u64,
    },
    /// Close sessions. They may be some that the same worker has just
    /// brought, for which the engine had no room. Those are the worker's to
    /// delete.
    Close { on: Vec<C> },
}

/// A capability for a manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pass<C> {
    pub cap: C,
    /// It is a session of this node's that comes back. The manager gets a new
    /// badge of it, with these rights at most: the export's own stays with
    /// the export, and whoever got that could close it for the other node.
    /// The worker makes the new one, and closes it if nobody took it.
    pub dup: Option<Rights>,
}

/// A [`Job`] is done.
#[derive(Clone, Debug, PartialEq)]
pub struct Done<C> {
    pub end: End<C>,
    /// Sessions that the worker should have closed, and that may still be
    /// open: their managers didn't answer. They are some that the job named,
    /// or the worker's own, which the engine takes ([`Local::adopt`]) before
    /// the worker has its next job.
    pub open: Vec<C>,
}

impl<C> From<End<C>> for Done<C> {
    fn from(end: End<C>) -> Done<C> {
        let open = Vec::new();
        Done { end, open }
    }
}

/// What came of a [`Job`].
#[derive(Clone, Debug, PartialEq)]
pub enum End<C> {
    /// The manager's answer, which can be passed on.
    Answer {
        head: ResponseHead,
        body: Body,
        /// The sessions that came with it, in its order. Their managers know
        /// that another node uses them. The engine takes them
        /// ([`Local::adopt`]) before the worker has its next job.
        sessions: Vec<Brought<C>>,
    },
    /// An error in place of an answer.
    Error {
        outcome: Outcome,
        error: RpcError<'static>,
        /// The session is gone, whoever asks.
        ended: bool,
        /// The manager had run it before, and has taken nothing that came
        /// this time.
        replayed: bool,
    },
    /// What came of a [`What::Mark`]: the first session that can't go.
    Marked { failed: Option<C> },
    /// The new badges, in the job's order, which the engine takes as those of
    /// an answer.
    Dups(Vec<C>),
    /// This one can't be had. The others are closed again.
    NoDup(C),
    /// The manager had it, and nobody knows more.
    Lost,
    /// The sessions are closed, but for those that are still open
    /// ([`Done::open`]).
    Closed,
}

/// A session that a manager gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Brought<C> {
    pub cap: C,
    /// It is one of another node's: its badge of the engine's endpoint. A
    /// worker can't see that by itself, so it asks the engine.
    pub own: Option<u64>,
}

/// The body of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Short(Vec<u8>),
    /// As many octets in the worker's buffer ([`Local::read`]).
    Long(usize),
}
