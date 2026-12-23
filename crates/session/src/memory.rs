// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Memory`], how a process asks the memory server for more memory, and
//! gives it back (ADR 0074, rule 4; `interfaces/aspis/memory/v1.idl`).
//!
//! The server never lets a call wait. When memory is short it answers
//! `exhausted` at once, and says when to ask again. That time is for the
//! whole job, and it ends the sessions of a job that keeps asking sooner. So:
//!
//! - **One thread of a process asks at a time.** The threads share a
//!   [`Lock`], which also keeps the time that the server told. A thread that
//!   finds the lock taken waits for it.
//! - **It asks again as it is told**, at most [`TRIES`] times for each
//!   request. The session never sends a refused call again by itself: it
//!   knows nothing of the time in this interface's own error.
//! - **Each wait ends** at the time that the caller gives, which has no
//!   "never". A caller that is told to wait past that gets its answer at
//!   once.
//!
//! **An answer that is lost** may have done its work. The server knows a
//! piece by its number, takes back the one that nobody got, and gives
//! another. Pages have no number, so a job may then be lent some twice. They
//! are the job's, and its next allocations use them.
//!
//! **A piece that nothing is made from** may be taken back at any time, even
//! one that has just come. So [`Memory::piece`] has its caller make the first
//! object at once, and asks for another piece when that one was dead already.
//!
//! **A process that is a pager too** answers the server through a [`Pager`],
//! which shares the lock's time, and never waits for the lock: whoever has it
//! may be waiting for memory that only the pager can free.
//!
//! A process whose thread dies with the lock has no more use of it: every
//! other thread's request ends at its own time.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aspis_interfaces::aspis::memory::pager::v1::{self as pager, errors as paging};
use aspis_interfaces::aspis::memory::v1::{
    self as memory, errors::Error, methods, types::Level as Shortage,
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, Deadline, Sent, WithCaps},
    error::{CallError, Disposition, ErrorKey, ErrorKind, Outcome, RpcError},
    view::Unknown,
};

use crate::{
    kernel::{Kernel, WaitError, internal},
    session::Session,
    transport::Caller,
};

/// How often one request is made, at most.
pub const TRIES: u8 = 4;

/// The most pages of one request: what the server reclaims for one.
pub const MOST_PAGES: u32 = 1_024;

/// The wait after a refusal that says "later", and not how much later, in
/// nanoseconds: 10 ms.
const LATER: u64 = 10_000_000;

type Client<'a, K> = memory::Client<Session<'a, K>>;
type Failure<'r> = CallError<'r, Error<'r>>;

/// What the threads of a process share to ask for memory, such as in a
/// `static`. There is one for each job-memory session, however many threads
/// use it.
#[derive(Debug, Default)]
pub struct Lock {
    taken: AtomicBool,
    /// The count before which the server wants no call of the job's.
    not_before: AtomicU64,
}

impl Lock {
    pub const fn new() -> Lock {
        Lock {
            taken: AtomicBool::new(false),
            not_before: AtomicU64::new(0),
        }
    }

    /// The server told that count. It never goes back.
    fn told(&self, again: u64) {
        self.not_before.fetch_max(again, Ordering::Relaxed);
    }

    /// Waits for the lock. Each round but the first follows an advance, which
    /// each thread makes once when it lets go.
    fn take<'l, K: Kernel>(
        &'l self,
        kernel: &K,
        freed: CSlot,
        until: u64,
    ) -> Result<Held<'l, K>, NoMemory> {
        while kernel.now() < until {
            // Read first: a thread that lets go after the try below advances
            // it past this.
            let Some(seen) = kernel.count(freed) else {
                return Err(broken());
            };
            if !self.taken.swap(true, Ordering::Acquire) {
                return Ok(Held {
                    lock: self,
                    kernel: kernel.clone(),
                    freed,
                });
            }
            match kernel.wait_count(freed, seen.saturating_add(1), Some(until)) {
                Ok(_) => {}
                Err(WaitError::TimedOut) => break,
                Err(WaitError::Canceled) => return Err(NoMemory::Canceled),
                Err(WaitError::Other) => return Err(broken()),
            }
        }
        Err(NoMemory::TimedOut)
    }
}

/// The lock, while a thread has it.
struct Held<'l, K: Kernel> {
    lock: &'l Lock,
    kernel: K,
    freed: CSlot,
}

impl<K: Kernel> Drop for Held<'_, K> {
    fn drop(&mut self) {
        self.lock.taken.store(false, Ordering::Release);
        // Of one that can't be advanced, the others learn at their own time.
        let _ = self.kernel.advance(self.freed);
    }
}

/// Why a process got no memory, or not what it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoMemory {
    /// The node has too little to lend now, or the job has had its share of
    /// the server's time. The server wants no call of the job's before the
    /// node's count reaches this.
    Exhausted { again: u64 },
    /// The job's limit, or that of a job it is inside, `up` generations
    /// above it.
    AtLimit { up: u8 },
    /// A piece larger than the server has.
    TooLarge,
    /// The job has ended, or is no longer the server's.
    NotRegistered,
    /// Something made from the piece of that number is left.
    PieceInUse,
    /// The caller's time came first. What was asked for may have been lent
    /// all the same.
    TimedOut,
    /// The thread was canceled. The same holds.
    Canceled,
    /// Anything else, such as a server that has gone.
    Failed { outcome: Outcome, key: ErrorKey },
}

/// What the process itself couldn't do.
fn broken() -> NoMemory {
    let e = internal(Outcome::Refused);
    NoMemory::Failed {
        outcome: e.outcome,
        key: e.error.key(),
    }
}

/// Fewer pages than were asked for, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short {
    /// The pages that the server lent before. The job has them.
    pub lent: u32,
    pub why: NoMemory,
}

/// Why [`Memory::piece`] gave no piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPiece<E> {
    /// The server gave none.
    Memory(NoMemory),
    /// The first object couldn't be made, though the piece was there. The
    /// piece has gone back.
    First(E),
}

/// The job's accounts, in pages, and how short of memory the node is
/// (`memory.info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub reserved: u64,
    pub borrowed: u64,
    pub free: u64,
    pub limit: u64,
    pub subtree: u64,
    pub level: Shortage,
}

/// What to do about a call that failed.
enum Next {
    /// Nothing.
    Stop(NoMemory),
    /// Ask again after so many nanoseconds.
    Later(u64),
    /// Ask again at once: it may have run, and nobody knows what came of it.
    Lost(NoMemory),
}

/// A call that failed, in plain values.
struct Refused {
    next: Next,
    /// What to send it again with, when the server may know it.
    sent: Option<Sent>,
}

/// An answer without the capability that it names, which the stub has checked
/// for.
fn lost() -> Refused {
    Refused {
        next: Next::Lost(broken()),
        sent: None,
    }
}

fn refused(e: Failure<'_>) -> Refused {
    let failed = NoMemory::Failed {
        outcome: e.outcome,
        key: match &e.kind {
            ErrorKind::App(e) => e.key(),
            ErrorKind::Rpc(e) => e.key(),
            ErrorKind::Foreign(r) => r.key,
        },
    };
    let ran_nothing = matches!(e.outcome, Outcome::Refused | Outcome::Unreachable);
    let next = match &e.kind {
        ErrorKind::App(Error::Exhausted(d)) => {
            Next::Later(u64::from(d.retry_after_ms).saturating_mul(1_000_000))
        }
        ErrorKind::App(Error::AtLimit(d)) => Next::Stop(NoMemory::AtLimit { up: d.up }),
        ErrorKind::App(Error::TooLarge(_)) => Next::Stop(NoMemory::TooLarge),
        ErrorKind::App(Error::NotRegistered(_)) => Next::Stop(NoMemory::NotRegistered),
        ErrorKind::App(Error::PieceInUse(_)) => Next::Stop(NoMemory::PieceInUse),
        ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => Next::Stop(NoMemory::TimedOut),
        ErrorKind::Rpc(RpcError::Canceled(_)) => Next::Stop(NoMemory::Canceled),
        _ if ran_nothing && e.disposition == Disposition::LATER => {
            let told = e.raw.as_ref().and_then(|r| r.retry_after);
            Next::Later(told.unwrap_or(LATER))
        }
        _ if ran_nothing => Next::Stop(failed),
        _ => Next::Lost(failed),
    };
    Refused { next, sent: e.sent }
}

/// One thread's way to ask for memory (module docs).
#[derive(Debug)]
pub struct Memory<'a, K: Kernel> {
    client: Client<'a, K>,
    caller: Caller<'a, K>,
    lock: &'a Lock,
    freed: CSlot,
}

impl<'a, K: Kernel> Memory<'a, K> {
    /// Over the process's memory session, whose slot the startup block's
    /// MEMORY_ENDPOINT record names, and which stays the process's. `freed`
    /// is an eventcount that every thread may advance and wait for, and that
    /// goes with the lock.
    pub fn new(caller: &Caller<'a, K>, session: CSlot, lock: &'a Lock, freed: CSlot) -> Self {
        let mut channel = Session::borrowed(caller, session, memory::MINOR);
        channel.set_auto_retries(0);
        Memory {
            client: memory::Client { channel },
            caller: caller.clone(),
            lock,
            freed,
        }
    }

    /// Asks for pages, [`MOST_PAGES`] at a time, until the job has been lent
    /// `count` or more, and returns how many it was lent. When the server has
    /// no more, the job keeps what it got.
    pub fn pages(&mut self, count: u32, until: u64) -> Result<u32, Short> {
        let mut lent = 0_u32;
        let mut tries = TRIES;
        while lent < count {
            let ask = (count - lent).min(MOST_PAGES);
            let got = self.ask(until, &mut tries, |client, opts| {
                let unknown_ = Unknown::default();
                let req = methods::pages::Request {
                    count: ask,
                    unknown_,
                };
                client.pages(opts, req).map(|r| r.lent).map_err(refused)
            });
            match got {
                // Each such answer brings the end nearer.
                Ok(n) if n >= ask => {
                    lent = lent.saturating_add(n);
                    tries = TRIES;
                }
                // The server promises not to. It counts as one try of the
                // same request.
                Ok(n) => lent = lent.saturating_add(n),
                Err(why) => return Err(Short { lent, why }),
            }
        }
        Ok(lent)
    }

    /// Asks for a piece of untyped memory of 2^`size_bits` octets, under a
    /// number that no other piece of the job's has, and that no other thread
    /// uses. `first` makes the first object in it, and leaves nothing behind
    /// when it fails. Returns the piece's slot, which is the caller's, and
    /// what `first` gave.
    ///
    /// `first` runs again, with another piece, when the server had taken the
    /// piece back before it.
    pub fn piece<R, E>(
        &mut self,
        number: u32,
        size_bits: u8,
        until: u64,
        mut first: impl FnMut(&CSlot) -> Result<R, E>,
    ) -> Result<(CSlot, R), NoPiece<E>> {
        let mut tries = TRIES;
        loop {
            let slot = self.ask(until, &mut tries, |client, opts| {
                let req = methods::piece::Request {
                    number,
                    size_bits,
                    unknown_: Unknown::default(),
                };
                let WithCaps { reply, mut caps } = client.piece(opts, req).map_err(refused)?;
                caps.take(reply.piece).ok_or_else(lost)
            });
            let slot = slot.map_err(NoPiece::Memory)?;
            let e = match first(&slot) {
                Ok(r) => return Ok((slot, r)),
                Err(e) => e,
            };
            // The kernel empties the slot of a piece that was taken back.
            if self.caller.kernel.identify(slot).is_some() {
                // It is empty again, so if this fails the server still takes
                // it when memory is short.
                let _ = self.release(number, slot, until);
                return Err(NoPiece::First(e));
            }
            self.caller.space.discard(&self.caller.kernel, slot);
            if tries == 0 {
                let again = self.caller.kernel.now();
                return Err(NoPiece::Memory(NoMemory::Exhausted { again }));
            }
        }
    }

    /// Gives the piece of that number back, and its slot to the thread's
    /// space. Nothing made from it is left, and nobody has a copy of its
    /// capability. A piece that the server took back before is gone all the
    /// same. After an error the slot is as it was, but after
    /// [`NoMemory::TimedOut`] and [`NoMemory::Canceled`] it may be empty.
    pub fn release(&mut self, number: u32, slot: CSlot, until: u64) -> Result<(), NoMemory> {
        self.ask(until, &mut { TRIES }, |client, opts| {
            let unknown_ = Unknown::default();
            let req = methods::release::Request { number, unknown_ };
            match client.release(opts, req) {
                Ok(_) => Ok(()),
                Err(e) if matches!(e.app(), Some(Error::NoSuchPiece(_))) => Ok(()),
                Err(e) => Err(refused(e)),
            }
        })?;
        self.caller.space.discard(&self.caller.kernel, slot);
        Ok(())
    }

    /// The job's accounts.
    pub fn info(&mut self, until: u64) -> Result<Info, NoMemory> {
        self.ask(until, &mut { TRIES }, |client, opts| {
            let unknown_ = Unknown::default();
            let r = client.info(opts, methods::info::Request { unknown_ });
            r.map(|r| Info {
                reserved: r.reserved,
                borrowed: r.borrowed,
                free: r.free,
                limit: r.limit,
                subtree: r.subtree,
                level: r.level,
            })
            .map_err(refused)
        })
    }

    /// The node's memory-pressure eventcount, in a slot that is the caller's.
    pub fn pressure(&mut self, until: u64) -> Result<CSlot, NoMemory> {
        self.ask(until, &mut { TRIES }, |client, opts| {
            let unknown_ = Unknown::default();
            let r = client.pressure(opts, methods::pressure::Request { unknown_ });
            let WithCaps { reply, mut caps } = r.map_err(refused)?;
            caps.take(reply.eventcount).ok_or_else(lost)
        })
    }

    /// The job's pager registration capability: a session, whose badge is the
    /// caller's to close.
    pub fn registration(&mut self, until: u64) -> Result<CSlot, NoMemory> {
        self.ask(until, &mut { TRIES }, |client, opts| {
            let unknown_ = Unknown::default();
            let r = client.registration(opts, methods::registration::Request { unknown_ });
            let WithCaps { reply, mut caps } = r.map_err(refused)?;
            caps.take(reply.registration).ok_or_else(lost)
        })
    }

    /// Makes one request, up to `tries` times, which it counts down, with the
    /// lock and as the server says.
    fn ask<R>(
        &mut self,
        until: u64,
        tries: &mut u8,
        mut call: impl FnMut(&mut Client<'a, K>, &CallOptions) -> Result<R, Refused>,
    ) -> Result<R, NoMemory> {
        let k = &self.caller.kernel;
        let held = self.lock.take(k, self.freed, until)?;
        let lock = held.lock;
        let mut opts = CallOptions::new(Deadline::At(until));
        // What a request that has no try left failed with.
        let mut why = NoMemory::Exhausted { again: k.now() };
        while let Some(left) = tries.checked_sub(1) {
            let at = lock.not_before.load(Ordering::Relaxed);
            if at > k.now() {
                if at >= until {
                    return Err(NoMemory::Exhausted { again: at });
                }
                if !k.sleep_until(at) {
                    return Err(NoMemory::Canceled);
                }
            }
            *tries = left;
            let r = match call(&mut self.client, &opts) {
                Ok(r) => return Ok(r),
                Err(r) => r,
            };
            why = match r.next {
                Next::Stop(why) => return Err(why),
                Next::Lost(why) => why,
                Next::Later(ns) => {
                    let wait = self.caller.timing.counts(ns);
                    let again = k.now().saturating_add(wait);
                    lock.told(again);
                    NoMemory::Exhausted { again }
                }
            };
            // The same request: its ID tells the server so.
            opts = match r.sent {
                Some(s) => CallOptions::again(s),
                None => CallOptions::new(Deadline::At(until)),
            };
        }
        Err(why)
    }
}

/// A pager's way to answer the memory server for one job (ADR 0074, rule 7;
/// `interfaces/aspis/memory/pager/v1.idl`), over the job's registration
/// capability, which stays the caller's.
///
/// **It says `done` only when the job may call.** The server draws those
/// calls from the job's share of its time, and needs none of them: it looks
/// at the job's accounts all the same, only later. A busy pager that kept
/// saying `done` after it was told to wait would have the job's sessions
/// ended.
#[derive(Debug)]
pub struct Pager<'a, K: Kernel> {
    client: pager::Client<Session<'a, K>>,
    caller: Caller<'a, K>,
    /// The job's, if this process is that job's own, or one that all of the
    /// process's pagers of that job share.
    lock: &'a Lock,
}

impl<'a, K: Kernel> Pager<'a, K> {
    pub fn new(caller: &Caller<'a, K>, registration: CSlot, lock: &'a Lock) -> Self {
        let mut channel = Session::borrowed(caller, registration, pager::MINOR);
        channel.set_auto_retries(0);
        Pager {
            client: pager::Client { channel },
            caller: caller.clone(),
            lock,
        }
    }

    /// Registers the pager's endpoint, which goes to the server, and returns
    /// the pager's number. It asks again as it is told, up to [`TRIES`]
    /// times. After an error `endpoint` is the caller's still, unless the
    /// outcome is unknown.
    pub fn register(&mut self, endpoint: CSlot, until: u64) -> Result<u32, NoMemory> {
        let k = &self.caller.kernel;
        let mut why = NoMemory::Exhausted { again: k.now() };
        for _ in 0..TRIES {
            let at = self.lock.not_before.load(Ordering::Relaxed);
            if at >= until {
                return Err(NoMemory::Exhausted { again: at });
            }
            if at > k.now() && !k.sleep_until(at) {
                return Err(NoMemory::Canceled);
            }
            let req = pager::methods::register::Request {
                endpoint: CapArg::Move(endpoint),
                unknown_: Unknown::default(),
            };
            let opts = CallOptions::new(Deadline::At(until));
            why = match self.client.register(&opts, req) {
                Ok(r) => return Ok(r.number),
                Err(e) => told(&self.caller, self.lock, &e),
            };
            if !matches!(why, NoMemory::Exhausted { .. }) {
                break;
            }
        }
        Err(why)
    }

    /// Says that the request `ask` is done, unless the job must wait, and
    /// whether the server heard it. It waits for the answer until then.
    pub fn done(&mut self, ask: u64, evicted: u32, until: u64) -> bool {
        if self.lock.not_before.load(Ordering::Relaxed) > self.caller.kernel.now() {
            return false;
        }
        let req = pager::methods::done::Request {
            ask,
            evicted,
            unknown_: Unknown::default(),
        };
        let opts = CallOptions::new(Deadline::At(until));
        match self.client.done(&opts, req) {
            Ok(_) => true,
            Err(e) => {
                told(&self.caller, self.lock, &e);
                false
            }
        }
    }
}

/// What a pager's failed call means. It notes when the job may call again.
fn told<K: Kernel>(
    caller: &Caller<'_, K>,
    lock: &Lock,
    e: &CallError<'_, paging::Error<'_>>,
) -> NoMemory {
    match &e.kind {
        ErrorKind::App(paging::Error::Exhausted(d)) => {
            let wait = u64::from(d.retry_after_ms).saturating_mul(1_000_000);
            let again = caller
                .kernel
                .now()
                .saturating_add(caller.timing.counts(wait));
            lock.told(again);
            NoMemory::Exhausted { again }
        }
        ErrorKind::App(paging::Error::NotRegistered(_)) => NoMemory::NotRegistered,
        ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => NoMemory::TimedOut,
        ErrorKind::Rpc(RpcError::Canceled(_)) => NoMemory::Canceled,
        kind => NoMemory::Failed {
            outcome: e.outcome,
            key: match kind {
                ErrorKind::App(e) => e.key(),
                ErrorKind::Rpc(e) => e.key(),
                ErrorKind::Foreign(r) => r.key,
            },
        },
    }
}
