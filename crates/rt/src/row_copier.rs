// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A thread that copies rows out of somebody else's pages with plain loads,
//! and may fault (ADR 0080; kernel specification, "Fault delivery").
//!
//! A server that reads a client's memory through a mapping takes a fault when
//! the client takes the memory away. The kernel's `read_memory` answers with
//! an error instead, but takes a call for each 512 octets, which is too slow
//! for a picture. So a [`RowCopier`] has a thread of its own for the loads:
//! where one faults, the server hears of it, and goes on.
//!
//! **One endpoint, one wait.** The thread calls the copier's endpoint when it
//! has nothing to do, and the reply is its next order. Its faults come to the
//! same endpoint, on another badge. So whoever orders a copy answers the last
//! message and receives the next in one kernel call, and that is either
//! "done" or the fault. There is no second wait, and nothing is polled.
//!
//! **After a fault the same thread starts again.** Its registers are written
//! anew, and the answer to the fault then has it run from its entry. No thread
//! is made for that, so a client that has every copy fail costs its server
//! nothing that lasts: the memory, the slots and the addresses of a thread
//! never come back.
//!
//! **Why this is safe.** [`RowCopier::copy`] borrows both windows, and
//! returns only when the thread waits for its next order again. So nothing is
//! unmapped, or mapped in its place, under a copy, and no octet of a copy
//! that has ended is written later. What the loads find is copied and never
//! looked at. Where the kernel's answers are none that can be, the thread is
//! suspended before the call returns, and never gets another order.
//!
//! **How long a copy takes** is bounded by its rows and by the thread's
//! budget. No load waits: the pages are mapped with a fetch timeout of 0
//! ([`Theirs::map_to_load`]), so one that isn't there is a fault at once.
//!
//! The thread's scheduling context is configured by whoever holds scheduling
//! control for its core, as for every thread ([`crate::thread`]).

use aspis_interfaces::aspis::kernel::{
    cnode::v1 as cnode, endpoint::v1 as endpoint, thread::v1 as thread,
};
use idl_rt::error::CallError;
use idl_rt::kernel::{Bytes, Slot};

use crate::kernel::{CNode, Endpoint, SchedContext};
use crate::slots::{CSlot, Slots};
use crate::thread::{BuildError, Builder, Made};
use crate::untyped::{AllocError, Object, Pool};
use crate::window::{Area, Rows, Rw, Theirs, copy_rows};

/// The thread's stack: a few messages of the kernel's longest.
const STACK: u64 = 16 << 10;

/// The badge that "done" comes on, and that of the thread's faults.
const DONE: u64 = 1;
const FAULTS: u64 = 2;

/// Why there is no copier. What was made before that stays, so this is for a
/// program that ends then.
#[derive(Clone, Debug, PartialEq)]
pub enum NotMade {
    NoSlots,
    /// The endpoint or the reply object.
    Object(AllocError),
    /// The endpoint's two badged capabilities.
    Badge(CallError<'static, cnode::errors::Error<'static>>),
    Thread(BuildError),
    /// The thread doesn't take the endpoint for its faults, or doesn't start.
    Start(CallError<'static, thread::errors::Error<'static>>),
    /// It started, and then didn't say that it waits.
    Silent,
}

/// Why a copy ended before its end. Some of the rows may be copied, but for
/// [`Stopped::Outside`].
#[derive(Clone, Debug, PartialEq)]
pub enum Stopped {
    /// A row isn't inside both windows, or the first isn't one to load from
    /// ([`Theirs::map_to_load`]). Nothing was copied.
    Outside,
    /// The thread faulted, and waits for its next order again. This is the
    /// kernel's message (`aspis.kernel.fault`), which says why and where.
    Fault(Bytes<960>),
    /// The kernel gave an answer that none of this explains, now or earlier.
    /// The thread is suspended, and copies nothing more.
    Broken,
}

/// Where the thread is between two calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// It has never run.
    New,
    /// In its call, whose reply is its next order.
    Waits,
    /// Suspended, for good.
    Broken,
}

/// What came to the endpoint.
enum Heard {
    Done,
    Fault(Bytes<960>),
}

/// The thread, its endpoint, and the reply object that holds its call (module
/// docs).
#[derive(Debug)]
pub struct RowCopier {
    made: Made,
    endpoint: Endpoint,
    /// The endpoint's capability that the thread calls.
    done: CSlot,
    reply: CSlot,
    state: State,
}

impl RowCopier {
    /// A builder's thread, of a small stack that is all there from the start,
    /// made inside `area`, whose first pages are its window for good. The
    /// caller has its scheduling context configured, and then starts it.
    pub fn make<const N: usize>(
        builder: Builder,
        area: Area,
        pool: &mut Pool<N>,
        slots: &mut Slots,
    ) -> Result<RowCopier, NotMade> {
        let mut slot = || slots.alloc().ok_or(NotMade::NoSlots);
        let (own, done, faults, reply) = (slot()?, slot()?, slot()?, slot()?);
        for (what, to) in [(Object::Endpoint, own), (Object::Reply, reply)] {
            pool.retype(what, 1, &to).map_err(NotMade::Object)?;
        }
        // What a caller and a fault endpoint need, and no more.
        let rights = cnode::types::Rights(
            cnode::types::Rights::WRITE.0 | cnode::types::Rights::GRANT_REPLY.0,
        );
        for (to, badge) in [(done, DONE), (faults, FAULTS)] {
            let node = CNode::from(Slot(to.root));
            cnode::Calls::mint(&node, to.index, to.depth, own.name(), rights, badge)
                .map_err(NotMade::Badge)?;
        }
        let made = RowCopier::builder(builder)
            .make_in(area, pool, slots, run, done.address)
            .map_err(NotMade::Thread)?;
        let role = thread::types::EndpointRole::FAULT;
        thread::Calls::set_endpoint(&made.thread, role, Some(Slot(faults.address)))
            .map_err(NotMade::Start)?;
        Ok(RowCopier {
            made,
            endpoint: Endpoint::from(Slot(own.address)),
            done,
            reply,
            state: State::New,
        })
    }

    /// The pages of the area that [`RowCopier::make`] needs with this builder.
    pub fn pages(builder: Builder) -> Result<u64, BuildError> {
        Ok(RowCopier::builder(builder).span()?.div_ceil(4096))
    }

    fn builder(builder: Builder) -> Builder {
        builder.stack(STACK).resident()
    }

    /// The thread's scheduling context, which isn't configured yet.
    pub fn context(&self) -> SchedContext {
        self.made.sc
    }

    /// Lets the thread run, once its context is configured, and returns when
    /// it waits for its first order.
    pub fn start(&mut self) -> Result<(), NotMade> {
        if self.state != State::New {
            return Err(NotMade::Silent);
        }
        self.made.bind_and_resume().map_err(NotMade::Start)?;
        let d = endpoint::Calls::recv(&self.endpoint, Slot(self.reply.address), &[], None);
        match self.heard(d.ok()) {
            Ok(Heard::Done) => {
                self.state = State::Waits;
                Ok(())
            }
            _ => {
                self.give_up();
                Err(NotMade::Silent)
            }
        }
    }

    /// Copies rows from the one window to the other, and returns when the
    /// thread waits again, whatever became of the copy (module docs).
    pub fn copy(&mut self, from: &Theirs, to: &Rw, rows: &Rows) -> Result<(), Stopped> {
        let there = from.to_load(rows, to).ok_or(Stopped::Outside)?;
        match self.go_on(&message(&there))? {
            Heard::Done => Ok(()),
            Heard::Fault(why) => {
                self.start_over()?;
                Err(Stopped::Fault(why))
            }
        }
    }

    /// Answers what the thread's last message was, with its next order, and
    /// takes its next one.
    fn go_on(&mut self, answer: &endpoint::plain::Message) -> Result<Heard, Stopped> {
        if self.state != State::Waits {
            return Err(Stopped::Broken);
        }
        let reply = Slot(self.reply.address);
        let d = endpoint::Calls::reply_recv(&self.endpoint, reply, answer, &[], None);
        self.heard(d.ok())
    }

    /// Has the thread, which stands at a fault, start again.
    fn start_over(&mut self) -> Result<(), Stopped> {
        let registers = self.made.at_entry(run, self.done.address);
        if thread::Calls::write_registers(&self.made.thread, &registers).is_err() {
            return Err(self.give_up());
        }
        match self.go_on(&endpoint::plain::Message::default())? {
            Heard::Done => Ok(()),
            // It can't have come to a load.
            Heard::Fault(_) => Err(self.give_up()),
        }
    }

    fn heard(&mut self, d: Option<endpoint::plain::Delivery>) -> Result<Heard, Stopped> {
        match d {
            Some(d) if !d.advance && d.badge == DONE => Ok(Heard::Done),
            Some(d) if !d.advance && d.badge == FAULTS => Ok(Heard::Fault(d.data)),
            _ => Err(self.give_up()),
        }
    }

    /// Stops the thread for good. Where even that fails, the process ends: the
    /// thread might write into a window that is something else's by then.
    fn give_up(&mut self) -> Stopped {
        self.state = State::Broken;
        if thread::Calls::suspend(&self.made.thread).is_err() {
            end();
        }
        Stopped::Broken
    }
}

/// An order as a message: the rows' six numbers.
fn message(rows: &Rows) -> endpoint::plain::Message {
    let mut octets = [0; 48];
    let r = rows;
    let numbers = [r.from, r.from_stride, r.to, r.to_stride, r.octets, r.count];
    for (to, n) in octets.as_chunks_mut::<8>().0.iter_mut().zip(numbers) {
        *to = n.to_le_bytes();
    }
    endpoint::plain::Message {
        label: 0,
        data: Bytes::from_slice(&octets).unwrap_or_default(),
        ..endpoint::plain::Message::default()
    }
}

/// The rows of an order.
fn order(message: &[u8]) -> Option<Rows> {
    let (numbers, []) = message.as_chunks::<8>() else {
        return None;
    };
    let numbers: &[[u8; 8]; 6] = numbers.try_into().ok()?;
    let [from, from_stride, to, to_stride, octets, count] = numbers.map(u64::from_le_bytes);
    Some(Rows {
        from,
        from_stride,
        to,
        to_stride,
        octets,
        count,
    })
}

/// Does what an order says.
///
/// # Safety
///
/// `message` is one that a [`RowCopier`] sent its thread, which hasn't
/// received anything since. So the rows' addresses lie inside two windows
/// that [`RowCopier::copy`] borrows until this is done, or until the thread
/// has stopped at a fault.
unsafe fn obey(message: &[u8]) -> bool {
    let order = order(message);
    if let Some(rows) = &order {
        // SAFETY: the caller's promise. A fault ends in `start_over`, and
        // so never runs on from its load.
        unsafe { copy_rows(rows) };
    }
    order.is_some()
}

/// What the thread does with an order, for a host, whose backend plays the
/// thread: there is no other one.
///
/// # Safety
///
/// `message` is one that [`RowCopier::copy`] has just sent, in the call that
/// the backend answers now.
#[cfg(not(target_os = "none"))]
pub unsafe fn obeyed(message: &[u8]) -> bool {
    // SAFETY: the caller's promise.
    unsafe { obey(message) }
}

/// The thread.
extern "C" fn run(done: u64) -> ! {
    let done = Endpoint::from(Slot(done));
    let nothing = endpoint::plain::Message::default();
    loop {
        // An error here is a kernel object gone, or a debugger's doing. No
        // order came with it, so there is none to follow.
        let Ok(d) = endpoint::Calls::call(&done, &nothing, &[], None) else {
            end();
        };
        // SAFETY: only the copier holds the reply object of this call, and it
        // answers with an order alone.
        if !unsafe { obey(d.data.as_slice()) } {
            end();
        }
    }
}

/// Ends the process. From the thread itself this is a fault, which its copier
/// gets.
fn end() -> ! {
    #[cfg(target_os = "none")]
    crate::exit::exit(crate::exit::PANIC);
    #[cfg(not(target_os = "none"))]
    std::process::abort();
}
