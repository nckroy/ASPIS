// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calls that the storage server makes.
//!
//! **None of them has the deadline of the client that the server serves.** A
//! thread that serves a request passes that request's deadline on to every
//! call it makes (`aspis_call::ids::resolve`), and here that would be a
//! disaster: a client whose deadline ends in the middle of a commit would
//! cut a write short, and the store takes a write whose outcome isn't known
//! for a failed disk. So one client in a hurry could stop the volume for
//! everybody. A request whose client has given up runs to its end all the
//! same.
//!
//! So every outgoing call goes through [`apart`], with a limit of the
//! server's own. `Deadline::Detached` isn't enough: a bind takes an
//! [`Until`], which would be brought forward.

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::block::v1::{self as block, errors::Error, methods};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, ErrorKind, RpcError},
    view::Unknown,
};

use crate::{
    disk::{BlockSession, Failed, Info, Opened, Serial},
    start::PATIENCE_MS,
};

/// How long one operation of the store on the disk may take, whatever it
/// needs: an `info`, the request, and if need be a bind, an `open`, the map
/// and the request again. In milliseconds, as are all of these.
pub const OPERATION_MS: u64 = 20_000;
/// How long the driver may take for one request: a flush, and then a reset
/// (`aspis_driver::blk::LONGEST_MS`).
pub const DRIVER_LONGEST_MS: u64 = 16_000;
/// What the session's end may take besides, for one that is given up and one
/// that won't do: a close is the protocol's own call, with a limit of its
/// own of 1 s ([`Timing::close`]).
pub const CLOSES_MS: u64 = 2_000;
/// A call to the entropy service at the start, in the wait after a signaled
/// restore, and for the seed that a shutdown keeps.
pub const START_ENTROPY_MS: u64 = 10_000;
/// The exchange of the persisted seed at the start, both halves together.
pub const SEED_MS: u64 = 5_000;
/// All calls to the entropy service of one turn, while the store runs, but
/// for the wait after a signaled restore.
pub const ENTROPY_MS: u64 = 1_000;
/// A call to the memory server that matters: the registration as a pager. A
/// `done` gets far less, since the same thread serves the page requests, and
/// the memory server looks at the job's accounts without one.
pub const MEMORY_MS: u64 = 5_000;
/// A call to the root server.
pub const ROOT_MS: u64 = 5_000;
/// The longest that the server may be away from its endpoint in one turn.
pub const LONGEST_TURN_MS: u64 = 45_000;
/// How long the server waits for a new number prefix after a signaled
/// restore.
pub const HOLD_MS: u64 = 10_000;
/// `ready_within_ms` in the manifest's row of the storage server. The root
/// server ends a manager that doesn't answer one of its calls in this time.
pub const READY_WITHIN_MS: u64 = 60_000;
/// How long a page fetch waits for its pager.
pub const FETCH_MS: u64 = 60_000;

const _: () = {
    assert!(DRIVER_LONGEST_MS < OPERATION_MS - CLOSES_MS);
    assert!(LONGEST_TURN_MS + HOLD_MS < READY_WITHIN_MS);
    assert!(LONGEST_TURN_MS + HOLD_MS < FETCH_MS);
    assert!(OPERATION_MS < LONGEST_TURN_MS);
};

// A start that waits as long as it may for random numbers, whose disk then is
// as slow as it may be in one operation, and whose seed isn't taken, is ready
// in time. The last two are what a call may take over its limit: the ends of
// sessions, and a look at the signs of the entropy service. The gate isn't
// here: the root server waits for it before it starts the server.
const _: () = assert!(
    PATIENCE_MS + OPERATION_MS + SEED_MS + CLOSES_MS + ENTROPY_MS < READY_WITHIN_MS,
    "a start can take longer than the root server waits for it"
);

/// When the time for one call, or for several that share it, is over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limit(u64);

impl Limit {
    /// So many milliseconds from now.
    pub fn after(kernel: &impl Kernel, timing: &Timing, ms: u64) -> Self {
        let counts = timing.counts(ms.saturating_mul(1_000_000));
        Self(kernel.now().saturating_add(counts))
    }

    /// The node's virtual count at which it is over.
    pub const fn count(self) -> u64 {
        self.0
    }

    /// Whether it is over.
    pub fn is_over(self, kernel: &impl Kernel) -> bool {
        kernel.now() >= self.0
    }
}

/// Makes a call of the server's own, with this limit and no other: for as
/// long as `call` runs, the thread serves no request (module docs).
///
/// Every outgoing call of the server goes through here, a session's drop
/// included.
pub fn apart<K: Kernel, R>(kernel: &K, limit: Limit, call: impl FnOnce(Until) -> R) -> R {
    let _serving = kernel.serve(None);
    call(Until::At(limit.0))
}

/// What only the program can do with the driver's buffer: map it, and copy
/// through the mapping.
pub trait Buffers {
    /// A mapping of a buffer.
    type Buffer;

    /// Maps the first page of the memory object in `memory` to read and
    /// write. None: it can't.
    fn map(&mut self, memory: CSlot) -> Option<Self::Buffer>;

    /// Copies out of the start of the buffer. False when it is too short.
    fn copy_out(&mut self, buffer: &Self::Buffer, into: &mut [u8]) -> bool;

    /// Copies to the start of the buffer. False when it is too short.
    fn copy_in(&mut self, buffer: &Self::Buffer, from: &[u8]) -> bool;

    /// Ends the mapping, which may be gone already.
    fn unmap(&mut self, buffer: Self::Buffer);
}

/// A session with the disk's driver, bound with a grant on `aspis.block/1`,
/// and its buffer.
#[derive(Debug)]
pub struct Driver<'a, K: Kernel, B: Buffers> {
    caller: Caller<'a, K>,
    grant: CSlot,
    buffers: B,
    /// It asks for the group `write` too.
    writes: bool,
    /// What its session is called at the driver.
    label: &'static str,
    limit: Limit,
    client: Option<block::Client<Session<'a, K>>>,
    /// The buffer's capability, in a slot of the server's, and its mapping.
    buffer: Option<(CSlot, B::Buffer)>,
}

impl<'a, K: Kernel, B: Buffers> Driver<'a, K, B> {
    /// Over the grant in this slot, which stays the caller's. It calls
    /// nobody yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, buffers: B) -> Self {
        Self {
            limit: Limit(caller.kernel.now()),
            caller: caller.clone(),
            grant,
            buffers,
            writes: true,
            label: "storage",
            client: None,
            buffer: None,
        }
    }

    /// The same to read alone, over a grant that allows no more: for the unlock
    /// service (ADR 0110).
    pub fn reading(caller: &Caller<'a, K>, grant: CSlot, buffers: B) -> Self {
        let mut driver = Self::new(caller, grant, buffers);
        (driver.writes, driver.label) = (false, "unlock");
        driver
    }

    /// The same to write too, for a client of this name that isn't the storage
    /// server.
    pub fn named(caller: &Caller<'a, K>, grant: CSlot, buffers: B, label: &'static str) -> Self {
        let mut driver = Self::new(caller, grant, buffers);
        driver.label = label;
        driver
    }

    /// Gives up the session and its buffer.
    fn give_up(&mut self) {
        if let Some((memory, buffer)) = self.buffer.take() {
            self.buffers.unmap(buffer);
            self.caller.space.discard(&self.caller.kernel, memory);
        }
        // It ends with a close, which has the protocol's limit.
        let client = self.client.take();
        apart(&self.caller.kernel, self.limit, |_| drop(client));
    }

    /// A request on the session.
    fn ask<R>(
        &mut self,
        f: impl FnOnce(&mut block::Client<Session<'a, K>>, &CallOptions) -> Result<R, Failed>,
    ) -> Result<R, Failed> {
        let client = self.client.as_mut().ok_or(Failed::Lost)?;
        let kernel = &self.caller.kernel;
        let r = apart(kernel, self.limit, |until| {
            f(client, &CallOptions::new(until.deadline()))
        });
        in_time(kernel, self.limit, r)
    }

    fn bind(&mut self) -> Result<(), Failed> {
        let groups = ["read".into(), "write".into()];
        let groups = match self.writes {
            true => &groups[..],
            false => &groups[..1],
        };
        let want = Want {
            groups: Some(groups),
            ..Want::all(&block::META, self.label)
        };
        let kernel = &self.caller.kernel;
        let r = apart(kernel, self.limit, |until| {
            let mut binder = Binder::new(&self.caller, self.grant);
            let bound = binder.bind(&want, until);
            bound.map_err(|_| Failed::Lost)
        });
        let channel = in_time(kernel, self.limit, r)?;
        self.client = Some(block::Client { channel });
        Ok(())
    }

    fn open(&mut self) -> Result<u32, Failed> {
        let (memory, size) = self.ask(|c, opts| {
            let req = methods::open::Request {
                unknown_: Unknown::default(),
            };
            let WithCaps { reply, mut caps } = c.open(opts, req).map_err(|e| why(&e))?;
            let memory = caps.take(reply.buffer).ok_or(Failed::Lost)?;
            Ok((memory, reply.size))
        })?;
        match self.buffers.map(memory) {
            Some(buffer) => {
                self.buffer = Some((memory, buffer));
                Ok(size)
            }
            None => {
                self.caller.space.discard(&self.caller.kernel, memory);
                Err(Failed::Lost)
            }
        }
    }
}

/// What a failure is, which came at or after the limit or before it.
fn in_time<R>(kernel: &impl Kernel, limit: Limit, r: Result<R, Failed>) -> Result<R, Failed> {
    match r {
        Err(Failed::Lost) if limit.is_over(kernel) => Err(Failed::Late),
        r => r,
    }
}

/// What a request's error says. Any but the interface's own leaves the
/// outcome unknown, or says that the session is gone.
fn why(e: &CallError<'_, Error<'_>>) -> Failed {
    match e.app() {
        Some(Error::DeviceFailed(d)) => Failed::Device { all: d.all },
        Some(Error::OutOfRange(_)) => Failed::OutOfRange,
        Some(Error::ReadOnly(_)) => Failed::ReadOnly,
        _ => Failed::Lost,
    }
}

impl<K: Kernel, B: Buffers> BlockSession for Driver<'_, K, B> {
    fn begin(&mut self) {
        let Caller { kernel, timing, .. } = &self.caller;
        self.limit = Limit::after(kernel, timing, OPERATION_MS - CLOSES_MS);
    }

    fn connect(&mut self) -> Result<Opened, Failed> {
        self.give_up();
        self.bind()?;
        let buffer = self.open()?;
        let info = self.info()?;
        Ok(Opened { info, buffer })
    }

    fn info(&mut self) -> Result<Info, Failed> {
        self.ask(|c, opts| {
            let req = methods::info::Request {
                unknown_: Unknown::default(),
            };
            let i = c.info(opts, req).map_err(|e| why(&e))?;
            Ok(Info {
                sectors: i.sectors,
                max_sectors: i.max_sectors,
                read_only: i.read_only,
                open: i.open,
            })
        })
    }

    fn read(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        self.ask(|c, opts| {
            let req = methods::read::Request {
                sector,
                sectors,
                offset: 0,
                unknown_: Unknown::default(),
            };
            c.read(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn write(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        self.ask(|c, opts| {
            let req = methods::write::Request {
                sector,
                sectors,
                offset: 0,
                unknown_: Unknown::default(),
            };
            c.write(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn flush(&mut self) -> Result<(), Failed> {
        self.ask(|c, opts| {
            let req = methods::flush::Request {
                unknown_: Unknown::default(),
            };
            c.flush(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn serial(&mut self) -> Result<Option<Serial>, Failed> {
        self.ask(|c, opts| {
            let req = methods::serial::Request {
                unknown_: Unknown::default(),
            };
            match c.serial(opts, req) {
                // The interface has no longer one, so a longer one is no answer.
                Ok(got) => got.serial.map_or(Ok(None), |octets| {
                    let serial = Serial::from_slice(&octets);
                    serial.map(Some).ok_or(Failed::Device { all: false })
                }),
                Err(e) => match e.kind {
                    ErrorKind::Rpc(RpcError::NoSuchMethod(_) | RpcError::MethodNotGranted(_)) => {
                        Ok(None)
                    }
                    // The session is still there, and what was written on it
                    // too. A question without an answer is no loss.
                    ErrorKind::Rpc(RpcError::DeadlinePassed(_)) => Err(Failed::Late),
                    ErrorKind::Rpc(
                        RpcError::Canceled(_)
                        | RpcError::Overloaded(_)
                        | RpcError::NoMemory(_)
                        | RpcError::ResourceLimit(_)
                        | RpcError::Internal(_),
                    ) => Err(Failed::Device { all: false }),
                    _ => Err(why(&e)),
                },
            }
        })
    }

    fn copy_out(&mut self, into: &mut [u8]) -> Result<(), Failed> {
        let (_, buffer) = self.buffer.as_ref().ok_or(Failed::Lost)?;
        let done = self.buffers.copy_out(buffer, into);
        done.then_some(()).ok_or(Failed::Lost)
    }

    fn copy_in(&mut self, from: &[u8]) -> Result<(), Failed> {
        let (_, buffer) = self.buffer.as_ref().ok_or(Failed::Lost)?;
        let done = self.buffers.copy_in(buffer, from);
        done.then_some(()).ok_or(Failed::Lost)
    }
}

impl<K: Kernel, B: Buffers> Drop for Driver<'_, K, B> {
    fn drop(&mut self) {
        self.give_up();
    }
}
