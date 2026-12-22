// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Kernel objects as typed handles, and what a call returns (ADR 0059,
//! rule 1; ADR 0065, rules 5 and 8; kernel specification K30).
//!
//! **Handles.** [`Object<N>`] is a capability address in the caller's
//! space, typed by the ADR 0070 number `N` of the `[kernel]` interface
//! whose `Calls` it implements: `Object<0x0103>`, or [`Eventcount`], is an
//! eventcount's. A `[static]` method, such as `thread/yield` or the
//! clock's, is an associated function of the handle type. The kernel
//! checks every capability: a handle is only a name.
//!
//! **Errors.** A function's return word (`aspis_kil_format::word`)
//! becomes a `CallError`:
//!
//! - the interface's own error, with the outcome its IDL gives
//!   (`[refused]` or failed) and its disposition (`retry(...)`), and
//!   detail from the result words where the method carries some
//!   (`interrupt_control/its_setup`'s `need_bits`). An own error with the
//!   delivered bit had run, or changed something, before it ended, as a
//!   `cnode/copy_table` refused partway has (`kinterface::copy`): one its
//!   IDL declares `[refused]` is failed instead, with no retry, since
//!   refused promises that nothing ran (ADR 0065, rule 5);
//! - an `aspis.rpc` error, unreachable before delivery, indeterminate when
//!   the delivered bit is set (ADR 0065, rules 5 and 8); `indeterminate`
//!   itself is always indeterminate;
//! - a word no library writes is `aspis.rpc`'s `internal`, indeterminate.
//!
//! The runtime makes some errors itself, with no call ([`Local`]).

use aspis_kil_format::word::{self, Space};
use idl_rt::error::{AppError, CallError, Disposition, ErrorKind, Outcome};
use idl_rt::kernel::{Malformed, Overflow, Slot, Words, buffer};
use idl_rt::rpc::v1::errors::{Error as RpcError, detail};
use idl_rt::rpc::v1::types::{IndeterminateCause, SessionEnd};

use crate::buffer::Page;

/// A capability address in the caller's space, of the kernel object whose
/// `[kernel]` interface has ADR 0070 number `I` (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Object<const I: u16>(pub u64);

impl<const I: u16> Object<I> {
    /// The interface's ADR 0070 number.
    pub const INTERFACE: u16 = I;

    /// The capability address.
    pub const fn address(self) -> u64 {
        self.0
    }

    /// The same address as a slot of this kind, as another call takes it.
    pub const fn slot(self) -> Slot<I> {
        Slot(self.0)
    }
}

impl<const I: u16> From<Slot<I>> for Object<I> {
    fn from(s: Slot<I>) -> Self {
        Object(s.0)
    }
}

use aspis_object_id::well_known as wk;

pub type Endpoint = Object<{ wk::KERNEL_ENDPOINT }>;
pub type Reply = Object<{ wk::KERNEL_REPLY }>;
pub type WaitSet = Object<{ wk::KERNEL_WAIT_SET }>;
pub type Eventcount = Object<{ wk::KERNEL_EVENTCOUNT }>;
pub type Thread = Object<{ wk::KERNEL_THREAD }>;
pub type SchedContext = Object<{ wk::KERNEL_SCHED_CONTEXT }>;
pub type SchedControl = Object<{ wk::KERNEL_SCHED_CONTROL }>;
pub type CNode = Object<{ wk::KERNEL_CNODE }>;
pub type Untyped = Object<{ wk::KERNEL_UNTYPED }>;
pub type AddressSpace = Object<{ wk::KERNEL_ADDRESS_SPACE }>;
pub type Memory = Object<{ wk::KERNEL_MEMORY }>;
pub type PagerObject = Object<{ wk::KERNEL_PAGER_OBJECT }>;
pub type Job = Object<{ wk::KERNEL_JOB }>;
pub type InterruptControl = Object<{ wk::KERNEL_INTERRUPT_CONTROL }>;
pub type InterruptHandler = Object<{ wk::KERNEL_INTERRUPT_HANDLER }>;
pub type ItsDevice = Object<{ wk::KERNEL_ITS_DEVICE }>;
pub type LogRing = Object<{ wk::KERNEL_LOG_RING }>;
/// Who draws on the firmware's framebuffer (ADR 0042, rule 6): a display
/// driver's.
pub type BootFramebuffer = Object<{ wk::KERNEL_BOOT_FRAMEBUFFER }>;
pub type DeviceMemory = Object<{ wk::KERNEL_DEVICE_MEMORY }>;
pub type JobMemory = Object<{ wk::KERNEL_JOB_MEMORY }>;
/// The clock names no object: its methods are all `[static]`.
pub type Clock = Object<{ wk::KERNEL_CLOCK }>;
/// A device, or device control: `info` says which (ADR 0075, rule 3).
pub type Device = Object<{ wk::KERNEL_DEVICE }>;
/// The root server's alone: other programs ask it, through `aspis.root`
/// (ADR 0081, rule 1).
pub type Power = Object<{ wk::KERNEL_POWER }>;

/// An error the runtime makes with no call to the library, or about what
/// a call returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Local {
    /// The library lacks the interface's major: `version_unsupported`,
    /// refused.
    VersionUnsupported { interface: u16 },
    /// The library lacks the method: `no_such_method`, refused.
    NoSuchMethod { method: u16, minor: u16 },
    /// The thread has no IPC buffer, and the method needs one:
    /// `internal`, unreachable.
    NoBuffer,
    /// A value too large for the call (a sequence past its bound, more
    /// than three receive slots, a label past 48 bits): `malformed`,
    /// refused.
    Overflow,
    /// A result the runtime can't decode: `internal`, indeterminate, since
    /// the call ran.
    Malformed,
    /// No root CNode is recorded (`crate::cspace::install_root`):
    /// `internal`, unreachable.
    NoRoot,
}

impl From<Overflow> for Local {
    fn from(_: Overflow) -> Local {
        Local::Overflow
    }
}

impl From<Malformed> for Local {
    fn from(_: Malformed) -> Local {
        Local::Malformed
    }
}

/// `aspis.rpc`'s `internal`.
fn internal() -> RpcError<'static> {
    RpcError::Internal(detail::Internal {
        unknown_: Default::default(),
    })
}

/// The `CallError` of a [`Local`].
pub(crate) fn local<E>(l: Local) -> CallError<'static, E> {
    let (outcome, e) = match l {
        Local::VersionUnsupported { interface } => (
            Outcome::Refused,
            RpcError::VersionUnsupported(detail::VersionUnsupported {
                served: idl_rt::view::Seq::Slice(crate::library::served(interface)),
                unknown_: Default::default(),
            }),
        ),
        Local::NoSuchMethod { method, minor } => (
            Outcome::Refused,
            RpcError::NoSuchMethod(detail::NoSuchMethod {
                method,
                session_minor: minor,
                since_minor: None,
                unknown_: Default::default(),
            }),
        ),
        Local::Overflow => (
            Outcome::Refused,
            RpcError::Malformed(detail::Malformed {
                unknown_: Default::default(),
            }),
        ),
        Local::NoBuffer | Local::NoRoot => (Outcome::Unreachable, internal()),
        Local::Malformed => (Outcome::Indeterminate, internal()),
    };
    CallError::local(outcome, e)
}

/// An `aspis.rpc` error the library returned, by its code and its one
/// enum detail (`aspis_kil_format::word::Error::detail`).
fn rpc(code: u16, detail_value: u8) -> RpcError<'static> {
    let u = Default::default;
    match code {
        word::rpc::SESSION_ENDED => RpcError::SessionEnded(detail::SessionEnded {
            reason: SessionEnd(detail_value),
            unknown_: u(),
        }),
        word::rpc::DEADLINE_PASSED => {
            RpcError::DeadlinePassed(detail::DeadlinePassed { unknown_: u() })
        }
        word::rpc::CANCELED => RpcError::Canceled(detail::Canceled { unknown_: u() }),
        word::rpc::INDETERMINATE => RpcError::Indeterminate(detail::Indeterminate {
            cause: IndeterminateCause(detail_value),
            unknown_: u(),
        }),
        word::rpc::INTERNAL => internal(),
        c => RpcError::Unknown_ {
            code: c,
            detail: idl_rt::view::Bytes::Borrowed(&[]),
        },
    }
}

/// The `CallError` of a nonzero return word `w`: `own` makes the
/// interface's own error from its code (module docs).
pub(crate) fn fail<E: AppError>(w: u64, own: impl FnOnce(u16) -> E) -> CallError<'static, E> {
    match word::decode(w) {
        Ok(Some(e)) if e.space == Space::Own => {
            let app = own(e.code);
            let (outcome, disposition) = match app.outcome() {
                Outcome::Refused if e.delivered => (Outcome::Failed, Disposition::NONE),
                o => (o, app.disposition()),
            };
            CallError {
                outcome,
                disposition,
                kind: ErrorKind::App(app),
                raw: None,
                sent: None,
            }
        }
        Ok(Some(e)) => {
            let r = rpc(e.code, e.detail);
            let outcome = if e.delivered || e.code == word::rpc::INDETERMINATE {
                Outcome::Indeterminate
            } else {
                Outcome::Unreachable
            };
            CallError::local(outcome, r)
        }
        // 0 is success, which no caller passes; anything else here is a
        // word no library writes.
        Ok(None) | Err(_) => local(Local::Malformed),
    }
}

/// A one-word result from its word: a word past its type's width is
/// [`Local::Malformed`].
pub(crate) fn result<T: Words, E>(w: u64) -> Result<T, CallError<'static, E>> {
    idl_rt::kernel::from_word(w).map_err(|_| local(Local::Malformed))
}

/// An error's detail field from its result word, or its default when the
/// word doesn't fit it. The generated glue uses it for a detail field that
/// isn't optional; no `[kernel]` interface has one yet.
#[allow(dead_code)]
pub(crate) fn detail<T: Words + Default>(w: u64) -> T {
    idl_rt::kernel::from_word(w).unwrap_or_default()
}

/// An optional detail field from its result word: 0 for absent.
pub(crate) fn detail_opt<T: Words>(w: u64) -> Option<T> {
    if w == 0 {
        return None;
    }
    idl_rt::kernel::from_word(w).ok()
}

/// Encodes a request's buffer-borne value with `encode` into a local copy
/// of the message area's room, and copies it into the buffer from its
/// buffer words (K28).
pub(crate) fn put_buffer(
    page: Page,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, Overflow>,
) -> Result<(), Local> {
    let mut area = [0u8; buffer::ROOM];
    let n = encode(&mut area)?;
    page.write(buffer::BUFFER_WORDS, area.get(..n).unwrap_or(&area));
    Ok(())
}

/// Copies the message area's room out of the buffer, and decodes a
/// result's buffer-borne value from the copy with `decode`.
pub(crate) fn take_buffer<T>(
    page: Page,
    decode: impl FnOnce(&[u8]) -> Result<T, Malformed>,
) -> Result<T, Local> {
    let mut area = [0u8; buffer::ROOM];
    page.read(buffer::BUFFER_WORDS, &mut area);
    Ok(decode(&area)?)
}

/// One read of a kernel stream: what the generated `<m>_chunk` function
/// returns (`idl::kernel::out_words`; kernel specification, "The log
/// ring").
#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    /// The buffer the piece was written to.
    pub(crate) page: Page,
    /// The item's resume token, or with no item, the position to read
    /// again.
    pub position: u64,
    /// The octets of the item's last field written in this piece.
    pub written: u64,
    /// That field's whole length.
    pub length: u64,
    /// Whether an item was written.
    pub present: bool,
    /// Whether items before it were lost.
    pub lost: bool,
}

/// An item of a kernel stream, with its resume token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item<T> {
    pub value: T,
    /// The position just past the item: reading after it gives the next.
    pub position: u64,
    /// Items before this one were lost: the stream is lossy, and they
    /// were overwritten before they were read.
    pub lost: bool,
}

/// The reads one item may take before [`Stream::try_next`] gives up for
/// now: each restarts because a writer overwrote the item between its
/// pieces.
const RESTARTS: usize = 8;

/// A kernel stream's handle (`log_ring/read`): it reads one item at a
/// time, by position, and keeps the last position, so it resumes where it
/// left off (ADR 0042, rule 5; kernel specification, "The log ring").
///
/// An item whose last field is longer than the buffer's room comes in
/// pieces, each after the same prefix of the item's other fields, at an
/// octet offset in that field. The stream puts them together in an owned
/// scratch of `N` octets, the item's largest size, and decodes the whole
/// with the interface's generated codec. If the item is overwritten
/// between pieces, it starts again, and reports the loss.
pub struct Stream<T, E, const N: usize> {
    target: u64,
    after: Option<u64>,
    lost: bool,
    chunk: Read<E>,
    prefix: fn(&[u8]) -> Result<usize, Malformed>,
    decode: fn(&[u8]) -> Result<T, Malformed>,
    scratch: [u8; N],
}

/// The generated read of one piece: target, position, offset.
type Read<E> = fn(u64, Option<u64>, u64) -> Result<Chunk, CallError<'static, E>>;

impl<T, E, const N: usize> Stream<T, E, N> {
    /// A stream on `target` from just after `after`, or from the oldest
    /// item, which reads with `chunk`, finds a piece's octets with
    /// `prefix`, and decodes an item with `decode` (the generated glue).
    pub fn new(
        target: u64,
        after: Option<u64>,
        chunk: Read<E>,
        prefix: fn(&[u8]) -> Result<usize, Malformed>,
        decode: fn(&[u8]) -> Result<T, Malformed>,
    ) -> Self {
        Stream {
            target,
            after,
            lost: false,
            chunk,
            prefix,
            decode,
            scratch: [0; N],
        }
    }

    /// The capability address the stream reads.
    pub fn target(&self) -> u64 {
        self.target
    }

    /// Where it reads next: the last item's position, or None for the
    /// oldest.
    pub fn position(&self) -> Option<u64> {
        self.after
    }

    /// The next item, or None when none is there yet. Doesn't block.
    pub fn try_next(&mut self) -> Result<Option<Item<T>>, CallError<'static, E>> {
        for _ in 0..RESTARTS {
            let first = (self.chunk)(self.target, self.after, 0)?;
            self.lost |= first.lost;
            if !first.present {
                // Nothing yet: read the same position again later.
                self.after = Some(first.position);
                return Ok(None);
            }
            let mut area = [0u8; buffer::ROOM];
            first.page.read(buffer::BUFFER_WORDS, &mut area);
            let pre = (self.prefix)(&area).map_err(|_| local(Local::Malformed))?;
            let length = usize::try_from(first.length).map_err(|_| local(Local::Malformed))?;
            let end = pre
                .checked_add(length)
                .filter(|&e| e <= N)
                .ok_or_else(|| local(Local::Malformed))?;
            let padded = end.next_multiple_of(8).min(N);
            self.scratch.fill(0);
            let head = area.get(..pre).ok_or_else(|| local(Local::Malformed))?;
            self.put(0, head)?;
            let mut done = 0usize;
            let mut chunk = first;
            let mut restart = false;
            loop {
                let written =
                    usize::try_from(chunk.written).map_err(|_| local(Local::Malformed))?;
                let piece = pre
                    .checked_add(written)
                    .and_then(|e| area.get(pre..e))
                    .ok_or_else(|| local(Local::Malformed))?;
                let at = pre
                    .checked_add(done)
                    .ok_or_else(|| local(Local::Malformed))?;
                self.put(at, piece)?;
                done = done
                    .checked_add(written)
                    .ok_or_else(|| local(Local::Malformed))?;
                if done >= length {
                    break;
                }
                if written == 0 {
                    // No progress: nothing a kernel writes.
                    return Err(local(Local::Malformed));
                }
                chunk = (self.chunk)(self.target, self.after, done as u64)?;
                if chunk.lost {
                    self.lost = true;
                }
                area.fill(0);
                chunk.page.read(buffer::BUFFER_WORDS, &mut area);
                // The same item: its position, length and prefix, which
                // holds its sequence number. Loss is worked out again
                // from `after` on every read (`klog::Ring::read`), so a
                // piece of an item read after a loss reports it as the
                // first did; a changed answer means the oldest moved. An
                // item overwritten by a shorter one comes back with none
                // of its text, not refused, so it is caught here too.
                let same = chunk.present
                    && chunk.lost == first.lost
                    && chunk.position == first.position
                    && chunk.length == first.length
                    && (self.prefix)(&area).ok() == Some(pre)
                    && area.get(..pre) == self.scratch.get(..pre);
                if !same {
                    // Overwritten between pieces: start again.
                    self.lost = true;
                    restart = true;
                    break;
                }
            }
            if restart {
                continue;
            }
            if done != length {
                return Err(local(Local::Malformed));
            }
            let whole = self
                .scratch
                .get(..padded)
                .ok_or_else(|| local(Local::Malformed))?;
            let value = (self.decode)(whole).map_err(|_| local(Local::Malformed))?;
            self.after = Some(first.position);
            let lost = core::mem::take(&mut self.lost);
            return Ok(Some(Item {
                value,
                position: first.position,
                lost,
            }));
        }
        // Overwritten every time: give way, and let the caller read again.
        Ok(None)
    }

    /// The next item, waiting with `wait` while none is there: `wait(c)`
    /// blocks until the stream's event count passes `c`, and returns the
    /// count. The first wait passes 0, so it returns at once if anything
    /// was ever written; a later item then advances the count past it.
    pub fn next_with(
        &mut self,
        mut wait: impl FnMut(u64) -> Result<u64, CallError<'static, E>>,
    ) -> Result<Item<T>, CallError<'static, E>> {
        let mut seen = 0;
        loop {
            if let Some(i) = self.try_next()? {
                return Ok(i);
            }
            seen = wait(seen)?;
        }
    }

    fn put(&mut self, at: usize, octets: &[u8]) -> Result<(), CallError<'static, E>> {
        let end = at
            .checked_add(octets.len())
            .ok_or_else(|| local(Local::Malformed))?;
        self.scratch
            .get_mut(at..end)
            .ok_or_else(|| local(Local::Malformed))?
            .copy_from_slice(octets);
        Ok(())
    }
}

use aspis_interfaces::aspis::kernel::log_ring::v1 as log_ring;

/// The log ring's stream.
pub type LogStream = <LogRing as log_ring::Calls>::ReadStream;

impl<const N: usize> Stream<log_ring::plain::LogRecord, log_ring::errors::Error<'static>, N> {
    /// The next record, waiting through `log_ring/wait` while none is
    /// there.
    pub fn wait_next(
        &mut self,
    ) -> Result<
        Item<log_ring::plain::LogRecord>,
        CallError<'static, log_ring::errors::Error<'static>>,
    > {
        let ring = LogRing::from(Slot(self.target));
        self.next_with(|seen| log_ring::Calls::wait(&ring, seen, None))
    }
}
