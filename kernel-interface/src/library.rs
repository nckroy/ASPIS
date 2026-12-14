// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The functions the library makes itself, or with more than a register
//! map (`kabi::Impl::Library`, and two calls that map kinds):
//!
//! - `cnode/identify` and `untyped/retype`, one call each, which translate
//!   between the public kinds programs see, ADR 0070's interface numbers,
//!   and the private kind codes the kernel uses (K75; `kinterface::kind`);
//! - `cnode/copy_table`, built from cnode and untyped calls
//!   (`kinterface::copy`; K09);
//! - the clock, read from the virtual counter, which the kernel lets EL0
//!   read (CNTKCTL_EL1.EL0VCTEN), with no call (K19).

use crate::abi::{clock_v1, cnode_v1, untyped_v1};
use crate::calls::{
    Regs, kil_cnode_v1_copy, kil_cnode_v1_delete, kil_cnode_v1_move, kil_cnode_v1_mutate, svc,
};
use crate::{load, store};
use aspis_kil_format::word::Error;
use kinterface::copy::{
    self as table, CNodeLayout, Kernel, LAYOUT_WORDS, MAX_LAYOUT, Mode, Request, SlotName,
};
use kinterface::status::{Kind, translate};
use kinterface::{clock, kind};

/// `cnode`'s and `untyped`'s `invalid_argument`.
const INVALID_ARGUMENT: u16 = 7;

/// Every right: read, write, grant and grant-reply (ADR 0049, rule 2).
const ALL_RIGHTS: u64 = 0xf;

/// The IPC buffer's first buffer word, where a request's buffer-borne
/// values start (K28; `kipc::msg::buffer::WORDS`).
const BUFFER_WORDS: usize = 0x20;

/// `cnode/identify`: `svc #CNODE_IDENTIFY`. The kernel reports a private
/// kind code in x1; this reports its public kind, 0 for an empty slot, a
/// zombie, or a kind with no interface yet, such as a frame.
///
/// # Safety
///
/// `req` and `out` are null or valid and aligned for their layouts.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn kil_cnode_v1_identify(
    target: u64,
    req: *const cnode_v1::identify::In,
    out: *mut cnode_v1::identify::Out,
    _ipc_buffer: *mut u8,
) -> u64 {
    // SAFETY: the caller's promise for `req`.
    let r = unsafe { load(req) };
    let mut x = Regs {
        x0: target,
        x1: r.index,
        x2: r.depth,
        ..Regs::default()
    };
    svc!(kabi::call::CNODE_IDENTIFY, x);
    let o = cnode_v1::identify::Out {
        kind: u64::from(kind::public(x.x1)),
        rights: x.x2,
    };
    // SAFETY: the caller's promise for `out`.
    unsafe { store(out, o) };
    translate(x.x0, cnode_v1::identify::ERRORS, Kind::Plain)
}

/// `untyped/retype`: `svc #UNTYPED_RETYPE`, seL4's `Untyped_Retype`
/// shape: x1 the private kind, x2 the size in bits, x3 the destination
/// root CNode, x4 and x5 the node's index and depth (depth 0: the root
/// itself), x6 the first slot's offset, x7 the count. A public kind with
/// no private kind, one retype can't make, is `invalid_argument`, with no
/// call made.
///
/// # Safety
///
/// `req` and `out` are null or valid and aligned for their layouts.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn kil_untyped_v1_retype(
    target: u64,
    req: *const untyped_v1::retype::In,
    _out: *mut untyped_v1::retype::Out,
    _ipc_buffer: *mut u8,
) -> u64 {
    // SAFETY: the caller's promise for `req`.
    let r = unsafe { load(req) };
    let private = u16::try_from(r.r#type).ok().and_then(kind::private);
    let Some(private) = private else {
        return Error::own(INVALID_ARGUMENT).word();
    };
    let mut x = Regs {
        x0: target,
        x1: u64::from(private),
        x2: r.size_bits,
        x3: r.root,
        x4: r.node_index,
        x5: r.node_depth,
        x6: r.offset,
        x7: r.count,
    };
    svc!(kabi::call::UNTYPED_RETYPE, x);
    translate(x.x0, untyped_v1::retype::ERRORS, Kind::Plain)
}

/// The library's calls, as the copy makes them: each through the
/// library's own public function, which sees public kinds.
struct Calls;

/// A function's return word as a result.
fn ok(w: u64) -> Result<(), u64> {
    if w == 0 { Ok(()) } else { Err(w) }
}

impl Kernel for Calls {
    fn identify(&mut self, at: SlotName) -> Result<(u16, u8), u64> {
        let r = cnode_v1::identify::In {
            index: at.index,
            depth: u64::from(at.depth),
        };
        let mut o = cnode_v1::identify::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_cnode_v1_identify(at.cnode, &r, &mut o, core::ptr::null_mut()) })?;
        let kind = u16::try_from(o.kind).unwrap_or(kind::NONE);
        let rights = u8::try_from(o.rights).unwrap_or(0);
        Ok((kind, rights))
    }

    fn copy(&mut self, to: SlotName, from: SlotName) -> Result<(), u64> {
        let r = cnode_v1::copy::In {
            index: to.index,
            depth: u64::from(to.depth),
            source_cnode: from.cnode,
            source_index: from.index,
            source_depth: u64::from(from.depth),
            rights: ALL_RIGHTS,
        };
        let mut o = cnode_v1::copy::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_cnode_v1_copy(to.cnode, &r, &mut o, core::ptr::null_mut()) })
    }

    fn retype_cnode(
        &mut self,
        memory: u64,
        radix: u8,
        root: u64,
        node_index: u64,
        node_depth: u8,
        offset: u64,
    ) -> Result<(), u64> {
        let r = untyped_v1::retype::In {
            r#type: u64::from(kabi::iface::CNODE),
            size_bits: u64::from(radix),
            root,
            node_index,
            node_depth: u64::from(node_depth),
            offset,
            count: 1,
        };
        let mut o = untyped_v1::retype::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_untyped_v1_retype(memory, &r, &mut o, core::ptr::null_mut()) })
    }

    fn mutate(&mut self, to: SlotName, from: SlotName, data: u64) -> Result<(), u64> {
        let r = cnode_v1::mutate::In {
            index: to.index,
            depth: u64::from(to.depth),
            source_cnode: from.cnode,
            source_index: from.index,
            source_depth: u64::from(from.depth),
            data,
        };
        let mut o = cnode_v1::mutate::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_cnode_v1_mutate(to.cnode, &r, &mut o, core::ptr::null_mut()) })
    }

    fn move_cap(&mut self, to: SlotName, from: SlotName) -> Result<(), u64> {
        let r = cnode_v1::r#move::In {
            index: to.index,
            depth: u64::from(to.depth),
            source_cnode: from.cnode,
            source_index: from.index,
            source_depth: u64::from(from.depth),
        };
        let mut o = cnode_v1::r#move::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_cnode_v1_move(to.cnode, &r, &mut o, core::ptr::null_mut()) })
    }

    fn delete(&mut self, at: SlotName) -> Result<(), u64> {
        let r = cnode_v1::delete::In {
            index: at.index,
            depth: u64::from(at.depth),
        };
        let mut o = cnode_v1::delete::Out::default();
        // SAFETY: `r` and `o` are valid for their layouts.
        ok(unsafe { kil_cnode_v1_delete(at.cnode, &r, &mut o, core::ptr::null_mut()) })
    }
}

/// `cnode/copy_table` (K09; `kinterface::copy`): copies the source's
/// capability space, rooted at the target, into `dest`, as the layout in
/// the IPC buffer describes it. The results are written on a refusal too,
/// the counts so far and the address the refusal concerns, but a program
/// sees only the refusal: `cnode`'s errors carry no counts, so aspis-rt's
/// glue reads the results on success alone (kernel specification,
/// "Copying a capability table"). A refusal after the copy changed
/// something carries the delivered bit, so it isn't reported as refused
/// (`kinterface::copy`, "Results").
///
/// # Safety
///
/// `req` and `out` are null or valid and aligned for their layouts; a
/// non-null `ipc_buffer` is the caller's IPC buffer, with the layout in its buffer
/// words.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn kil_cnode_v1_copy_table(
    target: u64,
    req: *const cnode_v1::copy_table::In,
    out: *mut cnode_v1::copy_table::Out,
    ipc_buffer: *mut u8,
) -> u64 {
    // SAFETY: the caller's promise for `req`.
    let r = unsafe { load(req) };
    let invalid = Error::own(INVALID_ARGUMENT).word();
    let mode = Mode::of(r.mode);
    let depth = u8::try_from(r.scratch_depth).ok();
    // SAFETY: the caller's promise for the buffer.
    let layout = unsafe { read_layout(ipc_buffer) };
    let (Some(mode), Some(depth), Some((layout, count))) = (mode, depth, layout) else {
        // SAFETY: the caller's promise for `out`.
        unsafe { store(out, cnode_v1::copy_table::Out::default()) };
        return invalid;
    };
    let request = Request {
        source: target,
        dest: r.dest,
        memory: r.memory,
        scratch: SlotName {
            cnode: r.scratch_cnode,
            index: r.scratch_index,
            depth,
        },
        layout: layout.get(..count).unwrap_or(&[]),
        mode,
        limit: u32::try_from(r.limit).unwrap_or(u32::MAX),
    };
    let done = table::copy_table(&mut Calls, &request);
    let o = cnode_v1::copy_table::Out {
        result_copied: u64::from(done.copied.copied),
        result_skipped: u64::from(done.copied.skipped),
        result_first_skipped: done.copied.first_skipped,
    };
    // SAFETY: the caller's promise for `out`.
    unsafe { store(out, o) };
    done.word
}

/// The layout in the IPC buffer's buffer words, as the `[kernel]` buffer
/// layout writes `seq<cnode_layout, 16>`: little-endian words, a count and
/// then five words an entry.
///
/// # Safety
///
/// A non-null `buffer` must be valid for reading the buffer words a full
/// layout takes.
unsafe fn read_layout(buffer: *const u8) -> Option<([CNodeLayout; MAX_LAYOUT], usize)> {
    let words = buffer
        .wrapping_add(BUFFER_WORDS)
        .cast::<[u64; LAYOUT_WORDS]>();
    if buffer.is_null() || !words.is_aligned() {
        return None;
    }
    // SAFETY: the caller's promise: the IPC buffer holds the layout's
    // words from its first buffer word, within its page; `words` is
    // aligned.
    let words = unsafe { words.read() }.map(u64::from_le);
    table::decode_layout(&words)
}

/// The virtual counter's value, read in order after what came before it.
fn now() -> u64 {
    let v: u64;
    // SAFETY: reads CNTVCT_EL0, which the kernel lets EL0 read
    // (CNTKCTL_EL1.EL0VCTEN); `isb` keeps the read from being made
    // early. Neither touches memory.
    unsafe {
        core::arch::asm!("isb", "mrs {v}, cntvct_el0", v = out(reg) v,
            options(nomem, nostack, preserves_flags))
    };
    v
}

/// The virtual counter's frequency, in hertz.
fn frequency() -> u64 {
    let f: u64;
    // SAFETY: reads CNTFRQ_EL0, which EL0 may read when it may read the
    // counter. It touches no memory.
    unsafe {
        core::arch::asm!("mrs {f}, cntfrq_el0", f = out(reg) f,
            options(nomem, nostack, preserves_flags))
    };
    f
}

/// A clock function: no call, never an error.
macro_rules! clock_fn {
    ($name:ident, $method:ident, |$r:ident| $body:expr) => {
        #[doc = concat!("`clock/", stringify!($method), "` (K19).")]
        ///
        /// # Safety
        ///
        /// `req` and `out` are null or valid and aligned for their layouts.
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub unsafe extern "C" fn $name(
            _target: u64,
            req: *const clock_v1::$method::In,
            out: *mut clock_v1::$method::Out,
            _ipc_buffer: *mut u8,
        ) -> u64 {
            // SAFETY: the caller's promise for `req`.
            let $r = unsafe { load(req) };
            let o = clock_v1::$method::Out { result: $body };
            // SAFETY: the caller's promise for `out`.
            unsafe { store(out, o) };
            0
        }
    };
}

clock_fn!(kil_clock_v1_now, now, |_r| now());
clock_fn!(kil_clock_v1_frequency, frequency, |_r| frequency());
clock_fn!(kil_clock_v1_to_counts, to_counts, |r| clock::to_counts(
    r.nanoseconds,
    frequency()
));
clock_fn!(kil_clock_v1_to_nanos, to_nanos, |r| clock::to_nanos(
    r.counts,
    frequency()
));
clock_fn!(kil_clock_v1_deadline_after, deadline_after, |r| {
    clock::deadline_after(now(), r.nanoseconds, frequency())
});
