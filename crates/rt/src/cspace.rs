// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The record of the process's CNodes: the layout `cnode/copy_table`
//! takes (kernel specification K09).
//!
//! Identify reveals no CNode's radix or guard, so a copy of a capability
//! space needs its shape from the process itself. The runtime records the
//! root CNode, which the startup block's SELF record describes (C17b
//! calls [`install_root`]), and every CNode it makes ([`make_cnode`]) or
//! is told of ([`record`]). [`layout`] returns them, parents first, as
//! `copy_table` takes them.
//!
//! Entry 0 is the root: address 0, depth 0, its radix and guard. Every
//! other is a CNode by its address and depth from the root, after the
//! entry of the CNode that holds it. The record holds at most [`MAX`],
//! all one message's room holds (`seq<cnode_layout, 16>`).
//!
//! The record is process-wide, since the capability space is. Its changes,
//! and [`layout`], are serialized by a lock of its own. [`make_cnode`]
//! holds it across its calls, so no other change comes between its checks
//! and its record: a [`MakeError::Record`] always means nothing was made.
//! [`root`] reads without it, but [`resolve`] reads under it, so
//! identify's type checks ([`crate::identify`]), which resolve the address
//! they check, wait for a [`make_cnode`] in progress.
//!
//! The lock blocks rather than spins. A thread that finds it held waits on
//! its word (`address_space/word_wait`; ADR 0053, rule 6) until the holder
//! wakes it, so a holder of lower priority on the same core still runs
//! and lets it go. On a host the waiter yields instead.
//!
//! A fork (the POSIX process server's, C41; kernel specification K10)
//! takes care with it: it must not stop a thread that holds the lock and
//! then wait for it, or make a type check that waits for it, and a child
//! that inherits the memory of a held lock must start with it free.
//! **Whoever suspends a thread of its own process, for good or for long,
//! holds the record meanwhile** ([`hold`]), so that the thread doesn't.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use aspis_interfaces::aspis::kernel::{cnode::v1 as cnode, untyped::v1 as untyped};
use idl_rt::error::CallError;
use idl_rt::kernel::{Bounded, Slot};

use crate::kernel::{CNode, Untyped};
use crate::time::Deadline;

/// `aspis.kernel.cnode`'s number: a root's slot type, and retype's kind.
const CNODE: u16 = aspis_object_id::well_known::KERNEL_CNODE;

/// The most CNodes the record holds.
pub const MAX: usize = 16;

/// The longest guard a CNode's data word carries: bits 6 to 63.
pub const MAX_GUARD_BITS: u32 = 58;

/// One CNode, as `copy_table` takes it.
pub type Layout = cnode::plain::CnodeLayout;

/// Why the record refused a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// No root is recorded.
    NoRoot,
    /// It holds [`MAX`] already.
    Full,
    /// No recorded CNode holds the address at that depth, or it is
    /// recorded already, or its radix, guard or depth don't fit.
    Invalid,
}

/// Why [`make_cnode`] failed, having recorded nothing. A failed retype
/// leaves nothing. A failed mutate leaves the new CNode in its slot,
/// without its guard. A failed move back deletes the new CNode from
/// `scratch`, so `scratch` is empty and the CNode gone, unless that delete
/// failed too, which leaves it in `scratch`.
#[derive(Clone, Debug, PartialEq)]
pub enum MakeError {
    Record(RecordError),
    Retype(CallError<'static, untyped::errors::Error<'static>>),
    Cnode(CallError<'static, cnode::errors::Error<'static>>),
}

/// The words of one entry: its address; its depth, radix and guard size,
/// a byte each; its guard.
const WORDS: usize = 3;

/// The lock's word: [`FREE`], [`HELD`], or [`CONTENDED`] when a thread
/// may be waiting on it.
static LOCK: AtomicU64 = AtomicU64::new(FREE);
const FREE: u64 = 0;
const HELD: u64 = 1;
const CONTENDED: u64 = 2;

static COUNT: AtomicUsize = AtomicUsize::new(0);
static ROOT: AtomicU64 = AtomicU64::new(0);
static ENTRIES: [AtomicU64; MAX * WORDS] = [const { AtomicU64::new(0) }; MAX * WORDS];

/// Waits while the lock's word holds [`CONTENDED`], until a wake or the
/// deadline.
#[cfg(target_os = "none")]
fn wait(until: Option<Deadline>) {
    use crate::kernel::AddressSpace;
    use aspis_interfaces::aspis::kernel::address_space::v1 as space;
    // A wake, a changed word or an error all go back to the lock's loop,
    // which looks at the word again.
    let until = until.map(Deadline::counts);
    let _ = <AddressSpace as space::Calls>::word_wait(LOCK.as_ptr() as u64, 8, CONTENDED, until);
}

/// A host has no word waits: the waiter yields.
#[cfg(not(target_os = "none"))]
fn wait(_: Option<Deadline>) {
    std::thread::yield_now();
}

/// Wakes one thread waiting on the lock's word.
#[cfg(target_os = "none")]
fn wake() {
    use crate::kernel::AddressSpace;
    use aspis_interfaces::aspis::kernel::address_space::v1 as space;
    let _ = <AddressSpace as space::Calls>::word_wake(LOCK.as_ptr() as u64, 1);
}

#[cfg(not(target_os = "none"))]
fn wake() {}

/// Holds the record's lock until dropped.
#[derive(Debug)]
struct Locked;

impl Locked {
    /// Takes the lock, waiting while another thread holds it: a word lock,
    /// as Drepper's "Futexes Are Tricky" gives it.
    fn take() -> Locked {
        if LOCK
            .compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Locked;
        }
        while LOCK.swap(CONTENDED, Ordering::Acquire) != FREE {
            wait(None);
        }
        Locked
    }

    /// The same, until `until` at the latest.
    ///
    /// It takes the lock as contended even when it was free. A thread that
    /// was stopped after it had let go, and before its wake, leaves waiters
    /// that nobody wakes. The wake at the end of this one then does it.
    fn take_by(until: Deadline) -> Option<Locked> {
        while LOCK.swap(CONTENDED, Ordering::Acquire) != FREE {
            // Without a clock there is no waiting.
            if until.has_passed() != Ok(false) {
                return None;
            }
            wait(Some(until));
        }
        Some(Locked)
    }

    fn get(&self, i: usize) -> Layout {
        let w = |k: usize| {
            ENTRIES
                .get(i * WORDS + k)
                .map_or(0, |a| a.load(Ordering::Relaxed))
        };
        let shape = w(1);
        Layout {
            address: w(0),
            depth: shape as u8,
            radix: (shape >> 8) as u8,
            guard_size: (shape >> 16) as u8,
            guard: w(2),
        }
    }

    fn put(&self, i: usize, e: &Layout) {
        let shape = u64::from(e.depth) | u64::from(e.radix) << 8 | u64::from(e.guard_size) << 16;
        for (k, v) in [e.address, shape, e.guard].into_iter().enumerate() {
            if let Some(a) = ENTRIES.get(i * WORDS + k) {
                a.store(v, Ordering::Relaxed);
            }
        }
    }

    fn count(&self) -> usize {
        COUNT.load(Ordering::Relaxed).min(MAX)
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        if LOCK.swap(FREE, Ordering::Release) == CONTENDED {
            wake();
        }
    }
}

/// The low `bits` bits.
fn low_mask(bits: u32) -> u64 {
    match 1u64.checked_shl(bits) {
        Some(b) => b.wrapping_sub(1),
        None => u64::MAX,
    }
}

/// The bits a lookup resolves at `p`: its guard, then its index.
fn level(p: &Layout) -> u32 {
    u32::from(p.guard_size) + u32::from(p.radix)
}

/// Whether `e`, an address and a depth, names a slot of `p`.
fn holds(p: &Layout, address: u64, depth: u8) -> bool {
    let l = level(p);
    u32::from(depth) == u32::from(p.depth) + l
        && address.checked_shr(l).unwrap_or(0) == p.address
        && address.checked_shr(u32::from(p.radix)).unwrap_or(0) & low_mask(u32::from(p.guard_size))
            == p.guard
}

/// Whether a CNode's shape fits: radix 1 to 63, a guard within its size
/// and the data word, and every slot within the 64-bit address.
fn shape_ok(e: &Layout) -> bool {
    e.radix != 0
        && e.radix <= 63
        && u32::from(e.guard_size) <= MAX_GUARD_BITS
        && e.guard & !low_mask(u32::from(e.guard_size)) == 0
        && u32::from(e.depth) + level(e) <= 64
}

/// The data word of `cnode/mint` and `cnode/mutate` for a guard: its size
/// in bits 0 to 5, its value from bit 6.
pub fn guard_data(guard_size: u8, guard: u64) -> u64 {
    u64::from(guard_size) | guard.checked_shl(6).unwrap_or(0)
}

/// Records the root CNode, whose capability is at `root` in its own
/// space, with its radix and guard, and forgets every other: the
/// runtime's start calls it from the startup block's SELF record (C17b).
pub fn install_root(
    root: Slot<CNODE>,
    radix: u8,
    guard_size: u8,
    guard: u64,
) -> Result<(), RecordError> {
    let e = Layout {
        address: 0,
        depth: 0,
        radix,
        guard_size,
        guard,
    };
    if !shape_ok(&e) {
        return Err(RecordError::Invalid);
    }
    let l = Locked::take();
    l.put(0, &e);
    ROOT.store(root.0, Ordering::Release);
    COUNT.store(1, Ordering::Release);
    Ok(())
}

/// The root CNode's capability address, once recorded. It takes no lock,
/// but identify's type checks, which call it, then [`resolve`] the address
/// they check under the lock, so they do wait for a [`make_cnode`] in
/// progress (module docs).
pub fn root() -> Option<Slot<CNODE>> {
    (COUNT.load(Ordering::Acquire) != 0).then(|| Slot(ROOT.load(Ordering::Acquire)))
}

/// Records a CNode made another way: `e.address` and `e.depth` name a slot
/// of a CNode already recorded.
pub fn record(e: &Layout) -> Result<(), RecordError> {
    record_locked(&Locked::take(), e)
}

fn record_locked(l: &Locked, e: &Layout) -> Result<(), RecordError> {
    let n = l.count();
    if n == 0 {
        return Err(RecordError::NoRoot);
    }
    if !shape_ok(e) || e.depth == 0 {
        return Err(RecordError::Invalid);
    }
    let mut parent = false;
    for i in 0..n {
        let p = l.get(i);
        if p.address == e.address && p.depth == e.depth && i != 0 {
            return Err(RecordError::Invalid);
        }
        parent |= holds(&p, e.address, e.depth);
    }
    if !parent {
        return Err(RecordError::Invalid);
    }
    if n >= MAX {
        return Err(RecordError::Full);
    }
    l.put(n, e);
    COUNT.store(n + 1, Ordering::Release);
    Ok(())
}

/// Forgets the CNode at `address`, `depth` bits, which the caller
/// deleted, and every recorded CNode inside it. Whether one was recorded.
/// The root is forgotten only by [`install_root`].
pub fn forget(address: u64, depth: u8) -> bool {
    let l = Locked::take();
    let n = l.count();
    let mut kept = 0;
    let mut gone = false;
    for i in 0..n {
        let e = l.get(i);
        let inside = i != 0
            && e.depth >= depth
            && depth != 0
            && e.address
                .checked_shr(u32::from(e.depth - depth))
                .unwrap_or(0)
                == address;
        if inside {
            gone |= e.address == address && e.depth == depth;
            continue;
        }
        if kept != i {
            l.put(kept, &e);
        }
        kept += 1;
    }
    COUNT.store(kept, Ordering::Release);
    gone
}

/// Keeps every other thread out of the record, until it is dropped.
#[derive(Debug)]
pub struct Hold {
    _lock: Locked,
}

/// Holds the record, for a thread that is about to suspend another one of its
/// process: the other isn't in the middle of it then, and doesn't take it
/// away with it. None if somebody still had it at `until`. While it is held,
/// this thread may neither check a capability's type nor make a CNode.
pub fn hold(until: Deadline) -> Option<Hold> {
    Locked::take_by(until).map(|_lock| Hold { _lock })
}

/// The slot an invocation of `address` reaches, as an index and a depth
/// from the root, for a CNode operation on that same slot: identify's
/// (K75). An invocation resolves all 64 bits from the root, and stops at
/// the first capability that isn't a CNode, with bits left over
/// (`kcap::lookup::lookup_cap`); a CNode operation takes the slot at
/// exactly its depth (`kcap::lookup::lookup_slot`). So the walk goes
/// down through the recorded CNodes on the address's path, and the slot
/// is the one at the last one's level: its depth plus its guard and
/// radix, the address's top bits its index. None with no root recorded.
///
/// It reads the record under its lock. A CNode the record doesn't hold is
/// taken for the slot's capability itself, so an address through an
/// unrecorded CNode names that CNode's slot.
pub fn resolve(address: u64) -> Option<(u64, u8)> {
    let l = Locked::take();
    let n = l.count();
    if n == 0 {
        return None;
    }
    let mut p = l.get(0);
    loop {
        // At most 64, as `shape_ok` keeps every recorded CNode's slots
        // within the address; at least 1, since a radix is.
        let depth = u32::from(p.depth) + level(&p);
        let index = address.checked_shr(64 - depth).unwrap_or(0);
        let next = (1..n)
            .map(|i| l.get(i))
            .find(|e| u32::from(e.depth) == depth && e.address == index);
        match next {
            Some(e) if depth < 64 => p = e,
            _ => return Some((index, depth as u8)),
        }
    }
}

/// The recorded CNodes, parents first: `copy_table`'s layout.
pub fn layout() -> Bounded<Layout, MAX> {
    let l = Locked::take();
    let mut out = Bounded::new();
    for i in 0..l.count() {
        // At most MAX: never refused.
        let _ = out.push(l.get(i));
    }
    out
}

/// Makes a CNode of `2^radix` slots from the untyped memory `memory`, at
/// `address` (`depth` bits from the root, a slot of a recorded CNode),
/// with the guard given, and records it.
///
/// As `cnode/copy_table` does (`kinterface::copy`): it retypes the CNode
/// straight into its slot; then, for a guard, mutates it into `scratch`,
/// an empty slot the caller owns, with the guard, and moves it back, so
/// `scratch` is empty again after.
///
/// It holds the record's lock from its checks to its record, across the
/// calls, so a `Record` error is always one found before any call.
///
/// A CNode's depth, guard and radix must fit in 64 bits, else
/// `Record(Invalid)`. In a spawned process that refuses every CNode: its
/// root resolves all 64 bits in one level, so a CNode in a root slot
/// would sit at depth 64 (kernel specification, "A spawned process's
/// slots"). [`record`] refuses the same.
#[allow(clippy::too_many_arguments)]
pub fn make_cnode(
    memory: Untyped,
    address: u64,
    depth: u8,
    radix: u8,
    guard_size: u8,
    guard: u64,
    scratch: cnode::plain::SlotName,
) -> Result<(), MakeError> {
    let e = Layout {
        address,
        depth,
        radix,
        guard_size,
        guard,
    };
    if !shape_ok(&e) || depth == 0 {
        return Err(MakeError::Record(RecordError::Invalid));
    }
    // The lock, held to the end: no other change comes between the checks
    // and the record.
    let l = Locked::take();
    let (root, parent) = {
        let n = l.count();
        if n == 0 {
            return Err(MakeError::Record(RecordError::NoRoot));
        }
        if n >= MAX {
            return Err(MakeError::Record(RecordError::Full));
        }
        if (1..n).any(|i| {
            let p = l.get(i);
            p.address == address && p.depth == depth
        }) {
            return Err(MakeError::Record(RecordError::Invalid));
        }
        let parent = (0..n)
            .map(|i| l.get(i))
            .find(|p| holds(p, address, depth))
            .ok_or(MakeError::Record(RecordError::Invalid))?;
        (Slot::<CNODE>(ROOT.load(Ordering::Relaxed)), parent)
    };
    let offset = address & low_mask(u32::from(parent.radix));
    untyped::Calls::retype(
        &memory,
        untyped::types::Kind(CNODE),
        radix,
        root,
        parent.address,
        parent.depth,
        offset,
        1,
    )
    .map_err(MakeError::Retype)?;
    if guard_size != 0 {
        let place = cnode::plain::SlotName {
            cnode: root.0,
            index: address,
            depth,
        };
        let dest = CNode::from(Slot(scratch.cnode));
        cnode::Calls::mutate(
            &dest,
            scratch.index,
            scratch.depth,
            place,
            guard_data(guard_size, guard),
        )
        .map_err(MakeError::Cnode)?;
        let back = CNode::from(root);
        if let Err(err) = cnode::Calls::r#move(&back, address, depth, scratch) {
            // Leave scratch empty, as copy_table does.
            let _ = cnode::Calls::delete(&dest, scratch.index, scratch.depth);
            return Err(MakeError::Cnode(err));
        }
    }
    // The checks above hold still: this can't fail.
    record_locked(&l, &e).map_err(MakeError::Record)
}
