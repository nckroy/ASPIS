// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Interrupt handlers for shared peripheral interrupts (C13b; ADR 0055,
//! rules 1 to 3; kernel specification, "Interrupt handlers", K07 and K24).
//!
//! Interrupt control, in root slot 6, makes a handler for one SPI ([`get`]),
//! as seL4's `IRQControl_Get` and `GetTriggerCore` do: it names the SPI, its
//! trigger and its target core, which can't change (K36). A handler's entry
//! of the interrupt table ([`super::state`]) is an object with two slots:
//! slot 0 is the park slot, and slot 1 holds a plain copy of the eventcount
//! the handler is bound to, a child of the capability presented
//! ([`set_eventcount`]), as seL4 keeps a handler's notification in its slot
//! of the interrupt CNode. The copy has no binding role: nothing points
//! back from the eventcount to the handler, so deleting the copy, by
//! [`clear`], by binding again, or by a revocation of the eventcount, needs
//! no unbind step, and the fire path checks what slot 1 holds.
//!
//! **When the interrupt fires** ([`fire`], from `irq::handle`, under the
//! kernel lock), `kirq::handler::Entry::fire` decides: a level-triggered
//! interrupt is masked before the end of interrupt and stays masked until
//! the driver acknowledges it ([`ack`]); an edge-triggered one never is
//! while it is bound or being rebound; one with no eventcount bound is
//! masked and logged once, as seL4 masks it. A bound eventcount takes C14's
//! advance for an interrupt: the count goes up at once, and its wakes go on
//! this core's work list, which the exit path's batches run after the end
//! of interrupt (K24).
//!
//! **A rebind** ([`set_eventcount`]) marks the entry replacing before it
//! deletes the old copy, and the mark stays while the deletion is stopped
//! at a preemption point, whatever then empties slot 1. A fire while it is
//! set is recorded in the state word, and the rebind's end advances the new
//! eventcount once for it. A refused `set_eventcount` leaves the mark, from
//! whichever holder of the handler it comes, since the kernel can't tell a
//! refused restart from another caller's call (K23): the next bind that
//! succeeds takes the record. A clear abandons the rebind, and drops the
//! record, logged once as an unbound fire is.
//!
//! **Deleting the last handler capability** makes it a zombie with two
//! slots ([`zombify`]: the SPI is masked), whose slot 1 the generic zombie
//! steps clear, draining an eventcount's queue zombie in place if the copy
//! was its last capability. Its finish ([`finish`]) clears the SPI's
//! pending state, makes it level-triggered and routed to the boot core
//! again, as the distributor's setup left it, and frees the entry.
//!
//! **An LPI's handler** (C13b; ADR 0055, rule 4) is made by an MSI request
//! through the ITS (`super::its::alloc`), and takes the same paths: it is
//! edge-triggered, so one that is bound or being rebound is never masked;
//! masking one clears its property byte's enable bit, and unmasking sets
//! it, each followed by `INV` and `SYNC` while its device is mapped and the
//! ITS works (`super::its::mask`, `super::its::unmask`). Its finish drops
//! its event's translation and pending state (`DISCARD`) before its LPI is
//! free again (`super::its::finish`). An entry whose device's object was
//! freed is dead, or dying, and never reads that object again.
//!
//! A wait for the distributor's `RWP` that runs out after boot is logged
//! once per entry, naming the bit, and the operation goes on: the disable
//! was posted, and the fire path's masked-refire rule covers a fire before
//! it takes. An SPI's path reads no memory, so a slow disable breaks no
//! guarantee, and a panic here would stop the node for a slow distributor.

use super::Irq;
use super::its;
use super::state::{self, IrqTable, LpiOf};
use crate::cap::{self, DirectSlots};
use crate::ipc::eventcount::advance_for_interrupt;
#[cfg(aspis_test_build)]
use core::sync::atomic::{AtomicBool, Ordering};
use kcap::SlotRef;
use kcap::cap::{Cap, ZombieKind};
use kcap::ops::{self, Error};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kipc::Ec;
use kipc::msg::Status;
use kirq::abi::GetArgs;
use kirq::handler::{Ack, AckError, EVENTCOUNT_SLOT, Entry, EntryKind, FireLog, MakeError, State};
use kirq::intid::Intid;

/// In test builds, makes the next [`get`] find that its trigger didn't
/// take, as an SPI whose trigger is fixed would (the test trap's ITS_TEST
/// 3, and the tests).
#[cfg(aspis_test_build)]
pub static FORCE_TRIGGER_MISMATCH: AtomicBool = AtomicBool::new(false);

/// Whether a test asked [`get`] to find its trigger readback different.
fn forced_mismatch() -> bool {
    #[cfg(aspis_test_build)]
    {
        FORCE_TRIGGER_MISMATCH.swap(false, Ordering::Relaxed)
    }
    #[cfg(not(aspis_test_build))]
    {
        false
    }
}

pub(super) fn irq() -> &'static Irq {
    match super::get() {
        Some(i) => i,
        None => panic!("an interrupt handler is used before irq::init"),
    }
}

pub(super) fn table() -> &'static IrqTable {
    match state::table() {
        Some(t) => t,
        None => panic!("an interrupt handler is used before the interrupt table exists"),
    }
}

/// The entry a handler capability names.
pub fn entry_of(c: &Cap) -> Result<u64, Status> {
    match *c {
        Cap::IrqHandler { ptr } => Ok(ptr),
        Cap::Null => Err(Status::InvalidCapability),
        _ => Err(Status::WrongKind),
    }
}

/// Logs, once per entry, a wait for the distributor's `RWP` that ran out
/// (module docs).
pub(super) fn note_rwp(e: &mut Entry, i: Intid, ended: bool) {
    if !ended && e.rwp_timed_out() {
        crate::klog!(
            Error,
            "interrupts",
            "GICD_CTLR.RWP didn't clear in time after disabling INTID {}; going on",
            i.0
        );
    }
}

/// Makes a handler for an SPI, as seL4's `IRQControl_Get` with
/// `GetTriggerCore` (ADR 0055, rule 1; K36): the interrupt control
/// capability in `control`; the SPI, its trigger and its target core in
/// `args`; and the empty slot `dst`, which gets the handler capability as a
/// child of `control`. Everything is checked before anything changes:
///
/// - "wrong kind" unless `control` holds interrupt control;
/// - "invalid argument" for a reserved interrupt (every SGI and PPI, the
///   timer's among them; anything at or past the lines; an SPI a GICv2m
///   frame reserves for MSIs; the kernel's UART's SPI) or a core that isn't
///   in the core table or hasn't started;
/// - "busy" if the SPI has a handler, or one still being deleted, or `dst`
///   isn't empty.
///
/// The SPI is then disabled and not pending, its trigger is set and read
/// back, and its target set and read back: "invalid argument" if either
/// didn't take, with both put back as they were. The entry becomes live,
/// with the trigger the hardware took, and the SPI is enabled, as seL4's
/// `setIRQState(IRQSignal)` unmasks it.
pub fn get(control: SlotRef, args: GetArgs, dst: SlotRef) -> Result<(), Status> {
    // The test build's hook is taken by every call, so a call refused
    // before the trigger write doesn't leave it for a later one.
    let forced = forced_mismatch();
    match cap::cap(control) {
        Cap::IrqControl => {}
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    }
    let irq = irq();
    let i = args.intid;
    if irq.reserved().is_reserved(i) {
        return Err(Status::InvalidArgument);
    }
    let core = args.core as usize;
    if core >= irq.cores().len() || !crate::smp::is_online(core) {
        return Err(Status::InvalidArgument);
    }
    let Some(entry) = table().entry(i) else {
        return Err(Status::InvalidArgument);
    };
    let mut e = state::read(entry);
    if e.state != State::Free || dst == control || !cap::cap(dst).is_null() {
        return Err(Status::Busy);
    }
    // The SPI is disabled, as a free entry's always is, and its stale
    // pending state dropped, before its trigger and route change.
    let ended = irq.disable_spi(i);
    note_rwp(&mut e, i, ended);
    // The entry is still free; only its logged bit may have changed, and
    // it stays so through the refusals below.
    state::write(entry, e);
    irq.clear_pending(i);
    if !irq.set_trigger(i, args.edge) || forced {
        // A free entry's SPI is level-triggered, as the distributor's
        // setup and every finish leave it.
        irq.set_trigger(i, false);
        return Err(Status::InvalidArgument);
    }
    // `set_target` has put the old route back, the boot core's.
    if !irq.set_target(i, core) {
        irq.set_trigger(i, false);
        return Err(Status::InvalidArgument);
    }
    let made = e.make(EntryKind::Spi, args.edge, args.core);
    let issued = match made {
        Ok(()) => ops::issue_handler(&mut DirectSlots, control, entry, dst).map_err(status_of),
        Err(MakeError::Busy) => Err(Status::Busy),
        Err(MakeError::Core) => Err(Status::InvalidArgument),
    };
    if let Err(s) = issued {
        irq.set_trigger(i, false);
        irq.set_target(i, irq.cores().boot());
        return Err(s);
    }
    state::write(entry, e);
    irq.enable(i);
    Ok(())
}

/// The status for a refusal of `kcap::ops`.
pub fn status_of(e: Error) -> Status {
    match e {
        Error::Empty => Status::InvalidCapability,
        Error::WrongKind => Status::WrongKind,
        Error::MissingRight => Status::MissingRight,
        Error::DestNotEmpty | Error::SameSlot => Status::Busy,
        _ => Status::InvalidArgument,
    }
}

/// Binds the handler whose entry is at `entry` to the eventcount whose
/// capability is in `src`, which needs the write right (ADR 0055, rule 2),
/// as seL4's `IRQHandler_SetNotification`: slot 1 gets a plain copy of it,
/// as its child. Binding again replaces the eventcount: the entry is marked
/// replacing (`kirq::handler::Entry::start_replace`), then whatever slot 1
/// holds is deleted, under `budget`, so the call may stop at a preemption
/// point, and is then made again from its start, finding the deletion
/// further on (K23). Until the new copy is in slot 1, a fire is recorded,
/// and never masks an edge-triggered interrupt or MSI, even once anything
/// else, such as a revocation of the old eventcount's untyped memory, has
/// finished the old copy's zombie and emptied slot 1; the end advances the
/// new eventcount once for it ([`end_replace`]). "Object destroyed" for a
/// handler that isn't live. A refusal changes nothing, the mark included:
/// the kernel can't tell a refused restart of a stopped rebind from another
/// holder's call (K23), so the mark stays for the next bind that succeeds,
/// whoever makes it, or a clear or the handler's deletion. So does a
/// refusal by the system call's lookups (`super::syscall::set_eventcount`),
/// which never reach this function.
pub fn set_eventcount<P: Pending>(
    entry: u64,
    src: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    if state::read(entry).state != State::Live {
        return Ok(Err(Status::ObjectDestroyed));
    }
    let refused = match cap::cap(src) {
        Cap::Eventcount { rights, .. } if rights.contains(Rights::WRITE) => None,
        Cap::Eventcount { .. } => Some(Status::MissingRight),
        Cap::Null => Some(Status::InvalidCapability),
        _ => Some(Status::WrongKind),
    };
    // The copy's one other refusal, a source at the tree's greatest depth,
    // is checked before the old binding is deleted, so a refused first
    // call keeps it. Slot 1 is a kernel slot no lookup reaches, so it is
    // never `src`.
    let refused = refused.or_else(|| {
        (kcap::slot::read(&DirectSlots, src).depth == kcap::slot::MAX_DEPTH)
            .then(|| status_of(Error::TooDeep))
    });
    if let Some(s) = refused {
        // Even with a rebind under way: this may be another holder's call,
        // so the stopped rebind keeps its mark and any fire it recorded.
        return Ok(Err(s));
    }
    let slot = state::slot(entry, EVENTCOUNT_SLOT);
    if !cap::cap(slot).is_null() {
        let mut e = state::read(entry);
        e.start_replace();
        state::write(entry, e);
        cap::delete_with(slot, budget)?;
    }
    // A copy refused after the deletion leaves the mark too, as any other
    // refusal does.
    let r = ops::copy(&mut DirectSlots, src, slot).map_err(status_of);
    if r.is_ok() {
        end_replace(entry);
    }
    Ok(r)
}

/// A rebind's new copy is in slot 1: clears the entry's replacing mark,
/// and advances the new eventcount once if the interrupt fired while it
/// was set, as that fire's advance would have, on this core's work list
/// (K24).
fn end_replace(entry: u64) {
    let mut e = state::read(entry);
    if e.end_replace()
        && let Cap::Eventcount { ptr, .. } = cap::cap(state::slot(entry, EVENTCOUNT_SLOT))
    {
        advance(&mut e, Ec(ptr), table().intid_of(entry));
    }
    state::write(entry, e);
}

/// A clear abandons a rebind under way while the handler stays live: drops
/// a fire it recorded, logged once, as an unbound fire is.
fn abandon_replace(entry: u64) {
    let mut e = state::read(entry);
    let log = e.abandon_replace();
    state::write(entry, e);
    if log {
        crate::klog!(
            Warning,
            "interrupts",
            "INTID {}'s handler has no eventcount; a fire during an abandoned rebind is dropped",
            table().intid_of(entry).0
        );
    }
}

/// Advances `ec` for a fire of `i`, whose entry is `e`: at its maximum the
/// count stays, logged once (ADR 0053, rule 3).
fn advance(e: &mut Entry, ec: Ec, i: Intid) {
    if advance_for_interrupt(ec).is_err() && e.count_at_max() {
        crate::klog!(
            Warning,
            "interrupts",
            "INTID {}'s eventcount is at its maximum; the interrupt is dropped",
            i.0
        );
    }
}

/// Unbinds the handler whose entry is at `entry`, as seL4's
/// `IRQHandler_Clear`: abandons a rebind under way ([`abandon_replace`]),
/// whoever started it, as an explicit unbind, then deletes slot 1's copy
/// under `budget`, made again at a preemption point, as [`set_eventcount`]
/// is. Its interrupt is masked at its next fire, and logged. "Object
/// destroyed" for a handler that isn't live.
pub fn clear<P: Pending>(
    entry: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    if state::read(entry).state != State::Live {
        return Ok(Err(Status::ObjectDestroyed));
    }
    abandon_replace(entry);
    let slot = state::slot(entry, EVENTCOUNT_SLOT);
    if !cap::cap(slot).is_null() {
        cap::delete_with(slot, budget)?;
    }
    Ok(Ok(()))
}

/// The driver acknowledges, through the handler whose entry is at `entry`
/// (ADR 0055, rule 3), as seL4's `IRQHandler_Ack`: an interrupt the kernel
/// masked, a level-triggered one after each fire or any one that fired
/// unbound, is unmasked; anything else needs nothing. "Object destroyed"
/// for a handler that isn't live; "unavailable" for an LPI's once the ITS
/// has failed (K39).
pub fn ack(entry: u64) -> Result<(), Status> {
    let mut e = state::read(entry);
    let r = e.ack(e.kind == EntryKind::Lpi && its::failed());
    match r {
        Ok(Ack::Nothing) => Ok(()),
        Ok(Ack::Unmask) => {
            state::write(entry, e);
            let i = table().intid_of(entry);
            match e.kind {
                EntryKind::Spi | EntryKind::V2mSpi => irq().enable(i),
                EntryKind::Lpi => its::unmask(entry, i, e.core)?,
            }
            Ok(())
        }
        Err(AckError::Destroyed) => Err(Status::ObjectDestroyed),
        Err(AckError::Unavailable) => Err(Status::Unavailable),
    }
}

/// Interrupt `i` fired, and `irq::handle` acknowledged it: takes it if its
/// entry isn't free, and says whether it did; a free entry's SPI goes the
/// unclaimed way, disabled and logged once. Runs before the end of
/// interrupt, under the kernel lock, which every caller of `irq::handle`
/// holds: the entry from EL0 and the idle loop take it first, and the
/// boot core holds it throughout the tests (module docs; K24).
pub fn fire(irq: &Irq, i: Intid) -> bool {
    // First, so the free path, whose unclaimed disable races `get` on
    // another core without the lock, is checked too.
    assert!(
        crate::smp::lock::holds_lock(),
        "INTID {} fired without the kernel lock",
        i.0
    );
    let Some(entry) = state::table().and_then(|t| t.entry(i)) else {
        return false;
    };
    let mut e = state::read(entry);
    if e.state == State::Free {
        return false;
    }
    // An eventcount in slot 1 is bound. So is the queue zombie of a
    // deletion still draining it, which a clear stopped at a preemption
    // point leaves there until it is made again (K23): it was the
    // eventcount's last capability, so an advance of it is one no
    // capability can see, and the fire takes the bound path with nothing
    // to advance, as if it came just before the call. Nothing in slot 1 is
    // unbound. A rebind under way marks the entry replacing, which
    // `Entry::fire` checks first, whatever slot 1 holds: the fire is
    // recorded for the new eventcount, and an edge-triggered interrupt or
    // MSI isn't masked, even once something else finished the old copy's
    // zombie (kernel specification, "Interrupt handlers", Binding).
    let (ec, bound) = match cap::cap(state::slot(entry, EVENTCOUNT_SLOT)) {
        Cap::Eventcount { ptr, .. } => (Some(Ec(ptr)), true),
        Cap::Zombie { .. } => (None, true),
        _ => (None, false),
    };
    let live = e.state == State::Live;
    let f = e.fire(bound);
    if f.mask {
        match e.kind {
            EntryKind::Spi | EntryKind::V2mSpi => {
                let ended = irq.disable_spi(i);
                note_rwp(&mut e, i, ended);
            }
            // The redistributor rereads the byte only after an `INV`: a
            // live handler's interrupt stays masked until acknowledged. A
            // dying or dead one's needs no command (`its::mask`).
            EntryKind::Lpi => its::mask(entry, i, e.core, live && its::is_enabled()),
        }
    }
    if f.advance
        && let Some(ec) = ec
    {
        advance(&mut e, ec, i);
    }
    state::write(entry, e);
    match f.log {
        Some(FireLog::Unbound) => crate::klog!(
            Warning,
            "interrupts",
            "INTID {}'s handler has no eventcount; masked until acknowledged",
            i.0
        ),
        Some(FireLog::NotLive) => crate::klog!(
            Warning,
            "interrupts",
            "INTID {} fired while its handler is being deleted; masked",
            i.0
        ),
        Some(FireLog::Dead) => crate::klog!(
            Warning,
            "interrupts",
            "INTID {} fired after its device's object was freed; masked",
            i.0
        ),
        None => {}
    }
    true
}

/// The last capability to the handler `cap` is becoming a zombie
/// (`crate::cap::KernelHooks::zombify`): the entry is dying, and its
/// interrupt is masked before its slots are cleared. A rebind under way is
/// abandoned, and a fire it recorded dropped with no log
/// (`kirq::handler::Entry::zombify`). One unit.
pub fn zombify(cap: &Cap) -> u32 {
    let Cap::IrqHandler { ptr } = *cap else {
        panic!("{cap:x?} isn't an interrupt handler");
    };
    let i = table().intid_of(ptr);
    let mut e = state::read(ptr);
    let z = e.zombify(its::is_enabled());
    if z.mask {
        match e.kind {
            EntryKind::Spi | EntryKind::V2mSpi => {
                let ended = irq().disable_spi(i);
                note_rwp(&mut e, i, ended);
            }
            EntryKind::Lpi => its::mask(ptr, i, e.core, z.its_commands),
        }
    }
    state::write(ptr, e);
    1
}

/// The handler zombie `cap` has cleared both its slots
/// (`crate::cap::KernelHooks::finish`): its SPI is put back as the
/// distributor's setup left it, not pending, level-triggered and routed to
/// the boot core; or its LPI's event is discarded and its LPI freed
/// (`its::finish`). The entry is free, so a new handler may be made for it.
/// One unit.
pub fn finish(cap: &Cap) -> u32 {
    let Cap::Zombie {
        kind: ZombieKind::IrqHandler,
        ptr,
        ..
    } = *cap
    else {
        panic!("{cap:x?} isn't an interrupt handler's zombie");
    };
    let i = table().intid_of(ptr);
    let mut e = state::read(ptr);
    let (kind, core) = (e.kind, e.core);
    let f = e.finish(its::is_enabled());
    if f.reset_spi {
        let irq = irq();
        irq.clear_pending(i);
        irq.set_trigger(i, false);
        irq.set_target(i, irq.cores().boot());
    }
    if kind == EntryKind::Lpi {
        // Its LPI words first, before the entry is cleared: the device's
        // object is read only while its device isn't gone (`f`).
        its::finish(i, core, state::read_lpi(ptr), f);
        state::write_lpi(ptr, LpiOf::default());
    }
    if kind == EntryKind::V2mSpi {
        state::write_requester(ptr, 0);
    }
    state::write(ptr, e);
    1
}

/// The entry of interrupt `i`, for the tests.
#[cfg(aspis_test_build)]
pub fn entry(i: Intid) -> Option<u64> {
    state::table().and_then(|t| t.entry(i))
}

/// The state of the entry at `entry`, for the tests.
#[cfg(aspis_test_build)]
pub fn state_of(entry: u64) -> Entry {
    state::read(entry)
}

/// Whether the entry at `entry` is free and all clear, for the tests.
#[cfg(aspis_test_build)]
pub fn is_clear(entry: u64) -> bool {
    state::is_clear(entry)
}

/// Slot 1 of the entry at `entry`, for the tests.
#[cfg(aspis_test_build)]
pub fn eventcount_slot(entry: u64) -> SlotRef {
    state::slot(entry, EVENTCOUNT_SLOT)
}
