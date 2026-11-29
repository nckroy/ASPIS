// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The interrupt calls, decoded (C13b; ADR 0055; kernel specification,
//! "Interrupt handlers"): the surface the test trap calls now
//! (`crate::testing::trap`), and C17's entry table later, with the same
//! decoded arguments, as `crate::ipc::syscall` is C14's.
//!
//! Capabilities are named by their address in the calling thread's
//! capability space, from its root CNode in slot 1, and a destination slot
//! by its address at depth 64, as C17's calls will name them. The packed
//! arguments are decoded by `kirq::abi`, which refuses every reserved bit,
//! so C17 decodes them the same way. Each call writes x0. A call with a
//! long part ([`set_eventcount`], [`clear`]) returns [`Preempted`] at a
//! preemption point, having made progress, and is made again from its
//! `SVC` (`crate::sched::entry::restart`).
//!
//! C17 inherits the calls of `aspis.kernel.interrupt_control` (`get`,
//! `msi_alloc`, `its_setup`) and `aspis.kernel.interrupt_handler` (`ack`,
//! `set_eventcount`, `clear`), with their call and status numbers, and
//! `msi_alloc`'s results: the doorbell, vector 0's data, and the number of
//! handlers made, and its slot layout ([`msi_alloc`]: through the ITS the
//! device's object first, then the handlers); and `its_setup`'s size in
//! bits on a refusal for a piece
//! too small (K38). `msi_alloc` and `its_setup` have long parts too: a
//! retype that resets its piece.

use super::handler;
use super::its;
use super::msi;
use crate::cap::DirectSlots;
use crate::ipc::endpoint::set_status;
use crate::ipc::syscall::lookup;
use crate::sched::object::Tcb;
use kcap::SlotRef;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;

/// The empty slot `addr` names at depth 64 in `t`'s capability space.
fn dest(t: Tcb, addr: u64) -> Result<SlotRef, Status> {
    locate(t, addr).map(|l| l.slot)
}

/// [`dest`], with where the slot is in its CNode.
fn locate(t: Tcb, addr: u64) -> Result<kcap::lookup::Located, Status> {
    kcap::lookup::locate_slot(&DirectSlots, t.slot_cap(1), addr, 64)
        .map_err(|_| Status::InvalidCapability)
}

/// The entry of the handler capability at `addr`.
fn entry(t: Tcb, addr: u64) -> Result<u64, Status> {
    handler::entry_of(&lookup(t, addr)?.1)
}

/// `get`: makes a handler for the SPI in `x1`, with the trigger and target
/// core in `x2` (`kirq::abi::decode_get`), from the interrupt control
/// capability at `control`, into the empty slot at `dst`.
pub fn get(t: Tcb, control: u64, x1: u64, x2: u64, dst: u64) {
    let r = (|| {
        let (c, _) = lookup(t, control)?;
        let args = kirq::abi::decode_get(x1, x2).map_err(|_| Status::InvalidArgument)?;
        handler::get(c, args, dest(t, dst)?)
    })();
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// `ack` through the handler at `h`.
pub fn ack(t: Tcb, h: u64) {
    let r = entry(t, h).and_then(handler::ack);
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// `set_eventcount`: binds the handler at `h` to the eventcount at `ec`,
/// which needs the write right. A lookup refused here, as every refusal
/// is, leaves a rebind under way marked replacing (`handler::set_eventcount`).
pub fn set_eventcount<P: Pending>(
    t: Tcb,
    h: u64,
    ec: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let looked = entry(t, h).and_then(|e| Ok((e, lookup(t, ec)?.0)));
    let r = match looked {
        Ok((e, src)) => handler::set_eventcount(e, src, budget)?,
        Err(s) => Err(s),
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}

/// `clear`: unbinds the handler at `h`.
pub fn clear<P: Pending>(t: Tcb, h: u64, budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = match entry(t, h) {
        Ok(e) => handler::clear(e, budget)?,
        Err(s) => Err(s),
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}

/// `msi_alloc`: asks for MSIs for the device and count in `x1` and `x2`,
/// with its cores (`kirq::abi::decode_msi_alloc`), from the interrupt
/// control capability at `control` (`super::msi::alloc`). `untyped` is the
/// address of the untyped capability an ITS device's table is made from,
/// or 0 for none, as GICv2m needs. What the call makes goes into the empty
/// slots from `dst`, at depth 64, the slot it names and the slots after
/// it in the same CNode, as seL4's `Untyped_Retype` fills a window of its
/// destination CNode: "invalid capability" if `dst` can't be looked up,
/// "invalid argument" if the run would pass the CNode's last slot. Only
/// `dst` is looked up. Through the ITS, slot `dst` gets the device's object and
/// `dst + 1` to `dst + count` the handlers, so `count + 1` slots; through
/// GICv2m, `dst` to `dst + size - 1` get the handlers, where `size` is the
/// count rounded up to a power of two. On success x1 is the doorbell's
/// physical address, x2 vector 0's data, and x3 the number of handlers
/// made (`size` through GICv2m); on failure all three are 0. A request
/// through the ITS stops at a preemption point while its retype resets the
/// piece, and is made again.
pub fn msi_alloc<P: Pending>(
    t: Tcb,
    control: u64,
    [x1, x2, untyped, dst]: [u64; 4],
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| {
        let (c, _) = lookup(t, control).map_err(Ok)?;
        let args = kirq::abi::decode_msi_alloc(x1, x2).map_err(|_| Ok(Status::InvalidArgument))?;
        let ut = match untyped {
            0 => None,
            a => Some(lookup(t, a).map_err(Ok)?.0),
        };
        let first = locate(t, dst).map_err(Ok)?;
        let slots = |k: u64| first.after(k).ok_or(Status::InvalidArgument);
        match msi::alloc_with(c, args, ut, &slots, budget) {
            Ok(r) => r.map_err(Ok),
            Err(p) => Err(Err(p)),
        }
    })();
    let (x1, x2, x3) = match r {
        Ok(v) => (v.doorbell, v.data as u64, v.handlers as u64),
        Err(Err(p)) => return Err(p),
        Err(Ok(_)) => (0, 0, 0),
    };
    set_status(t, r.err().map_or(Status::Ok, |e| e.unwrap_or(Status::Ok)));
    t.with(|b| {
        b.ctx.x[1] = x1;
        b.ctx.x[2] = x2;
        b.ctx.x[3] = x3;
    });
    Ok(())
}

/// `its_setup`: sets the ITS up with tables made from the untyped
/// capability at `ut`, from the interrupt control capability at `control`
/// (`super::its::setup`). On "invalid argument" for a piece too small, x1
/// is the size in bits the tables not made yet need, else 0. Stopped at a
/// preemption point while its first retype resets the piece, before any
/// table is made, and made again.
pub fn its_setup<P: Pending>(
    t: Tcb,
    control: u64,
    ut: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let looked = lookup(t, control).and_then(|(c, _)| Ok((c, lookup(t, ut)?.0)));
    let r = match looked {
        Ok((c, u)) => its::setup(c, u, budget)?,
        Err(s) => Err(s.into()),
    };
    set_status(t, r.err().map_or(Status::Ok, |e| e.status));
    let need = r.err().map_or(0, |e| e.need_bits as u64);
    t.with(|b| b.ctx.x[1] = need);
    Ok(())
}

/// The ITS's test operations (test builds only; the test trap's ITS_TEST):
/// 0 makes the next wait for the ITS fail (`its::FAIL_AT`); 1 restores a
/// failed ITS; 2
/// reads the queue's positions when the last device object was freed into
/// x1 to x3; 3 makes the next `get` find its trigger readback different,
/// taken by that call even if it is refused before the trigger write.
#[cfg(aspis_test_build)]
pub fn its_test(t: Tcb, op: u64) {
    use core::sync::atomic::Ordering;
    let r = match op {
        0 => {
            its::FAIL_AT.set(1);
            Ok(())
        }
        1 => its::restore_for_tests(),
        2 => {
            let p = its::TEARDOWN.each_ref().map(|a| a.load(Ordering::Relaxed));
            t.with(|b| b.ctx.x[1..4].copy_from_slice(&p));
            Ok(())
        }
        3 => {
            handler::FORCE_TRIGGER_MISMATCH.store(true, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(Status::InvalidArgument),
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// Writes the data of the handler at `h` to its doorbell, as its device
/// would (test builds only; `super::msi::write`).
#[cfg(aspis_test_build)]
pub fn msi_write(t: Tcb, h: u64) {
    let r = entry(t, h).and_then(msi::write);
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// Sets the SPI `x0` names pending through `GICD_ISPENDR`, as a device's
/// line would (test builds only: the in-QEMU tests raise SPIs this way).
/// "Invalid argument" for anything but an SPI below the lines.
#[cfg(aspis_test_build)]
pub fn spi_pend(t: Tcb, x0: u64) {
    let r = match super::get() {
        Some(irq) if x0 >> 32 == 0 => {
            let i = kirq::intid::Intid(x0 as u32);
            if i.is_spi() && i.0 < irq.lines() {
                irq.set_pending(i);
                Ok(())
            } else {
                Err(Status::InvalidArgument)
            }
        }
        _ => Err(Status::InvalidArgument),
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
}
