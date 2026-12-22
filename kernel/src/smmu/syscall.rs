// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calls of `aspis.kernel.device`, decoded (C20a; ADR 0075, rules 2 and
//! 3; kernel specification K85 to K88), as `crate::irq::syscall` decodes the
//! interrupt calls: capabilities and destination slots are named at depth 64
//! in the caller's capability space, and a word wider than its type is
//! refused "invalid argument", never cut down.
//!
//! [`setup`], [`make_device`] and [`narrow`] take device control, [`map`],
//! [`unmap`], [`resolve`] and [`faults`] a device, as does `msi_alloc`,
//! which `crate::irq::syscall` decodes, and [`info`] either. The
//! wrong one of the two is "wrong kind", as any other capability is. The long ones,
//! [`setup`], [`make_device`], [`map`] and [`unmap`], return [`Preempted`]
//! at a preemption point and are made again from their `SVC`
//! (`crate::sched::entry::restart`), so they write no register before then.

use super::device;
use crate::cap::DirectSlots;
use crate::ipc::syscall::lookup;
use crate::irq::syscall::dest;
use crate::sched::object::Tcb;
use crate::syscall::{cap_status, results, status};
use kcap::cap::Cap;
use kcap::ops;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kvm::dma::{MapArgs, Reach};

/// A requester ID, or another word of 32 bits.
fn word32(x: u64) -> Result<u32, Status> {
    u32::try_from(x).map_err(|_| Status::InvalidArgument)
}

/// The results of [`map`] and [`resolve`]: the address the device must use,
/// and how many octets from there it may use the same way.
fn reach(r: Reach) -> [u64; 2] {
    [r.address, r.contiguous]
}

/// `setup`: sets the SMMU up with tables made from the untyped capability at
/// `ut`, from the device control at `control` (`super::setup`). x1 is the
/// size in bits the tables need where the piece is too small, else 0.
pub fn setup<P: Pending>(
    t: Tcb,
    control: u64,
    ut: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let looked = lookup(t, control).and_then(|(c, _)| Ok((c, lookup(t, ut)?.0)));
    let r = match looked {
        Ok((c, u)) => super::setup(c, u, budget)?,
        Err(s) => Err(s.into()),
    };
    status(t, r.map_err(|e| e.status));
    let need = r.err().map_or(0, |e| u64::from(e.need_bits));
    t.with(|b| b.ctx.x[1] = need);
    Ok(())
}

/// `make_device`: makes the device of the requester in `x1` from the untyped
/// capability at `x2`, of 2^`x3` octets, into the empty slot at `x4`
/// (`device::make_device`).
pub fn make_device<P: Pending>(
    t: Tcb,
    control: u64,
    [x1, x2, x3, x4]: [u64; 4],
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let args = (|| {
        let (c, _) = lookup(t, control)?;
        let requester = word32(x1)?;
        let (ut, _) = lookup(t, x2)?;
        let bits = u8::try_from(x3).map_err(|_| Status::InvalidArgument)?;
        Ok((c, requester, ut, bits, dest(t, x4)?))
    })();
    let r = match args {
        Ok((c, requester, ut, bits, dst)) => {
            device::make_device(c, requester, ut, bits, dst, budget)?
        }
        Err(e) => Err(e),
    };
    status(t, r);
    Ok(())
}

/// `narrow`: device control over the requesters `x1` to `x2` alone, into the
/// empty slot at `dst`, a child of the device control at `control`.
pub fn narrow(t: Tcb, control: u64, x1: u64, x2: u64, dst: u64) {
    let r = (|| {
        let (c, _) = lookup(t, control)?;
        let (first, last) = (word32(x1)?, word32(x2)?);
        ops::narrow_device_control(&mut DirectSlots, c, dest(t, dst)?, first, last)
            .map_err(cap_status)
    })();
    status(t, r.map(|_| ()));
}

/// `info`: whether the capability at `a` is device control, the first and
/// last requesters it covers, and whether an SMMU translates for it.
pub fn info(t: Tcb, a: u64) {
    let r = lookup(t, a).and_then(|(_, c)| match c {
        Cap::DeviceControl { first, last } => Ok([1, u64::from(first), u64::from(last), 0]),
        c => {
            let (requester, translated) = device::identity(&c)?;
            let id = u64::from(requester);
            Ok([0, id, id, u64::from(translated)])
        }
    });
    results(t, r);
}

/// `map`: `x4` pages of the memory at `x1`, from page `x3`, at the I/O
/// address `x2` of the device at `dev`, for it to use as `x5` says
/// (`device::map`).
pub fn map<P: Pending>(
    t: Tcb,
    dev: u64,
    [x1, x2, x3, x4, x5]: [u64; 5],
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let a = MapArgs {
        io: x2,
        offset: x3,
        pages: x4,
        access: x5,
    };
    let looked = lookup(t, dev).and_then(|(_, d)| Ok((d, lookup(t, x1)?.0)));
    let r = match looked {
        Ok((d, memory)) => device::map(&d, memory, &a, budget)?,
        Err(e) => Err(e),
    };
    results(t, r.map(reach));
    Ok(())
}

/// `unmap`: ends the mapping of the device at `dev` that starts at the I/O
/// address `io` (`device::unmap`).
pub fn unmap<P: Pending>(
    t: Tcb,
    dev: u64,
    io: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = match lookup(t, dev) {
        Ok((_, d)) => device::unmap(&d, io, budget)?,
        Err(e) => Err(e),
    };
    status(t, r);
    Ok(())
}

/// `resolve`: the address the device at `dev` must use for the I/O address
/// `io` (`device::resolve`).
pub fn resolve(t: Tcb, dev: u64, io: u64) {
    let r = lookup(t, dev).and_then(|(_, d)| device::resolve(&d, io));
    results(t, r.map(reach));
}

/// `faults`: the faults of the device at `dev` since the last call, which it
/// clears: how many, and the last one's address, reason and direction (K88).
pub fn faults(t: Tcb, dev: u64) {
    let r = lookup(t, dev).and_then(|(_, d)| device::faults(&d));
    results(
        t,
        r.map(|f| [f.count, f.address, f.reason.into(), f.write.into()]),
    );
}
