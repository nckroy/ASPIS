// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Devices that do DMA (C20a; ADR 0075, rules 2 and 3; kernel specification
//! K86 to K88): making one, its mappings, its faults and its end. What a
//! device object holds, and the order in which a mapping ends, are
//! `kvm::dma`'s; here are the stream table and the commands.
//!
//! **The registry is the stream table.** A live stream's entry names a
//! context descriptor, which lies in its device's object ([`owner`]). There
//! is no other list, so a stream has one device at most.
//!
//! **A stream's start and stop** follow IHI 0070 H.a, 3.21.3.1. The SMMU
//! may read an entry at any time and in any order, so each step is a store
//! it can't misread, then `CMD_CFGI_STE`, `CMD_SYNC` and a wait. The stop
//! ([`stop`]) is a single store of an aborting word. It runs as the object
//! becomes a zombie, before any of its slots clears, and drops everything
//! the SMMU cached for the device: the stream's entry first, then, after a
//! `CMD_SYNC`, its translations. Two invalidations with no `CMD_SYNC`
//! between them may be done in either order (4.7.3), and an access that
//! still used the old entry would then cache a translation behind the second
//! one, for the stream's next device to hit, whose ASID is the same (3.17).
//! So the mappings' unbinds after it send nothing, and the stream can have a
//! new device at once.
//!
//! **After the setup a wait that fails stops the kernel** ([`command`];
//! K87). Turning the SMMU off doesn't wait for the accesses it has let
//! through (6.3.9), so nothing else shows that a device's writes have
//! landed, and the memory they go to is about to be used again. No caller's
//! value reaches a command unchecked: only broken hardware, or a bug in the
//! kernel, gets there.
//!
//! **Faults** (K88) are read from the event queue at every call on a device
//! and at a stream's start and stop, never by an interrupt. A stream's go to
//! its device's header, and the first in the device's life is logged. A read
//! clears the count and not that, or a driver could fill the log with its
//! device's help. Those of streams with no device share one count and one
//! line a boot.

use super::*;
use crate::irq::msi::{self, DstSlots, Vectors};
use crate::vm::KStore;
use aspis_ksmmu::cd;
use aspis_ksmmu::event::Event;
use aspis_ksmmu::idmap::{DmaRanges, route};
use aspis_ksmmu::queue::{events_read, overflowed};
use aspis_ksmmu::ste;
use kipc::msg::Status;
use kirq::abi::MsiAllocArgs;
use kvm::PhysWords;
use kvm::dma::{self, Dev, Faults, MapArgs, Reach};

impl Smmu {
    /// Where word `i` of stream `sid`'s entry lies, for a stream the table
    /// holds.
    fn entry_word(&self, sid: u32, i: usize) -> *mut u64 {
        assert!(
            self.tables.is_some_and(|t| t.covers(sid)) && i < ste::WORDS,
            "stream {sid:#x} is past the stream table"
        );
        let at = table_pa(Role::StreamTable) + u64::from(sid) * ste::BYTES + 8 * i as u64;
        DirectMem.va(at) as *mut u64
    }

    fn read_entry(&self, sid: u32, i: usize) -> u64 {
        // SAFETY: a word of the stream table, an SMMU table of RAM in the
        // direct map, which only this module writes, under the kernel lock.
        unsafe { core::ptr::read_volatile(self.entry_word(sid, i)) }
    }

    /// Stores a word of an entry, in one access, so the SMMU sees the old
    /// word or the new one.
    pub(super) fn write_entry(&mut self, sid: u32, i: usize, w: u64) {
        // SAFETY: as for `read_entry`. The SMMU only reads it.
        unsafe { core::ptr::write_volatile(self.entry_word(sid, i), w) }
    }

    /// The device whose object stream `sid`'s entry names.
    fn owner(&self, sid: u32) -> Option<Dev> {
        if !self.tables.is_some_and(|t| t.covers(sid)) {
            return None;
        }
        ste::context(self.read_entry(sid, 0)).map(|cd| Dev(cd - dma::CONTEXT))
    }

    /// Reads the event queue empty (module docs), one pass of it at most: a
    /// device that faults for ever can't hold the kernel here.
    fn drain(&mut self) {
        if self.state != SmmuState::Enabled {
            return;
        }
        let f = self.frame();
        let (prod, cons) = (f.read32(regs::EVENTQ_PROD), f.read32(regs::EVENTQ_CONS));
        // The records before `prod` were written before it (7.2).
        mm::arch::dsb_ish();
        let base = table_pa(Role::EventQueue);
        let n = EVENTS.used(prod, cons).unwrap_or(0).min(EVENTS.entries());
        let mut at = EVENTS.position(cons);
        for _ in 0..n {
            let va = DirectMem.va(base + EVENTS.offset(at)) as *const u64;
            // SAFETY: a 32-byte record of the event queue, an SMMU table of
            // RAM in the direct map. The SMMU writes it no more until
            // EVENTQ_CONS passes it.
            let w = core::array::from_fn(|i| unsafe { core::ptr::read_volatile(va.add(i)) });
            self.event(&Event::decode(w));
            at = EVENTS.advance(at, 1);
        }
        if overflowed(prod, cons) && !core::mem::replace(&mut self.lost_logged, true) {
            crate::klog!(
                Notice,
                "smmu",
                "the SMMU's event queue was full, so some DMA faults were lost (logged once)"
            );
        }
        // The records are read before the SMMU may write over them.
        mm::arch::dsb_ish();
        f.write32(regs::EVENTQ_CONS, events_read(at, prod));
        self.other_errors(f);
    }

    /// One fault: its device's, or no device's (module docs).
    fn event(&mut self, e: &Event) {
        let (address, write) = (e.address.unwrap_or(0), e.write.unwrap_or(false));
        let Some(d) = self.owner(e.sid) else {
            self.strays = self.strays.saturating_add(1);
            if self.strays == 1 {
                crate::klog!(
                    Notice,
                    "smmu",
                    "stream {:#x} has no device, and its DMA was refused ({:?} at {address:#x}); later ones aren't logged",
                    e.sid,
                    e.kind
                );
            }
            return;
        };
        if dma::fault(&mut KStore, d, address, e.kind.number(), write) {
            crate::klog!(
                Notice,
                "smmu",
                "a DMA {} of stream {:#x} was refused ({:?} at {address:#x}); its device's later ones aren't logged",
                match e.write {
                    Some(true) => "write",
                    Some(false) => "read",
                    None => "access",
                },
                e.sid,
                e.kind
            );
        }
    }

    /// Acknowledges the errors that stop nothing the kernel waits for, such
    /// as an event the SMMU couldn't write, and logs each kind once. The
    /// others are the command queue's and the SMMU's own, which the next
    /// wait finds ([`Smmu::run`]).
    fn other_errors(&mut self, f: Mmio) {
        let (gerror, gerrorn) = (f.read32(regs::GERROR), f.read32(regs::GERRORN));
        let errors = regs::gerror_active(gerror, gerrorn)
            & !(regs::GERROR_CMDQ | regs::GERROR_SERVICE_FAILURE);
        if errors == 0 {
            return;
        }
        if errors & !self.errors_logged != 0 {
            crate::klog!(
                Error,
                "smmu",
                "the SMMU at {:#x} reports the errors {errors:#x} (each logged once)",
                self.pa
            );
            self.errors_logged |= errors;
        }
        f.write32(
            regs::GERRORN,
            regs::gerrorn_acknowledge(gerror, gerrorn, errors),
        );
    }
}

/// Sends `cmds` for a stream that has translated, and waits until the SMMU
/// has finished them. A failure panics (module docs), once the state is let
/// go, so that a test that expects it can go on.
fn command(cmds: &[Command]) {
    let r = with(|s| s.run(cmds).map_err(|why| (why, s.pa)));
    if let Err((why, pa)) = r {
        panic!(
            "the SMMU at {pa:#x} didn't finish its commands ({why:?}), so a device's DMA may still reach memory the kernel hands out"
        );
    }
}

/// `make_device` (ADR 0075, rule 3): makes the device of the PCIe requester
/// `requester` in the empty slot `dst`, from the untyped memory in `ut`, of
/// `2^bits` octets, by the device-control capability in `control`. Its
/// tables map nothing, so it reaches nothing. Under `budget`: only the
/// retype, which may reset the piece, can stop at a preemption point,
/// before anything is made.
///
/// - "wrong kind" unless `control` holds device control and `ut` untyped
///   memory;
/// - "invalid argument" for a requester outside the control's range or that
///   no host bridge serves, or a size that holds no device;
/// - "unavailable" where the device tree doesn't say how the requester
///   reaches memory, or it is behind an SMMU that the kernel doesn't drive,
///   or hasn't set up;
/// - "busy" where its stream has a device already: its own, or that of
///   another requester the bridge maps to the same stream;
/// - the retype's refusals.
pub fn make_device<P: Pending>(
    control: SlotRef,
    requester: u32,
    ut: SlotRef,
    bits: u8,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let stream = match admit(control, requester, bits) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    // Untyped memory of a dying job, or inside a piece being taken back,
    // makes nothing (C16).
    if let Err(e) = crate::job::check_untyped(&cap::cap(ut)) {
        return Ok(Err(e));
    }
    let ptr = match ops::retype_dma_device(&mut DirectSlots, ut, bits, dst, budget) {
        Ok(Cap::Device { ptr, .. }) => ptr,
        Ok(c) => panic!("a device's retype made {c:x?}"),
        Err(Error::Preempted) => return Err(Preempted),
        Err(e) => return Ok(Err(crate::vm::syscall::retype_status(e))),
    };
    let d = Dev(ptr);
    dma::create(&mut KStore, d, bits, requester, stream);
    if let Some(sid) = stream {
        start(d, sid);
    }
    Ok(Ok(()))
}

/// The checks of [`make_device`] before anything changes: the stream the
/// device is behind, or `None` where no SMMU is.
fn admit(control: SlotRef, requester: u32, bits: u8) -> Result<Option<u16>, Status> {
    match cap::cap(control) {
        Cap::DeviceControl { first, last } if (first..=last).contains(&requester) => {}
        Cap::DeviceControl { .. } => return Err(Status::InvalidArgument),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    }
    let stream = with(|s| {
        let (phandle, sid) = match s.route(requester) {
            Route::Untranslated(_) => return Ok(None),
            Route::Stream { phandle, sid } => (phandle, sid),
            Route::Unserved => return Err(Status::InvalidArgument),
            Route::Broken => return Err(Status::Unavailable),
        };
        let covered = s.tables.is_some_and(|t| t.covers(sid));
        let Ok(sid16) = u16::try_from(sid) else {
            return Err(Status::Unavailable);
        };
        if s.state != SmmuState::Enabled || phandle != s.phandle || !covered {
            return Err(Status::Unavailable);
        }
        if s.owner(sid).is_some() {
            return Err(Status::Busy);
        }
        Ok(Some(sid16))
    })?;
    if !dma::bits_fit(bits, stream.is_some()) {
        return Err(Status::InvalidArgument);
    }
    Ok(stream)
}

impl Smmu {
    pub(super) fn route(&self, requester: u32) -> Route {
        route(
            &self.bridges[..self.kept],
            self.total,
            Rid::from_word(requester),
        )
    }
}

/// Points the stream `sid` at the new device `d` (module docs): its context
/// descriptor, then the stream's entry, made invalid, filled in but for its
/// first word, and made valid, with a wait after each step.
fn start(d: Dev, sid: u16) {
    let Some(caps) = with(|s| s.caps) else {
        panic!("a stream starts behind no SMMU");
    };
    let context = cd::Context {
        table: d.root(),
        asid: sid,
        mair: mm::arch::mair(),
        pa_bits: caps.pa_bits(),
    };
    let at = d.0 + dma::CONTEXT;
    // The object lies in RAM, all of which the SMMU reaches (`Smmu::check`),
    // aligned to its size.
    let (Some(cd), Some(entry)) = (context.encode(), ste::translate(at, &caps)) else {
        panic!("the SMMU can't use the device object at {:#x}", d.0);
    };
    for (i, w) in cd.into_iter().enumerate() {
        KStore.write(at + 8 * i as u64, w);
    }
    let sid32 = u32::from(sid);
    with(|s| {
        // What is queued for the stream was another's fault.
        s.drain();
        s.write_entry(sid32, 0, 0);
    });
    command(&[Command::cfgi_ste(sid32)]);
    with(|s| {
        for (i, w) in entry.into_iter().enumerate().skip(1) {
            s.write_entry(sid32, i, w);
        }
    });
    command(&[Command::cfgi_ste(sid32)]);
    with(|s| s.write_entry(sid32, 0, entry[0]));
    command(&[Command::cfgi_ste(sid32)]);
}

/// The object of the device at `ptr` is about to become a zombie: the device
/// stops, before any of its mappings ends (module docs). Returns the units
/// of work.
pub fn stop(ptr: u64) -> u32 {
    let d = Dev(ptr);
    let h = header(d);
    if let Some(asid) = h.stream {
        let sid = u32::from(asid);
        with(|s| {
            s.drain();
            debug_assert_eq!(s.owner(sid), Some(d), "stream {sid:#x} isn't the device's");
            s.write_entry(sid, 0, ste::ABORT0);
        });
        command(&[
            Command::cfgi_ste(sid),
            Command::sync(),
            Command::tlbi_asid(asid),
        ]);
    }
    dma::set_stopped(&mut KStore, d);
    1 + if h.stream.is_some() { WAIT_UNITS } else { 0 }
}

/// The units of work a wait for the SMMU counts as: a guess, that a wait
/// costs what a few table entries do.
const WAIT_UNITS: u32 = 8;

fn header(d: Dev) -> dma::Header {
    match dma::header(&KStore, d) {
        Some(h) => h,
        None => panic!("the object at {:#x} is no device", d.0),
    }
}

/// The entries for `addresses` were cleared in the tables of the device of
/// `asid` (`kvm::store::VmStore::dma_invalidate`).
pub fn invalidate(asid: u16, addresses: &[u64]) {
    let mut cmds = [Command::sync(); dma::UNBIND_PAGES as usize];
    assert!(
        addresses.len() <= cmds.len(),
        "{} addresses invalidated at once",
        addresses.len()
    );
    for (c, &io) in cmds.iter_mut().zip(addresses) {
        *c = Command::tlbi_page(asid, io);
    }
    command(&cmds[..addresses.len()]);
}

/// How an untranslated device reaches memory. A translated one's calls ask
/// for no bus address, and a requester whose route changed has none.
struct Bus(Option<DmaRanges>);

impl Bus {
    fn of(d: Dev) -> Bus {
        let h = header(d);
        if h.stream.is_some() {
            return Bus(None);
        }
        Bus(match with(|s| s.route(h.requester)) {
            Route::Untranslated(r) => Some(r),
            _ => None,
        })
    }

    fn address(&self, pa: u64, len: u64) -> Option<u64> {
        self.0.as_ref()?.bus(pa, len)
    }
}

/// The device a capability names, with its stream's faults read first.
fn device(dev: &Cap) -> Result<Dev, Status> {
    let d = Dev::of(dev)?;
    with(Smmu::drain);
    Ok(d)
}

/// `map` (`kvm::dma::map`): memory for the device `dev` to reach.
pub fn map<P: Pending>(
    dev: &Cap,
    memory: SlotRef,
    a: &MapArgs,
    budget: &mut Budget<P>,
) -> Result<Result<Reach, Status>, Preempted> {
    let d = match device(dev) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let bus = Bus::of(d);
    let r = dma::map(
        &mut KStore,
        d,
        memory,
        a,
        &|pa, len| bus.address(pa, len),
        budget,
    );
    crate::vm::reap();
    r
}

/// `unmap` (`kvm::dma::unmap`): once it returns, the device can't reach the
/// memory.
pub fn unmap<P: Pending>(
    dev: &Cap,
    io: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let d = match device(dev) {
        Ok(d) => d,
        Err(e) => return Ok(Err(e)),
    };
    let r = dma::unmap(&mut KStore, d, io, budget);
    crate::vm::reap();
    r
}

/// `resolve` (`kvm::dma::resolve`): the address the device uses for `io`.
pub fn resolve(dev: &Cap, io: u64) -> Result<Reach, Status> {
    let d = device(dev)?;
    let bus = Bus::of(d);
    dma::resolve(&KStore, d, io, &|pa, len| bus.address(pa, len))
}

/// `msi_alloc` (ADR 0075, rule 4): MSI-X vectors for the device `dev`, whose
/// requester ID `args` names. The doorbell's page is mapped in its stream
/// before any vector is taken (`kvm::dma::map_doorbell`), and stays there
/// until the device ends, whether the request succeeds or not: the device
/// may write any interrupt number there, but no memory. A request made again,
/// after a preemption point too, finds it mapped.
///
/// The refusals are `irq::msi`'s, a second request's "busy" while the first's
/// vectors live among them, and "at limit" where the device's object has no
/// table page left for the doorbell's.
pub fn msi_alloc<P: Pending>(
    dev: &Cap,
    args: MsiAllocArgs,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
    budget: &mut Budget<P>,
) -> Result<Result<Vectors, Status>, Preempted> {
    let mapped = device(dev)
        .and_then(|d| msi::doorbell(args).and_then(|at| dma::map_doorbell(&mut KStore, d, at)));
    let doorbell = match mapped {
        Ok(at) => at,
        Err(e) => return Ok(Err(e)),
    };
    let r = msi::alloc_for_device(args, untyped, dst, budget)?;
    Ok(r.map(|v| Vectors { doorbell, ..v }))
}

/// The requester ID the device `dev` was made for, and whether the SMMU
/// translates for it.
pub fn identity(dev: &Cap) -> Result<(u32, bool), Status> {
    let h = header(device(dev)?);
    Ok((h.requester, h.stream.is_some()))
}

/// `faults`: the device's faults since the last call (K88).
pub fn faults(dev: &Cap) -> Result<Faults, Status> {
    let d = device(dev)?;
    Ok(dma::take_faults(&mut KStore, d))
}

/// In test builds, checks that the stream table agrees with the device
/// object `d`: a device that runs is named by its stream's entry, whole, and
/// a stopped one by none.
#[cfg(aspis_test_build)]
pub fn check_stream(d: Dev) -> Result<(), &'static str> {
    let h = dma::header(&KStore, d).ok_or("no header")?;
    let Some(sid) = h.stream.map(u32::from) else {
        return Ok(());
    };
    with(|s| {
        if h.stopped {
            return match s.owner(sid) {
                Some(o) if o == d => Err("a stopped device's stream still translates"),
                _ => Ok(()),
            };
        }
        let want = s
            .caps
            .and_then(|c| ste::translate(d.0 + dma::CONTEXT, &c))
            .ok_or("no SMMU")?;
        if (0..ste::WORDS).all(|i| s.read_entry(sid, i) == want[i]) {
            Ok(())
        } else {
            Err("its stream's entry isn't its own")
        }
    })
}

/// In test builds, how many streams translate: as many as there are
/// translated devices that run.
#[cfg(aspis_test_build)]
pub fn live_streams() -> usize {
    with(|s| match (s.state, s.tables) {
        (SmmuState::Enabled, Some(t)) => (0..1u32 << t.stream_bits())
            .filter(|&sid| s.owner(sid).is_some())
            .count(),
        _ => 0,
    })
}

/// In test builds, gives the kernel an event, as the SMMU would write one.
/// Only a device that runs can cause a real one, and no in-kernel test has
/// one.
#[cfg(aspis_test_build)]
pub fn event_for_tests(w: [u64; aspis_ksmmu::event::WORDS]) {
    with(|s| s.event(&Event::decode(w)));
}

/// In test builds, how many faults of streams with no device there were.
#[cfg(aspis_test_build)]
pub fn strays() -> u64 {
    with(|s| {
        s.drain();
        s.strays
    })
}
