// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The SMMUv3 (C20a; ADR 0075, rules 2 to 4; kernel specification K85 and
//! K87): the unit that translates and checks the addresses devices use for
//! DMA. The encodings are `aspis_ksmmu`'s, and the architecture is Arm IHI
//! 0070, issue H.a; the driver follows the ITS's (`crate::irq::its`).
//!
//! **At boot** ([`quiesce`], from `mm::seal`, before it divides the RAM):
//! every enabled SMMU of the device tree is turned off, with every stream
//! aborting, since a disabled SMMU otherwise lets every device reach all of
//! memory, and firmware may have left one translating through memory the
//! kernel is about to hand out. One that won't do it stops the boot, as an
//! ITS that won't quiesce does. No SMMU's registers become device untyped
//! memory (`crate::mm::devices`).
//!
//! **The kernel drives one** ([`init`]): the first that a PCIe host bridge's
//! `iommu-map` names and that the kernel can use. Every other keeps
//! aborting every stream, and the log says why.
//!
//! **Setting it up** ([`setup`]): the root server presents untyped memory of
//! the root job. The kernel retypes the shared tables from it, the stream
//! table, the command queue and the event queue, into slots of its own that
//! no lookup reaches, as children of that untyped capability (K85). It
//! programs them and turns translation on. The stream table is zero, and a
//! zero entry aborts its stream, so nothing changes for any device yet.
//!
//! **Waits** (K87) are bounded. During a setup no stream has ever
//! translated, so nothing the kernel hands out depends on the SMMU: a wait
//! that fails is logged, the SMMU is turned off with every stream aborting,
//! and it stays off until the node stops. After the setup, a wait that fails
//! stops the kernel ([`device`]).
//!
//! The state is a static the kernel lock guards. Every entry point takes it
//! once ([`with`]): a nested use is a kernel bug, and panics. The SMMU's and
//! the ITS's state are never held at once: a caller computes what it needs
//! from one, lets it go, and then uses the other.

pub mod device;
#[cfg(aspis_test_build)]
mod device_tests;
pub mod syscall;
#[cfg(aspis_test_build)]
mod syscall_tests;
#[cfg(aspis_test_build)]
mod tests;

use crate::cap::{self, DirectSlots, boot as cboot};
use crate::irq::handler::status_of;
use crate::irq::{FailAt, Mmio, wait_bounded};
use crate::mm::phys::{DirectMem, Window};
use crate::mm::{self, BootCell, devices};
use aspis_ksmmu::caps::{Caps, Unusable};
use aspis_ksmmu::cmd::Command;
use aspis_ksmmu::idmap::{Properties, RootComplex, Route};
use aspis_ksmmu::queue::{COMMANDS, EVENTS, Failure, WAIT_BOUND, WaitStep, wait_step};
use aspis_ksmmu::regs::{self, CR0_CMDQEN, CR0_EVENTQEN, CR0_SMMUEN};
use aspis_ksmmu::size::{self, Role, Tables};
use core::sync::atomic::{AtomicBool, Ordering};
use kcap::SlotRef;
use kcap::cap::{Cap, SmmuRole};
use kcap::ops::{self, Error};
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kirq::msi::{MAX_BRIDGES, Rid};

/// Why the kernel doesn't drive an SMMU: every stream through it aborts, and
/// a device behind it is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unused {
    /// No PCIe host bridge's `iommu-map` names it.
    NoBridge,
    /// It lacks something the kernel needs.
    Lacks(Unusable),
    /// It can't put out the address of some RAM, or of an MSI doorbell.
    Reach,
    /// The kernel drives an earlier one.
    Another,
}

/// Where the SMMU is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmmuState {
    /// The device tree has no enabled SMMU.
    Absent,
    /// None of its SMMUs is one the kernel drives ([`Unused`]).
    Unusable,
    /// Off, every stream aborting: the root server hasn't set it up.
    Off,
    /// Translating.
    Enabled,
    /// A setup failed (K87): off, every stream aborting, until the node
    /// stops.
    Failed,
}

/// Why a step of the setup failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// It was on, or not aborting, before the setup turned it on.
    NotOff,
    /// A base register didn't take its table's address.
    Base(Role),
    /// `CR0ACK` didn't show what was written to `CR0` in time.
    Enable,
    /// `CMDQ_CONS` didn't reach the last `CMD_SYNC` in time.
    Timeout,
    /// The command queue stopped, or the SMMU did.
    Stopped(Failure),
    /// `GERROR` shows these errors.
    Errors(u32),
    /// A test made the wait fail.
    Injected,
}

/// The SMMU the kernel drives, and the host bridges in front of it.
pub struct Smmu {
    state: SmmuState,
    /// Its registers, in the device window, and their physical address.
    frame: Option<Mmio>,
    pa: u64,
    phandle: u32,
    caps: Option<Caps>,
    tables: Option<Tables>,
    /// The position the next command goes to.
    prod: u32,
    /// The host bridges the kernel kept, the first `kept` of `bridges`, and
    /// how many the device tree has.
    bridges: [RootComplex; MAX_BRIDGES],
    kept: usize,
    total: usize,
    /// The faults of streams that have no device, whether a loss of events
    /// was logged, and the errors in `GERROR` that were ([`device`]).
    strays: u64,
    lost_logged: bool,
    errors_logged: u32,
}

static SMMU: BootCell<Smmu> = BootCell::new(Smmu {
    state: SmmuState::Absent,
    frame: None,
    pa: 0,
    phandle: 0,
    caps: None,
    tables: None,
    prod: 0,
    bridges: [const { RootComplex::BROKEN }; MAX_BRIDGES],
    kept: 0,
    total: 0,
    strays: 0,
    lost_logged: false,
    errors_logged: 0,
});
/// Set while a [`with`] holds the state: a nested use panics.
static IN_USE: AtomicBool = AtomicBool::new(false);

/// Runs `f` with the SMMU's state, under the kernel lock (module docs).
fn with<R>(f: impl FnOnce(&mut Smmu) -> R) -> R {
    assert!(
        !IN_USE.swap(true, Ordering::Acquire),
        "the SMMU's state is used twice at once"
    );
    // SAFETY: the kernel lock serializes every caller (or, at boot, one CPU
    // runs), and IN_USE makes sure no other reference is live.
    let r = f(unsafe { SMMU.get_mut() });
    IN_USE.store(false, Ordering::Release);
    r
}

/// The SMMU's state.
#[cfg(aspis_test_build)]
pub fn state() -> SmmuState {
    with(|s| s.state)
}

/// The registers of the SMMU at `base`, which `mm::init` mapped.
fn registers(base: u64) -> Mmio {
    match mm::device_va(base, regs::FRAME_BYTES) {
        // SAFETY: an SMMU's registers, which `mm::init` mapped whole as
        // device memory, read-write, and never unmaps.
        Some(va) => unsafe { Mmio::new(va, regs::FRAME_BYTES as usize) },
        None => panic!("the SMMU at {base:#x} isn't mapped"),
    }
}

/// Sets `GBPA` so that every stream aborts while the SMMU is off, by the
/// update procedure of IHI 0070 H.a, 6.3.15, and says whether the SMMU took
/// it in time.
fn abort_while_off(f: Mmio) -> bool {
    if !wait_bounded(|| f.read32(regs::GBPA) & regs::GBPA_UPDATE == 0) {
        return false;
    }
    f.write32(regs::GBPA, regs::gbpa_abort(f.read32(regs::GBPA)));
    wait_bounded(|| regs::gbpa_aborts(f.read32(regs::GBPA)))
}

/// Turns every enabled SMMU off, with every stream aborting (module docs).
/// Runs once, in `mm::seal`, before any untyped memory exists; it doesn't
/// log, since the log isn't set up yet.
///
/// `GBPA` decides for every stream while an SMMU is off, so it is set to
/// abort first, which `CR0` doesn't prevent. So an SMMU that the firmware
/// left on never goes through bypass on its way off (6.3.9). Linux's
/// `arm_smmu_device_reset` takes the same order.
pub fn quiesce() {
    for s in mm::smmus() {
        let f = registers(s.base);
        let stopped = abort_while_off(f)
            && {
                f.write32(regs::CR0, 0);
                wait_bounded(|| f.read32(regs::CR0ACK) == 0)
            }
            && {
                f.write32(regs::IRQ_CTRL, 0);
                wait_bounded(|| f.read32(regs::IRQ_CTRLACK) == 0)
            };
        if !stopped {
            panic!(
                "the SMMU at {:#x} won't turn off and abort every stream, so its devices may reach memory the kernel hands out",
                s.base
            );
        }
    }
}

/// Reads the host bridges, picks the SMMU the kernel drives, and logs what
/// it found (module docs). Runs once, beside `irq::init`.
pub fn init(fdt: Option<&fdt::Fdt<'_>>) {
    match mm::disabled_smmus() {
        0 => {}
        n => crate::klog!(
            Notice,
            "smmu",
            "{n} SMMU(s) in the device tree are disabled: their registers are withheld, and never touched"
        ),
    }
    with(|s| {
        if let Some(root) = fdt.and_then(|f| f.find_node("/")) {
            crate::irq::msi::host_bridges(root, 0, &mut |parent, n| s.add_bridge(parent, n));
        }
        for d in mm::smmus() {
            let picked = if s.frame.is_some() {
                Err(Unused::Another)
            } else {
                s.check(&d)
            };
            match picked {
                Ok((phandle, caps, tables)) => {
                    s.state = SmmuState::Off;
                    s.frame = Some(registers(d.base));
                    s.pa = d.base;
                    s.phandle = phandle;
                    s.caps = Some(caps);
                    s.tables = Some(tables);
                    crate::klog!(
                        Info,
                        "smmu",
                        "SMMUv3 at {:#x}: {} streams, every one aborting; off until the root server sets it up",
                        d.base,
                        1u32 << tables.stream_bits()
                    );
                }
                Err(why) => {
                    if s.state == SmmuState::Absent {
                        s.state = SmmuState::Unusable;
                    }
                    crate::klog!(
                        Notice,
                        "smmu",
                        "the SMMU at {:#x} is left unused ({why:?}): every stream through it aborts",
                        d.base
                    );
                }
            }
        }
    });
}

/// Why a setup failed: its status, and for a piece too small, the size in
/// bits the tables need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupError {
    pub status: Status,
    pub need_bits: u8,
}

impl From<Status> for SetupError {
    fn from(status: Status) -> SetupError {
        SetupError {
            status,
            need_bits: 0,
        }
    }
}

/// `kcap`'s role for a table's.
const fn role_of(r: Role) -> SmmuRole {
    match r {
        Role::StreamTable => SmmuRole::StreamTable,
        Role::CommandQueue => SmmuRole::CommandQueue,
        Role::EventQueue => SmmuRole::EventQueue,
    }
}

/// The kernel's slot for the table of `role`, in the originals page.
fn slot(role: SmmuRole) -> SlotRef {
    let i = match role {
        SmmuRole::StreamTable => 0,
        SmmuRole::CommandQueue => 1,
        SmmuRole::EventQueue => 2,
    };
    const _: () = assert!(cboot::SMMU_TABLES == 3);
    cboot::original(cboot::ORIGINAL_SMMU_TABLES + i)
}

/// Whether `s` is the slot the kernel keeps the SMMU table `c` in, for the
/// audit.
#[cfg(aspis_test_build)]
pub fn is_table_slot(s: SlotRef, c: &Cap) -> bool {
    matches!(*c, Cap::SmmuTable { role, .. } if slot(role) == s)
}

/// Whether the table of `role` is made.
fn made(role: Role) -> bool {
    !cap::cap(slot(role_of(role))).is_null()
}

/// The physical address of the table of `role`, which a setup made before it
/// programs anything.
fn table_pa(role: Role) -> u64 {
    match cap::cap(slot(role_of(role))) {
        Cap::SmmuTable { ptr, .. } => ptr,
        c => panic!("the SMMU's {role:?} is used, and its slot holds {c:x?}"),
    }
}

impl Smmu {
    /// Keeps the host bridge `n`, whose parent is `parent`, or only counts
    /// it, past [`MAX_BRIDGES`].
    fn add_bridge(&mut self, parent: &fdt::node::FdtNode<'_, '_>, n: fdt::node::FdtNode<'_, '_>) {
        self.total += 1;
        let Some(to) = self.bridges.get_mut(self.kept) else {
            crate::klog!(
                Notice,
                "smmu",
                "the PCIe host bridge {} is past the {MAX_BRIDGES} the kernel keeps",
                n.name
            );
            return;
        };
        let prop = |name| n.property(name).map(|p| p.value);
        let cells = parent
            .property("#address-cells")
            .and_then(|p| kirq::dt::be_u32(p.value));
        *to = RootComplex::new(
            &Properties {
                domain: prop("linux,pci-domain"),
                bus_range: prop("bus-range"),
                iommu_map: prop("iommu-map"),
                iommu_map_mask: prop("iommu-map-mask"),
                dma_ranges: prop("dma-ranges"),
            },
            // The Devicetree Specification's default, 2.3.5.
            cells.unwrap_or(2),
        );
        self.kept += 1;
        if to.is_broken() {
            crate::klog!(
                Notice,
                "smmu",
                "the PCIe host bridge {} has DMA properties the kernel can't read: DMA is unavailable to its devices",
                n.name
            );
        }
    }

    /// Whether the kernel can drive the SMMU `d`: its phandle, what it can
    /// do, and the tables it needs.
    fn check(&self, d: &devices::Smmu) -> Result<(u32, Caps, Tables), Unused> {
        let phandle = d.phandle.ok_or(Unused::NoBridge)?;
        let largest = self.bridges[..self.kept]
            .iter()
            .filter_map(|b| b.largest_stream(phandle))
            .max()
            .ok_or(Unused::NoBridge)?;
        let f = registers(d.base);
        let caps = Caps::decode(
            f.read32(regs::IDR0),
            f.read32(regs::IDR1),
            f.read32(regs::IDR3),
            f.read32(regs::IDR5),
        )
        .map_err(Unused::Lacks)?;
        let doorbells = mm::gic_layout()
            .into_iter()
            .flat_map(|l| l.msi_frames())
            .map(|m| m.frame.end());
        if !core::iter::once(mm::ram_end())
            .chain(doorbells)
            .all(|end| caps.reaches(end.saturating_sub(1)))
        {
            return Err(Unused::Reach);
        }
        Ok((phandle, caps, size::streams(largest, caps.sid_bits)))
    }

    fn frame(&self) -> Mmio {
        match self.frame {
            Some(f) => f,
            None => panic!("the SMMU is used, but the kernel drives none"),
        }
    }

    /// Writes `CR0`, and waits until `CR0ACK` shows the change is in force
    /// (IHI 0070 H.a, 6.3.9). Only bits the SMMU has may be set.
    fn enable(&mut self, cr0: u32) -> Result<(), Fault> {
        let f = self.frame();
        f.write32(regs::CR0, cr0);
        if FAIL_AT.now() {
            return Err(Fault::Injected);
        }
        if !wait_bounded(|| f.read32(regs::CR0ACK) == cr0) {
            return Err(Fault::Enable);
        }
        Ok(())
    }

    /// Sends `cmds` and a `CMD_SYNC`, and waits until the SMMU has finished
    /// them (K87). The queue is empty before, since every batch waits.
    fn run(&mut self, cmds: &[Command]) -> Result<(), Fault> {
        let f = self.frame();
        let base = table_pa(Role::CommandQueue);
        assert!(
            cmds.len() < COMMANDS.entries() as usize,
            "a batch longer than the SMMU's command queue"
        );
        let mut at = self.prod;
        for c in cmds.iter().chain(&[Command::sync()]) {
            let va = DirectMem.va(base + COMMANDS.offset(at)) as *mut u64;
            for (i, w) in c.0.into_iter().enumerate() {
                // SAFETY: a 16-byte entry of the command queue, an SMMU table
                // of RAM in the direct map that only this module writes,
                // under the kernel lock. The SMMU reads it only once
                // CMDQ_PROD passes it.
                unsafe { core::ptr::write_volatile(va.add(i), w) };
            }
            at = COMMANDS.advance(at, 1);
        }
        // The commands, and every table write before them, reach the SMMU
        // before it sees the new position.
        mm::arch::dsb_ishst();
        f.write32(regs::CMDQ_PROD, at);
        self.prod = at;
        if FAIL_AT.now() {
            return Err(Fault::Injected);
        }
        for _ in 0..WAIT_BOUND {
            // GERROR first: `wait_step` says why.
            let (gerror, gerrorn) = (f.read32(regs::GERROR), f.read32(regs::GERRORN));
            match wait_step(f.read32(regs::CMDQ_CONS), at, gerror, gerrorn) {
                WaitStep::Done => {
                    // What the kernel does to the memory next comes after
                    // the SMMU's answer, and so after the writes the answer
                    // says have landed.
                    mm::arch::dsb_ish();
                    return Ok(());
                }
                WaitStep::Failed(why) => return Err(Fault::Stopped(why)),
                WaitStep::Again => core::hint::spin_loop(),
            }
        }
        Err(Fault::Timeout)
    }

    /// Programs the tables' addresses and turns the SMMU on: the end of a
    /// setup, and the test build's restore. The order is IHI 0070 H.a's,
    /// 6.3.9 and chapter 3.
    fn program(&mut self, caps: Caps, tables: Tables) -> Result<(), Fault> {
        let f = self.frame();
        // Off and aborting, as `quiesce` or a failure left it: the base
        // registers may be written only then.
        if f.read32(regs::CR0ACK) != 0 || !regs::gbpa_aborts(f.read32(regs::GBPA)) {
            return Err(Fault::NotOff);
        }
        // An error the firmware or a failed setup left is acknowledged, so
        // that a wait doesn't take it for its own. A service failure stays,
        // and the first wait finds it.
        let (gerror, gerrorn) = (f.read32(regs::GERROR), f.read32(regs::GERRORN));
        let stale = regs::GERROR_MASK & !regs::GERROR_SERVICE_FAILURE;
        f.write32(
            regs::GERRORN,
            regs::gerrorn_acknowledge(gerror, gerrorn, stale),
        );
        // A base register that didn't take its address would have the SMMU
        // read or write another table's memory.
        let base = |at: usize, role: Role, value: Option<u64>| {
            let value = value.ok_or(Fault::Base(role))?;
            f.write64(at, value);
            const ADDRESS: u64 = (1 << 56) - 1;
            if f.read64(at) & ADDRESS == value & ADDRESS {
                Ok(())
            } else {
                Err(Fault::Base(role))
            }
        };
        let bits = tables.stream_bits();
        let stream = table_pa(Role::StreamTable);
        base(
            regs::STRTAB_BASE,
            Role::StreamTable,
            regs::strtab_base(stream, bits),
        )?;
        f.write32(regs::STRTAB_BASE_CFG, regs::strtab_base_cfg(bits));
        f.write32(regs::CR1, regs::CR1_VALUE);
        f.write32(regs::CR2, caps.cr2());
        let commands = COMMANDS.base(table_pa(Role::CommandQueue));
        base(regs::CMDQ_BASE, Role::CommandQueue, commands)?;
        f.write32(regs::CMDQ_PROD, 0);
        f.write32(regs::CMDQ_CONS, 0);
        self.prod = 0;
        // The retypes' zeroes reach the SMMU before it reads a table. It
        // reads them coherently with the caches (`Caps::decode`).
        mm::arch::dsb_ishst();
        let mut cr0 = CR0_CMDQEN;
        self.enable(cr0)?;
        // Nothing the firmware left in the SMMU's caches survives.
        self.run(&[Command::cfgi_all(), Command::sync(), Command::tlbi_all()])?;
        let events = EVENTS.base(table_pa(Role::EventQueue));
        base(regs::EVENTQ_BASE, Role::EventQueue, events)?;
        f.write32(regs::EVENTQ_PROD, 0);
        f.write32(regs::EVENTQ_CONS, 0);
        cr0 |= CR0_EVENTQEN;
        self.enable(cr0)?;
        // PCIe requests that say their address is already translated go
        // through the stream table too, from the first moment it is used.
        cr0 |= caps.cr0_atschk();
        self.enable(cr0)?;
        cr0 |= CR0_SMMUEN;
        self.enable(cr0)?;
        match regs::gerror_active(f.read32(regs::GERROR), f.read32(regs::GERRORN)) {
            0 => Ok(()),
            errors => Err(Fault::Errors(errors)),
        }
    }

    /// Programs the SMMU, and turns it off for good where that fails (module
    /// docs).
    fn start(&mut self) -> Result<(), Status> {
        let (Some(caps), Some(tables)) = (self.caps, self.tables) else {
            return Err(Status::Unavailable);
        };
        match self.program(caps, tables) {
            Ok(()) => {
                self.state = SmmuState::Enabled;
                Ok(())
            }
            Err(why) => {
                self.fail(why);
                Err(Status::Unavailable)
            }
        }
    }

    /// A setup failed (K87): logged, and the SMMU turned off. `GBPA` aborts
    /// every stream then, and until then the stream table does, which holds
    /// nothing but zeroes. So one that won't turn off is no danger: what it
    /// may still read or write is the shared tables, which stay its own. One
    /// whose `GBPA` no longer aborts stops the kernel, since turned off it
    /// would let every device through.
    fn fail(&mut self, why: Fault) {
        self.state = SmmuState::Failed;
        crate::klog!(
            Error,
            "smmu",
            "the SMMU at {:#x} failed at its setup ({why:?}): every stream aborts, and DMA through it is unavailable",
            self.pa
        );
        let f = self.frame();
        if !abort_while_off(f) {
            panic!(
                "the SMMU at {:#x} won't abort every stream after its failure",
                self.pa
            );
        }
        f.write32(regs::CR0, 0);
        if !wait_bounded(|| f.read32(regs::CR0ACK) == 0) {
            crate::klog!(
                Error,
                "smmu",
                "the SMMU at {:#x} doesn't turn off after its failure; its stream table still aborts every stream",
                self.pa
            );
        }
    }
}

/// `setup`: sets the SMMU up with the shared tables made from the
/// untyped capability in `ut` (module docs; K85), from the device-control
/// capability in `control`. Under `budget`: only the first retype, which may
/// reset the piece, can stop at a preemption point, before any table is
/// made; the call is then made again. The tables are independent objects, so
/// a restart, or a call after a refusal, may present any piece: it makes the
/// tables not made yet. Everything is checked before anything changes:
///
/// - "wrong kind" unless `control` holds device control, and `ut` untyped
///   memory;
/// - "unavailable" without an SMMU the kernel drives, or after a failure;
/// - "busy" once it is set up;
/// - "invalid argument" for device memory, for untyped memory of any job but
///   the root job (the tables belong to the root job, which never ends, so
///   no job's end or take-back meets them), or a piece too small for the
///   tables not made yet, from its watermark, with the size in bits they
///   need.
pub fn setup<P: Pending>(
    control: SlotRef,
    ut: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), SetupError>, Preempted> {
    match cap::cap(control) {
        Cap::DeviceControl { .. } => {}
        Cap::Null => return Ok(Err(Status::InvalidCapability.into())),
        _ => return Ok(Err(Status::WrongKind.into())),
    }
    let (base, bits, watermark) = match cap::cap(ut) {
        // The root job's untyped memory names no job (K04).
        Cap::Untyped {
            device: false,
            base,
            bits,
            watermark,
            job: 0,
            ..
        } => (base, bits, watermark),
        Cap::Untyped { .. } => return Ok(Err(Status::InvalidArgument.into())),
        Cap::Null => return Ok(Err(Status::InvalidCapability.into())),
        _ => return Ok(Err(Status::WrongKind.into())),
    };
    let (state, tables) = with(|s| (s.state, s.tables));
    let tables = match (state, tables) {
        (SmmuState::Enabled, _) => return Ok(Err(Status::Busy.into())),
        (SmmuState::Off, Some(t)) => t,
        _ => return Ok(Err(Status::Unavailable.into())),
    };
    // A piece nothing derives from is reset by the first retype, so its
    // watermark is then 0. Every call checks the tables still missing
    // against the piece it presents, so a refusal comes before any of them
    // is made, as the ITS's setup does.
    let from = if kcap::mdb::has_children(&DirectSlots, ut) {
        watermark
    } else {
        0
    };
    if !tables.fits(from, 1 << bits, made) {
        return Ok(Err(SetupError {
            status: Status::InvalidArgument,
            need_bits: tables.need_bits(made),
        }));
    }
    // From the largest down, each into its slot: a slot already filled was
    // filled by an earlier call.
    for (role, tbits) in tables.sizes() {
        if made(role) {
            continue;
        }
        let role = role_of(role);
        match ops::retype_smmu_table(&mut DirectSlots, ut, role, tbits, slot(role), budget) {
            Ok(_) => {}
            Err(Error::Preempted) => return Err(Preempted),
            Err(e) => {
                return Ok(Err(SetupError {
                    status: status_of(e),
                    need_bits: tables.need_bits(made),
                }));
            }
        }
    }
    let r = with(Smmu::start);
    if r.is_ok() {
        crate::klog!(
            Info,
            "smmu",
            "the SMMU is set up: {} KiB of tables from the piece at {base:#x}; every stream aborts until a device is made for it",
            tables.total() / 1024
        );
    }
    Ok(r.map_err(SetupError::from))
}

/// Whether no IOMMU translates for the PCIe requester `rid`, so that
/// interrupt control may ask for its MSIs (ADR 0075, rule 4). False too where
/// the device tree doesn't say how it reaches memory, or no host bridge
/// serves it.
pub fn is_untranslated(rid: Rid) -> bool {
    #[cfg(aspis_test_build)]
    if AS_UNTRANSLATED.load(Ordering::Relaxed) {
        return true;
    }
    matches!(with(|s| s.route(rid.word())), Route::Untranslated(_))
}

/// In test builds, makes [`is_untranslated`] true of every requester.
#[cfg(aspis_test_build)]
static AS_UNTRANSLATED: AtomicBool = AtomicBool::new(false);

/// In test builds, runs `f` as on a machine with no IOMMU, as far as
/// interrupt control's `msi_alloc` can tell: QEMU's SMMU translates for every
/// requester, so none of its calls from EL0 would succeed there. Only the
/// tests of those calls use it, around each call alone.
#[cfg(aspis_test_build)]
pub fn as_untranslated<R>(f: impl FnOnce() -> R) -> R {
    assert!(!AS_UNTRANSLATED.swap(true, Ordering::Relaxed));
    let r = f();
    AS_UNTRANSLATED.store(false, Ordering::Relaxed);
    r
}

/// In test builds, makes a later wait for the SMMU fail, as one that never
/// answers would: the n-th from now.
pub static FAIL_AT: FailAt = FailAt::new();

/// In test builds, takes the SMMU back to where the boot left it: off, with
/// every stream aborting, its tables zeroed and still in their slots. The
/// next [`setup`] finds them made. Production has no path back.
#[cfg(aspis_test_build)]
pub fn reset_for_tests() {
    with(|s| {
        let Some(tables) = s.tables else {
            panic!("the kernel drives no SMMU");
        };
        let f = s.frame();
        assert!(abort_while_off(f), "GBPA no longer aborts");
        f.write32(regs::CR0, 0);
        assert!(wait_bounded(|| f.read32(regs::CR0ACK) == 0));
        for (role, bits) in tables.sizes() {
            if !made(role) {
                continue;
            }
            // SAFETY: a table of the SMMU, RAM in the direct map. The SMMU
            // is off and reads none of it, and nothing else does.
            unsafe {
                core::ptr::write_bytes(DirectMem.va(table_pa(role)) as *mut u8, 0, 1 << bits)
            };
        }
        s.state = SmmuState::Off;
    })
}

/// In test builds: the SMMU's tables, what it can do, and its registers,
/// once [`init`] picked one.
#[cfg(aspis_test_build)]
pub fn plan_for_tests() -> Option<(Tables, Caps, Mmio)> {
    with(|s| Some((s.tables?, s.caps?, s.frame?)))
}

/// In test builds, sends `cmds` and a `CMD_SYNC`, and says whether the SMMU
/// finished them. A failure turns the SMMU off as a setup's does.
#[cfg(aspis_test_build)]
pub fn run_for_tests(cmds: &[Command]) -> bool {
    with(|s| match s.run(cmds) {
        Ok(()) => true,
        Err(why) => {
            s.fail(why);
            false
        }
    })
}

/// In test builds: the kernel's slot for the table of `role`.
#[cfg(aspis_test_build)]
pub fn slot_for_tests(role: Role) -> SlotRef {
    slot(role_of(role))
}
