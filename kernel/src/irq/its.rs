// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! MSIs through the GICv3 ITS (C13b; ADR 0055, rule 4; kernel
//! specification, "MSI and the GICv3 ITS", K37 to K40), as Linux's
//! `irq-gic-v3-its.c` drives it. The encodings are `kirq::its`'s and
//! `kirq::lpi`'s.
//!
//! **At boot** ([`probe`], from `state::reserve`, before the seal and
//! before any other core runs): every ITS the device tree names is
//! quiesced, as Linux's `its_force_quiescent` does, since firmware may have
//! left it reading memory the kernel is about to hand out, and its command
//! queue's and tables' base registers are written with Valid clear. One
//! that won't quiesce stops the boot, as K39's does after a failure (ADR
//! 0055, rule 4). The kernel drives the first marked `msi-controller`: its
//! device table's and, where one is needed, its collection table's base
//! registers are each probed for the largest page size they take. The
//! kernel takes 8192 LPIs only when the ITS can be used, every core's
//! redistributor supports LPIs, and the device table fits K38's bound;
//! otherwise it takes none, and says why at `irq::init` ([`log_boot`]).
//! Each core then gives its redistributor the LPI tables as it starts
//! (`super::gicv3`).
//!
//! **Setting the ITS up** ([`setup`]): the root server presents untyped
//! memory of the root job, once every core has started. The kernel retypes
//! the shared tables from it, the device table, the command queue and the
//! collection table where one is needed, into the slots of its own header
//! page, which no lookup reaches, as children of that untyped capability
//! (K40). It programs `GITS_CBASER` and the base registers, enables the
//! ITS, and maps each core's collection (`MAPC`, `INVALL`, `SYNC`).
//!
//! **A request** ([`alloc`]): an ITS device object, retyped from the
//! caller's untyped memory, holds a 256-byte header and the device's
//! interrupt translation table, cleaned to the point of coherency before
//! the ITS reads it. The kernel maps the device (`MAPD`) and each event to
//! its LPI and core (`MAPTI`), drops any stale pending state (`CLEAR`),
//! waits for the redistributors (`SYNC`), and only then enables the LPIs'
//! property bytes (`INV`, `SYNC`). Every event gets a handler.
//!
//! **Deleting a device's object** ([`finish_device`]), whether directly or
//! through a revocation of its memory: `DISCARD` of each event that still
//! has a handler, `MAPD` with V clear, `SYNC` to each of its cores'
//! redistributors, and the wait, before the memory goes back. Its handlers
//! become dead, and never read the object again (`kirq::handler`'s device
//! gone bit).
//!
//! **Waits** (K39): every batch of commands ends with a `SYNC`, and the
//! kernel polls `GITS_CREADR`, with the bound of the RWP waits, until the
//! ITS has read past it. A wait that runs out, or a queue that stalls, is a
//! failure: the kernel logs it, disables the ITS and waits for it to be
//! quiescent, so it reads no table again, and MSIs through it are
//! unavailable until the node stops. An ITS that won't quiesce would read
//! memory the kernel can't then free safely, so the kernel panics.
//!
//! The ITS's state is a static the kernel lock guards. Every entry point
//! takes it once ([`with`]), and none calls another while it holds it: a
//! nested use is a kernel bug, and panics.

use super::Irq;
use super::arch::Mmio;
use super::handler::{status_of, table};
use super::msi::{DstSlots, Vectors};
use super::state::{self, LpiOf};
use crate::cap::{self, DirectSlots};
use crate::mm::BootCell;
use crate::mm::phys::{DirectMem, Window};
#[cfg(aspis_test_build)]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use kcap::SlotRef;
use kcap::cap::{Cap, ItsRole};
use kcap::ops::{self, Error};
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kirq::MAX_CORES;
use kirq::abi::MsiAllocArgs;
use kirq::handler::{EntryKind, Finish, State};
use kirq::intid::{Intid, LPI_BASE};
use kirq::its::{
    self, Baser, BaserType, CTLR_ENABLED, CTLR_IMDE, CTLR_QUIESCENT, Command, DeviceHeader, Layout,
    LayoutError, OFFSET_MASK, PageSize, Probed, Queue, RdBase, Role, Typer, WaitStep, reg,
};
use kirq::layout::{GicKind, GicLayout};
use kirq::lpi;

/// Why the kernel doesn't use the ITS: MSIs through it are unavailable
/// (K37, K38).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Off {
    /// `GITS_TYPER.Physical` is clear.
    NotPhysical,
    /// The distributor allows fewer than 8192 LPIs, or a core's
    /// redistributor has no `GICR_TYPER.PLPIS` (K37).
    NoLpis,
    /// No `GITS_BASER<n>` holds the device table, or the collection table
    /// the ITS needs.
    NoTable,
    /// A base register took none of the page sizes.
    PageSize,
    /// No PCIe host bridge's `msi-map` or `msi-parent` names the ITS.
    NoBridge,
    /// The shared tables can't be laid out (K38).
    Layout(LayoutError),
    /// A core's redistributor had LPIs enabled at its setup, after the boot
    /// cleared them before the seal (`irq::quiesce_redists`), or wouldn't
    /// enable them, so its LPI tables can't be trusted.
    CoreLpis,
}

/// Where the ITS is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItsState {
    /// No ITS, or not a GICv3.
    Absent,
    /// An ITS the kernel doesn't use.
    Off(Off),
    /// Probed and disabled: the root server hasn't set it up.
    Disabled,
    /// Some of the shared tables are made, and the ITS isn't programmed
    /// yet.
    SettingUp,
    Enabled,
    /// A wait ran out, or the queue stalled (K39): disabled and quiescent
    /// until the node stops.
    Failed,
}

/// What [`probe`] found: the LPIs the kernel takes, and the device table's
/// entries, which the interrupt table's header covers with a bitmap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub lpis: u32,
    pub device_entries: u64,
}

/// The ITS the kernel drives.
pub struct Its {
    state: ItsState,
    /// The control frame and the translation frame after it, in the device
    /// window.
    frame: Option<Mmio>,
    /// Its physical address and its node's phandle.
    pa: u64,
    phandle: Option<u32>,
    typer: Typer,
    /// The base registers of the device and collection tables, and what
    /// each took.
    dev_baser: usize,
    dev: Probed,
    coll_baser: Option<usize>,
    coll: Probed,
    layout: Option<Layout>,
    /// The interrupt table's header page: the tables' slots and bitmaps.
    header: u64,
    queue: Queue,
    /// Whether `GITS_CBASER` read back the inner-shareable it was given;
    /// if not, each command is cleaned to the point of coherency
    /// (`lpi::program`).
    queue_coherent: bool,
    /// Each core's redistributor as `MAPC` and `SYNC` name it, once its
    /// collection is mapped.
    rd: [Option<RdBase>; MAX_CORES],
}

impl Its {
    const ABSENT: Its = Its {
        state: ItsState::Absent,
        frame: None,
        pa: 0,
        phandle: None,
        typer: Typer::decode(0),
        dev_baser: 0,
        dev: NO_PROBE,
        coll_baser: None,
        coll: NO_PROBE,
        layout: None,
        header: 0,
        queue: Queue::new(its::QUEUE_BYTES),
        queue_coherent: true,
        rd: [None; MAX_CORES],
    };
}

const NO_PROBE: Probed = Probed {
    page: PageSize::K4,
    entry_size: 0,
};

static ITS: BootCell<Its> = BootCell::new(Its::ABSENT);
/// Set while a [`with`] holds the state: a nested use panics.
static IN_USE: AtomicBool = AtomicBool::new(false);

/// Runs `f` with the ITS's state, under the kernel lock (module docs).
fn with<R>(f: impl FnOnce(&mut Its) -> R) -> R {
    assert!(
        !IN_USE.swap(true, Ordering::Acquire),
        "the ITS's state is used twice at once"
    );
    // SAFETY: the kernel lock serializes every caller (or, at boot, one
    // CPU runs), and IN_USE makes sure no other reference is live.
    let r = f(unsafe { ITS.get_mut() });
    IN_USE.store(false, Ordering::Release);
    r
}

/// The ITS's state, for the boot log and the tests.
pub fn state() -> ItsState {
    with(|its| its.state)
}

/// Whether the ITS works: set up, and not failed.
pub fn is_enabled() -> bool {
    state() == ItsState::Enabled
}

/// Whether the ITS has failed (K39).
pub fn failed() -> bool {
    state() == ItsState::Failed
}

/// Whether `phandle` names the ITS the kernel drives, whatever its state.
pub fn is_its(phandle: u32) -> bool {
    with(|its| its.state != ItsState::Absent && its.phandle == Some(phandle))
}

/// The cores whose redistributor couldn't take the LPI tables, a bit each,
/// set by `super::gicv3` as each core starts, before it holds the kernel
/// lock: the ITS is then off (K37).
static CORES_WITHOUT_LPIS: AtomicU8 = AtomicU8::new(0);

/// Set if any redistributor read `GICR_PROPBASER` back with a shareability
/// other than the inner-shareable it was given: each change of a property
/// byte is then cleaned to the point of coherency, as Linux's
/// `RDIST_FLAGS_PROPBASE_NEEDS_FLUSHING` and `gic_flush_dcache_to_poc` do.
pub static RD_NONCOHERENT: AtomicBool = AtomicBool::new(false);

/// Set once a redistributor's `GICR_PROPBASER` was rewritten non-cacheable:
/// later cores then write that at once, so a GIC whose redistributors share
/// one property table's register never sees it change while another has
/// LPIs enabled.
pub static RD_PROP_NC: AtomicBool = AtomicBool::new(false);

/// Records that core `core`'s redistributor couldn't take the LPI tables.
pub fn core_without_lpis(core: usize) {
    CORES_WITHOUT_LPIS.fetch_or(1 << core, Ordering::Relaxed);
}

/// The longest wait for the ITS: the bound of the RWP waits (K39).
const WAIT: u32 = its::WAIT_BOUND;

/// Quiesces every ITS of `layout`, then probes the one the kernel drives
/// (module docs), for a distributor whose `GICD_TYPER` is `gicd_typer`.
/// Runs once, in `state::reserve`, before the seal; it doesn't log, since
/// the log isn't set up yet: [`log_boot`] and `irq::init` do. Returns what
/// the kernel takes, or `None` when it takes no LPIs.
pub fn probe(layout: &GicLayout, fdt: Option<&fdt::Fdt<'_>>, gicd_typer: u32) -> Option<Probe> {
    for m in layout.itses() {
        quiesce(super::map(m.frame, "ITS"), m.frame.base);
    }
    let m = layout.its()?;
    if layout.kind != GicKind::V3 {
        return None;
    }
    let frame = super::map(m.frame, "ITS");
    with(|its| {
        its.frame = Some(frame);
        its.pa = m.frame.base;
        its.phandle = m.phandle;
        match probe_its(its, frame, layout, fdt, gicd_typer) {
            Ok(p) => {
                its.state = ItsState::Disabled;
                Some(p)
            }
            Err(off) => {
                its.state = ItsState::Off(off);
                None
            }
        }
    })
}

/// Quiesces the ITS at `pa`, whose control frame is `f`, as Linux's
/// `its_force_quiescent` does: disabled, with ImDe clear, then a wait for
/// Quiescent, before any base register is written; then nothing valid, no
/// queue and no table. One that won't quiesce may be reading memory the
/// kernel is about to hand out (ADR 0055, rule 4), so the boot stops,
/// naming it, as K39's failure path panics.
fn quiesce(f: Mmio, pa: u64) {
    let ctlr = f.read32(reg::CTLR);
    if ctlr & (CTLR_ENABLED | CTLR_IMDE) != 0 || ctlr & CTLR_QUIESCENT == 0 {
        f.write32(reg::CTLR, ctlr & !(CTLR_ENABLED | CTLR_IMDE));
        if !super::wait_bounded(|| f.read32(reg::CTLR) & CTLR_QUIESCENT != 0) {
            panic!(
                "the ITS at {pa:#x} won't quiesce, and may be reading memory the kernel hands out"
            );
        }
    }
    f.write64(reg::CBASER, 0);
    for n in 0..reg::BASERS {
        f.write64(reg::BASER + 8 * n, 0);
    }
    f.write64(reg::CWRITER, 0);
}

/// Probes the ITS [`probe`] quiesced, whose control frame is `f`.
fn probe_its(
    its: &mut Its,
    f: Mmio,
    layout: &GicLayout,
    fdt: Option<&fdt::Fdt<'_>>,
    gicd_typer: u32,
) -> Result<Probe, Off> {
    its.typer = Typer::decode(f.read64(reg::TYPER));
    if !its.typer.physical {
        return Err(Off::NotPhysical);
    }
    // Every core's redistributor must take LPIs (K37).
    let Some(fdt) = fdt else {
        return Err(Off::NoLpis);
    };
    let cores = super::Cores::from_device_tree(fdt);
    let plpis = (0..cores.len()).all(|c| {
        super::find_redist(layout, cores.affinity(c))
            .is_some_and(|rd| lpi::plpis(super::redist_frame(rd).read64(kirq::regs::gicr::TYPER)))
    });
    if lpi::count(gicd_typer, plpis) == 0 {
        return Err(Off::NoLpis);
    }
    // The base registers: the device table's, and the collection table's
    // where the ITS holds fewer collections than there are cores.
    let mut dev = None;
    let mut coll = None;
    for n in 0..reg::BASERS {
        let b = Baser::decode(f.read64(reg::BASER + 8 * n));
        match b.ty {
            BaserType::Devices if dev.is_none() => dev = Some((n, b.entry_size)),
            BaserType::Collections if coll.is_none() => coll = Some((n, b.entry_size)),
            _ => {}
        }
    }
    let Some((dn, des)) = dev else {
        return Err(Off::NoTable);
    };
    let probe_page = |n: usize, ty, es| {
        its::probe_page_size(|p| {
            f.write64(reg::BASER + 8 * n, Baser::probe(ty, es, p).encode());
            Baser::decode(f.read64(reg::BASER + 8 * n)).page
        })
    };
    its.dev_baser = dn;
    its.dev = Probed {
        page: probe_page(dn, BaserType::Devices, des).ok_or(Off::PageSize)?,
        entry_size: des,
    };
    let n = cores.len() as u32;
    if its.typer.needs_collection_table(n) {
        let Some((cn, ces)) = coll else {
            return Err(Off::NoTable);
        };
        its.coll_baser = Some(cn);
        its.coll = Probed {
            page: probe_page(cn, BaserType::Collections, ces).ok_or(Off::PageSize)?,
            entry_size: ces,
        };
    }
    // The device table covers every device ID the host bridges can give
    // this ITS (K35, K38).
    let bridges = super::msi::Bridges::from_device_tree(fdt);
    let largest = its
        .phandle
        .and_then(|p| kirq::msi::largest_device_id(bridges.list(), p))
        .ok_or(Off::NoBridge)?;
    let l = its::layout(&its.typer, its.dev, its.coll, largest, n).map_err(Off::Layout)?;
    its.layout = Some(l);
    Ok(Probe {
        lpis: lpi::LPI_COUNT,
        device_entries: l.device_entries,
    })
}

/// Records the interrupt table's header, which holds the shared tables'
/// slots and the bitmaps, once `state::reserve` has taken it.
pub fn set_header(header: u64) {
    with(|its| its.header = header);
}

/// Logs what [`probe`] found, from `irq::init`, and anything the boot
/// core's redistributor reported since.
pub fn log_boot() {
    let (s, pa, l) = with(|its| (its.state, its.pa, its.layout));
    match (s, l) {
        (ItsState::Absent, _) => {}
        (ItsState::Disabled, Some(l)) => crate::klog!(
            Info,
            "interrupts",
            "ITS at {pa:#x}: 8192 LPIs, a device table of {} entries; disabled until the root server sets it up",
            l.device_entries
        ),
        (ItsState::Off(off), _) => crate::klog!(
            Notice,
            "interrupts",
            "the ITS at {pa:#x} is left unused ({off:?}): MSIs through it are unavailable"
        ),
        (s, _) => crate::klog!(Notice, "interrupts", "the ITS at {pa:#x} is {s:?}"),
    }
}

/// Turns the ITS off if a core's redistributor couldn't take the LPI
/// tables (K37), and logs it once: from `irq::log_cpu_init`, under the
/// kernel lock.
pub fn check_cores() {
    let lost = CORES_WITHOUT_LPIS.load(Ordering::Relaxed);
    if lost == 0 {
        return;
    }
    let turned_off = with(|its| {
        if matches!(its.state, ItsState::Disabled | ItsState::SettingUp) {
            its.state = ItsState::Off(Off::CoreLpis);
            true
        } else {
            false
        }
    });
    if turned_off {
        crate::klog!(
            Notice,
            "interrupts",
            "the redistributors of cores {lost:#b} can't take the LPI tables: MSIs through the ITS are unavailable"
        );
    }
}

/// Why a setup failed: its status, and for a piece too small, the size in
/// bits the tables need (K38), which the call returns in x1.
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

/// The kernel's role for a `kirq` role.
const fn role_of(r: Role) -> ItsRole {
    match r {
        Role::CommandQueue => ItsRole::CommandQueue,
        Role::DeviceTable => ItsRole::DeviceTable,
        Role::CollectionTable => ItsRole::CollectionTable,
    }
}

impl Its {
    fn frame(&self) -> Mmio {
        match self.frame {
            Some(f) => f,
            None => panic!("the ITS is used, but no frame is mapped"),
        }
    }

    /// The header slot of the table of `role`.
    fn slot(&self, role: Role) -> SlotRef {
        SlotRef(self.header + its::header::SLOTS + role.slot() * kcap::SLOT_SIZE)
    }

    /// The physical address of the table of `role`, once it is made.
    fn table_pa(&self, role: Role) -> Option<u64> {
        match cap::cap(self.slot(role)) {
            Cap::ItsTable { ptr, .. } => Some(ptr),
            _ => None,
        }
    }

    fn lpi_bitmap(&mut self) -> &mut [u64] {
        // SAFETY: the header's LPI bitmap, boot memory in the direct map
        // that only this module touches, under the kernel lock; the slice
        // lives no longer than this borrow of the state.
        unsafe {
            core::slice::from_raw_parts_mut(
                DirectMem.va(self.header + its::header::LPI_BITMAP) as *mut u64,
                lpi::BITMAP_WORDS,
            )
        }
    }

    fn device_bitmap(&mut self) -> &mut [u64] {
        let entries = self.layout.map_or(0, |l| l.device_entries);
        // SAFETY: as for `lpi_bitmap`: the header's device bitmap, which
        // `state::reserve` sized for the device table's entries.
        unsafe {
            core::slice::from_raw_parts_mut(
                DirectMem.va(self.header + its::header::DEVICE_BITMAP) as *mut u64,
                entries.div_ceil(64) as usize,
            )
        }
    }

    /// The redistributor of core `core`, as commands name it.
    fn rd(&self, core: u8) -> RdBase {
        rd_of(self.rd, core)
    }

    /// Writes `cmds` at the queue's write offset, moves `GITS_CWRITER`, and
    /// waits for the ITS to read past them (K39). `what` names the batch.
    /// On a failure the ITS is disabled and quiescent ([`Its::fail`]).
    fn run(&mut self, cmds: impl Iterator<Item = Command>, what: &str) -> Result<(), ()> {
        let f = self.frame();
        let read = f.read64(reg::CREADR) & OFFSET_MASK;
        let base = self.table_pa(Role::CommandQueue).unwrap_or_else(|| {
            panic!("an ITS command before the command queue exists");
        });
        for c in cmds {
            let Some(at) = self.queue.push(read) else {
                // Every batch waits for its last command, so starts on an
                // empty queue, and none is near 2047 commands.
                panic!("the ITS command queue is full: {what}");
            };
            let va = DirectMem.va(base + at);
            for (i, w) in c.0.into_iter().enumerate() {
                // SAFETY: a 32-byte command of the command queue, an ITS
                // table of RAM in the direct map that only this module
                // writes, under the kernel lock.
                unsafe { core::ptr::write_volatile((va as *mut u64).add(i), w) };
            }
            if !self.queue_coherent {
                // SAFETY: the command just written, mapped.
                unsafe { crate::mm::arch::clean_invalidate(va, its::COMMAND_BYTES) };
            }
        }
        // The commands reach the ITS before it sees the new offset.
        crate::mm::arch::dsb_ishst();
        f.write64(reg::CWRITER, self.queue.write());
        if fail_now() {
            self.fail(what, "a test made the wait fail");
            return Err(());
        }
        for _ in 0..WAIT {
            match its::wait_step(f.read64(reg::CREADR), self.queue.write()) {
                WaitStep::Done => {
                    #[cfg(aspis_test_build)]
                    WAITS_DONE.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                WaitStep::Stalled => {
                    self.fail(what, "the command queue stalled");
                    return Err(());
                }
                WaitStep::Pending => core::hint::spin_loop(),
            }
        }
        self.fail(what, "GITS_CREADR didn't reach the last SYNC in time");
        Err(())
    }

    /// The ITS has failed (K39): logged, disabled, and waited for until
    /// quiescent, so it reads no table again. One that won't quiesce panics.
    fn fail(&mut self, what: &str, why: &str) {
        crate::klog!(
            Error,
            "interrupts",
            "the ITS at {:#x} failed at {what}: {why}; MSIs through it are unavailable",
            self.pa
        );
        self.state = ItsState::Failed;
        let f = self.frame();
        let ctlr = f.read32(reg::CTLR);
        f.write32(reg::CTLR, ctlr & !(CTLR_ENABLED | CTLR_IMDE));
        if !super::wait_bounded(|| f.read32(reg::CTLR) & CTLR_QUIESCENT != 0) {
            panic!(
                "the ITS at {:#x} won't quiesce after a failure, and may read freed memory",
                self.pa
            );
        }
    }

    /// Programs the command queue's and the tables' base registers from
    /// the tables in the header's slots, enables the ITS, and maps every
    /// online core's collection: the end of a setup, and the test build's
    /// restore. The ITS must be disabled and quiescent.
    fn program(&mut self, irq: &Irq) -> Result<(), Status> {
        let f = self.frame();
        let l = self.layout.ok_or(Status::Unavailable)?;
        let q = self
            .table_pa(Role::CommandQueue)
            .ok_or(Status::Unavailable)?;
        let dev = self
            .table_pa(Role::DeviceTable)
            .ok_or(Status::Unavailable)?;
        // The retypes zeroed the tables through the caches; the ITS may
        // read them from memory.
        for (role, bits) in l.tables() {
            if let Some(pa) = self.table_pa(*role) {
                // SAFETY: a table of RAM in the direct map, made for the
                // ITS, which reads none of it while disabled.
                unsafe { crate::mm::arch::clean_invalidate(DirectMem.va(pa), 1 << bits) };
            }
        }
        // The command queue, inner-shareable write-back, or non-cacheable
        // where the ITS doesn't snoop; each command is cleaned to the point
        // of coherency whenever the shareability read back isn't the one
        // written, as Linux's `ITS_FLAGS_CMDQ_NEEDS_FLUSHING`.
        let p = lpi::program(true, |c| {
            f.write64(reg::CBASER, its::cbaser(q, c));
            readback(f.read64(reg::CBASER))
        });
        if !its::cbaser_took(p.readback, q) {
            self.fail("setup", "GITS_CBASER didn't take the command queue");
            return Err(Status::Unavailable);
        }
        self.queue_coherent = !p.flush;
        f.write64(reg::CWRITER, 0);
        self.queue.reset();
        let mut tables = [(
            self.dev_baser,
            BaserType::Devices,
            self.dev,
            dev,
            l.device_pages,
        ); 2];
        let mut n = 1;
        if let Some(cn) = self.coll_baser {
            let c = self
                .table_pa(Role::CollectionTable)
                .ok_or(Status::Unavailable)?;
            tables[1] = (cn, BaserType::Collections, self.coll, c, l.collection_pages);
            n = 2;
        }
        for &(bn, ty, p, pa, pages) in &tables[..n] {
            let at = reg::BASER + 8 * bn;
            // The tables were cleaned above, and only the ITS writes them
            // after, so no flush is kept.
            let programmed = lpi::program(true, |c| {
                f.write64(
                    at,
                    Baser::table(ty, p.entry_size, pa, p.page, pages, c).encode(),
                );
                readback(f.read64(at))
            });
            let got = Baser::decode(programmed.readback);
            if !got.valid || got.pa != pa || got.page != p.page || got.pages != pages {
                self.fail("setup", "a GITS_BASER didn't take its table");
                return Err(Status::Unavailable);
            }
        }
        f.write32(reg::CTLR, f.read32(reg::CTLR) | CTLR_ENABLED);
        // Each online core's collection: its index in the core table
        // (K38), on its redistributor.
        let mut online = 0u8;
        self.rd = [None; MAX_CORES];
        for c in 0..irq.cores().len() {
            if !crate::smp::is_online(c) {
                continue;
            }
            let (pa, typer) = irq.redistributor(c);
            let Some(rd) = RdBase::new(self.typer.pta, pa, lpi::processor_number(typer)) else {
                self.fail("setup", "a redistributor's address doesn't fit MAPC");
                return Err(Status::Unavailable);
            };
            if !self.typer.icid_ok(c as u32) {
                self.fail("setup", "a core's collection ID is past CIDbits");
                return Err(Status::Unavailable);
            }
            self.rd[c] = Some(rd);
            online |= 1 << c;
        }
        let rd = self.rd;
        let maps = cores_of(online).flat_map(move |c| {
            [
                Command::mapc(c as u16, rd_of(rd, c), true),
                Command::invall(c as u16),
            ]
        });
        self.run(maps.chain(syncs(rd, online)), "MAPC")
            .map_err(|()| Status::Unavailable)?;
        self.state = ItsState::Enabled;
        Ok(())
    }
}

/// The cores of a set, bit i for core i, in order.
fn cores_of(set: u8) -> impl Iterator<Item = u8> + Clone {
    (0..MAX_CORES as u8).filter(move |c| set & 1 << c != 0)
}

/// Core `c`'s redistributor in `rd`, as commands name it: a kernel bug if
/// its collection isn't mapped, since every request checks it.
fn rd_of(rd: [Option<RdBase>; MAX_CORES], c: u8) -> RdBase {
    match rd.get(c as usize).copied().flatten() {
        Some(r) => r,
        None => panic!("core {c}'s collection isn't mapped"),
    }
}

/// A `SYNC` to the redistributor of each core in `set`, the end of every
/// batch: once the ITS has read past them, each redistributor has finished
/// every earlier command's effects.
fn syncs(rd: [Option<RdBase>; MAX_CORES], set: u8) -> impl Iterator<Item = Command> {
    cores_of(set).map(move |c| Command::sync(rd_of(rd, c)))
}

/// `its_setup`: sets the ITS up with the shared tables made from the
/// untyped capability in `ut` (module docs; K38, K40), from the interrupt
/// control capability in `control`. Under `budget`: only the first
/// retype, which may reset the piece, can stop at a preemption point,
/// before any table is made; the call is then made again. The tables are
/// independent objects, so a restart, or a call after a refusal, may
/// present any piece: it makes the tables not made yet. Everything is
/// checked before anything changes:
///
/// - "wrong kind" unless `control` holds interrupt control, and `ut`
///   untyped memory;
/// - "unavailable" without an ITS the kernel uses, or after a failure;
/// - "busy" once it is set up, or while a core may still start;
/// - "invalid argument" for device memory, for untyped memory of any job
///   but the root job (C16: the tables belong to the root job, which never
///   ends, so no job's end or take-back meets them), or a piece too small
///   for the tables not made yet, from its watermark, with the size in
///   bits they need.
pub fn setup<P: Pending>(
    control: SlotRef,
    ut: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), SetupError>, Preempted> {
    match cap::cap(control) {
        Cap::IrqControl => {}
        Cap::Null => return Ok(Err(Status::InvalidCapability.into())),
        _ => return Ok(Err(Status::WrongKind.into())),
    }
    let (base, bits, watermark) = match cap::cap(ut) {
        Cap::Untyped {
            device: false,
            base,
            bits,
            watermark,
            job,
            ..
        } => {
            // The root job's untyped memory names no job (K04).
            if job != 0 {
                return Ok(Err(Status::InvalidArgument.into()));
            }
            (base, bits, watermark)
        }
        Cap::Untyped { .. } => return Ok(Err(Status::InvalidArgument.into())),
        Cap::Null => return Ok(Err(Status::InvalidCapability.into())),
        _ => return Ok(Err(Status::WrongKind.into())),
    };
    check_cores();
    let checked = with(|its| -> Result<Layout, SetupError> {
        match its.state {
            ItsState::Enabled => return Err(Status::Busy.into()),
            ItsState::Disabled | ItsState::SettingUp => {}
            _ => return Err(Status::Unavailable.into()),
        }
        if !crate::smp::settled() {
            return Err(Status::Busy.into());
        }
        let Some(l) = its.layout else {
            return Err(Status::Unavailable.into());
        };
        // A piece nothing derives from is reset by the first retype, so
        // its watermark is then 0. Every call checks the tables still
        // missing against the piece it presents, so a refusal comes before
        // any of them is made: a retype from the piece between a stop and
        // the restart can't leave a setup half made.
        let from = if kcap::mdb::has_children(&DirectSlots, ut) {
            watermark
        } else {
            0
        };
        let made = |r: Role| !cap::cap(its.slot(r)).is_null();
        if !l.fits_missing(from, 1 << bits, made) {
            return Err(SetupError {
                status: Status::InvalidArgument,
                need_bits: l.need_bits_missing(made),
            });
        }
        Ok(l)
    });
    let l = match checked {
        Ok(l) => l,
        Err(e) => return Ok(Err(e)),
    };
    // The tables, from the largest down, each into its header slot: a slot
    // already filled was made by an earlier call.
    for &(role, tbits) in l.tables() {
        let dst = with(|its| its.slot(role));
        if !cap::cap(dst).is_null() {
            continue;
        }
        match ops::retype_its_table(&mut DirectSlots, ut, role_of(role), tbits, dst, budget) {
            Ok(_) => with(|its| its.state = ItsState::SettingUp),
            Err(Error::Preempted) => return Err(Preempted),
            Err(e) => {
                let need_bits =
                    with(|its| l.need_bits_missing(|r| !cap::cap(its.slot(r)).is_null()));
                return Ok(Err(SetupError {
                    status: status_of(e),
                    need_bits,
                }));
            }
        }
    }
    let irq = super::handler::irq();
    let r = with(|its| its.program(irq));
    if r.is_ok() {
        crate::klog!(
            Info,
            "interrupts",
            "the ITS is set up: {} KiB of tables from the piece at {base:#x}",
            l.total() / 1024
        );
    }
    Ok(r.map_err(SetupError::from))
}

/// The direct-map address of a device object's header.
fn header_va(dev: u64) -> *mut u64 {
    DirectMem.va(dev) as *mut u64
}

/// The header of the device object at `dev`, or `None` for an object whose
/// request stopped before it wrote one (all zero). A header no field
/// encodes is a kernel bug.
fn read_header(dev: u64) -> Option<DeviceHeader> {
    let p = header_va(dev);
    // SAFETY: a device object of RAM in the direct map, which only this
    // module writes, under the kernel lock.
    let w: [u64; DeviceHeader::WORDS] =
        core::array::from_fn(|i| unsafe { core::ptr::read_volatile(p.add(i)) });
    if w == [0; DeviceHeader::WORDS] {
        return None;
    }
    match DeviceHeader::decode(w) {
        Some(h) => Some(h),
        None => panic!("the ITS device object at {dev:#x} is corrupt: {w:x?}"),
    }
}

fn write_header(dev: u64, h: &DeviceHeader) {
    let p = header_va(dev);
    for (i, w) in h.encode().into_iter().enumerate() {
        // SAFETY: as for `read_header`.
        unsafe { core::ptr::write_volatile(p.add(i), w) };
    }
}

/// Sets LPI `i`'s property byte's enable bit, cleaned to the point of
/// coherency where a redistributor doesn't snoop. An `INV` makes the
/// redistributor reread it.
fn set_property(i: Intid, enabled: bool) {
    let Some(va) = table().property(i) else {
        panic!("INTID {} isn't an LPI the kernel took", i.0);
    };
    // SAFETY: the property table, boot memory in the direct map, which only
    // the kernel writes, under the kernel lock.
    unsafe { core::ptr::write_volatile(va as *mut u8, lpi::property(enabled)) };
    if RD_NONCOHERENT.load(Ordering::Relaxed) {
        // SAFETY: the byte just written, mapped.
        unsafe { crate::mm::arch::clean_invalidate(va, 1) };
    }
}

/// The entry of LPI `i`: every LPI the kernel took has one.
fn entry_of(i: Intid) -> u64 {
    match table().entry(i) {
        Some(e) => e,
        None => panic!("LPI {} has no entry", i.0),
    }
}

/// The LPI of event `e` of the device whose first LPI is `base`.
const fn lpi(base: u32, e: u32) -> Intid {
    Intid(base + e)
}

/// The doorbell's physical address: `GITS_TRANSLATER`.
pub fn doorbell() -> u64 {
    with(|its| its.pa) + reg::TRANSLATER as u64
}

/// `msi_alloc` through the ITS: `args.count` MSIs for the device whose
/// device ID is `devid` (`super::msi::alloc` translated its requester ID
/// and checked its cores), from the interrupt control capability in
/// `control` (module docs). The device's object is retyped from the
/// untyped capability `untyped` into `dst(0)`, and the handlers go into
/// `dst(1)` to `dst(count)`, which must all be empty. Under `budget`: the
/// retype, which may reset the piece, can stop at a preemption point, and
/// the call is then made again from its start. Everything is checked
/// before anything changes:
///
/// - "invalid argument" without an untyped capability of RAM, for a device
///   ID past the device table, too many events for the ITS, or a core
///   whose collection isn't mapped;
/// - "unavailable" when the ITS isn't set up or has failed, or no run of
///   `count` LPIs is free;
/// - "busy" when the device has MSIs already, or a destination isn't
///   empty, or (C16) the untyped memory lies in a piece being taken back;
/// - "job dying" (C16) when the untyped memory's job is dying.
///
/// A wait that fails (K39) makes the request fail "unavailable", with the
/// device object left in `dst(0)`: deleting it frees it, with no command.
pub fn alloc<P: Pending>(
    control: SlotRef,
    args: MsiAllocArgs,
    devid: u32,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
    budget: &mut Budget<P>,
) -> Result<Result<Vectors, Status>, Preempted> {
    let Some(ut) = untyped else {
        return Ok(Err(Status::InvalidArgument));
    };
    let u = cap::cap(ut);
    match u {
        Cap::Untyped { device: false, .. } => {}
        Cap::Untyped { .. } => return Ok(Err(Status::InvalidArgument)),
        Cap::Null => return Ok(Err(Status::InvalidCapability)),
        _ => return Ok(Err(Status::WrongKind)),
    }
    // C16: never from a dying job's memory, nor from inside a piece being
    // taken back, as every retype (kernel specification, "Job memory").
    if let Err(s) = crate::job::check_untyped(&u) {
        return Ok(Err(s));
    }
    let checked = with(|its| -> Result<u8, Status> {
        if its.state != ItsState::Enabled {
            return Err(Status::Unavailable);
        }
        let l = its.layout.ok_or(Status::Unavailable)?;
        if !its::devid_ok(devid, l.device_entries) {
            return Err(Status::InvalidArgument);
        }
        let bits =
            its::device_object_bits(args.count, &its.typer).map_err(|_| Status::InvalidArgument)?;
        if (0..MAX_CORES).any(|c| args.cores & 1 << c != 0 && its.rd[c].is_none()) {
            return Err(Status::InvalidArgument);
        }
        if lpi::is_set(its.device_bitmap(), devid as usize) {
            return Err(Status::Busy);
        }
        let mut free = [0u64; lpi::BITMAP_WORDS];
        free.copy_from_slice(its.lpi_bitmap());
        if lpi::alloc(&mut free, lpi::LPI_COUNT as usize, args.count as usize).is_none() {
            return Err(Status::Unavailable);
        }
        Ok(bits)
    });
    let bits = match checked {
        Ok(b) => b,
        Err(s) => return Ok(Err(s)),
    };
    let n = args.count as u64;
    let mut slots = [SlotRef(0); its::MAX_MSIS as usize + 1];
    for (k, s) in slots.iter_mut().enumerate().take(n as usize + 1) {
        *s = match dst(k as u64) {
            Ok(s) => s,
            Err(e) => return Ok(Err(e)),
        };
        if *s == control || *s == ut || !cap::cap(*s).is_null() {
            return Ok(Err(Status::Busy));
        }
    }
    let dev = match ops::retype_its_device(&mut DirectSlots, ut, bits, slots[0], budget) {
        Ok(Cap::ItsDevice { ptr, .. }) => ptr,
        Ok(c) => panic!("retype_its_device made {c:x?}"),
        Err(Error::Preempted) => return Err(Preempted),
        Err(e) => return Ok(Err(status_of(e))),
    };
    let mapped = with(|its| its.map_device(dev, bits, args, devid));
    let base = match mapped {
        Ok(b) => b,
        Err(s) => return Ok(Err(s)),
    };
    // The handlers, children of interrupt control. The checks above leave
    // nothing for `issue_handler` to refuse, but a refusal is undone all
    // the same: the handlers made are deleted, and the other events freed.
    for e in 0..args.count {
        let entry = entry_of(lpi(base, e));
        let issued = ops::issue_handler(&mut DirectSlots, control, entry, slots[1 + e as usize]);
        if let Err(err) = issued {
            for &h in &slots[1..1 + e as usize] {
                cap::delete(h);
            }
            with(|its| its.release(dev, e..args.count));
            return Ok(Err(status_of(err)));
        }
    }
    Ok(Ok(Vectors {
        doorbell: doorbell(),
        data: 0,
        handlers: args.count,
    }))
}

impl Its {
    /// Maps the device whose new object is at `dev`, of 2^`bits` bytes,
    /// for `args` (6.5's order: kernel specification, "MSI and the GICv3
    /// ITS"): its LPIs taken, its header written and cleaned, `MAPD`,
    /// `MAPTI` and `CLEAR` for each event and a `SYNC` to each core, its
    /// entries live, its property bytes enabled, then `INV` for each event
    /// and the `SYNC`s. Returns its first LPI's INTID.
    fn map_device(
        &mut self,
        dev: u64,
        bits: u8,
        args: MsiAllocArgs,
        devid: u32,
    ) -> Result<u32, Status> {
        if self.state != ItsState::Enabled {
            return Err(Status::Unavailable);
        }
        let count = args.count;
        let Some(first) = lpi::alloc(self.lpi_bitmap(), lpi::LPI_COUNT as usize, count as usize)
        else {
            return Err(Status::Unavailable);
        };
        let base = LPI_BASE + first as u32;
        let m = its::event_bits(count);
        let mut h = DeviceHeader {
            devid,
            rid: args.rid.word(),
            count,
            lpi_base: base,
            cores: args.cores,
            mapped: false,
            event_bits: m,
            events: 0,
        };
        write_header(dev, &h);
        // The interrupt translation table's zeros, and the header, reach
        // memory before the ITS reads them, whatever the shareability:
        // nothing programs the table's attributes (Linux's
        // `its_create_device`).
        // SAFETY: the device object just made, RAM in the direct map.
        unsafe { crate::mm::arch::clean_invalidate(DirectMem.va(dev), 1 << bits) };
        let core = |e: u32| match kirq::msi::nth_core(args.cores, e) {
            Some(c) => c,
            None => panic!("an MSI request with no cores passed its checks"),
        };
        let itt = dev + its::DEVICE_HEADER;
        let Ok(mapd) = Command::mapd(devid, m, itt, true) else {
            panic!("MAPD for the device object at {dev:#x} can't be encoded");
        };
        let rd = self.rd;
        let events = (0..count).flat_map(|e| {
            let icid = core(e) as u16;
            [
                Command::mapti(devid, e, lpi(base, e).0, icid),
                Command::clear(devid, e),
            ]
        });
        let first_batch = core::iter::once(mapd)
            .chain(events)
            .chain(syncs(rd, args.cores));
        if self.run(first_batch, "MAPD").is_err() {
            lpi::free(self.lpi_bitmap(), first, count as usize);
            return Err(Status::Unavailable);
        }
        for e in 0..count {
            let entry = entry_of(lpi(base, e));
            let mut st = state::read(entry);
            assert_eq!(st.state, State::Free, "LPI {} was taken twice", base + e);
            if st.make(EntryKind::Lpi, true, core(e)).is_err() {
                panic!("LPI {}'s entry can't be made", base + e);
            }
            state::write_lpi(
                entry,
                LpiOf {
                    device: dev,
                    event: e,
                    devid,
                },
            );
            state::write(entry, st);
        }
        h.mapped = true;
        h.events = if count == 64 {
            u64::MAX
        } else {
            (1 << count) - 1
        };
        write_header(dev, &h);
        lpi::set_range(self.device_bitmap(), devid as usize, 1, true);
        for e in 0..count {
            set_property(lpi(base, e), true);
        }
        let invs = (0..count).map(|e| Command::inv(devid, e));
        if self.run(invs.chain(syncs(rd, args.cores)), "INV").is_err() {
            // The ITS has failed, and translates nothing: undone without
            // commands, and the object stays for its deletion.
            self.release_without_commands(dev, &mut h, 0..count);
            h.mapped = false;
            write_header(dev, &h);
            lpi::set_range(self.device_bitmap(), devid as usize, 1, false);
            return Err(Status::Unavailable);
        }
        Ok(base)
    }

    /// Frees `events` of the device whose object is at `dev`, which have
    /// no handler: each event's mapping and pending state dropped
    /// (`DISCARD`, then the `SYNC`s), its LPI disabled and freed, and its
    /// entry free again. A request whose handler couldn't be issued.
    fn release(&mut self, dev: u64, events: core::ops::Range<u32>) {
        let Some(mut h) = read_header(dev) else {
            return;
        };
        if self.state == ItsState::Enabled {
            let discards = events.clone().map(|e| Command::discard(h.devid, e));
            let cmds = discards.chain(syncs(self.rd, h.cores));
            let _ = self.run(cmds, "DISCARD");
        }
        self.release_without_commands(dev, &mut h, events);
        write_header(dev, &h);
    }

    /// [`Its::release`]'s work after its commands.
    fn release_without_commands(
        &mut self,
        _dev: u64,
        h: &mut DeviceHeader,
        events: core::ops::Range<u32>,
    ) {
        for e in events {
            let i = lpi(h.lpi_base, e);
            set_property(i, false);
            let entry = entry_of(i);
            state::write(entry, kirq::handler::Entry::FREE);
            state::write_lpi(entry, LpiOf::default());
            lpi::free(self.lpi_bitmap(), (i.0 - LPI_BASE) as usize, 1);
            h.events &= !(1 << e);
        }
    }
}

/// Masks LPI `i`, whose entry is at `entry`: its property byte's enable bit
/// clear, then, while the ITS works and its device is mapped (`commands`),
/// `INV` and a `SYNC` to its core, so its redistributor rereads it. A dead
/// or unmapped LPI needs only the byte: nothing can fire it.
pub fn mask(entry: u64, i: Intid, core: u8, commands: bool) {
    set_property(i, false);
    if commands {
        let l = state::read_lpi(entry);
        with(|its| its.inv(l, core, "INV (mask)"));
    }
}

impl Its {
    /// `INV` for the event `l` names and a `SYNC` to core `core`, when the
    /// ITS works; whether they completed.
    fn inv(&mut self, l: LpiOf, core: u8, what: &str) -> bool {
        if self.state != ItsState::Enabled {
            return false;
        }
        let cmds = [Command::inv(l.devid, l.event), Command::sync(self.rd(core))];
        self.run(cmds.into_iter(), what).is_ok()
    }
}

/// Unmasks the LPI handler at `entry`, which an acknowledge found masked
/// (ADR 0055, rule 3): its property byte enabled, then `INV` and `SYNC`.
/// "Unavailable" if the ITS has failed, now or before.
pub fn unmask(entry: u64, i: Intid, core: u8) -> Result<(), Status> {
    set_property(i, true);
    let l = state::read_lpi(entry);
    if with(|its| its.inv(l, core, "INV (acknowledge)")) {
        Ok(())
    } else {
        Err(Status::Unavailable)
    }
}

/// An LPI handler's zombie at `entry` has cleared its slots (`kirq`'s
/// [`Finish`] says what to do, from the entry's LPI words `l` and its core,
/// read before the entry was freed): its event's translation and pending
/// state dropped (`DISCARD`, `SYNC`) while its device is mapped and the
/// ITS works, its bit cleared in its device's header while the device
/// exists, and its LPI freed.
pub fn finish(i: Intid, core: u8, l: LpiOf, f: Finish) {
    set_property(i, false);
    with(|its| {
        if f.discard {
            let cmds = [
                Command::discard(l.devid, l.event),
                Command::sync(its.rd(core)),
            ];
            let _ = its.run(cmds.into_iter(), "DISCARD");
        }
        if f.clear_event
            && let Some(mut h) = read_header(l.device)
        {
            h.events &= !(1 << l.event);
            write_header(l.device, &h);
        }
        if f.free_lpi {
            lpi::free(its.lpi_bitmap(), (i.0 - LPI_BASE) as usize, 1);
        }
    });
}

/// In test builds, the queue's positions when the last device object was
/// freed: `GITS_CREADR`, `GITS_CWRITER`, and the write offset after the
/// teardown's last `SYNC` (ITS_TEST 2).
#[cfg(aspis_test_build)]
pub static TEARDOWN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// In test builds, how many waits for the ITS saw `GITS_CREADR` reach the
/// batch's end. QEMU's ITS runs a batch inside the `GITS_CWRITER` write, so
/// the queue's positions alone can't show that a wait was taken.
#[cfg(aspis_test_build)]
pub static WAITS_DONE: AtomicU64 = AtomicU64::new(0);

/// In test builds, [`WAITS_DONE`] when the last device object's teardown
/// had run, before its memory went back.
#[cfg(aspis_test_build)]
pub static TEARDOWN_WAITS: AtomicU64 = AtomicU64::new(0);

/// The last capability to the ITS device object `cap` is deleted, or a
/// revocation of its memory reached it (`crate::cap::KernelHooks::finish`;
/// ADR 0055, rule 4): while it is mapped and the ITS works, `DISCARD` of
/// each event that still has a handler, `MAPD` with V clear, a `SYNC` to
/// each of its cores, and the wait, before its memory goes back. Its
/// handlers' entries lose their device: a live one becomes dead, and none
/// reads the object again. Units: 1 and one for each event, at most 65.
pub fn finish_device(cap: &Cap) -> u32 {
    let Cap::ItsDevice { ptr: dev, .. } = *cap else {
        panic!("{cap:x?} isn't an ITS device");
    };
    let Some(mut h) = read_header(dev) else {
        return 1;
    };
    if !h.mapped {
        return 1;
    }
    with(|its| {
        if its.state == ItsState::Enabled {
            let discards = (0..h.count)
                .filter(|&e| h.has_event(e))
                .map(|e| Command::discard(h.devid, e));
            let Ok(unmap) = Command::mapd(h.devid, h.event_bits, dev + its::DEVICE_HEADER, false)
            else {
                panic!("MAPD for the device object at {dev:#x} can't be encoded");
            };
            let cmds = discards
                .chain(core::iter::once(unmap))
                .chain(syncs(its.rd, h.cores));
            // A failure leaves the ITS quiescent: it reads the table no more.
            let _ = its.run(cmds, "MAPD (unmap)");
            #[cfg(aspis_test_build)]
            {
                let f = its.frame();
                TEARDOWN[0].store(f.read64(reg::CREADR), Ordering::Relaxed);
                TEARDOWN[1].store(f.read64(reg::CWRITER), Ordering::Relaxed);
                TEARDOWN[2].store(its.queue.write(), Ordering::Relaxed);
                TEARDOWN_WAITS.store(WAITS_DONE.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
        for e in (0..h.count).filter(|&e| h.has_event(e)) {
            let i = lpi(h.lpi_base, e);
            set_property(i, false);
            let entry = entry_of(i);
            assert_eq!(
                state::read_lpi(entry).device,
                dev,
                "LPI {}'s entry isn't the device's",
                i.0
            );
            // A live entry is dead now, and a rebind under way on it is
            // abandoned, its recorded fire dropped: it can't be bound again.
            let mut st = state::read(entry);
            st.device_gone();
            state::write(entry, st);
        }
        lpi::set_range(its.device_bitmap(), h.devid as usize, 1, false);
        h.mapped = false;
        write_header(dev, &h);
    });
    1 + h.count
}

/// In test builds, makes a later wait for the ITS fail, as a stalled ITS
/// would: the next one through ITS_TEST 0, or the n-th from now.
pub static FAIL_AT: super::FailAt = super::FailAt::new();

fn fail_now() -> bool {
    FAIL_AT.now()
}

/// In test builds, makes [`Its::program`] find every base register it
/// writes reading back non-shareable, as an ITS whose port doesn't snoop
/// the caches would (QEMU's reads back what was written): the command
/// queue and the tables are then written non-cacheable, and each command
/// cleaned to the point of coherency.
#[cfg(aspis_test_build)]
pub static FORCE_NONSHAREABLE: AtomicBool = AtomicBool::new(false);

/// A base register's readback, as [`FORCE_NONSHAREABLE`] makes it.
fn readback(v: u64) -> u64 {
    #[cfg(aspis_test_build)]
    if FORCE_NONSHAREABLE.load(Ordering::Relaxed) {
        return v & !(3 << lpi::SHAREABILITY_SHIFT);
    }
    v
}

/// In test builds: whether each command is written without a clean, and
/// `GITS_CBASER` and the device table's `GITS_BASER<n>` as they read.
#[cfg(aspis_test_build)]
pub fn coherence_for_tests() -> (bool, u64, u64) {
    with(|its| {
        let f = its.frame();
        (
            its.queue_coherent,
            f.read64(reg::CBASER),
            f.read64(reg::BASER + 8 * its.dev_baser),
        )
    })
}

/// In test builds, brings a failed ITS back (ITS_TEST 1; K39): with no
/// device mapped, its tables zeroed, its queue empty, and the setup's
/// programming and collections again. Production has no path back.
/// "Busy" unless it has failed and no device is mapped.
#[cfg(aspis_test_build)]
pub fn restore_for_tests() -> Result<(), Status> {
    let irq = super::handler::irq();
    with(|its| {
        if its.state != ItsState::Failed || its.device_bitmap().iter().any(|&w| w != 0) {
            return Err(Status::Busy);
        }
        let l = its.layout.ok_or(Status::Unavailable)?;
        for &(role, bits) in l.tables() {
            if let Some(pa) = its.table_pa(role) {
                // SAFETY: a table of the quiescent, disabled ITS, RAM in
                // the direct map, which nothing else reads.
                unsafe { core::ptr::write_bytes(DirectMem.va(pa) as *mut u8, 0, 1 << bits) };
            }
        }
        its.rd = [None; MAX_CORES];
        its.state = ItsState::SettingUp;
        its.program(irq)
    })
}

/// In test builds, writes the data of the LPI handler at `entry`, its event
/// ID, to `GITS_TRANSLATER`, as its device would: a 32-bit store, as a PCIe
/// MSI write is. The translation frame also takes 16-bit writes of the
/// low half (IHI 0069, `GITS_TRANSLATER`).
#[cfg(aspis_test_build)]
pub fn write(entry: u64) -> Result<(), Status> {
    let pa = with(|its| its.pa) + reg::TRANSLATER as u64;
    let Some(va) = crate::mm::device_va(pa, 4) else {
        return Err(Status::Unavailable);
    };
    let l = state::read_lpi(entry);
    // SAFETY: `GITS_TRANSLATER`, in the ITS's translation frame, which
    // `mm::init` mapped as device memory and never unmaps; a 32-bit write
    // of an event ID is a device's MSI.
    unsafe { core::ptr::write_volatile(va as *mut u32, l.event) };
    Ok(())
}

/// In test builds: the physical address of the table of `role`, once it
/// is made.
#[cfg(aspis_test_build)]
pub fn table_for_tests(role: Role) -> Option<u64> {
    with(|its| its.table_pa(role))
}

/// In test builds: the capability in the header slot of `role`.
#[cfg(aspis_test_build)]
pub fn slot_for_tests(role: Role) -> SlotRef {
    with(|its| its.slot(role))
}

/// In test builds, writes `event` to `GITS_TRANSLATER`, as a device would
/// send an event no request mapped.
#[cfg(aspis_test_build)]
pub fn write_event_for_tests(event: u32) -> Result<(), Status> {
    let pa = with(|its| its.pa) + reg::TRANSLATER as u64;
    let Some(va) = crate::mm::device_va(pa, 4) else {
        return Err(Status::Unavailable);
    };
    // SAFETY: as for `write`.
    unsafe { core::ptr::write_volatile(va as *mut u32, event) };
    Ok(())
}

/// In test builds, makes the LPI handler at `entry`'s interrupt pending
/// through the ITS's `INT` command, as its device's write would: for a
/// device whose writes a CPU's store can't carry (kernel specification,
/// "MSI and the GICv3 ITS", QEMU's device ID of a CPU write).
#[cfg(aspis_test_build)]
pub fn int_for_tests(entry: u64) -> Result<(), Status> {
    let l = state::read_lpi(entry);
    let core = state::read(entry).core;
    with(|its| {
        if its.state != ItsState::Enabled {
            return Err(Status::Unavailable);
        }
        let cmds = [Command::int(l.devid, l.event), Command::sync(its.rd(core))];
        its.run(cmds.into_iter(), "INT")
            .map_err(|()| Status::Unavailable)
    })
}

/// In test builds, device `devid`'s entry of the device table, read from
/// memory after a clean and invalidate, so what the ITS wrote: on QEMU,
/// bit 0 is its valid bit (`hw/intc/gicv3_internal.h`, `DTE`).
#[cfg(aspis_test_build)]
pub fn dte_for_tests(devid: u32) -> u64 {
    with(|its| {
        let Some(pa) = its.table_pa(Role::DeviceTable) else {
            return 0;
        };
        let va = DirectMem.va(pa + devid as u64 * its.dev.entry_size);
        // SAFETY: an entry of the device table, RAM in the direct map; the
        // clean changes no data, and the read is of the kernel's own table.
        unsafe {
            crate::mm::arch::clean_invalidate(va, 8);
            core::ptr::read_volatile(va as *const u64)
        }
    })
}

/// In test builds: whether device `devid` is mapped, from the header's
/// bitmap.
#[cfg(aspis_test_build)]
pub fn is_mapped_for_tests(devid: u32) -> bool {
    with(|its| lpi::is_set(its.device_bitmap(), devid as usize))
}

/// In test builds: whether LPI `i`'s property byte is enabled.
#[cfg(aspis_test_build)]
pub fn property_enabled(i: Intid) -> bool {
    let Some(va) = table().property(i) else {
        return false;
    };
    // SAFETY: the property table, in the direct map; a read.
    unsafe { core::ptr::read_volatile(va as *const u8) & 1 != 0 }
}

/// In test builds: whether LPI `i`'s bit is set in core `core`'s pending
/// table, read from memory after a clean and invalidate. A redistributor
/// may cache its pending table while its LPIs are enabled, so this is
/// what memory holds, not the architecture's answer; QEMU's redistributor
/// keeps no cache, and writes each change to the table at once
/// (`hw/intc/arm_gicv3_redist.c`, `gicv3_redist_lpi_pending`).
#[cfg(aspis_test_build)]
pub fn pending_bit_for_tests(core: u8, i: Intid) -> bool {
    let Some(t) = table().lpi else {
        return false;
    };
    let pa = t.pend[core as usize] + (i.0 / 8) as u64;
    let va = DirectMem.va(pa);
    // SAFETY: a byte of core `core`'s pending table, boot memory in the
    // direct map; the clean changes no data, and the read is of the
    // kernel's own table.
    unsafe {
        crate::mm::arch::clean_invalidate(va, 1);
        core::ptr::read_volatile(va as *const u8) & (1 << (i.0 % 8)) != 0
    }
}

/// In test builds: whether LPI `i` is taken in the LPI bitmap.
#[cfg(aspis_test_build)]
pub fn lpi_taken(i: Intid) -> bool {
    with(|its| lpi::is_set(its.lpi_bitmap(), (i.0 - LPI_BASE) as usize))
}

/// In test builds: `GITS_CTLR`, `GITS_CREADR` and `GITS_CWRITER`.
#[cfg(aspis_test_build)]
pub fn regs_for_tests() -> (u32, u64, u64) {
    with(|its| {
        let f = its.frame();
        (
            f.read32(reg::CTLR),
            f.read64(reg::CREADR),
            f.read64(reg::CWRITER),
        )
    })
}

/// In test builds: the shared tables' layout and the device table's entry
/// size, for the tests to check.
#[cfg(aspis_test_build)]
pub fn layout_for_tests() -> Option<(Layout, u64)> {
    with(|its| its.layout.map(|l| (l, its.dev.entry_size)))
}
