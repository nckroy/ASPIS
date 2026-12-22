// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! MSIs through GICv2m (C13b; ADR 0055, rule 4; kernel specification, "MSI
//! and the GICv3 ITS"): QEMU `virt`'s MSI controller with a GICv2, as
//! Linux's `irq-gic-v2m.c` drives it.
//!
//! **A frame** is a child of the GIC node (`arm,gic-v2m-frame`), which
//! `mm::init` maps in the device window and keeps out of device untyped
//! memory ([`kirq::layout::GicLayout::mapped`]). At [`Frames::discover`],
//! in `irq::init`, its `MSI_TYPER` gives the SPIs it sets pending, which
//! the node's `arm,msi-base-spi` and `arm,msi-num-spis` together override,
//! as in Linux (`kirq::msi::v2m_override`). `kirq::msi::v2m_plan` decides
//! each frame's use: the kernel uses a frame marked `msi-controller` whose
//! SPIs are all below the distributor's lines; any other is logged and left
//! unused. Its SPIs are reserved: `get` refuses them, and only an MSI
//! request makes their handlers. An unused frame's doorbell still sets SPIs
//! pending, so the SPIs it may set below the lines are reserved too: its
//! valid overrides', or else its `MSI_TYPER`'s.
//!
//! **A request** ([`alloc`]) takes a block of the frame's SPIs: its count
//! rounded up to a power of two, aligned to its size in INTID terms, since a
//! device that sends several messages changes the data's low bits; or, for
//! MSI-X through a device capability, exactly its count (C20a). Each SPI
//! is made edge-triggered, read back, and routed to its core, read back,
//! and gets a handler: every SPI of the block, so a spare vector the device
//! raises is unbound, masked and logged, and never another driver's. The
//! doorbell is the frame's `MSI_SETSPI_NS`, and vector i's data is the
//! block's first INTID plus i. No memory is used.
//!
//! **A device's share.** A driver holds its device's capability and may be
//! hostile, and the frame is every device's. So a device capability's
//! request is refused "busy" while a vector of its requester lives, as
//! through the ITS, and "at limit" for more than a quarter of the frame's
//! SPIs (`kirq::msi::v2m_share`). Each vector's entry records its requester
//! for that. Interrupt control, whose holder shares the frame out where no
//! IOMMU translates, has neither limit.
//!
//! **Teardown** is each handler's deletion, which frees its SPI: there is
//! no device object.
//!
//! **Isolation:** none. The frame ignores the device ID, so any device that
//! reaches the doorbell can write any of its SPIs, and a device still
//! programmed with a freed SPI's data can raise it for its next owner. The
//! PCIe driver turns a device's MSI off before it deletes its handlers
//! (ADR 0075, rule 5; C20b). An SMMU keeps the doorbell from a device that
//! asked for no MSI, or that has ended; only an ITS tells the others' SPIs
//! apart.

use super::Irq;
use super::handler::{note_rwp, status_of, table};
use super::msi::{DstSlots, Vectors};
use super::state;
use crate::cap::{self, DirectSlots};
use kcap::SlotRef;
use kcap::ops;
use kcap::ops::Error;
use kipc::msg::Status;
use kirq::abi::MsiAllocArgs;
use kirq::handler::{EntryKind, State};
use kirq::intid::Intid;
use kirq::its::MAX_MSIS;
use kirq::layout::{GicLayout, MAX_MSI_FRAMES};
use kirq::msi::Block;
use kirq::regs::v2m;

/// In test builds, makes a later handler of [`alloc`] fail to be issued,
/// as `issue_handler`'s refusal would, so the tests reach its undo.
pub static ISSUE_FAILS: super::FailAt = super::FailAt::new();

/// A GICv2m frame the kernel uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The frame's physical address.
    pub base: u64,
    /// The node's `phandle`, which host bridges' `msi-map` names.
    pub phandle: Option<u32>,
    /// Its SPIs: the first INTID, and how many.
    pub first: u32,
    pub count: u32,
}

impl Frame {
    /// The doorbell's physical address: `MSI_SETSPI_NS`.
    pub const fn doorbell(&self) -> u64 {
        self.base + v2m::MSI_SETSPI_NS as u64
    }

    /// Whether the frame sets INTID `i` pending.
    pub const fn holds(&self, i: Intid) -> bool {
        i.0 >= self.first && i.0 - self.first < self.count
    }
}

/// The GICv2m frames the kernel uses, in the node's order, and the SPIs
/// that `kirq::handler::Reserved` takes for every frame: a used frame's,
/// and those an unused frame may set pending below the lines
/// (`kirq::msi::V2mPlan`).
pub struct Frames {
    frames: [Option<Frame>; MAX_MSI_FRAMES],
    len: usize,
    ranges: [(u32, u32); MAX_MSI_FRAMES],
    reserved: usize,
}

impl Frames {
    pub const fn new() -> Frames {
        Frames {
            frames: [None; MAX_MSI_FRAMES],
            len: 0,
            ranges: [(0, 0); MAX_MSI_FRAMES],
            reserved: 0,
        }
    }

    /// Reads each GICv2m frame of `layout`, used or not, through the device
    /// window, with its node's overrides from `fdt` (module docs), for a
    /// distributor of `lines` lines, as `kirq::msi::v2m_plan` decides. A
    /// frame not marked `msi-controller`, or whose SPIs aren't all SPIs
    /// below the lines, is logged and left unused; its doorbell still
    /// works, so the SPIs it may set below the lines are reserved all the
    /// same. Runs in `irq::init`.
    pub fn discover(fdt: &fdt::Fdt<'_>, layout: &GicLayout, lines: u32) -> Frames {
        let mut f = Frames::new();
        for m in layout.v2m_frames() {
            let typer = super::map(m.frame, "GICv2m frame").read32(v2m::MSI_TYPER);
            let node = node_of(fdt, m.frame.base);
            let prop = |name| {
                node.as_ref()
                    .and_then(|n| n.property(name))
                    .map(|p| p.value)
            };
            let (base_spi, num_spis) = (prop("arm,msi-base-spi"), prop("arm,msi-num-spis"));
            if (base_spi.is_some() || num_spis.is_some())
                && kirq::msi::v2m_override(base_spi, num_spis).is_none()
            {
                crate::klog!(
                    Notice,
                    "interrupts",
                    "the GICv2m frame at {:#x}'s arm,msi-base-spi and arm,msi-num-spis aren't two nonzero cells; MSI_TYPER's SPIs are used",
                    m.frame.base
                );
            }
            let plan = kirq::msi::v2m_plan(typer, base_spi, num_spis, lines, m.controller);
            if let Some(r) = plan.reserved {
                f.ranges[f.reserved] = r;
                f.reserved += 1;
            }
            if let Some((first, count)) = plan.used {
                let frame = Frame {
                    base: m.frame.base,
                    phandle: m.phandle,
                    first,
                    count,
                };
                f.frames[f.len] = Some(frame);
                f.len += 1;
                crate::klog!(
                    Info,
                    "interrupts",
                    "GICv2m frame at {:#x}: SPIs {} to {}, for MSIs",
                    frame.base,
                    first,
                    first + count - 1
                );
                continue;
            }
            if m.controller {
                crate::klog!(
                    Warning,
                    "interrupts",
                    "the GICv2m frame at {:#x} is left unused: MSI_TYPER {typer:#x} and its node give no SPIs below the {lines} lines",
                    m.frame.base
                );
            } else {
                crate::klog!(
                    Notice,
                    "interrupts",
                    "the GICv2m frame at {:#x} is left unused: it isn't marked msi-controller",
                    m.frame.base
                );
            }
            if let Some(r) = plan.reserved {
                crate::klog!(
                    Notice,
                    "interrupts",
                    "SPIs {} to {}, which its doorbell sets pending, are reserved",
                    r.0,
                    r.0 + r.1 - 1
                );
            }
        }
        f
    }

    /// The frames, in the node's order.
    pub fn iter(&self) -> impl Iterator<Item = Frame> + '_ {
        self.frames[..self.len].iter().flatten().copied()
    }

    /// The frames' SPIs, used or not, `(first INTID, count)`, which `get`
    /// refuses.
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges[..self.reserved]
    }

    /// The frame whose `phandle` is `p`.
    pub fn by_phandle(&self, p: u32) -> Option<Frame> {
        self.iter().find(|f| f.phandle == Some(p))
    }

    /// The frame that sets INTID `i` pending.
    pub fn holding(&self, i: Intid) -> Option<Frame> {
        self.iter().find(|f| f.holds(i))
    }
}

/// The GIC node's `arm,gic-v2m-frame` child whose first `reg` entry starts
/// at `base`.
fn node_of<'b, 'a>(fdt: &'b fdt::Fdt<'a>, base: u64) -> Option<fdt::node::FdtNode<'b, 'a>> {
    let gic = fdt.find_compatible(&["arm,cortex-a15-gic", "arm,gic-400", "arm,gic-v3"])?;
    gic.children().find(|c| {
        c.compatible()
            .is_some_and(|cs| cs.all().any(|s| s == "arm,gic-v2m-frame"))
            && c.reg()
                .and_then(|mut r| r.next())
                .is_some_and(|r| r.starting_address as u64 == base)
    })
}

/// Puts SPI `i` back as a free entry's: level-triggered, routed to the boot
/// core, disabled and not pending, as the distributor's setup and every
/// handler's finish leave it.
fn reset(irq: &Irq, i: Intid) {
    irq.disable_spi(i);
    irq.clear_pending(i);
    irq.set_trigger(i, false);
    irq.set_target(i, irq.cores().boot());
}

/// Asks `frame` for `args.count` MSIs, rounded up or not as `block` says
/// (module docs): the interrupt control
/// capability is in `control`, which `super::msi::alloc` checked, as it
/// checked `args`' cores; `dst(k)` names the k-th destination slot, and the
/// block's handlers go into slots 0 to its size less one, which must be
/// empty. GICv2m uses no memory, so `untyped` must be `None`.
///
/// - "invalid argument" with an untyped capability, or when an SPI's
///   trigger or route doesn't take, with every SPI put back;
/// - "unavailable" when the frame has no free block for them;
/// - "busy" when a destination isn't empty;
/// - for a device capability's request, "at limit" for more than its share,
///   and "busy" while it has vectors (module docs).
pub fn alloc(
    irq: &Irq,
    frame: Frame,
    control: SlotRef,
    args: MsiAllocArgs,
    block: Block,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
) -> Result<Vectors, Status> {
    if untyped.is_some() {
        return Err(Status::InvalidArgument);
    }
    let table = table();
    let uart = irq.reserved().uart;
    // An SPI is free for a block when its entry is free, and it isn't the
    // kernel's UART's, which a frame's range could hold.
    let is_free = |i: u32| {
        uart != Some(Intid(i))
            && table
                .entry(Intid(i))
                .is_some_and(|e| state::read(e).state == State::Free)
    };
    let requester = args.rid.word();
    if block == Block::Exact {
        if args.count > kirq::msi::v2m_share(frame.count) {
            return Err(Status::AtLimit);
        }
        let has = |i: u32| {
            table.entry(Intid(i)).is_some_and(|e| {
                let s = state::read(e);
                s.kind == EntryKind::V2mSpi
                    && s.state != State::Free
                    && state::read_requester(e) == requester
            })
        };
        if (frame.first..frame.first + frame.count).any(has) {
            return Err(Status::Busy);
        }
    }
    let (first, size) = kirq::msi::v2m_block(frame.first, frame.count, args.count, block, is_free)
        .ok_or(Status::Unavailable)?;
    // A block is at most the request's 64, rounded up: 64.
    debug_assert!(size <= MAX_MSIS);
    let n = size as usize;
    let mut slots = [SlotRef(0); MAX_MSIS as usize];
    for (k, s) in slots.iter_mut().enumerate().take(n) {
        *s = dst(k as u64)?;
        if *s == control || !cap::cap(*s).is_null() {
            return Err(Status::Busy);
        }
    }
    let spi = |k: usize| Intid(first + k as u32);
    // `discover` kept only frames whose SPIs are all below the lines, and
    // the table holds an entry for each of them.
    let entry_of = |i: Intid| match table.entry(i) {
        Some(e) => e,
        None => panic!("SPI {} of a GICv2m frame has no entry", i.0),
    };
    let core = |k: usize| match kirq::msi::nth_core(args.cores, k as u32) {
        Some(c) => c,
        None => panic!("an MSI request with no cores passed its checks"),
    };
    // The hardware first: each SPI disabled, not pending, edge-triggered
    // and routed to its core, both read back (kernel specification,
    // "Interrupt handlers", making a handler).
    for k in 0..n {
        let i = spi(k);
        let mut e = state::read(entry_of(i));
        let ended = irq.disable_spi(i);
        note_rwp(&mut e, i, ended);
        // The entry is still free; only its logged bit may have changed.
        state::write(entry_of(i), e);
        irq.clear_pending(i);
        if !irq.set_trigger(i, true) || !irq.set_target(i, core(k) as usize) {
            for j in 0..=k {
                reset(irq, spi(j));
            }
            return Err(Status::InvalidArgument);
        }
    }
    // Then the entries and their handlers, children of interrupt control.
    for k in 0..n {
        let i = spi(k);
        let entry = entry_of(i);
        let mut e = state::read(entry);
        let made = e
            .make(EntryKind::V2mSpi, true, core(k))
            .map_err(|_| Status::Busy)
            .and_then(|()| {
                if ISSUE_FAILS.now() {
                    return Err(status_of(Error::TooDeep));
                }
                ops::issue_handler(&mut DirectSlots, control, entry, slots[k]).map_err(status_of)
            });
        if let Err(s) = made {
            // The handlers made so far are unbound, so each deletion is
            // short, and its finish puts its SPI back.
            for &h in &slots[..k] {
                cap::delete(h);
            }
            for j in k..n {
                reset(irq, spi(j));
            }
            return Err(s);
        }
        state::write(entry, e);
        state::write_requester(entry, requester);
    }
    for k in 0..n {
        irq.enable(spi(k));
    }
    Ok(Vectors {
        doorbell: frame.doorbell(),
        data: first,
        handlers: size,
    })
}
