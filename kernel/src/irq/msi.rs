// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! MSI requests (C13b; ADR 0055, rule 4; kernel specification, "MSI and the
//! GICv3 ITS", K35 and K36): interrupt control's `msi_alloc`, over GICv2m
//! ([`super::v2m`]) or the ITS ([`super::its`]).
//!
//! **A request names its device by its PCIe requester ID** (K35):
//! segment, bus, device and function. The kernel translates it through the
//! host bridge that serves it, by the bridge's `msi-map` or `msi-parent`
//! ([`kirq::msi::translate`]), into an MSI controller's phandle and a device
//! ID. The controller must be one of the kernel's GICv2m frames or its ITS.
//! User space never sees a device ID; GICv2m ignores it and takes the same
//! request.
//!
//! **Who may ask** (C20a; ADR 0075, rule 4). Behind the SMMUv3 only a
//! device capability asks, for its own requester ID and for MSI-X
//! ([`alloc_for_device`]): the device's stream must map the doorbell, which
//! interrupt control has no part in, so its `msi_alloc` refuses such a
//! requester (`super::syscall::msi_alloc`). Where no IOMMU translates,
//! interrupt control still claims any device's MSIs, as it does any SPI.
//! The handlers a device capability asks for are children of an interrupt
//! control the kernel keeps ([`cboot::ORIGINAL_IRQ_CONTROL`]), not of the
//! device: a handler lies in no untyped memory, so one below the device
//! would end the run of what derives from the memory the device is made of,
//! and hide the rest from a revocation.
//!
//! **A request names its cores** (K36): a non-empty set of cores that have
//! started, and vector i targets the (i mod k)-th of its k cores, which
//! can't change.
//!
//! The host bridges are read from the device tree once, at `irq::init`
//! ([`Bridges::from_device_tree`]): every enabled node with `device_type`
//! "pci" whose parent isn't one, up to [`kirq::msi::MAX_BRIDGES`]. A node
//! with `device_type` "pci" under another is a root port or a PCI-to-PCI
//! bridge, as the Pi 4's `pci@0,0` under its host bridge is, not a host
//! bridge, as Linux tells them apart. A bridge whose properties are
//! malformed, or past that many, is logged and serves no MSIs, and still
//! counts as a host bridge for the rule that one undomained bridge serves
//! segment 0.

use super::handler::irq;
use crate::cap::{self, boot as cboot};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kirq::abi::MsiAllocArgs;
use kirq::msi::{Block, Controller, HostBridge, MAX_BRIDGES, RouteError};

/// The PCIe host bridges the kernel translates requester IDs through.
pub struct Bridges {
    list: [HostBridge; MAX_BRIDGES],
    len: usize,
    /// Bridges left out: malformed, or past [`MAX_BRIDGES`].
    pub refused: u32,
}

impl Bridges {
    pub const fn new() -> Bridges {
        Bridges {
            list: [const { HostBridge::EMPTY }; MAX_BRIDGES],
            len: 0,
            refused: 0,
        }
    }

    /// Every enabled host bridge of `fdt`: a node with `device_type` "pci"
    /// whose parent isn't one (module docs), in the tree's order.
    pub fn from_device_tree(fdt: &fdt::Fdt<'_>) -> Bridges {
        let mut b = Bridges::new();
        if let Some(root) = fdt.find_node("/") {
            host_bridges(root, 0, &mut |_, n| b.add(n));
        }
        b
    }

    /// Records the host bridge `n`, or counts it refused.
    fn add(&mut self, n: fdt::node::FdtNode<'_, '_>) {
        let prop = |name| n.property(name).map(|p| p.value);
        let bridge = HostBridge::new(
            prop("linux,pci-domain"),
            prop("bus-range"),
            prop("msi-map"),
            prop("msi-map-mask"),
            prop("msi-parent"),
        );
        match bridge {
            Ok(h) if self.len < MAX_BRIDGES => {
                self.list[self.len] = h;
                self.len += 1;
            }
            _ => self.refused += 1,
        }
    }

    /// The bridges, in the device tree's order.
    pub fn list(&self) -> &[HostBridge] {
        &self.list[..self.len]
    }

    /// How many enabled host bridges the tree has, refused ones included:
    /// what `kirq::msi::route` counts for an undomained bridge.
    pub fn total(&self) -> usize {
        self.len + self.refused as usize
    }
}

/// How deep [`host_bridges`] looks below `/`. Device trees nest buses a few
/// levels deep; a host bridge deeper than this is not read.
const MAX_DEPTH: u32 = 16;

fn is_pci(n: &fdt::node::FdtNode<'_, '_>) -> bool {
    n.property("device_type").and_then(|p| p.as_str()) == Some("pci")
}

/// Calls `f` for every enabled host bridge below `n`, in the tree's order:
/// a node with `device_type` "pci" is a host bridge, and nothing below it
/// is (module docs). `f` gets the bridge's parent first, whose
/// `#address-cells` its `dma-ranges` needs (C20a). `depth` is `n`'s below
/// `/`, bounded by [`MAX_DEPTH`].
pub fn host_bridges<'b, 'a: 'b>(
    n: fdt::node::FdtNode<'b, 'a>,
    depth: u32,
    f: &mut dyn FnMut(&fdt::node::FdtNode<'b, 'a>, fdt::node::FdtNode<'b, 'a>),
) {
    for c in n.children() {
        if is_pci(&c) {
            if kirq::dt::is_enabled(c.property("status").map(|p| p.value)) {
                f(&n, c);
            }
        } else if depth < MAX_DEPTH {
            host_bridges(c, depth + 1, f);
        }
    }
}

/// The destination slots of a request: the k-th, or why it can't be used.
/// The test trap's and C17a's calls name the first, and take the slots after
/// it in its CNode, refusing a run past the CNode's last slot
/// (`super::syscall::msi_alloc`).
pub type DstSlots<'a> = dyn Fn(u64) -> Result<SlotRef, Status> + 'a;

/// What a request made: the doorbell a device writes, vector 0's data, and
/// how many handlers it made. Vector i's data is `data + i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vectors {
    /// The doorbell's physical address. Behind the SMMUv3 the device's
    /// call maps it in the device's stream (`crate::smmu::device`).
    pub doorbell: u64,
    pub data: u32,
    pub handlers: u32,
}

/// `msi_alloc`: asks for `args.count` MSIs for the device `args.rid`,
/// targeting `args.cores`, from the interrupt control capability in
/// `control` (module docs). An ITS request takes the memory of its
/// device's table from `untyped`: the device's object goes into `dst(0)`
/// and the handlers into `dst(1)` to `dst(count)`. GICv2m takes no memory,
/// and its handlers go into `dst(0)` to `dst(size - 1)`, where `size` is
/// the count, rounded up to a power of two unless `block` is exact.
/// Everything is checked before anything changes:
///
/// - "wrong kind" unless `control` holds interrupt control;
/// - "invalid argument" for a core that isn't in the core table or hasn't
///   started, or a requester ID no host bridge serves or maps;
/// - "unavailable" for one whose bridge names no MSI controller, or maps it
///   to one the kernel doesn't drive (K35: the Pi 4's, a GICv2m frame left
///   unused);
/// - then the controller's own refusals ([`super::v2m::alloc`],
///   [`super::its::alloc`]).
///
/// Under `budget`: a request through the ITS retypes its device's object,
/// which may reset the piece and stop at a preemption point; the call is
/// then made again from its start.
pub fn alloc_with<P: Pending>(
    control: SlotRef,
    args: MsiAllocArgs,
    block: Block,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
    budget: &mut Budget<P>,
) -> Result<Result<Vectors, Status>, Preempted> {
    match checked(control, args) {
        Ok((Controller::Its, _, device)) => {
            super::its::alloc(control, args, device, untyped, dst, budget)
        }
        Ok((Controller::V2m, phandle, _)) => Ok(match irq().v2m.by_phandle(phandle) {
            Some(frame) => super::v2m::alloc(irq(), frame, control, args, block, untyped, dst),
            None => Err(Status::Unavailable),
        }),
        Err(s) => Ok(Err(s)),
    }
}

/// The kernel's own interrupt control (module docs).
fn own_control() -> SlotRef {
    cboot::original(cboot::ORIGINAL_IRQ_CONTROL)
}

/// The physical address of the doorbell that the device `args.rid` writes
/// its MSIs to, with [`alloc_with`]'s checks of `args`.
pub fn doorbell(args: MsiAllocArgs) -> Result<u64, Status> {
    match checked(own_control(), args)? {
        (Controller::Its, ..) => Ok(super::its::doorbell()),
        (Controller::V2m, phandle, _) => irq()
            .v2m
            .by_phandle(phandle)
            .map(|f| f.doorbell())
            .ok_or(Status::Unavailable),
    }
}

/// [`alloc_with`] for a device capability's request (module docs): exactly
/// `args.count` vectors, their handlers under the kernel's own interrupt
/// control. The caller has shown its authority over `args.rid`.
pub fn alloc_for_device<P: Pending>(
    args: MsiAllocArgs,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
    budget: &mut Budget<P>,
) -> Result<Result<Vectors, Status>, Preempted> {
    alloc_with(own_control(), args, Block::Exact, untyped, dst, budget)
}

/// [`alloc_with`] with interrupt control's rounding, run to the end: a call
/// stopped at a preemption point is made again (the tests' form).
#[cfg(aspis_test_build)]
pub fn alloc(
    control: SlotRef,
    args: MsiAllocArgs,
    untyped: Option<SlotRef>,
    dst: &DstSlots<'_>,
) -> Result<Vectors, Status> {
    loop {
        if let Ok(r) = alloc_with(
            control,
            args,
            Block::PowerOfTwo,
            untyped,
            dst,
            &mut cap::budget(),
        ) {
            return r;
        }
    }
}

/// The checks every request makes first: interrupt control, its cores,
/// and its requester ID's route, to one of the kernel's MSI controllers,
/// its phandle and the device ID.
fn checked(control: SlotRef, args: MsiAllocArgs) -> Result<(Controller, u32, u32), Status> {
    match cap::cap(control) {
        Cap::IrqControl => {}
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    }
    let irq = irq();
    let n = irq.cores().len();
    let mut set = args.cores;
    while set != 0 {
        let c = set.trailing_zeros() as usize;
        if c >= n || !crate::smp::is_online(c) {
            return Err(Status::InvalidArgument);
        }
        set &= set - 1;
    }
    let v2m = |p| irq.v2m.by_phandle(p).is_some();
    let bridges = &irq.bridges;
    kirq::msi::route(
        bridges.list(),
        bridges.total(),
        args.rid,
        super::its::is_its,
        v2m,
    )
    .map_err(|e| match e {
        RouteError::Unserved => Status::InvalidArgument,
        RouteError::NotDriven => Status::Unavailable,
    })
}

/// Writes the handler at `entry`'s data to its doorbell, through the
/// kernel's mapping, as its device would: a 32-bit store, since an MSI
/// frame takes 32-bit writes (test builds only: the in-QEMU tests raise
/// MSIs this way). "Invalid argument" for a handler of an SPI that isn't an
/// MSI's.
#[cfg(aspis_test_build)]
pub fn write(entry: u64) -> Result<(), Status> {
    use kirq::handler::EntryKind;
    let irq = irq();
    let i = super::handler::table().intid_of(entry);
    match super::state::read(entry).kind {
        EntryKind::V2mSpi => {
            let Some(f) = irq.v2m.holding(i) else {
                panic!("INTID {}'s handler is an MSI's, but no frame holds it", i.0);
            };
            let Some(va) = crate::mm::device_va(f.doorbell(), 4) else {
                panic!("the GICv2m frame at {:#x} isn't mapped", f.base);
            };
            // SAFETY: `MSI_SETSPI_NS`, in a GICv2m frame that `mm::init`
            // mapped as device memory, read-write, and never unmaps; a
            // 32-bit write of an SPI's INTID sets it pending, as a device's
            // write would.
            unsafe { core::ptr::write_volatile(va as *mut u32, i.0) };
            Ok(())
        }
        EntryKind::Spi => Err(Status::InvalidArgument),
        EntryKind::Lpi => super::its::write(entry),
    }
}
