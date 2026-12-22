// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The devices the kernel drives itself, from the device tree: the UART and
//! every frame of the interrupt controller. They are left out of device
//! untyped memory, so no user process can map them (ADR 0048, rule 1;
//! kernel specification, "Boot memory").
//!
//! The kernel must never give a frame of its own devices away, so where it
//! can't find them for certain it stops at boot instead ([`FindError`]):
//! with no device tree, with no interrupt controller it knows, or with an
//! address it would have to translate through a bus's `ranges`, which it
//! doesn't do yet. C65 reads the same devices from ACPI's MADT and SPCR.
//!
//! Beside the flat list of withheld ranges, it records which of the GIC
//! node's own frames is which ([`kirq::layout::GicLayout`]), for the
//! mapping and the driver (C13a; kernel specification, "The kernel's
//! interrupt controller"). A node whose layout the kernel can't read stops
//! the boot too. From C13b the layout records the node's MSI children too,
//! GICv2m frames and ITSes, so `mm::init` maps them in the device window.
//!
//! From C20a the kernel keeps every SMMUv3's frames too (ADR 0048, rule 1;
//! ADR 0075, rule 2), a disabled one's as well. `mm::init` maps each enabled
//! one, since the kernel must turn it off before it hands any memory out
//! (`crate::smmu::quiesce`): one that can't be mapped stops the boot.

use fdt::Fdt;
use fdt::node::FdtNode;
use fdt::standard_nodes::MemoryRegion;
use kirq::layout::{GicKind, GicLayout, LayoutError, MsiKind};

/// The most `reg` ranges kept. QEMU's `virt` has at most a handful: the
/// UART, the GIC's distributor, CPU or redistributor and virtualization
/// frames, and a v2m frame or an ITS.
const MAX: usize = 32;

/// The interrupt controllers the kernel knows, by `compatible`: those of
/// [`kirq::layout::COMPATIBLE`].
const GIC: &[&str] = &["arm,cortex-a15-gic", "arm,gic-400", "arm,gic-v3"];
/// The interrupt controller's children that the kernel drives too.
const GIC_CHILDREN: &[&str] = &["arm,gic-v2m-frame", "arm,gic-v3-its"];

/// An SMMUv3's node, by `compatible`.
const SMMU: &str = "arm,smmu-v3";
/// The most enabled SMMUs the kernel maps and turns off. QEMU's `virt` has
/// one. More stop the boot, since one left running could let its devices
/// reach memory the kernel hands out.
pub const MAX_SMMUS: usize = 4;

/// An enabled SMMUv3 of the device tree: its base, and its node's phandle,
/// by which a host bridge's `iommu-map` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Smmu {
    pub base: u64,
    pub phandle: Option<u32>,
}

/// Why the kernel can't name its own devices for certain. Each stops the
/// boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindError {
    /// The boot information has no device tree. C65: ACPI.
    NoDeviceTree,
    /// The device tree has no interrupt controller the kernel knows.
    NoInterruptController,
    /// The device's node isn't a child of `/`, so its `reg` is in a bus's
    /// address space, which the kernel doesn't translate yet.
    Translated(&'static str),
    /// The device's node has no `reg` the kernel can read: none, or one
    /// with more than two address or size cells.
    NoReg(&'static str),
    /// The interrupt controller's node doesn't say which frame is which.
    Gic(LayoutError),
    /// There are more enabled SMMUs than [`MAX_SMMUS`].
    TooManySmmus,
    /// An enabled SMMU's first `reg` range is smaller than its registers.
    SmallSmmu,
}

impl core::fmt::Display for FindError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoDeviceTree => write!(
                f,
                "there is no device tree, so the kernel can't tell which frames are its own devices"
            ),
            Self::NoInterruptController => write!(
                f,
                "the device tree has no interrupt controller the kernel knows"
            ),
            Self::Translated(what) => write!(
                f,
                "{what} has addresses translated through a bus's ranges, which the kernel doesn't read yet"
            ),
            Self::NoReg(what) => write!(f, "{what} has no reg the kernel can read"),
            Self::Gic(e) => write!(f, "{e}"),
            Self::TooManySmmus => write!(
                f,
                "the device tree has more than {MAX_SMMUS} enabled SMMUs, more than the kernel can turn off"
            ),
            Self::SmallSmmu => write!(
                f,
                "an SMMU's reg is smaller than its registers, so the kernel can't turn it off"
            ),
        }
    }
}

/// Whether `node` is a child of `/`: its `reg` is then in the processor's
/// physical address space. Nodes are compared by where their names lie in
/// the blob, which is unique to each node.
fn is_root_child(fdt: &Fdt<'_>, node: &FdtNode<'_, '_>) -> bool {
    fdt.find_node("/")
        .is_some_and(|root| root.children().any(|c| core::ptr::eq(c.name, node.name)))
}

/// `node`'s `reg` ranges as physical addresses, for `what`: only for a
/// child of `/`, and only if `reg` can be read.
pub fn physical_reg<'a>(
    fdt: &Fdt<'a>,
    node: FdtNode<'_, 'a>,
    what: &'static str,
) -> Result<impl Iterator<Item = MemoryRegion> + 'a, FindError> {
    if !is_root_child(fdt, &node) {
        return Err(FindError::Translated(what));
    }
    node.reg().ok_or(FindError::NoReg(what))
}

/// The physical ranges of the kernel's devices, as `(base, size)`.
pub struct KernelDevices {
    /// The PL011 the kernel writes to, if any.
    pub uart: Option<(u64, u64)>,
    /// The GIC's frames, from C13a's driver's point of view.
    #[cfg_attr(not(aspis_test_build), allow(dead_code))]
    pub gic: [(u64, u64); MAX],
    #[cfg_attr(not(aspis_test_build), allow(dead_code))]
    pub gic_len: usize,
    /// The GIC node's own frames, by role.
    pub layout: Option<GicLayout>,
    /// The GIC node's `phandle`, if it has one: how the timer's
    /// `interrupt-parent` names it, whatever bus its frames sit on.
    pub gic_phandle: Option<u32>,
    /// The enabled SMMUs, in the tree's order (C20a).
    smmus: [Option<Smmu>; MAX_SMMUS],
    /// How many disabled SMMUs there are: withheld, and never touched.
    pub disabled_smmus: usize,
    /// Every range above, and every SMMU's, a disabled one's too: what
    /// [`kmem::memmap::Classified::classify`] leaves out of device untyped
    /// memory.
    all: [(u64, u64); MAX],
    len: usize,
}

impl KernelDevices {
    pub const fn new() -> Self {
        Self {
            uart: None,
            gic: [(0, 0); MAX],
            gic_len: 0,
            layout: None,
            gic_phandle: None,
            smmus: [None; MAX_SMMUS],
            disabled_smmus: 0,
            all: [(0, 0); MAX],
            len: 0,
        }
    }

    /// Every range of every device the kernel drives.
    pub fn all(&self) -> &[(u64, u64)] {
        &self.all[..self.len]
    }

    /// The GIC's frames.
    #[cfg_attr(not(aspis_test_build), allow(dead_code))]
    pub fn gic(&self) -> &[(u64, u64)] {
        &self.gic[..self.gic_len]
    }

    /// The enabled SMMUs, in the device tree's order (C20a).
    pub fn smmus(&self) -> impl Iterator<Item = Smmu> + '_ {
        self.smmus.iter().flatten().copied()
    }

    /// Withholds every SMMUv3's frames, and records each enabled one (module
    /// docs).
    fn find_smmus(&mut self, fdt: &Fdt<'_>) -> Result<(), FindError> {
        const WHAT: &str = "an SMMU";
        let is_smmu =
            |n: &FdtNode<'_, '_>| n.compatible().is_some_and(|cs| cs.all().any(|s| s == SMMU));
        for node in fdt.all_nodes().filter(is_smmu) {
            let mut first = None;
            for r in physical_reg(fdt, node, WHAT)? {
                let r = (r.starting_address as u64, r.size.unwrap_or(4096) as u64);
                self.push(r.0, r.1);
                first.get_or_insert(r);
            }
            let (base, size) = first.ok_or(FindError::NoReg(WHAT))?;
            let prop = |name| node.property(name).map(|p| p.value);
            if !kirq::dt::is_enabled(prop("status")) {
                // The log isn't set up yet: `crate::smmu::init` says so.
                self.disabled_smmus += 1;
                continue;
            }
            if size < aspis_ksmmu::regs::FRAME_BYTES {
                return Err(FindError::SmallSmmu);
            }
            let free = self.smmus.iter_mut().find(|s| s.is_none());
            *free.ok_or(FindError::TooManySmmus)? = Some(Smmu {
                base,
                phandle: kirq::dt::phandle(prop("phandle")),
            });
        }
        Ok(())
    }

    fn push(&mut self, base: u64, size: u64) {
        // A device tree with more frames than this is a kernel bug to fix,
        // not a range to give away.
        assert!(
            self.len < MAX,
            "the device tree has too many kernel devices"
        );
        self.all[self.len] = (base, size);
        self.len += 1;
    }

    fn push_gic(&mut self, r: MemoryRegion) {
        let base = r.starting_address as u64;
        let size = r.size.unwrap_or(4096) as u64;
        assert!(self.gic_len < MAX, "the GIC has too many frames");
        self.gic[self.gic_len] = (base, size);
        self.gic_len += 1;
        self.push(base, size);
    }

    /// Fills the list from the device tree, in place. An error means the
    /// kernel can't name every frame of its own devices, and must stop
    /// rather than give one away as device untyped memory.
    pub fn find(&mut self, fdt: Option<&Fdt<'_>>) -> Result<(), FindError> {
        *self = Self::new();
        let fdt = fdt.ok_or(FindError::NoDeviceTree)?;
        if let Some((base, size)) = crate::uart::find(fdt)? {
            self.uart = Some((base, size));
            self.push(base, size);
        }
        self.find_smmus(fdt)?;
        let gic = fdt
            .find_compatible(GIC)
            .ok_or(FindError::NoInterruptController)?;
        const WHAT: &str = "the interrupt controller";
        let kind = gic
            .compatible()
            .and_then(|cs| cs.all().find_map(GicKind::from_compatible))
            .ok_or(FindError::NoInterruptController)?;
        // The node's own frames, in order, for its layout.
        let mut own = [(0, 0); MAX];
        let mut frames = 0;
        for r in physical_reg(fdt, gic, WHAT)? {
            self.push_gic(r);
            own[frames] = self.gic[self.gic_len - 1];
            frames += 1;
        }
        if frames == 0 {
            return Err(FindError::NoReg(WHAT));
        }
        let prop = |name| gic.property(name).map(|p| p.value);
        self.gic_phandle = prop("phandle").and_then(kirq::dt::be_u32);
        self.layout = Some(
            GicLayout::new(
                kind,
                &own[..frames],
                prop("#redistributor-regions"),
                prop("redistributor-stride"),
            )
            .map_err(FindError::Gic)?,
        );
        // The children's addresses are in the GIC node's own address space.
        // An empty `ranges`, as QEMU's `virt` gives, makes them physical
        // addresses. The kernel doesn't translate others.
        let is_child = |c: &FdtNode<'_, '_>| {
            c.compatible()
                .is_some_and(|cs| cs.all().any(|s| GIC_CHILDREN.contains(&s)))
        };
        let translated = gic.property("ranges").is_some_and(|p| !p.value.is_empty());
        if translated && gic.children().any(|c| is_child(&c)) {
            return Err(FindError::Translated("a frame of the interrupt controller"));
        }
        for child in gic.children().filter(is_child) {
            // Every child's frames stay out of device untyped memory, a
            // disabled child's too: whatever is there isn't the root
            // server's to have.
            const CHILD: &str = "a frame of the interrupt controller";
            let named = |e: FindError| {
                crate::klog!(
                    Error,
                    "memory",
                    "the interrupt controller's child {} can't be recorded",
                    child.name
                );
                e
            };
            let regs = child.reg().ok_or(FindError::NoReg(CHILD)).map_err(named)?;
            let mut first = None;
            for r in regs {
                self.push_gic(r);
                first.get_or_insert(self.gic[self.gic_len - 1]);
            }
            // The layout records each enabled MSI child, used or not, for
            // the mapping and the MSI paths (C13b; kernel specification,
            // "MSI and the GICv3 ITS"): its kind, its first frame, its
            // phandle, and whether it is marked `msi-controller`. A
            // disabled one is withheld but never touched. One the layout
            // can't record stops the boot (`kirq::layout`'s module docs).
            let kind = child
                .compatible()
                .and_then(|cs| cs.all().find_map(MsiKind::from_compatible))
                .ok_or(FindError::NoReg(CHILD))
                .map_err(named)?;
            let reg = first.ok_or(FindError::NoReg(CHILD)).map_err(named)?;
            let phandle = kirq::dt::phandle(child.property("phandle").map(|p| p.value));
            let controller = child.property("msi-controller").is_some();
            let status = child.property("status").map(|p| p.value);
            if let Some(l) = self.layout.as_mut() {
                let recorded = l
                    .add_msi_child(kind, reg, phandle, controller, status)
                    .map_err(FindError::Gic)
                    .map_err(named)?;
                if !recorded {
                    crate::klog!(
                        Notice,
                        "interrupts",
                        "the interrupt controller's child {} at {:#x} is disabled: its frames are withheld, and never touched",
                        child.name,
                        reg.0
                    );
                }
            }
        }
        Ok(())
    }
}
