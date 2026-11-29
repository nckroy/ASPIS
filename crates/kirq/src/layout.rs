// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which `reg` entry of the device tree's GIC node is which frame, and
//! which frames the kernel maps (kernel specification, "The kernel's
//! interrupt controller"; the Linux bindings `arm,gic.yaml` and
//! `arm,gic-v3.yaml`):
//!
//! - **GICv2** (`arm,cortex-a15-gic`, `arm,gic-400`): entry 0 is the
//!   distributor and entry 1 the CPU interface. Entries 2 and 3, the
//!   virtual interface control (`GICH`) and the virtual CPU interface
//!   (`GICV`), are there only with virtualization.
//! - **GICv3** (`arm,gic-v3`): entry 0 is the distributor, and entries 1 to
//!   N the redistributor regions, with N from `#redistributor-regions`
//!   (default 1). The entries after them (`GICC`, `GICH`, `GICV`) are for
//!   a legacy or virtual interface.
//!
//! - **MSI frames** (C13b) are children of the GIC node: a GICv2m frame
//!   (`arm,gic-v2m-frame`, 4 KiB) or an ITS (`arm,gic-v3-its`, 128 KiB:
//!   its control frame, then its translation frame), with the phandle a
//!   host bridge's `msi-map` names. The kernel uses those marked
//!   `msi-controller`, as Linux does, and records every enabled one, used
//!   or not: firmware may have left any ITS enabled, and any GICv2m frame's
//!   doorbell sets its SPIs pending (kernel specification, "MSI and the
//!   GICv3 ITS"). A child whose `status` is disabled isn't recorded, and is
//!   never touched ([`GicLayout::add_msi_child`]). A recorded child too
//!   small for its registers, misaligned, or past [`MAX_MSI_FRAMES`] stops
//!   the boot, since the kernel could neither quiesce it nor reserve its
//!   SPIs.
//!
//! The kernel maps the distributor and the CPU interface, or the
//! distributor and every redistributor region, and from C13b every MSI
//! frame. Every frame of the node and of its children stays out of device
//! untyped memory whether it is mapped or not (ADR 0048, rule 1; ADR 0055,
//! rule 5).

use crate::dt;

/// The GIC versions the kernel drives (ADR 0007, rules 1 and 2). A GICv4 is
/// a GICv3 to the kernel, and its node says `arm,gic-v3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GicKind {
    V2,
    V3,
}

/// The `compatible` strings the kernel knows, and their versions.
pub const COMPATIBLE: [(&str, GicKind); 3] = [
    ("arm,cortex-a15-gic", GicKind::V2),
    ("arm,gic-400", GicKind::V2),
    ("arm,gic-v3", GicKind::V3),
];

impl GicKind {
    /// The version a `compatible` string names.
    pub fn from_compatible(s: &str) -> Option<GicKind> {
        COMPATIBLE.iter().find(|(c, _)| *c == s).map(|&(_, k)| k)
    }
}

/// A frame: a physical base and a size in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub base: u64,
    pub size: u64,
}

impl Frame {
    pub const fn end(self) -> u64 {
        self.base.saturating_add(self.size)
    }
}

/// The most redistributor regions the kernel reads.
pub const MAX_REDIST_REGIONS: usize = 8;

/// The most MSI frames the kernel records: GICv2m frames and ITSes
/// together (C13b).
pub const MAX_MSI_FRAMES: usize = 4;

/// The most frames [`GicLayout::mapped`] yields: the distributor, the CPU
/// interface or every redistributor region, and the MSI frames.
pub const MAX_MAPPED: usize = 1 + MAX_REDIST_REGIONS + MAX_MSI_FRAMES;

/// The smallest ITS: its 64 KiB control frame, then its 64 KiB translation
/// frame (Arm IHI 0069, "The ITS register map").
pub const ITS_MIN: u64 = 0x2_0000;

/// What an MSI frame is (C13b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiKind {
    /// A GICv2m frame: MSIs that set SPIs pending.
    V2m,
    /// A GICv3 interrupt translation service: MSIs that become LPIs.
    Its,
}

impl MsiKind {
    /// The kind a `compatible` string names.
    pub fn from_compatible(s: &str) -> Option<MsiKind> {
        match s {
            "arm,gic-v2m-frame" => Some(MsiKind::V2m),
            "arm,gic-v3-its" => Some(MsiKind::Its),
            _ => None,
        }
    }

    /// The smallest frame of this kind.
    pub const fn min_size(self) -> u64 {
        match self {
            MsiKind::V2m => crate::regs::v2m::SIZE,
            MsiKind::Its => ITS_MIN,
        }
    }
}

/// An MSI frame: a GICv2m frame or an ITS, a child of the GIC node (C13b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiFrame {
    pub kind: MsiKind,
    pub frame: Frame,
    /// The node's `phandle`, which host bridges' `msi-map` and `msi-parent`
    /// name; `None` if it has none, when no host bridge can name it.
    pub phandle: Option<u32>,
    /// Whether the node is marked `msi-controller`: the kernel uses only
    /// such a frame, and quiesces, or reserves the SPIs of, the others.
    pub controller: bool,
}

/// The smallest distributor: 4 KiB on a GICv2, 64 KiB on a GICv3.
const DIST_MIN_V2: u64 = 0x1000;
const DIST_MIN_V3: u64 = 0x1_0000;
/// The smallest GICv2 CPU interface: its registers up to `GICC_IIDR`. The
/// GIC-400's is 8 KiB, with `GICC_DIR` at 4 KiB, which the kernel doesn't
/// use (EOI mode 0).
const CPU_MIN: u64 = 0x1000;

/// Why the GIC node's layout can't be used. Each stops the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// The node has fewer `reg` entries than its version needs.
    TooFewRegs { need: usize, have: usize },
    /// `#redistributor-regions` isn't one cell, or is 0, or is more than
    /// the kernel reads.
    RedistRegions,
    /// `redistributor-stride` isn't one or two cells, or isn't a nonzero
    /// multiple of 64 KiB.
    Stride,
    /// A frame, `what` at `base` of `size` bytes, is smaller than its
    /// registers' `min`, or isn't 4 KiB aligned.
    Frame {
        what: &'static str,
        base: u64,
        size: u64,
        min: u64,
    },
    /// The node has more MSI children than [`MAX_MSI_FRAMES`]: the one at
    /// `base` is past them.
    TooManyMsiFrames { base: u64 },
}

impl core::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooFewRegs { need, have } => write!(
                f,
                "the interrupt controller's node has {have} reg entries, and needs {need}"
            ),
            Self::RedistRegions => write!(
                f,
                "the interrupt controller's #redistributor-regions isn't one cell from 1 to {MAX_REDIST_REGIONS}"
            ),
            Self::Stride => write!(
                f,
                "the interrupt controller's redistributor-stride isn't a nonzero multiple of 64 KiB"
            ),
            Self::Frame {
                what,
                base,
                size,
                min,
            } => write!(
                f,
                "the interrupt controller's {what} at {base:#x} (size {size:#x}) is smaller than {min:#x} or isn't 4 KiB aligned"
            ),
            Self::TooManyMsiFrames { base } => write!(
                f,
                "the interrupt controller has more than {MAX_MSI_FRAMES} GICv2m frames and ITSes: the one at {base:#x} is past them"
            ),
        }
    }
}

/// The GIC node's frames, by role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GicLayout {
    pub kind: GicKind,
    pub dist: Frame,
    /// The GICv2 CPU interface; `None` on a GICv3.
    pub cpu: Option<Frame>,
    redist: [Frame; MAX_REDIST_REGIONS],
    n_redist: usize,
    /// `redistributor-stride`, if the node gives one (GICv3).
    pub stride: Option<u64>,
    msi: [Option<MsiFrame>; MAX_MSI_FRAMES],
}

fn check(f: Frame, min: u64, what: &'static str) -> Result<Frame, LayoutError> {
    if f.size < min || !f.base.is_multiple_of(0x1000) || f.base.checked_add(f.size).is_none() {
        Err(LayoutError::Frame {
            what,
            base: f.base,
            size: f.size,
            min,
        })
    } else {
        Ok(f)
    }
}

impl GicLayout {
    /// The layout of a node of version `kind` whose own `reg` entries, in
    /// order, are `regs` as `(base, size)`, with the raw bytes of its
    /// `#redistributor-regions` and `redistributor-stride` properties, if
    /// it has them. A GICv2 ignores both.
    pub fn new(
        kind: GicKind,
        regs: &[(u64, u64)],
        redist_regions: Option<&[u8]>,
        redist_stride: Option<&[u8]>,
    ) -> Result<GicLayout, LayoutError> {
        let frame = |i: usize| {
            regs.get(i)
                .map(|&(base, size)| Frame { base, size })
                .ok_or(LayoutError::TooFewRegs {
                    need: i + 1,
                    have: regs.len(),
                })
        };
        match kind {
            GicKind::V2 => Ok(GicLayout {
                kind,
                dist: check(frame(0)?, DIST_MIN_V2, "distributor")?,
                cpu: Some(check(frame(1)?, CPU_MIN, "CPU interface")?),
                redist: [Frame::default(); MAX_REDIST_REGIONS],
                n_redist: 0,
                stride: None,
                msi: [None; MAX_MSI_FRAMES],
            }),
            GicKind::V3 => {
                let n = match redist_regions {
                    None => 1,
                    Some(p) => dt::be_u32(p).ok_or(LayoutError::RedistRegions)? as usize,
                };
                if n == 0 || n > MAX_REDIST_REGIONS {
                    return Err(LayoutError::RedistRegions);
                }
                let stride = match redist_stride {
                    None => None,
                    Some(p) => {
                        let s = dt::be_u32_or_u64(p).ok_or(LayoutError::Stride)?;
                        if s == 0 || !s.is_multiple_of(0x1_0000) {
                            return Err(LayoutError::Stride);
                        }
                        Some(s)
                    }
                };
                let dist = check(frame(0)?, DIST_MIN_V3, "distributor")?;
                let mut redist = [Frame::default(); MAX_REDIST_REGIONS];
                for (i, r) in redist.iter_mut().enumerate().take(n) {
                    *r = check(
                        frame(1 + i)?,
                        crate::regs::gicr::SIZE,
                        "redistributor region",
                    )?;
                }
                Ok(GicLayout {
                    kind,
                    dist,
                    cpu: None,
                    redist,
                    n_redist: n,
                    stride,
                    msi: [None; MAX_MSI_FRAMES],
                })
            }
        }
    }

    /// The GICv3 redistributor regions, in the node's order; empty on a
    /// GICv2.
    pub fn redistributor_regions(&self) -> &[Frame] {
        &self.redist[..self.n_redist]
    }

    /// Records an MSI frame, a child of the GIC node of `kind` whose first
    /// `reg` entry is `reg` as `(base, size)`, with its `phandle`, and
    /// whether it is marked `msi-controller` (C13b; module docs). A frame
    /// too small for its registers, or not 4 KiB aligned, and one past
    /// [`MAX_MSI_FRAMES`], are errors, which stop the boot.
    pub fn add_msi_frame(
        &mut self,
        kind: MsiKind,
        reg: (u64, u64),
        phandle: Option<u32>,
        controller: bool,
    ) -> Result<(), LayoutError> {
        let what = match kind {
            MsiKind::V2m => "GICv2m frame",
            MsiKind::Its => "ITS",
        };
        let frame = check(
            Frame {
                base: reg.0,
                size: reg.1,
            },
            kind.min_size(),
            what,
        )?;
        match self.msi.iter_mut().find(|m| m.is_none()) {
            Some(free) => {
                *free = Some(MsiFrame {
                    kind,
                    frame,
                    phandle,
                    controller,
                });
                Ok(())
            }
            None => Err(LayoutError::TooManyMsiFrames { base: reg.0 }),
        }
    }

    /// Records an MSI child of the GIC node as [`GicLayout::add_msi_frame`]
    /// does, if its `status`, as raw bytes, is enabled ([`dt::is_enabled`]),
    /// and says whether it did. A disabled child is not recorded, so the
    /// kernel never maps it, quiesces it or reads its `MSI_TYPER`: its block
    /// may be absent, powered off or unclocked, as Linux's `its_of_probe`
    /// and `gicv2m_of_init` assume in skipping it. Its frames stay out of
    /// device untyped memory all the same, since the kernel withholds every
    /// child's `reg` (module docs).
    pub fn add_msi_child(
        &mut self,
        kind: MsiKind,
        reg: (u64, u64),
        phandle: Option<u32>,
        controller: bool,
        status: Option<&[u8]>,
    ) -> Result<bool, LayoutError> {
        if !dt::is_enabled(status) {
            return Ok(false);
        }
        self.add_msi_frame(kind, reg, phandle, controller)
            .map(|()| true)
    }

    /// The MSI frames recorded, used or not, in the node's order.
    pub fn msi_frames(&self) -> impl Iterator<Item = MsiFrame> + '_ {
        self.msi.iter().flatten().copied()
    }

    /// The GICv2m frames, used or not, in the node's order: the kernel uses
    /// those marked `msi-controller`, and reserves the others' SPIs.
    pub fn v2m_frames(&self) -> impl Iterator<Item = MsiFrame> + '_ {
        self.msi_frames().filter(|m| m.kind == MsiKind::V2m)
    }

    /// Every ITS, used or not, in the node's order: each is quiesced at
    /// boot.
    pub fn itses(&self) -> impl Iterator<Item = MsiFrame> + '_ {
        self.msi_frames().filter(|m| m.kind == MsiKind::Its)
    }

    /// The ITS the kernel drives: the first marked `msi-controller`. Any
    /// other is quiesced, then left unused, and kept out of device untyped
    /// memory.
    pub fn its(&self) -> Option<MsiFrame> {
        self.itses().find(|m| m.controller)
    }

    /// The frames the kernel maps: the distributor, then the CPU interface
    /// or every redistributor region, then every MSI frame (C13b). Never
    /// `GICH`, `GICV`, or a GICv3's `GICC`.
    pub fn mapped(&self) -> impl Iterator<Item = Frame> + '_ {
        core::iter::once(self.dist)
            .chain(self.cpu)
            .chain(self.redistributor_regions().iter().copied())
            .chain(self.msi_frames().map(|m| m.frame))
    }
}
