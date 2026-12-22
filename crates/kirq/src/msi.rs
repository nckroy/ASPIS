// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Naming a device for MSIs, and GICv2m's SPIs (kernel specification, "MSI
//! and the GICv3 ITS", K35).
//!
//! - **A request names its device by its PCIe requester ID**: segment, bus,
//!   device and function. A host bridge is a node with `device_type` "pci"
//!   whose parent isn't one, as Linux tells a host bridge from the root
//!   ports and bridges below it. The kernel finds the host bridge whose
//!   `linux,pci-domain` is the segment (0 when the tree has one host bridge,
//!   counting those it refused, and no domain) and whose `bus-range` holds
//!   the bus, and translates the requester ID through its `msi-map`, under
//!   its `msi-map-mask`, into an MSI controller's phandle and a device ID,
//!   as Linux's `of_map_id` does; or, with no `msi-map`, uses the requester
//!   ID itself under its `msi-parent`. A bridge with neither names no MSI
//!   controller. User space never sees an ITS device ID (the Linux bindings
//!   `pci-msi.txt` and `pci.yaml`).
//! - **A GICv2m frame** reserves a range of SPIs, which `MSI_TYPER` gives
//!   and the device tree's `arm,msi-base-spi` and `arm,msi-num-spis`
//!   together may override. As in Linux, only both, neither 0, replace it;
//!   the kernel also needs each to be exactly one cell, where Linux takes
//!   the first cell of a longer property. A request for plain MSI takes a
//!   power-of-two block of them, aligned to its size, since a device that
//!   sends several messages changes the data's low bits. One for MSI-X
//!   takes exactly what it asks for, anywhere ([`Block`]; ADR 0075, rule 4).

use crate::dt;
use crate::regs::v2m;

/// A PCIe requester ID, with its segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rid {
    pub segment: u16,
    pub bus: u8,
    /// Five bits.
    pub device: u8,
    /// Three bits.
    pub function: u8,
}

impl Rid {
    /// The requester ID in a word: segment << 16 | bus << 8 | device << 3 |
    /// function.
    pub const fn from_word(w: u32) -> Rid {
        Rid {
            segment: (w >> 16) as u16,
            bus: (w >> 8) as u8,
            device: ((w >> 3) & 0x1f) as u8,
            function: (w & 7) as u8,
        }
    }

    /// The inverse of [`Rid::from_word`]. The device and function must fit
    /// their bits.
    pub const fn word(self) -> u32 {
        (self.segment as u32) << 16 | self.rid16() as u32
    }

    /// The 16-bit requester ID the bus carries: bus, device, function.
    pub const fn rid16(self) -> u16 {
        (self.bus as u16) << 8 | ((self.device as u16) & 0x1f) << 3 | (self.function as u16) & 7
    }
}

/// One entry of a host bridge's `msi-map`: requester IDs from `rid_base`,
/// `length` of them, map to the MSI controller `phandle`'s device IDs from
/// `msi_base`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapEntry {
    pub rid_base: u32,
    pub phandle: u32,
    pub msi_base: u32,
    pub length: u32,
}

/// The most `msi-map` entries the kernel reads from one host bridge.
pub const MAX_MAP: usize = 16;
/// The most host bridges the kernel records.
pub const MAX_BRIDGES: usize = 4;

/// Why a host bridge's properties, a frame's range or a translation were
/// refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiError {
    /// A property isn't a whole number of cells, or `msi-map` is empty,
    /// isn't entries of four cells (an MSI controller with `#msi-cells` 1),
    /// has more than [`MAX_MAP`], or has an entry whose `rid_base` has bits
    /// outside a given `msi-map-mask`, which Linux's `of_map_id` refuses
    /// too. With no `msi-map-mask`, as in Linux, no base is refused.
    Malformed,
    /// An `msi-map` entry's range passes 2^32.
    Overflow,
    /// No host bridge has the segment and bus, or its `msi-map` maps no
    /// entry for the requester ID.
    NoMatch,
    /// The host bridge that serves the requester ID has neither `msi-map`
    /// nor `msi-parent`: it names no MSI controller.
    NoController,
    /// A GICv2m frame's SPIs aren't all SPIs below the distributor's lines.
    Range,
}

/// What the kernel keeps of a PCIe host bridge's node (`device_type`
/// "pci").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostBridge {
    /// `linux,pci-domain`, if it has one.
    pub domain: Option<u32>,
    /// `bus-range`: 0 to 255 if absent.
    pub bus_first: u8,
    pub bus_last: u8,
    map: [MapEntry; MAX_MAP],
    n_map: usize,
    /// `msi-map-mask`: 0xffff if absent, which keeps every bit of a 16-bit
    /// requester ID. An entry's base is checked against every bit then.
    pub mask: u32,
    /// `msi-parent`'s phandle, if it has one.
    pub parent: Option<u32>,
}

fn cells(prop: &[u8]) -> Result<impl Iterator<Item = u32> + '_, MsiError> {
    if !prop.len().is_multiple_of(4) {
        return Err(MsiError::Malformed);
    }
    Ok(prop
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| u32::from_be_bytes(c)))
}

impl HostBridge {
    /// A bridge that serves no requester ID's MSIs, having neither
    /// `msi-map` nor `msi-parent`: a filler for fixed-size lists.
    pub const EMPTY: HostBridge = HostBridge {
        domain: None,
        bus_first: 0,
        bus_last: 0,
        map: [MapEntry {
            rid_base: 0,
            phandle: 0,
            msi_base: 0,
            length: 0,
        }; MAX_MAP],
        n_map: 0,
        mask: 0,
        parent: None,
    };

    /// The bridge whose node has these properties' raw bytes, if it has
    /// them.
    pub fn new(
        domain: Option<&[u8]>,
        bus_range: Option<&[u8]>,
        msi_map: Option<&[u8]>,
        msi_map_mask: Option<&[u8]>,
        msi_parent: Option<&[u8]>,
    ) -> Result<HostBridge, MsiError> {
        let one = |p: &[u8]| dt::be_u32(p).ok_or(MsiError::Malformed);
        let domain = domain.map(one).transpose()?;
        let (bus_first, bus_last) = match bus_range {
            None => (0, 255),
            Some(p) => {
                let mut c = cells(p)?;
                let (Some(a), Some(b), None) = (c.next(), c.next(), c.next()) else {
                    return Err(MsiError::Malformed);
                };
                if a > b || b > 255 {
                    return Err(MsiError::Malformed);
                }
                (a as u8, b as u8)
            }
        };
        // An entry's base is checked against the mask the property gives,
        // or every bit when it is absent, as Linux's `of_map_id` does. A
        // requester ID is 16 bits, so translation masks it with 0xffff
        // when there is no property: an entry based at 0x10000 or above
        // then never matches, and is harmless.
        let given = msi_map_mask.map(one).transpose()?;
        let check = given.unwrap_or(u32::MAX);
        let mask = given.unwrap_or(0xffff);
        let mut map = [MapEntry::default(); MAX_MAP];
        let mut n_map = 0;
        if let Some(p) = msi_map {
            if p.is_empty() || !p.len().is_multiple_of(16) || p.len() / 16 > MAX_MAP {
                return Err(MsiError::Malformed);
            }
            for (i, e) in p.as_chunks::<16>().0.iter().enumerate() {
                let c = |j: usize| u32::from_be_bytes([e[j], e[j + 1], e[j + 2], e[j + 3]]);
                let entry = MapEntry {
                    rid_base: c(0),
                    phandle: c(4),
                    msi_base: c(8),
                    length: c(12),
                };
                if entry.rid_base & !check != 0 {
                    return Err(MsiError::Malformed);
                }
                if entry.rid_base.checked_add(entry.length).is_none()
                    || entry.msi_base.checked_add(entry.length).is_none()
                {
                    return Err(MsiError::Overflow);
                }
                map[i] = entry;
                n_map = i + 1;
            }
        }
        // `msi-parent` is a phandle, with a specifier when the controller's
        // `#msi-cells` isn't 0; the kernel takes the phandle.
        let parent = match msi_parent {
            None => None,
            Some(p) => Some(cells(p)?.next().ok_or(MsiError::Malformed)?),
        };
        Ok(HostBridge {
            domain,
            bus_first,
            bus_last,
            map,
            n_map,
            mask,
            parent,
        })
    }

    /// The `msi-map` entries.
    pub fn map(&self) -> &[MapEntry] {
        &self.map[..self.n_map]
    }

    /// Whether this bridge serves `rid`, among `bridges` host bridges in
    /// all, refused ones included.
    fn serves(&self, rid: Rid, bridges: usize) -> bool {
        let segment = match self.domain {
            Some(d) => d == rid.segment as u32,
            None => bridges == 1 && rid.segment == 0,
        };
        segment && rid.bus >= self.bus_first && rid.bus <= self.bus_last
    }

    /// The MSI controller and device ID for `rid`, which this bridge
    /// serves.
    fn translate(&self, rid: Rid) -> Result<(u32, u32), MsiError> {
        let id = rid.rid16() as u32 & self.mask;
        if self.n_map == 0 {
            return self.parent.map(|p| (p, id)).ok_or(MsiError::NoController);
        }
        self.map()
            .iter()
            .find(|e| id >= e.rid_base && id - e.rid_base < e.length)
            .map(|e| (e.phandle, id - e.rid_base + e.msi_base))
            .ok_or(MsiError::NoMatch)
    }

    /// The largest device ID this bridge can give for the controller
    /// `phandle`, if any.
    fn largest(&self, phandle: u32) -> Option<u32> {
        if self.n_map == 0 {
            if self.parent != Some(phandle) {
                return None;
            }
            let top = (self.bus_last as u32) << 8 | 0xff;
            return Some(top & self.mask);
        }
        self.map()
            .iter()
            .filter(|e| e.phandle == phandle && e.length > 0)
            .map(|e| e.msi_base + (e.length - 1))
            .max()
    }
}

/// The MSI controller's phandle and the device ID that `rid` reaches the
/// controller with, through whichever of `bridges` serves it (module
/// docs), where `bridges` are every host bridge of the tree.
pub fn translate(bridges: &[HostBridge], rid: Rid) -> Result<(u32, u32), MsiError> {
    translate_among(bridges, bridges.len(), rid)
}

/// [`translate`], where `bridges` are those the kernel kept of `total` host
/// bridges, the others refused: the rule that an undomained bridge serves
/// segment 0 holds only when `total` is 1, so a refused bridge never lets
/// another take its segment.
pub fn translate_among(
    bridges: &[HostBridge],
    total: usize,
    rid: Rid,
) -> Result<(u32, u32), MsiError> {
    bridges
        .iter()
        .find(|b| b.serves(rid, total))
        .ok_or(MsiError::NoMatch)?
        .translate(rid)
}

/// Which of the kernel's MSI controllers a request reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Controller {
    Its,
    V2m,
}

/// Why a request reaches none of the kernel's MSI controllers (K35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// No host bridge serves the requester ID, or its bridge's `msi-map`
    /// doesn't map it: the call fails "invalid argument".
    Unserved,
    /// Its bridge names no MSI controller, or maps it to one the kernel
    /// doesn't drive, such as the BCM2711's own (C63), a GICv2m frame left
    /// unused, or a second ITS: the call fails "unavailable".
    NotDriven,
}

/// Routes the request for `rid`: [`translate_among`] through `bridges`, of
/// `total` host bridges, then `its` and `v2m` say whether a phandle is the
/// kernel's ITS or one of the GICv2m frames it uses. Gives the controller,
/// its phandle and the device ID.
pub fn route(
    bridges: &[HostBridge],
    total: usize,
    rid: Rid,
    its: impl Fn(u32) -> bool,
    v2m: impl Fn(u32) -> bool,
) -> Result<(Controller, u32, u32), RouteError> {
    let (phandle, device) = translate_among(bridges, total, rid).map_err(|e| match e {
        MsiError::NoController => RouteError::NotDriven,
        _ => RouteError::Unserved,
    })?;
    if its(phandle) {
        Ok((Controller::Its, phandle, device))
    } else if v2m(phandle) {
        Ok((Controller::V2m, phandle, device))
    } else {
        Err(RouteError::NotDriven)
    }
}

/// The largest device ID any of `bridges` can give for the controller
/// `phandle`: the device table is sized for it (K38).
pub fn largest_device_id(bridges: &[HostBridge], phandle: u32) -> Option<u32> {
    bridges.iter().filter_map(|b| b.largest(phandle)).max()
}

/// The SPIs a GICv2m frame's node gives in place of its `MSI_TYPER`'s,
/// `(first INTID, count)`, from the raw bytes of `arm,msi-base-spi` and
/// `arm,msi-num-spis`: only when both are present and neither is 0, as
/// Linux's `gicv2m_init_one` takes them (`spi_start && nr_spis`), and each
/// is exactly one cell, as the binding defines them. That last rule is the
/// kernel's own: Linux's `of_property_read_u32` takes the first cell of a
/// longer property. Anything else leaves `MSI_TYPER`'s.
pub fn v2m_override(base_spi: Option<&[u8]>, num_spis: Option<&[u8]>) -> Option<(u32, u32)> {
    let base = dt::be_u32(base_spi?)?;
    let count = dt::be_u32(num_spis?)?;
    (base != 0 && count != 0).then_some((base, count))
}

/// A GICv2m frame's SPIs, `(first INTID, count)`: `MSI_TYPER`'s, or both
/// of the node's overrides in their place ([`v2m_override`]). They must
/// be SPIs below `lines`, and at least one.
pub fn v2m_range(
    typer: u32,
    base_spi: Option<&[u8]>,
    num_spis: Option<&[u8]>,
    lines: u32,
) -> Result<(u32, u32), MsiError> {
    let (base, count) = v2m_override(base_spi, num_spis).unwrap_or((
        (typer >> v2m::TYPER_BASE_SHIFT) & v2m::TYPER_BASE_MASK,
        typer & v2m::TYPER_NUMBER_MASK,
    ));
    let in_range = base >= crate::intid::SPI_BASE
        && count > 0
        && base.checked_add(count).is_some_and(|end| end <= lines);
    if in_range {
        Ok((base, count))
    } else {
        Err(MsiError::Range)
    }
}

/// The SPIs that a GICv2m frame the kernel leaves unused may still set
/// pending, `(first INTID, count)`, if any: those its node's overrides
/// name when they are valid ([`v2m_override`]), since they exist for a
/// frame whose `MSI_TYPER` is wrong, or else `MSI_TYPER`'s; clipped to the
/// SPIs, from INTID 32, and below `lines`. The kernel reserves them, so that
/// a stray write to the frame's doorbell can't raise an SPI another driver
/// holds.
pub fn v2m_unused_spis(
    typer: u32,
    base_spi: Option<&[u8]>,
    num_spis: Option<&[u8]>,
    lines: u32,
) -> Option<(u32, u32)> {
    let (base, count) = v2m_override(base_spi, num_spis).unwrap_or((
        (typer >> v2m::TYPER_BASE_SHIFT) & v2m::TYPER_BASE_MASK,
        typer & v2m::TYPER_NUMBER_MASK,
    ));
    let lo = base.max(crate::intid::SPI_BASE);
    let end = base.saturating_add(count).min(lines);
    (end > lo).then(|| (lo, end - lo))
}

/// What the kernel does with a GICv2m frame ([`v2m_plan`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V2mPlan {
    /// The frame's SPIs for MSIs, `(first INTID, count)`, if the kernel
    /// uses it.
    pub used: Option<(u32, u32)>,
    /// The SPIs it reserves for the frame, used or not: a used frame's
    /// own, or an unused one's [`v2m_unused_spis`].
    pub reserved: Option<(u32, u32)>,
}

/// Decides a GICv2m frame's use, from its `MSI_TYPER`, its node's raw
/// `arm,msi-base-spi` and `arm,msi-num-spis`, the distributor's `lines`,
/// and whether the node is marked `msi-controller` (kernel specification,
/// "MSI and the GICv3 ITS"). The kernel uses a frame marked
/// `msi-controller` whose SPIs ([`v2m_range`]) are all SPIs below the
/// lines, and reserves them; it leaves any other unused, and reserves the
/// SPIs its doorbell may still set pending.
pub fn v2m_plan(
    typer: u32,
    base_spi: Option<&[u8]>,
    num_spis: Option<&[u8]>,
    lines: u32,
    controller: bool,
) -> V2mPlan {
    let used = controller
        .then(|| v2m_range(typer, base_spi, num_spis, lines).ok())
        .flatten();
    V2mPlan {
        used,
        reserved: used.or_else(|| v2m_unused_spis(typer, base_spi, num_spis, lines)),
    }
}

/// How a request's vectors lie among a GICv2m frame's SPIs (ADR 0075, rule
/// 4). The ITS gives each device numbers of its own, and rounds neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    /// Plain MSI: the count rounded up to a power of two, and the first
    /// INTID aligned to it, since the device changes the data's low bits.
    PowerOfTwo,
    /// MSI-X: exactly the count, anywhere, since each vector has its own
    /// data in the device's table.
    Exact,
}

/// The SPIs for `want` MSIs in a GICv2m frame's `[base, base + count)`: the
/// first run of free ones, as `is_free` says, that `block` allows. Returns
/// `(first INTID, size)`; every SPI of the run gets a handler, so none is
/// handed to another driver while the device may raise it.
pub fn v2m_block(
    base: u32,
    count: u32,
    want: u32,
    block: Block,
    is_free: impl Fn(u32) -> bool,
) -> Option<(u32, u32)> {
    if want == 0 {
        return None;
    }
    let (size, step) = match block {
        Block::PowerOfTwo => {
            let size = want.checked_next_power_of_two()?;
            (size, size)
        }
        Block::Exact => (want, 1),
    };
    let end = base.checked_add(count)?;
    let mut at = base.checked_next_multiple_of(step)?;
    while at.checked_add(size)? <= end {
        if (at..at + size).all(&is_free) {
            return Some((at, size));
        }
        at += step;
    }
    None
}

/// How many of a GICv2m frame's `count` SPIs one device's capability may
/// have at a time: a quarter, and at least one (C20a). The frame is every
/// device's, and its driver may be hostile.
pub const fn v2m_share(count: u32) -> u32 {
    let share = count / 4;
    if share == 0 { 1 } else { share }
}

/// The `k`-th core of a set of cores (bit i for core i), cycling: vector i
/// of a request targets the (i mod k)-th of its k cores (K36). `None` for
/// an empty set.
pub const fn nth_core(cores: u8, i: u32) -> Option<u8> {
    let k = cores.count_ones();
    if k == 0 {
        return None;
    }
    let mut want = i % k;
    let mut c = 0;
    while c < 8 {
        if cores & 1 << c != 0 {
            if want == 0 {
                return Some(c);
            }
            want -= 1;
        }
        c += 1;
    }
    None
}
