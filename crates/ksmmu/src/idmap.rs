// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which stream a PCIe requester ID reaches, and what bus address memory
//! has, from a host bridge's device-tree node (the Linux bindings
//! `pci-iommu.txt` and `pci.yaml`; the Devicetree Specification v0.4,
//! 2.3.9).
//!
//! - **`iommu-map`** is entries of four cells: a first requester ID, an
//!   IOMMU's phandle, a first stream ID, and a length. The first entry that
//!   holds the requester ID, masked by `iommu-map-mask`, gives the stream,
//!   as Linux's `of_map_id` does. A bridge without the property is behind
//!   no IOMMU, and its devices use bus addresses.
//! - **`dma-ranges`** gives the memory the bridge's devices reach, and the
//!   bus address of each part. Without it, or when it is empty, a bus
//!   address is the physical address.
//!
//! **It fails closed.** Calling a requester untranslated gives its driver
//! bus addresses and no isolation, so that takes a node with nothing wrong
//! in it. A malformed property makes the whole bridge [`Route::Broken`],
//! and so does anything that leaves unclear which bridge serves a
//! requester. Linux instead bypasses the IOMMU for a requester that no
//! `iommu-map` entry holds; here it is [`Route::Unserved`].

use kirq::msi::Rid;

/// The most `iommu-map` entries the kernel reads from one host bridge. More
/// make it broken.
pub const MAX_MAP: usize = 16;
/// The most `dma-ranges` entries, likewise.
pub const MAX_RANGES: usize = 8;

/// A property's value that the kernel can't use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// The big-endian cell at index `i` of `cells`, 0 past the end. The callers
/// check the length first.
fn cell(cells: &[[u8; 4]], i: usize) -> u32 {
    cells.get(i).map_or(0, |&c| u32::from_be_bytes(c))
}

/// The two cells at `i` as one number.
fn cell2(cells: &[[u8; 4]], i: usize) -> u64 {
    (cell(cells, i) as u64) << 32 | cell(cells, i + 1) as u64
}

/// A property as entries of `n` cells each, at least one and at most `max`
/// of them.
fn entries(prop: &[u8], n: usize, max: usize) -> Result<&[[u8; 4]], Malformed> {
    let (cells, rest) = prop.as_chunks::<4>();
    if !rest.is_empty()
        || cells.is_empty()
        || !cells.len().is_multiple_of(n)
        || cells.len() / n > max
    {
        return Err(Malformed);
    }
    Ok(cells)
}

/// A property of exactly one cell.
fn one(prop: &[u8]) -> Result<u32, Malformed> {
    Ok(cell(entries(prop, 1, 1)?, 0))
}

/// One `iommu-map` entry: `length` requester IDs from `rid_base` reach the
/// IOMMU `phandle` as the stream IDs from `sid_base`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    rid_base: u32,
    phandle: u32,
    sid_base: u32,
    length: u32,
}

/// A host bridge's `iommu-map`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMap {
    map: [Entry; MAX_MAP],
    n: usize,
    mask: u32,
}

impl IdMap {
    const EMPTY: IdMap = IdMap {
        map: [Entry {
            rid_base: 0,
            phandle: 0,
            sid_base: 0,
            length: 0,
        }; MAX_MAP],
        n: 0,
        mask: 0,
    };

    /// The map whose `iommu-map` and `iommu-map-mask` have these raw bytes.
    ///
    /// Malformed is: a map that isn't one or more whole entries of four
    /// cells, which also refuses an IOMMU whose `#iommu-cells` isn't 1; more
    /// than [`MAX_MAP`] of them; a mask that isn't one cell; an entry whose
    /// first requester ID has bits outside a given mask, which `of_map_id`
    /// refuses too; and an entry whose requester or stream IDs pass 2^32.
    /// An entry of length 0 holds nothing, and is harmless.
    pub fn parse(map: &[u8], mask: Option<&[u8]>) -> Result<IdMap, Malformed> {
        let cells = entries(map, 4, MAX_MAP)?;
        let mask = mask.map(one).transpose()?;
        let mut out = IdMap {
            mask: mask.unwrap_or(u32::MAX),
            ..IdMap::EMPTY
        };
        for (to, e) in out.map.iter_mut().zip(cells.as_chunks::<4>().0) {
            *to = Entry {
                rid_base: cell(e, 0),
                phandle: cell(e, 1),
                sid_base: cell(e, 2),
                length: cell(e, 3),
            };
            let last = to.length.saturating_sub(1);
            if to.rid_base & !out.mask != 0
                || to.rid_base.checked_add(last).is_none()
                || to.sid_base.checked_add(last).is_none()
            {
                return Err(Malformed);
            }
            out.n += 1;
        }
        Ok(out)
    }

    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.map.iter().take(self.n)
    }

    /// The IOMMU's phandle and the stream ID of the requester ID `rid`, or
    /// `None` where no entry holds it.
    pub fn stream(&self, rid: u16) -> Option<(u32, u32)> {
        let id = rid as u32 & self.mask;
        self.entries()
            .find(|e| id >= e.rid_base && id - e.rid_base < e.length)
            .map(|e| (e.phandle, e.sid_base + (id - e.rid_base)))
    }

    /// Whether any entry names the IOMMU `phandle`.
    pub fn names(&self, phandle: u32) -> bool {
        self.entries().any(|e| e.phandle == phandle)
    }

    /// The largest stream ID that requester IDs up to `last_rid` can reach
    /// the IOMMU `phandle` with, if any can.
    fn largest(&self, phandle: u32, last_rid: u16) -> Option<u32> {
        // Masking only lowers an ID, and never past the mask.
        let last = self.mask.min(last_rid as u32);
        self.entries()
            .filter(|e| e.phandle == phandle && e.length > 0 && e.rid_base <= last)
            .map(|e| e.sid_base + (e.length - 1).min(last - e.rid_base))
            .max()
    }
}

/// One `dma-ranges` entry: `size` octets of memory from `pa` have the bus
/// addresses from `bus`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Range {
    bus: u64,
    pa: u64,
    size: u64,
}

/// A host bridge's `dma-ranges`: the bus addresses of memory.
///
/// Only the bridge's own property is read. Translation by a bus above it is
/// left to hardware bring-up (C63).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaRanges {
    ranges: [Range; MAX_RANGES],
    n: usize,
    identity: bool,
}

impl DmaRanges {
    /// Every bus address is the physical address.
    pub const IDENTITY: DmaRanges = DmaRanges {
        ranges: [Range {
            bus: 0,
            pa: 0,
            size: 0,
        }; MAX_RANGES],
        n: 0,
        identity: true,
    };

    /// The ranges whose property has these raw bytes, on a bridge whose
    /// parent has `parent_cells` address cells.
    ///
    /// An entry is three cells of PCI address, whose first says which space
    /// it is in, then the parent's address, then two cells of size.
    /// Malformed is: a parent of neither one nor two address cells; a
    /// property that isn't whole entries, or is more than [`MAX_RANGES`];
    /// and an entry that passes 2^64 on either side. An entry of size 0, or
    /// in configuration or I/O space, gives no memory and is skipped.
    pub fn parse(prop: Option<&[u8]>, parent_cells: u32) -> Result<DmaRanges, Malformed> {
        let Some(prop) = prop.filter(|p| !p.is_empty()) else {
            return Ok(DmaRanges::IDENTITY);
        };
        let parent = match parent_cells {
            1 => 1,
            2 => 2,
            _ => return Err(Malformed),
        };
        let cells = entries(prop, 5 + parent, MAX_RANGES)?;
        let mut out = DmaRanges {
            identity: false,
            ..DmaRanges::IDENTITY
        };
        for e in cells.chunks_exact(5 + parent) {
            let range = Range {
                bus: cell2(e, 1),
                pa: if parent == 1 {
                    cell(e, 3) as u64
                } else {
                    cell2(e, 3)
                },
                size: cell2(e, 3 + parent),
            };
            // Bits 25:24 of the first cell: 0b10 is 32-bit memory space and
            // 0b11 64-bit.
            if range.size == 0 || cell(e, 0) >> 24 & 0b10 == 0 {
                continue;
            }
            let last = range.size - 1;
            if range.bus.checked_add(last).is_none() || range.pa.checked_add(last).is_none() {
                return Err(Malformed);
            }
            if let Some(to) = out.ranges.get_mut(out.n) {
                *to = range;
                out.n += 1;
            }
        }
        Ok(out)
    }

    /// The bus address of the `len` octets of memory at `pa`, or `None`
    /// where they don't all lie in one range: devices can't reach them.
    pub fn bus(&self, pa: u64, len: u64) -> Option<u64> {
        let last = pa.checked_add(len.checked_sub(1)?)?;
        if self.identity {
            return Some(pa);
        }
        self.ranges
            .iter()
            .take(self.n)
            .find(|r| pa >= r.pa && last - r.pa < r.size)
            .map(|r| r.bus + (pa - r.pa))
    }
}

/// The requesters a bridge serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scope {
    /// `linux,pci-domain`, if it has one.
    domain: Option<u32>,
    first_bus: u8,
    last_bus: u8,
}

impl Scope {
    fn parse(domain: Option<&[u8]>, bus_range: Option<&[u8]>) -> Result<Scope, Malformed> {
        let domain = domain.map(one).transpose()?;
        let (first, last) = match bus_range {
            None => (0, 255),
            Some(p) => {
                let c = entries(p, 2, 1)?;
                (cell(c, 0), cell(c, 1))
            }
        };
        match (u8::try_from(first), u8::try_from(last)) {
            (Ok(first_bus), Ok(last_bus)) if first_bus <= last_bus => Ok(Scope {
                domain,
                first_bus,
                last_bus,
            }),
            _ => Err(Malformed),
        }
    }
}

/// The raw bytes of a host bridge's properties, those it has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Properties<'a> {
    /// `linux,pci-domain`.
    pub domain: Option<&'a [u8]>,
    /// `bus-range`.
    pub bus_range: Option<&'a [u8]>,
    /// `iommu-map`.
    pub iommu_map: Option<&'a [u8]>,
    /// `iommu-map-mask`.
    pub iommu_map_mask: Option<&'a [u8]>,
    /// `dma-ranges`.
    pub dma_ranges: Option<&'a [u8]>,
}

/// What the kernel keeps of a PCIe host bridge's node, for DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootComplex {
    /// Which requesters it serves, or malformed: it might serve any.
    scope: Result<Scope, Malformed>,
    /// Its `iommu-map`, if it has one, and its `dma-ranges`.
    dma: Result<(Option<IdMap>, DmaRanges), Malformed>,
}

impl RootComplex {
    /// A bridge that might serve anything and is broken: a filler for
    /// fixed-size lists, which grants nothing if one is used by mistake.
    pub const BROKEN: RootComplex = RootComplex {
        scope: Err(Malformed),
        dma: Err(Malformed),
    };

    /// The bridge whose node has these properties, under a parent of
    /// `parent_cells` address cells. It never fails: what it can't read
    /// makes the bridge broken.
    pub fn new(p: &Properties, parent_cells: u32) -> RootComplex {
        let map = match (p.iommu_map, p.iommu_map_mask) {
            (Some(map), mask) => IdMap::parse(map, mask).map(Some),
            (None, None) => Ok(None),
            // A mask with nothing to mask: a map may have been lost.
            (None, Some(_)) => Err(Malformed),
        };
        RootComplex {
            scope: Scope::parse(p.domain, p.bus_range),
            dma: map.and_then(|m| Ok((m, DmaRanges::parse(p.dma_ranges, parent_cells)?))),
        }
    }

    /// Whether some property is malformed, for the boot log.
    pub const fn is_broken(&self) -> bool {
        self.scope.is_err() || self.dma.is_err()
    }

    /// Whether the bridge's `iommu-map` names the IOMMU `phandle`. A broken
    /// bridge names none.
    pub fn names(&self, phandle: u32) -> bool {
        match (&self.scope, &self.dma) {
            (Ok(_), Ok((Some(m), _))) => m.names(phandle),
            _ => false,
        }
    }

    /// The largest stream ID the bridge's requesters can reach the IOMMU
    /// `phandle` with, if any can: what sizes the stream table
    /// ([`crate::size::streams`]).
    pub fn largest_stream(&self, phandle: u32) -> Option<u32> {
        match (&self.scope, &self.dma) {
            (Ok(s), Ok((Some(m), _))) => m.largest(phandle, (s.last_bus as u16) << 8 | 0xff),
            _ => None,
        }
    }

    /// Whether the bridge serves `rid`, where `alone` says it is the tree's
    /// only host bridge: with no `linux,pci-domain`, it then serves segment
    /// 0, and otherwise none, since nothing says which. As
    /// [`kirq::msi::translate_among`] tells them.
    fn serves(&self, rid: Rid, alone: bool) -> bool {
        self.scope.is_ok_and(|s| {
            s.domain
                .map_or(alone && rid.segment == 0, |d| d == rid.segment as u32)
                && (s.first_bus..=s.last_bus).contains(&rid.bus)
        })
    }
}

/// Where a requester's DMA goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Behind no IOMMU: its driver uses the bus addresses these ranges
    /// give.
    Untranslated(DmaRanges),
    /// Stream `sid` of the IOMMU `phandle`, whichever IOMMU that is.
    Stream { phandle: u32, sid: u32 },
    /// No host bridge serves it, or its bridge's `iommu-map` doesn't hold
    /// it: the call fails "invalid argument".
    Unserved,
    /// The device tree doesn't say, or says it wrongly: the call fails
    /// "unavailable", and is never given bus addresses.
    Broken,
}

/// Routes `rid` through `bridges`, those the kernel kept of the tree's
/// `total` host bridges.
///
/// Exactly one bridge must serve it. When none does but one that the kernel
/// didn't keep, or whose own scope is malformed, might, the answer is
/// [`Route::Broken`]; and so it is when two do.
pub fn route(bridges: &[RootComplex], total: usize, rid: Rid) -> Route {
    let mut serving = bridges.iter().filter(|b| b.serves(rid, total == 1));
    let bridge = match (serving.next(), serving.next()) {
        (Some(b), None) => b,
        (Some(_), Some(_)) => return Route::Broken,
        (None, _) if total > bridges.len() || bridges.iter().any(|b| b.scope.is_err()) => {
            return Route::Broken;
        }
        (None, _) => return Route::Unserved,
    };
    match &bridge.dma {
        Err(Malformed) => Route::Broken,
        Ok((None, ranges)) => Route::Untranslated(*ranges),
        Ok((Some(map), _)) => match map.stream(rid.rid16()) {
            Some((phandle, sid)) => Route::Stream { phandle, sid },
            None => Route::Unserved,
        },
    }
}
