// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The GICv3 interrupt translation service, the ITS (Arm IHI 0069, "The
//! ITS"; kernel specification, "MSI and the GICv3 ITS", K38 and K39), as
//! Linux's `irq-gic-v3-its.c` drives it: its registers, its base registers'
//! encodings, the layout of its shared tables, its commands, its command
//! queue's arithmetic, and the size of a device's object.
//!
//! - **The shared tables** are the command queue (`GITS_CBASER`), the device
//!   table and, where the ITS doesn't hold every core's collection itself,
//!   the collection table (`GITS_BASER<n>`). The kernel makes them from
//!   untyped memory the root server supplies, in one piece, each aligned to
//!   its size, from the largest down ([`layout`]). The device table is
//!   flat, and refused past 2 MiB (K38).
//! - **A device** is a kernel object: a 256-byte header, then its interrupt
//!   translation table, which `MAPD` names ([`device_object_bits`]).
//! - **Commands** are 32 bytes each. The kernel writes them at the queue's
//!   write offset, moves `GITS_CWRITER`, and polls `GITS_CREADR`, with a
//!   fixed bound, until it has passed the batch's last `SYNC` (K39).

use crate::lpi::{CACHE_NC, CACHE_RAWAWB, SHAREABILITY_INNER, SHAREABILITY_SHIFT};

/// The ITS's registers: offsets from its base, the control frame's first.
pub mod reg {
    /// 32 bits.
    pub const CTLR: usize = 0x0000;
    pub const IIDR: usize = 0x0004;
    /// 64 bits.
    pub const TYPER: usize = 0x0008;
    /// 64 bits: the command queue's base.
    pub const CBASER: usize = 0x0080;
    /// 64 bits: the offset the kernel writes the next command at.
    pub const CWRITER: usize = 0x0088;
    /// 64 bits: the offset of the next command the ITS reads.
    pub const CREADR: usize = 0x0090;
    /// 64 bits each: `GITS_BASER0` to `GITS_BASER7`.
    pub const BASER: usize = 0x0100;
    /// How many `GITS_BASER<n>` registers there are.
    pub const BASERS: usize = 8;
    pub const PIDR2: usize = 0xffe8;
    /// The doorbell, in the translation frame, the second 64 KiB: a device
    /// writes its event ID there, as a 32-bit store, and the ITS takes the
    /// device ID from the write itself.
    pub const TRANSLATER: usize = 0x1_0040;
}

/// `GITS_CTLR` bit 0: the ITS is enabled.
pub const CTLR_ENABLED: u32 = 1 << 0;
/// `GITS_CTLR.ImDe` (GICv4.1): direct injection of vPE state, which a
/// quiesce clears with Enabled, as Linux's `its_force_quiescent` does. RES0
/// before GICv4.1.
pub const CTLR_IMDE: u32 = 1 << 1;
/// `GITS_CTLR` bit 31: the ITS is disabled and has finished every
/// operation, so it reads no table.
pub const CTLR_QUIESCENT: u32 = 1 << 31;
/// `GITS_CREADR` bit 0: a command failed with a memory error, and the queue
/// stopped.
pub const CREADR_STALLED: u64 = 1 << 0;
/// The offset bits of `GITS_CWRITER` and `GITS_CREADR`: 19:5.
pub const OFFSET_MASK: u64 = 0xf_ffe0;

/// The most reads of `GITS_CREADR` a wait makes: the bound of the RWP
/// waits (K39; kernel specification, "The kernel's interrupt controller").
pub const WAIT_BOUND: u32 = 1 << 20;

/// `GITS_TYPER`, decoded: the fields the kernel uses. Each `*_bits` and
/// size is the real value, not the register's "less one".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Typer {
    /// Physical LPIs are supported (bit 0).
    pub physical: bool,
    /// Bytes of an interrupt translation table's entry (bits 7:4, less one).
    pub itt_entry_size: u8,
    /// Event ID bits (bits 12:8, less one).
    pub id_bits: u8,
    /// Device ID bits (bits 17:13, less one).
    pub dev_bits: u8,
    /// `MAPC` and `SYNC` name a redistributor by its physical address (bit
    /// 19); if clear, by its processor number.
    pub pta: bool,
    /// Collections the ITS holds itself, with no table (bits 31:24).
    pub hcc: u8,
    /// Collection ID bits: bits 35:32, less one, when `CIL` (bit 36) is
    /// set; else 16.
    pub cid_bits: u8,
}

impl Typer {
    pub const fn decode(v: u64) -> Typer {
        let cil = v & 1 << 36 != 0;
        Typer {
            physical: v & 1 != 0,
            itt_entry_size: ((v >> 4) & 0xf) as u8 + 1,
            id_bits: ((v >> 8) & 0x1f) as u8 + 1,
            dev_bits: ((v >> 13) & 0x1f) as u8 + 1,
            pta: v & 1 << 19 != 0,
            hcc: (v >> 24) as u8,
            cid_bits: if cil { ((v >> 32) & 0xf) as u8 + 1 } else { 16 },
        }
    }

    /// Whether `icid` names a collection this ITS has.
    pub const fn icid_ok(&self, icid: u32) -> bool {
        (icid as u64) < 1 << self.cid_bits
    }

    /// Whether the ITS needs a collection table for `cores` collections,
    /// one per core: when it holds fewer itself.
    pub const fn needs_collection_table(&self, cores: u32) -> bool {
        (self.hcc as u32) < cores
    }
}

/// An ITS table's page size (`GITS_BASER<n>.Page_Size`, bits 9:8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PageSize {
    K4,
    K16,
    K64,
}

impl PageSize {
    pub const fn bytes(self) -> u64 {
        match self {
            PageSize::K4 => 0x1000,
            PageSize::K16 => 0x4000,
            PageSize::K64 => 0x1_0000,
        }
    }

    const fn code(self) -> u64 {
        match self {
            PageSize::K4 => 0,
            PageSize::K16 => 1,
            PageSize::K64 => 2,
        }
    }

    /// The size a field holds; 3, reserved, reads as 64 KiB, as Linux's
    /// `GITS_BASER_PAGE_SIZE` masks do.
    const fn from_code(c: u64) -> PageSize {
        match c & 3 {
            0 => PageSize::K4,
            1 => PageSize::K16,
            _ => PageSize::K64,
        }
    }

    /// The order the kernel tries them in: largest first, as Linux does.
    pub const PROBE_ORDER: [PageSize; 3] = [PageSize::K64, PageSize::K16, PageSize::K4];
}

/// What a `GITS_BASER<n>` holds (`Type`, bits 58:56, read-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaserType {
    /// Unimplemented.
    None,
    Devices,
    /// Virtual PEs (GICv4); the kernel leaves these at 0.
    Vpes,
    Collections,
    /// A reserved value.
    Reserved(u8),
}

impl BaserType {
    const fn code(self) -> u64 {
        match self {
            BaserType::None => 0,
            BaserType::Devices => 1,
            BaserType::Vpes => 2,
            BaserType::Collections => 4,
            BaserType::Reserved(c) => c as u64 & 7,
        }
    }

    const fn from_code(c: u64) -> BaserType {
        match c & 7 {
            0 => BaserType::None,
            1 => BaserType::Devices,
            2 => BaserType::Vpes,
            4 => BaserType::Collections,
            other => BaserType::Reserved(other as u8),
        }
    }
}

/// A `GITS_BASER<n>` value, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Baser {
    pub valid: bool,
    /// Two-level (bit 62). The kernel's tables are flat (K38).
    pub indirect: bool,
    /// InnerCache, bits 61:59.
    pub inner_cache: u64,
    pub ty: BaserType,
    /// OuterCache, bits 55:53; the kernel writes 0, the same as inner.
    pub outer_cache: u64,
    /// Bytes of an entry: `Entry_Size`, bits 52:48, less one (read-only).
    pub entry_size: u64,
    /// The table's physical address, aligned to its page size, below 2^52.
    /// Only 64 KiB pages reach past 2^48: address bits 51:48 then sit in
    /// bits 15:12.
    pub pa: u64,
    /// Shareability, bits 11:10.
    pub shareability: u64,
    pub page: PageSize,
    /// Pages in the table: `Size`, bits 7:0, less one. At most 256.
    pub pages: u64,
}

/// The most pages a flat table's `Size` field counts.
pub const MAX_BASER_PAGES: u64 = 256;

impl Baser {
    /// A table at `pa` of `pages` pages of `page`, valid, of type `ty` with
    /// `entry_size` (as the register gave them), inner-shareable write-back
    /// when `coherent`, else non-shareable and non-cacheable.
    pub const fn table(
        ty: BaserType,
        entry_size: u64,
        pa: u64,
        page: PageSize,
        pages: u64,
        coherent: bool,
    ) -> Baser {
        Baser {
            valid: true,
            indirect: false,
            inner_cache: if coherent { CACHE_RAWAWB } else { CACHE_NC },
            ty,
            outer_cache: 0,
            entry_size,
            pa,
            shareability: if coherent { SHAREABILITY_INNER } else { 0 },
            page,
            pages,
        }
    }

    /// The word the kernel writes to probe a page size: Valid clear, every
    /// other field 0 but `Page_Size` and the read-only fields of `ty` and
    /// `entry_size`, which a write ignores.
    pub const fn probe(ty: BaserType, entry_size: u64, page: PageSize) -> Baser {
        Baser {
            valid: false,
            indirect: false,
            inner_cache: 0,
            ty,
            outer_cache: 0,
            entry_size,
            pa: 0,
            shareability: 0,
            page,
            pages: 1,
        }
    }

    /// The register's value. The fields must be in range: an entry size of
    /// 1 to 32, 1 to 256 pages, an address aligned to the page size below
    /// 2^52 (below 2^48 unless the pages are 64 KiB).
    pub const fn encode(&self) -> u64 {
        let pa = match self.page {
            PageSize::K64 => (self.pa & 0xffff_ffff_0000) | ((self.pa >> 48) & 0xf) << 12,
            _ => self.pa & 0xffff_ffff_f000,
        };
        (self.valid as u64) << 63
            | (self.indirect as u64) << 62
            | (self.inner_cache & 7) << 59
            | self.ty.code() << 56
            | (self.outer_cache & 7) << 53
            | (self.entry_size.saturating_sub(1) & 0x1f) << 48
            | pa
            | (self.shareability & 3) << SHAREABILITY_SHIFT
            | self.page.code() << 8
            | (self.pages.saturating_sub(1) & 0xff)
    }

    /// The fields of a register's value.
    pub const fn decode(v: u64) -> Baser {
        let page = PageSize::from_code(v >> 8);
        let pa = match page {
            PageSize::K64 => (v & 0xffff_ffff_0000) | ((v >> 12) & 0xf) << 48,
            _ => v & 0xffff_ffff_f000,
        };
        Baser {
            valid: v & 1 << 63 != 0,
            indirect: v & 1 << 62 != 0,
            inner_cache: (v >> 59) & 7,
            ty: BaserType::from_code(v >> 56),
            outer_cache: (v >> 53) & 7,
            entry_size: ((v >> 48) & 0x1f) + 1,
            pa,
            shareability: (v >> SHAREABILITY_SHIFT) & 3,
            page,
            pages: (v & 0xff) + 1,
        }
    }
}

/// The page size a `GITS_BASER<n>` takes: each size of
/// [`PageSize::PROBE_ORDER`] is written with Valid clear, and `readback`
/// returns what the register then holds; the first that reads back as
/// written is the one. `None` if none does.
pub fn probe_page_size(mut readback: impl FnMut(PageSize) -> PageSize) -> Option<PageSize> {
    PageSize::PROBE_ORDER
        .into_iter()
        .find(|&p| readback(p) == p)
}

/// The command queue: 64 KiB, 2048 commands, as Linux's `ITS_CMD_QUEUE_SZ`
/// (K38).
pub const QUEUE_BITS: u8 = 16;
pub const QUEUE_BYTES: u64 = 1 << QUEUE_BITS;
/// A command's size.
pub const COMMAND_BYTES: u64 = 32;
/// The commands the queue holds. One slot always stays empty, so a full
/// queue holds one fewer.
pub const QUEUE_COMMANDS: u64 = QUEUE_BYTES / COMMAND_BYTES;

/// `GITS_CBASER` for the queue at `pa`, aligned to 64 KiB: Valid, the same
/// attributes as a coherent or non-coherent table, the address in 51:12,
/// and `Size` (7:0) the 4 KiB pages less one, 15.
pub const fn cbaser(pa: u64, coherent: bool) -> u64 {
    let (cache, share) = if coherent {
        (CACHE_RAWAWB, SHAREABILITY_INNER)
    } else {
        (CACHE_NC, 0)
    };
    1 << 63
        | cache << 59
        | (pa & 0x000f_ffff_ffff_f000)
        | share << SHAREABILITY_SHIFT
        | (QUEUE_BYTES / 0x1000 - 1)
}

/// Whether `GITS_CBASER`, reading back `readback`, took the queue at `pa`
/// as [`cbaser`] wrote it: Valid, the address and `Size`. Its attributes
/// may differ, as [`crate::lpi::program`] handles. An ITS that implements
/// fewer address bits, or drops Valid, would read its commands from
/// elsewhere, so setup fails instead (K39), as for a `GITS_BASER<n>`.
pub const fn cbaser_took(readback: u64, pa: u64) -> bool {
    readback >> 63 == 1
        && readback & 0x000f_ffff_ffff_f000 == pa & 0x000f_ffff_ffff_f000
        && readback & 0xff == QUEUE_BYTES / 0x1000 - 1
}

/// The kernel's own roles for the shared tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    CommandQueue,
    DeviceTable,
    CollectionTable,
}

/// What the kernel probed of a `GITS_BASER<n>`: its page size, and its
/// entry size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probed {
    pub page: PageSize,
    pub entry_size: u64,
}

/// The largest device table the kernel makes (K38): 2 MiB, beyond which it
/// leaves two-level tables for when a node needs them.
pub const MAX_DEVICE_TABLE: u64 = 2 << 20;

/// Why the shared tables can't be laid out. MSIs through the ITS are then
/// unavailable, with a notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// An entry size of 0 or past a page.
    EntrySize,
    /// The flat device table would pass 2 MiB, or the 256 pages `Size`
    /// counts.
    DeviceTableTooLarge { bytes: u64 },
    /// One page of the collection table can't hold a collection per core.
    CollectionTableTooSmall,
}

/// The shared tables' sizes, and where they lie in their piece (K38).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The tables, from the largest down, `(role, size bits)`: the order
    /// they are made in, so each lands aligned to its size with no gap
    /// after the first.
    tables: [(Role, u8); 3],
    n: usize,
    /// The device table's entries: the device IDs below this have one.
    pub device_entries: u64,
    /// The device table's pages, and the collection table's (0 if none).
    pub device_pages: u64,
    pub collection_pages: u64,
}

/// log2 of the smallest power of two at least `x`, `x` at least 1.
const fn ceil_log2(x: u64) -> u32 {
    if x <= 1 {
        0
    } else {
        64 - (x - 1).leading_zeros()
    }
}

/// Lays out the shared tables for an ITS of `typer` whose device and
/// collection base registers took `device` and `collection`, for device
/// IDs up to `largest_devid` (from the host bridges' `msi-map`) and `cores`
/// collections, one per core.
///
/// - The device table holds an entry for each device ID up to the largest,
///   capped at 2^`Devbits`, rounded up to a power of two of whole pages.
///   Its entry count is what that holds, again capped at 2^`Devbits`.
/// - The command queue is 64 KiB.
/// - The collection table is one page, made only where `GITS_TYPER.HCC` is
///   below the number of cores.
pub fn layout(
    typer: &Typer,
    device: Probed,
    collection: Probed,
    largest_devid: u32,
    cores: u32,
) -> Result<Layout, LayoutError> {
    let page = device.page.bytes();
    if device.entry_size == 0 || device.entry_size > page {
        return Err(LayoutError::EntrySize);
    }
    let cap = 1u64 << typer.dev_bits;
    let wanted = (largest_devid as u64 + 1).min(cap);
    let raw = wanted * device.entry_size;
    let bytes = 1u64 << ceil_log2(raw.div_ceil(page) * page);
    let device_pages = bytes / page;
    if bytes > MAX_DEVICE_TABLE || device_pages > MAX_BASER_PAGES {
        return Err(LayoutError::DeviceTableTooLarge { bytes });
    }
    let device_bits = bytes.trailing_zeros() as u8;
    let mut tables = [
        (Role::DeviceTable, device_bits),
        (Role::CommandQueue, QUEUE_BITS),
        (Role::CollectionTable, 0),
    ];
    let mut n = 2;
    let mut collection_pages = 0;
    if typer.needs_collection_table(cores) {
        let cpage = collection.page.bytes();
        if collection.entry_size == 0 || collection.entry_size > cpage {
            return Err(LayoutError::EntrySize);
        }
        if collection.entry_size * cores as u64 > cpage {
            return Err(LayoutError::CollectionTableTooSmall);
        }
        tables[2].1 = cpage.trailing_zeros() as u8;
        collection_pages = 1;
        n = 3;
    }
    // The largest first; a stable sort keeps the device table, the queue,
    // then the collection table among equals.
    let t = &mut tables[..n];
    for i in 1..t.len() {
        let mut j = i;
        while j > 0 && t[j - 1].1 < t[j].1 {
            t.swap(j - 1, j);
            j -= 1;
        }
    }
    Ok(Layout {
        tables,
        n,
        device_entries: (bytes / device.entry_size).min(cap),
        device_pages,
        collection_pages,
    })
}

impl Layout {
    /// The tables, in the order they are made, `(role, size bits)`.
    pub fn tables(&self) -> &[(Role, u8)] {
        &self.tables[..self.n]
    }

    /// The size in bits of `role`'s table, if it is made.
    pub fn bits(&self, role: Role) -> Option<u8> {
        self.tables().iter().find(|t| t.0 == role).map(|t| t.1)
    }

    /// The bytes of every table together.
    pub fn total(&self) -> u64 {
        self.tables().iter().map(|&(_, b)| 1u64 << b).sum()
    }

    /// The size in bits of the smallest piece that holds the tables, made
    /// from its start: what a refusal reports to the root server.
    pub fn need_bits(&self) -> u8 {
        self.need_bits_missing(|_| false)
    }

    /// [`need_bits`](Self::need_bits) for the tables `made` says aren't
    /// made yet. Powers of two from the largest down pack with no gap, so
    /// their total rounded up is enough.
    pub fn need_bits_missing(&self, made: impl Fn(Role) -> bool) -> u8 {
        let total: u64 = self
            .tables()
            .iter()
            .filter(|t| !made(t.0))
            .map(|&(_, b)| 1u64 << b)
            .sum();
        ceil_log2(total).max(12) as u8
    }

    /// Whether a piece of `size` bytes whose watermark is `watermark` holds
    /// the tables above it, each aligned to its size as a retype places it.
    pub fn fits(&self, watermark: u64, size: u64) -> bool {
        self.fits_missing(watermark, size, |_| false)
    }

    /// [`fits`](Self::fits) for the tables `made` says aren't made yet, in
    /// the order they are made.
    pub fn fits_missing(&self, watermark: u64, size: u64, made: impl Fn(Role) -> bool) -> bool {
        let mut at = watermark;
        for &(_, b) in self.tables().iter().filter(|t| !made(t.0)) {
            let s = 1u64 << b;
            let Some(start) = at.checked_next_multiple_of(s) else {
                return false;
            };
            let Some(end) = start.checked_add(s) else {
                return false;
            };
            at = end;
        }
        at <= size
    }
}

/// The value of a redistributor's field in `MAPC` and `SYNC` (bits 51:16
/// of the third word): its physical address bits 51:16 where `GITS_TYPER`
/// has `PTA`, else its processor number from `GICR_TYPER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdBase(u64);

impl RdBase {
    /// The field for a redistributor whose `RD_base` frame is at `rd_pa`
    /// and whose processor number is `processor`; `None` with `pta` if the
    /// address isn't aligned to 64 KiB or reaches past 2^52.
    pub const fn new(pta: bool, rd_pa: u64, processor: u16) -> Option<RdBase> {
        if pta {
            if rd_pa & 0xffff != 0 || rd_pa >> 52 != 0 {
                None
            } else {
                Some(RdBase(rd_pa >> 16))
            }
        } else {
            Some(RdBase(processor as u64))
        }
    }

    /// The field's value, below 2^36.
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// The commands' numbers (Arm IHI 0069, "ITS commands").
pub mod op {
    pub const INT: u8 = 0x03;
    pub const CLEAR: u8 = 0x04;
    pub const SYNC: u8 = 0x05;
    pub const MAPD: u8 = 0x08;
    pub const MAPC: u8 = 0x09;
    pub const MAPTI: u8 = 0x0a;
    pub const INV: u8 = 0x0c;
    pub const INVALL: u8 = 0x0d;
    pub const DISCARD: u8 = 0x0f;
}

/// Why a command can't be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// An interrupt translation table not aligned to 256 bytes, or past
    /// 2^52.
    Itt,
    /// A `MAPD` size: the event ID bits must be 1 to 32.
    Size,
}

/// One ITS command: four 64-bit words, as the queue holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command(pub [u64; 4]);

impl Command {
    /// The command's number, in the first word's bits 7:0.
    pub const fn op(&self) -> u8 {
        self.0[0] as u8
    }

    const fn with_device(op: u8, devid: u32) -> [u64; 4] {
        [(devid as u64) << 32 | op as u64, 0, 0, 0]
    }

    /// `MAPD`: maps device `devid` to its interrupt translation table at
    /// `itt`, of 2^`event_bits` events (`Size`, bits 4:0 of the second
    /// word, holds the bits less one), or unmaps it when `valid` is clear.
    pub const fn mapd(
        devid: u32,
        event_bits: u8,
        itt: u64,
        valid: bool,
    ) -> Result<Command, CommandError> {
        if itt & 0xff != 0 || itt >> 52 != 0 {
            return Err(CommandError::Itt);
        }
        if event_bits == 0 || event_bits > 32 {
            return Err(CommandError::Size);
        }
        let mut w = Command::with_device(op::MAPD, devid);
        w[1] = event_bits as u64 - 1;
        w[2] = (valid as u64) << 63 | itt;
        Ok(Command(w))
    }

    /// `MAPC`: maps collection `icid` to the redistributor `rd`, or unmaps
    /// it when `valid` is clear.
    pub const fn mapc(icid: u16, rd: RdBase, valid: bool) -> Command {
        Command([
            op::MAPC as u64,
            0,
            (valid as u64) << 63 | rd.0 << 16 | icid as u64,
            0,
        ])
    }

    /// `MAPTI`: maps event `event` of device `devid` to LPI `pintid`, in
    /// collection `icid`.
    pub const fn mapti(devid: u32, event: u32, pintid: u32, icid: u16) -> Command {
        let mut w = Command::with_device(op::MAPTI, devid);
        w[1] = (pintid as u64) << 32 | event as u64;
        w[2] = icid as u64;
        Command(w)
    }

    const fn event_command(op: u8, devid: u32, event: u32) -> Command {
        let mut w = Command::with_device(op, devid);
        w[1] = event as u64;
        Command(w)
    }

    /// `INV`: the redistributor rereads the event's LPI's property byte.
    pub const fn inv(devid: u32, event: u32) -> Command {
        Command::event_command(op::INV, devid, event)
    }

    /// `DISCARD`: drops the event's translation and its LPI's pending
    /// state.
    pub const fn discard(devid: u32, event: u32) -> Command {
        Command::event_command(op::DISCARD, devid, event)
    }

    /// `CLEAR`: clears the event's LPI's pending state.
    pub const fn clear(devid: u32, event: u32) -> Command {
        Command::event_command(op::CLEAR, devid, event)
    }

    /// `INT`: makes the event's LPI pending, as a device's write would. The
    /// test build's fallback only.
    pub const fn int(devid: u32, event: u32) -> Command {
        Command::event_command(op::INT, devid, event)
    }

    /// `INVALL`: the redistributor rereads every LPI of collection `icid`.
    pub const fn invall(icid: u16) -> Command {
        Command([op::INVALL as u64, 0, icid as u64, 0])
    }

    /// `SYNC`: the redistributor `rd` has finished every earlier command's
    /// effects once the ITS reads past this one.
    pub const fn sync(rd: RdBase) -> Command {
        Command([op::SYNC as u64, 0, rd.0 << 16, 0])
    }
}

/// A command queue's write offset, and its arithmetic. The offsets are in
/// bytes from the queue's start, multiples of 32 below its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queue {
    size: u64,
    write: u64,
}

impl Queue {
    /// A queue of `size` bytes, a power of two of at least 4 KiB, with its
    /// write offset at 0, as the kernel sets `GITS_CWRITER` at setup.
    pub const fn new(size: u64) -> Queue {
        Queue { size, write: 0 }
    }

    /// The offset the next command goes at.
    pub const fn write(&self) -> u64 {
        self.write
    }

    /// The offset after `off`, wrapping at the end.
    pub const fn next(&self, off: u64) -> u64 {
        (off + COMMAND_BYTES) % self.size
    }

    /// The commands that fit while the ITS reads at `read`: one slot
    /// always stays empty, so a queue whose read and write offsets are
    /// equal is empty, never full.
    pub const fn space(&self, read: u64) -> u64 {
        ((read % self.size) + self.size - self.write - COMMAND_BYTES) % self.size / COMMAND_BYTES
    }

    /// Takes the slot for one command, while the ITS reads at `read`:
    /// returns its offset, or `None` if the queue is full, a kernel bug,
    /// since every batch waits for its `SYNC` and so starts on an empty
    /// queue.
    pub fn push(&mut self, read: u64) -> Option<u64> {
        if self.space(read) == 0 {
            return None;
        }
        let at = self.write;
        self.write = self.next(at);
        Some(at)
    }

    /// Back to an empty queue at 0: the test build's restore after a
    /// failure (K39).
    pub fn reset(&mut self) {
        self.write = 0;
    }
}

/// What one read of `GITS_CREADR` says about a wait for the ITS to reach
/// `target`, the write offset after the batch's last `SYNC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStep {
    /// It has read every command of the batch.
    Done,
    /// A command failed with a memory error, and the queue stopped (K39).
    Stalled,
    /// Not yet.
    Pending,
}

/// One step of a wait (K39), from a value of `GITS_CREADR`.
pub const fn wait_step(creadr: u64, target: u64) -> WaitStep {
    if creadr & CREADR_STALLED != 0 {
        WaitStep::Stalled
    } else if creadr & OFFSET_MASK == target & OFFSET_MASK {
        WaitStep::Done
    } else {
        WaitStep::Pending
    }
}

/// The most MSIs one request asks for: it bounds every command batch and a
/// device's finish step (C13b).
pub const MAX_MSIS: u32 = 64;
/// A device object's header, before its interrupt translation table, which
/// it aligns to the 256 bytes `MAPD` needs.
pub const DEVICE_HEADER: u64 = 256;
/// The smallest and largest device objects, in bits: 512 bytes to 4 KiB.
pub const MIN_DEVICE_BITS: u8 = 9;
pub const MAX_DEVICE_BITS: u8 = 12;

/// The commands of each batch, for `events` events over `cores` target
/// cores: a request's first (`MAPD`, then a `MAPTI` and a `CLEAR` per
/// event, then a `SYNC` per core) and second (an `INV` per event, then a
/// `SYNC` per core); a device's teardown (a `DISCARD` per event, `MAPD`,
/// then a `SYNC` per core); and the setup's (a `MAPC` and an `INVALL` per
/// core, then a `SYNC` per core).
pub const fn alloc_first_batch(events: u64, cores: u64) -> u64 {
    1 + 2 * events + cores
}
pub const fn alloc_second_batch(events: u64, cores: u64) -> u64 {
    events + cores
}
pub const fn teardown_batch(events: u64, cores: u64) -> u64 {
    events + 1 + cores
}
pub const fn setup_batch(cores: u64) -> u64 {
    3 * cores
}

/// Why a request's device can't be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// A count of 0, or past [`MAX_MSIS`].
    Count,
    /// More events than the ITS's event ID bits allow.
    Events,
    /// The device object would pass 4 KiB.
    TooBig,
}

/// The event ID bits of a device with `count` events: log2 of the count
/// rounded up to a power of two, at least 1 (two events), since `MAPD`'s
/// `Size` is the bits less one. So 6 for 64 events, and 1 for one.
pub const fn event_bits(count: u32) -> u8 {
    let c = if count < 2 { 2 } else { count };
    ceil_log2(c as u64) as u8
}

/// The size in bits of the device object for `count` events under `typer`:
/// the 256-byte header, then 2^[`event_bits`] entries of
/// `ITT_entry_size` bytes, rounded up to a power of two, at least 512 bytes.
pub const fn device_object_bits(count: u32, typer: &Typer) -> Result<u8, DeviceError> {
    if count == 0 || count > MAX_MSIS {
        return Err(DeviceError::Count);
    }
    let m = event_bits(count);
    if m > typer.id_bits {
        return Err(DeviceError::Events);
    }
    let total = DEVICE_HEADER + (1u64 << m) * typer.itt_entry_size as u64;
    let bits = ceil_log2(total) as u8;
    let bits = if bits < MIN_DEVICE_BITS {
        MIN_DEVICE_BITS
    } else {
        bits
    };
    if bits > MAX_DEVICE_BITS {
        return Err(DeviceError::TooBig);
    }
    Ok(bits)
}

/// Whether a device ID has an entry in a device table of `entries` entries:
/// a command never names a device past the table (K38).
pub const fn devid_ok(devid: u32, entries: u64) -> bool {
    (devid as u64) < entries
}

/// An ITS device object's header (C13b): the first [`DeviceHeader::WORDS`]
/// words of its [`DEVICE_HEADER`] bytes, which the kernel alone reads and
/// writes. The rest of the header is zero, and the interrupt translation
/// table follows it.
///
/// | Word | Contents |
/// |---|---|
/// | 0 | [`DEVICE_MAGIC`] |
/// | 1 | The device ID (bits 31:0) and the requester ID (63:32) |
/// | 2 | The event count (31:0) and the first LPI's INTID (63:32) |
/// | 3 | The core set (7:0), mapped (bit 8), the event ID bits (23:16) |
/// | 4 | The events with a live or dying handler, a bit each |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceHeader {
    pub devid: u32,
    /// The PCIe requester ID the request named (`crate::msi::Rid::word`).
    pub rid: u32,
    /// The events, 1 to [`MAX_MSIS`]: event IDs 0 to count - 1.
    pub count: u32,
    /// Event e's LPI is `lpi_base + e`.
    pub lpi_base: u32,
    /// Bit i for core i: event e targets the (e mod k)-th of its k cores.
    pub cores: u8,
    /// `MAPD` with V set has completed, and no `MAPD` with V clear since.
    pub mapped: bool,
    /// `MAPD`'s size: the device's table holds 2^`event_bits` events.
    pub event_bits: u8,
    /// Bit e: event e has a handler that isn't finished.
    pub events: u64,
}

/// A device object's first word: "ASPISITS", little-endian. A header
/// without it is a kernel bug.
pub const DEVICE_MAGIC: u64 = u64::from_le_bytes(*b"ASPISITS");

impl DeviceHeader {
    /// The words the header takes.
    pub const WORDS: usize = 5;

    pub const fn encode(&self) -> [u64; Self::WORDS] {
        [
            DEVICE_MAGIC,
            self.devid as u64 | (self.rid as u64) << 32,
            self.count as u64 | (self.lpi_base as u64) << 32,
            self.cores as u64 | (self.mapped as u64) << 8 | (self.event_bits as u64) << 16,
            self.events,
        ]
    }

    /// The header the words hold, or `None` for a word no header encodes:
    /// a wrong magic word, a bit no field owns, a count of 0 or past
    /// [`MAX_MSIS`], more event ID bits than 32, or an event bit at or past
    /// the count.
    pub const fn decode(w: [u64; Self::WORDS]) -> Option<DeviceHeader> {
        if w[0] != DEVICE_MAGIC || w[3] & !0x00ff_01ff != 0 {
            return None;
        }
        let count = w[2] as u32;
        let event_bits = (w[3] >> 16) as u8;
        if count == 0 || count > MAX_MSIS || event_bits > 32 {
            return None;
        }
        if count < 64 && w[4] >> count != 0 {
            return None;
        }
        Some(DeviceHeader {
            devid: w[1] as u32,
            rid: (w[1] >> 32) as u32,
            count,
            lpi_base: (w[2] >> 32) as u32,
            cores: w[3] as u8,
            mapped: w[3] & 1 << 8 != 0,
            event_bits,
            events: w[4],
        })
    }

    /// Whether event `e` has a handler that isn't finished.
    pub const fn has_event(&self, e: u32) -> bool {
        e < 64 && self.events & 1 << e != 0
    }
}

/// The interrupt table's header pages, where there is an ITS (C13b;
/// kernel specification, "Boot memory"):
///
/// | Offset | Contents |
/// |---|---|
/// | 0x000 | Four capability slots: the command queue, the device table, the collection table, and one unused |
/// | 0x100 | The LPI bitmap, a bit per LPI the kernel took ([`crate::lpi::BITMAP_WORDS`] words) |
/// | 0x500 | The mapped devices' bitmap, a bit per device-table entry |
pub mod header {
    /// The slot of the ITS table of each role: the role's code times 32.
    pub const SLOTS: u64 = 0x000;
    pub const LPI_BITMAP: u64 = 0x100;
    pub const DEVICE_BITMAP: u64 = 0x500;

    // The LPI bitmap fits between its offset and the next.
    const _: () = assert!(LPI_BITMAP + crate::lpi::BITMAP_WORDS as u64 * 8 <= DEVICE_BITMAP);

    /// The header's bytes for a device table of `device_entries` entries:
    /// the mapped devices' bitmap ends it, in whole words.
    pub const fn bytes(device_entries: u64) -> u64 {
        DEVICE_BITMAP + device_entries.div_ceil(64) * 8
    }
}

impl Role {
    /// The role's slot index in the header: 0 the command queue, 1 the
    /// device table, 2 the collection table.
    pub const fn slot(self) -> u64 {
        match self {
            Role::CommandQueue => 0,
            Role::DeviceTable => 1,
            Role::CollectionTable => 2,
        }
    }
}
