// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot information the stub hands the kernel (ADR 0041, rules 2 and 3).
//!
//! A header is followed by tagged records. Each record has a 32-bit type and
//! a 32-bit length that counts its own 8-byte header, then its payload,
//! padded to 8 bytes. Integers are little-endian: this is an in-memory
//! structure between two programs on one processor, not a message.
//!
//! A reader skips record types it doesn't know, unless the type has its top
//! bit set ([`CRITICAL`]), in which case it must refuse to boot.
//!
//! This crate is shared by the stub, which writes the structure with
//! [`Writer`], and the kernel, which reads it with [`BootInfo::parse`].
//! Neither side allocates, and parsing never panics on malformed input.
//!
//! The `elf` feature adds [`root`], which makes the root server's record
//! from an `aspis-elf` load plan, with the stub's refusals (kernel
//! specification K80). Only the stub turns it on: the kernel parses no ELF.

#![no_std]

#[cfg(feature = "elf")]
pub mod root;

/// `ASPISBI\0`.
pub const MAGIC: [u8; 8] = *b"ASPISBI\0";
/// A new record type, memory type or way to start the stub is a minor version; changing a
/// record's meaning is a major one (ADR 0041, rule 2).
pub const VERSION_MAJOR: u16 = 1;
/// 1.0 (M1); 1.1 (C17b) adds record type 11, the root server image, and memory type 12;
/// 1.2 (C70) adds record type 12, the kernel symbols; 1.3 (C73) adds record type 13, the
/// panic region, and memory type 13; 1.4 (C22) adds record type 14, the pages with keys,
/// and memory type 14; 1.5 adds [`start::NO_UEFI`]; 1.6 adds record type 15, the system
/// that was started.
pub const VERSION_MINOR: u16 = 6;
/// The header's length in bytes.
pub const HEADER_LEN: usize = 32;
/// A record type with this bit set must be understood, or the kernel refuses to boot.
pub const CRITICAL: u32 = 1 << 31;

/// Record types (ADR 0041, rule 3).
pub mod kind {
    pub const COMMAND_LINE: u32 = 1;
    pub const MEMORY_MAP: u32 = 2;
    pub const DEVICE_TREE: u32 = 3;
    pub const ACPI: u32 = 4;
    pub const FRAMEBUFFER: u32 = 5;
    pub const INITIAL_IMAGE: u32 = 6;
    pub const SEED: u32 = 7;
    pub const KERNEL_PLACEMENT: u32 = 8;
    pub const STUB: u32 = 9;
    /// Reserved for measured boot (C64). Not written yet.
    pub const TPM_EVENT_LOG: u32 = 10;
    /// The root server's image ([`RootServerImage`]): where the stub
    /// placed the initial image's `root-server` entry (K80). Not
    /// critical: a kernel that doesn't know it starts no root server.
    pub const ROOT_SERVER_IMAGE: u32 = 11;
    /// The kernel's panic symbol table ([`KernelSymbols`](super::KernelSymbols)):
    /// where the stub copied it, and the kernel's build ID (ADR 0061, rule
    /// 2; kernel specification K68). Not critical: a kernel that doesn't
    /// know it prints a panic's frames as offsets alone.
    pub const KERNEL_SYMBOLS: u32 = 12;
    /// The panic region ([`PanicRegion`](super::PanicRegion)): pages at a
    /// fixed place that keep what they hold across a reset (ADR 0082, rule
    /// 8; K93). Not critical: a kernel that doesn't know it never uses the
    /// pages, whose memory type it doesn't know either.
    pub const PANIC_REGION: u32 = 13;
    /// The pages with keys ([`BootKeys`](super::BootKeys)). Not critical: a
    /// kernel that doesn't know it never uses the pages, whose memory type
    /// it doesn't know either, and what needs a key doesn't start.
    pub const BOOT_KEYS: u32 = 14;
    /// Which of the installed systems this is
    /// ([`StartedSystem`](super::StartedSystem)). Not critical: whoever doesn't
    /// know it keeps no system.
    pub const STARTED_SYSTEM: u32 = 15;
}

/// ASPIS memory types in the memory map (ADR 0041, rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum MemoryType {
    Usable = 1,
    /// Includes UEFI runtime regions, which ASPIS never uses (ADR 0039, rule 2).
    FirmwareReserved = 2,
    AcpiReclaimable = 3,
    AcpiNonVolatile = 4,
    Mmio = 5,
    KernelImage = 6,
    InitialImage = 7,
    /// The boot information itself, and the device tree copy it points to.
    BootInformation = 8,
    Framebuffer = 9,
    Seed = 10,
    /// Memory the firmware reported as unusable or persistent.
    Unusable = 11,
    /// The pages the stub copied the root server into (K80): never usable
    /// memory, since the root server's image object owns them.
    RootServerImage = 12,
    /// The panic region: never usable memory, so nothing clears it.
    PanicRegion = 13,
    /// A page with a key: never usable memory, and the kernel never maps it.
    BootKeys = 14,
}

impl MemoryType {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::Usable,
            2 => Self::FirmwareReserved,
            3 => Self::AcpiReclaimable,
            4 => Self::AcpiNonVolatile,
            5 => Self::Mmio,
            6 => Self::KernelImage,
            7 => Self::InitialImage,
            8 => Self::BootInformation,
            9 => Self::Framebuffer,
            10 => Self::Seed,
            11 => Self::Unusable,
            12 => Self::RootServerImage,
            13 => Self::PanicRegion,
            14 => Self::BootKeys,
            _ => return None,
        })
    }
}

/// The size of a page in the memory map's `pages` field.
pub const PAGE_SIZE: u64 = 4096;

/// One range of the memory map: 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRange {
    pub base: u64,
    pub pages: u64,
    pub kind: u32,
    pub uefi_type: u32,
    pub uefi_attributes: u64,
}

impl MemoryRange {
    pub const LEN: usize = 32;

    pub fn memory_type(&self) -> Option<MemoryType> {
        MemoryType::from_u32(self.kind)
    }

    pub fn end(&self) -> Option<u64> {
        self.pages
            .checked_mul(PAGE_SIZE)
            .and_then(|len| self.base.checked_add(len))
    }

    pub fn write(&self, out: &mut [u8; Self::LEN]) {
        out[0..8].copy_from_slice(&self.base.to_le_bytes());
        out[8..16].copy_from_slice(&self.pages.to_le_bytes());
        out[16..20].copy_from_slice(&self.kind.to_le_bytes());
        out[20..24].copy_from_slice(&self.uefi_type.to_le_bytes());
        out[24..32].copy_from_slice(&self.uefi_attributes.to_le_bytes());
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            base: u64_at(b, 0)?,
            pages: u64_at(b, 8)?,
            kind: u32_at(b, 16)?,
            uefi_type: u32_at(b, 20)?,
            uefi_attributes: u64_at(b, 24)?,
        })
    }
}

/// Pixel formats of the linear framebuffer.
pub mod pixel_format {
    /// Bytes in memory are blue, green, red, reserved (UEFI `PixelBlueGreenRedReserved8BitPerColor`).
    pub const BGRX8888: u32 = 1;
    /// Bytes in memory are red, green, blue, reserved (UEFI `PixelRedGreenBlueReserved8BitPerColor`).
    pub const RGBX8888: u32 = 2;
    /// 32 bits per pixel, described by the masks.
    pub const BITMASK: u32 = 3;
}

/// The linear framebuffer (ADR 0009, rule 2): 48 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Pixels per scan line.
    pub stride: u32,
    pub format: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
}

impl Framebuffer {
    pub const LEN: usize = 48;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.base.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        let words = [
            self.width,
            self.height,
            self.stride,
            self.format,
            self.red_mask,
            self.green_mask,
            self.blue_mask,
            self.reserved_mask,
        ];
        for (i, w) in words.iter().enumerate() {
            b[16 + 4 * i..20 + 4 * i].copy_from_slice(&w.to_le_bytes());
        }
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            base: u64_at(b, 0)?,
            size: u64_at(b, 8)?,
            width: u32_at(b, 16)?,
            height: u32_at(b, 20)?,
            stride: u32_at(b, 24)?,
            format: u32_at(b, 28)?,
            red_mask: u32_at(b, 32)?,
            green_mask: u32_at(b, 36)?,
            blue_mask: u32_at(b, 40)?,
            reserved_mask: u32_at(b, 44)?,
        })
    }
}

/// What the stub found when it checked the initial image (ADR 0040, rule 4).
pub mod initfs_check {
    /// The image's SHA-512 matched the digest in `aspis.efi`.
    pub const MATCHED: u32 = 1;
    /// A test build waived the check (ADR 0036, rule 6).
    pub const WAIVED: u32 = 2;
}

/// The initial image: 88 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialImage {
    pub base: u64,
    pub size: u64,
    pub digest: [u8; 64],
    pub check: u32,
}

impl InitialImage {
    pub const LEN: usize = 88;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.base.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b[16..80].copy_from_slice(&self.digest);
        b[80..84].copy_from_slice(&self.check.to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        let mut digest = [0u8; 64];
        digest.copy_from_slice(b.get(16..80)?);
        Some(Self {
            base: u64_at(b, 0)?,
            size: u64_at(b, 8)?,
            digest,
            check: u32_at(b, 80)?,
        })
    }
}

/// Where the seed came from.
pub mod seed_source {
    pub const EFI_RNG_PROTOCOL: u32 = 1;
}

/// The seed's page (ADR 0041, rule 4): 16 bytes. The kernel never reads the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seed {
    pub address: u64,
    pub length: u32,
    pub source: u32,
}

impl Seed {
    pub const LEN: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.address.to_le_bytes());
        b[8..12].copy_from_slice(&self.length.to_le_bytes());
        b[12..16].copy_from_slice(&self.source.to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            address: u64_at(b, 0)?,
            length: u32_at(b, 8)?,
            source: u32_at(b, 12)?,
        })
    }
}

/// The panic region (ADR 0082, rule 8): 16 bytes. The stub took these pages
/// and neither cleared nor read them. The first `aspis_panic_record`'s
/// `REGION_BYTES` are the panic records' pages. What lies behind them, if
/// the region is larger, is for others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicRegion {
    pub address: u64,
    pub size: u64,
}

impl PanicRegion {
    pub const LEN: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.address.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            address: u64_at(b, 0)?,
            size: u64_at(b, 8)?,
        })
    }
}

/// The pages with keys that the stub hands over: 16 bytes. Each is one page
/// of memory of [`MemoryType::BootKeys`], for one server, and the kernel
/// passes it on unread. What is in it is between the stub and that server
/// (`aspis_seal::disk` and `aspis_seal::slot`).
///
/// In the record an address of 0 says that there is no such page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootKeys {
    /// The page with the disk's key, for the storage server.
    pub disk: Option<u64>,
    /// The page with the key of the genesis slot, for the key service. It is
    /// absent if the initial image has no key service, and never there without
    /// the other one.
    pub slot: Option<u64>,
}

impl BootKeys {
    pub const LEN: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.disk.unwrap_or(0).to_le_bytes());
        b[8..16].copy_from_slice(&self.slot.unwrap_or(0).to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        let address = |at| Some(Some(u64_at(b, at)?).filter(|&a| a != 0));
        Some(Self {
            disk: address(0)?,
            slot: address(8)?,
        })
    }
}

/// Which of the installed systems this is, on a machine whose own bootloader
/// chooses one (ADR 0111, rule 8): 8 bytes.
///
/// | Offset | Size | Field |
/// |---:|---:|---|
/// | 0 | 4 | `partition` |
/// | 4 | 4 | `once`: 0 or 1 |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartedSystem {
    /// The partition that it came from, as the bootloader counts them.
    pub partition: u32,
    /// It was asked for this one start alone: the next one is of the system that
    /// is the normal one. **The partition may be another than the one asked for,**
    /// if that couldn't start.
    pub once: bool,
}

impl StartedSystem {
    pub const LEN: usize = 8;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..4].copy_from_slice(&self.partition.to_le_bytes());
        b[4..8].copy_from_slice(&u32::from(self.once).to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            partition: u32_at(b, 0)?,
            once: match u32_at(b, 4)? {
                0 => false,
                1 => true,
                _ => return None,
            },
        })
    }
}

/// Where the stub placed the kernel (ADR 0035, rules 3 and 4): 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelPlacement {
    pub physical_base: u64,
    pub virtual_base: u64,
    /// The virtual base minus the address the kernel was linked at.
    pub slide: u64,
    /// The size of the loaded image, in bytes.
    pub size: u64,
}

impl KernelPlacement {
    pub const LEN: usize = 32;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.physical_base.to_le_bytes());
        b[8..16].copy_from_slice(&self.virtual_base.to_le_bytes());
        b[16..24].copy_from_slice(&self.slide.to_le_bytes());
        b[24..32].copy_from_slice(&self.size.to_le_bytes());
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        Some(Self {
            physical_base: u64_at(b, 0)?,
            virtual_base: u64_at(b, 8)?,
            slide: u64_at(b, 16)?,
            size: u64_at(b, 24)?,
        })
    }
}

/// Kinds of the kernel's build ID, in [`KernelSymbols::id_kind`].
pub mod build_id_kind {
    /// The SHA3-256 digest of the kernel's ELF file, `kernel.elf` (ADR
    /// 0003, rule 3; ADR 0061, rule 2).
    pub const SHA3_256: u16 = 1;
}

/// The kernel symbols record (C70): the panic symbol table the stub copied
/// from its `.ksyms` section into the kernel image's allocation, right
/// after the kernel's span, and the kernel's build ID. 56 bytes: the
/// table's physical address and size, the build ID's kind and length, 4
/// reserved bytes, zero, and the build ID. The kernel checks the range
/// and the table before it uses either (kernel specification, "The panic
/// symbol table").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelSymbols {
    /// The table's physical address: page-aligned, inside the range the
    /// memory map types as the kernel image.
    pub phys: u64,
    /// The table's size in bytes, at most [`KernelSymbols::MAX_SIZE`].
    pub size: u64,
    /// The build ID's kind ([`build_id_kind`]).
    pub id_kind: u16,
    /// The build ID's length in bytes: 32 for SHA3-256.
    pub id_len: u16,
    /// The build ID.
    pub id: [u8; 32],
}

/// Why the kernel symbols record is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelSymbolsError {
    /// The payload is shorter than [`KernelSymbols::LEN`].
    Length,
    /// The reserved bytes aren't zero.
    Reserved,
    /// A build ID of a kind this reader doesn't know, or a length other
    /// than that kind's.
    BuildId,
}

impl KernelSymbols {
    pub const LEN: usize = 56;
    /// The largest table the record may describe: 1 MiB. A test build's
    /// table is about 190 KiB at C70, a production build's about 75 KiB.
    pub const MAX_SIZE: u64 = 1 << 20;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.phys.to_le_bytes());
        b[8..16].copy_from_slice(&self.size.to_le_bytes());
        b[16..18].copy_from_slice(&self.id_kind.to_le_bytes());
        b[18..20].copy_from_slice(&self.id_len.to_le_bytes());
        b[24..56].copy_from_slice(&self.id);
        b
    }

    /// Reads the record's framing: its length, the reserved bytes, and a
    /// build ID of the one known kind. The caller checks the range and the
    /// table.
    pub fn read(p: &[u8]) -> Result<Self, KernelSymbolsError> {
        let bad = KernelSymbolsError::Length;
        let r = Self {
            phys: u64_at(p, 0).ok_or(bad)?,
            size: u64_at(p, 8).ok_or(bad)?,
            id_kind: u16_at(p, 16).ok_or(bad)?,
            id_len: u16_at(p, 18).ok_or(bad)?,
            id: p.get(24..56).and_then(|s| s.try_into().ok()).ok_or(bad)?,
        };
        if u32_at(p, 20) != Some(0) {
            return Err(KernelSymbolsError::Reserved);
        }
        if r.id_kind != build_id_kind::SHA3_256 || r.id_len != 32 {
            return Err(KernelSymbolsError::BuildId);
        }
        Ok(r)
    }
}

/// How the stub was started.
pub mod start {
    /// GRUB's `linux` command, which served the initial image through `LoadFile2`.
    pub const GRUB_LINUX: u32 = 1;
    /// `chainloader` or the firmware's boot manager; the stub read the image itself.
    pub const CHAINLOADER_OR_DIRECT: u32 = 2;
    /// Firmware without UEFI, which loaded the initial image too (`boot/rpi4`).
    pub const NO_UEFI: u32 = 3;
}

/// The stub and the firmware it ran under: 80 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    /// Major version in the high 16 bits, minor in the low 16.
    pub version: u32,
    pub start: u32,
    /// The exception level the firmware entered the stub at: 1 or 2.
    pub entered_el: u32,
    pub firmware_revision: u32,
    /// The firmware vendor, ASCII, zero-padded.
    pub firmware_vendor: [u8; 64],
}

impl Stub {
    pub const LEN: usize = 80;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..8].copy_from_slice(&self.start.to_le_bytes());
        b[8..12].copy_from_slice(&self.entered_el.to_le_bytes());
        b[12..16].copy_from_slice(&self.firmware_revision.to_le_bytes());
        b[16..80].copy_from_slice(&self.firmware_vendor);
        b
    }

    fn read(b: &[u8]) -> Option<Self> {
        let mut firmware_vendor = [0u8; 64];
        firmware_vendor.copy_from_slice(b.get(16..80)?);
        Some(Self {
            version: u32_at(b, 0)?,
            start: u32_at(b, 4)?,
            entered_el: u32_at(b, 8)?,
            firmware_revision: u32_at(b, 12)?,
            firmware_vendor,
        })
    }

    /// The vendor string up to its first zero byte, if it is ASCII.
    pub fn vendor(&self) -> &str {
        let end = self
            .firmware_vendor
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.firmware_vendor.len());
        core::str::from_utf8(&self.firmware_vendor[..end]).unwrap_or("?")
    }
}

/// The root server's load bias until C78 randomizes it: the virtual base
/// the stub relocates the root server for, 4 MiB, everything below it
/// unmapped (K80; ADR 0041, rule 3). The kernel checks that it equals the
/// spawners' default program base.
pub const ROOT_SERVER_BASE: u64 = 0x40_0000;

/// The root server's stack, which the kernel always gives it: the
/// spawners' default (K65). The stub refuses a root server whose
/// `PT_GNU_STACK` asks for more.
pub const ROOT_SERVER_STACK: u64 = 256 << 10;

/// A root server segment's rights, in [`RootSegment::flags`]. These are
/// the record's own bits, not ELF's `PF_*`.
pub mod segment_flags {
    pub const R: u32 = 1;
    pub const W: u32 = 2;
    pub const X: u32 = 4;
}

/// One segment of the root server's image: 32 bytes. The pages
/// `[phys, phys + size)` hold it, and it is mapped at `base + offset`.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 8 | `phys` |
/// | 8 | 8 | `offset` |
/// | 16 | 8 | `size` |
/// | 24 | 4 | `flags`, [`segment_flags`] |
/// | 28 | 4 | Reserved, 0: a reader refuses any other value |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootSegment {
    /// Its physical address, page-aligned.
    pub phys: u64,
    /// Its virtual address, as an offset from the record's base;
    /// page-aligned.
    pub offset: u64,
    /// Its size, a nonzero multiple of 4096.
    pub size: u64,
    /// Its rights: [`segment_flags`].
    pub flags: u32,
}

impl RootSegment {
    pub const LEN: usize = 32;

    fn write(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.phys.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.size.to_le_bytes());
        out[24..28].copy_from_slice(&self.flags.to_le_bytes());
        out[28..32].fill(0);
    }

    fn read(b: &[u8]) -> Result<Self, RootServerError> {
        let short = RootServerError::Length;
        if u32_at(b, 28).ok_or(short)? != 0 {
            return Err(RootServerError::Reserved);
        }
        Ok(Self {
            phys: u64_at(b, 0).ok_or(short)?,
            offset: u64_at(b, 8).ok_or(short)?,
            size: u64_at(b, 16).ok_or(short)?,
            flags: u32_at(b, 24).ok_or(short)?,
        })
    }

    /// Whether `[at, at + len)` lies inside the segment's offsets.
    fn holds(&self, at: u64, len: u64) -> bool {
        match (at.checked_add(len), self.offset.checked_add(self.size)) {
            (Some(end), Some(top)) => at >= self.offset && end <= top,
            _ => false,
        }
    }
}

/// Why a root server record is malformed. [`RootServerError::field`]
/// names what is wrong; the kernel panics with it, since the boot
/// information is trusted (ADR 0068, rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootServerError {
    /// The payload isn't 32 bytes plus 32 per segment.
    Length,
    /// No segment, or more than [`RootServerImage::MAX_SEGMENTS`].
    Count,
    /// A segment's reserved word isn't 0.
    Reserved,
    /// The base is 0 or not page-aligned.
    Base,
    /// The program headers' entry size isn't 56.
    PhEntSize,
    /// No program header, or more than [`RootServerImage::MAX_PHNUM`].
    PhNum,
    /// A segment's offset or physical address isn't page-aligned, or its
    /// size is 0 or not a multiple of 4096.
    SegmentAlignment,
    /// A segment ends past the limit the caller gives, or its end
    /// overflows.
    Limit,
    /// The segments aren't sorted by offset, or two share a page.
    Order,
    /// A segment isn't readable, is writable and executable, or has a
    /// flag bit the record doesn't define (ADR 0048, rule 6).
    Rights,
    /// The segments aren't one contiguous allocation: their physical
    /// addresses don't step as their offsets do.
    Discontiguous,
    /// The entry point isn't 4-aligned inside an executable segment.
    Entry,
    /// The program headers aren't inside a read-only segment.
    Phdrs,
}

impl RootServerError {
    /// What is wrong, as the record's field.
    pub fn field(self) -> &'static str {
        match self {
            Self::Length => "the record's length",
            Self::Count => "the segment count",
            Self::Reserved => "a segment's reserved word",
            Self::Base => "the base",
            Self::PhEntSize => "the program headers' entry size",
            Self::PhNum => "the program header count",
            Self::SegmentAlignment => "a segment's alignment or size",
            Self::Limit => "a segment's end",
            Self::Order => "the segments' order",
            Self::Rights => "a segment's flags",
            Self::Discontiguous => "the segments' physical addresses",
            Self::Entry => "the entry point",
            Self::Phdrs => "the program headers' place",
        }
    }
}

impl core::fmt::Display for RootServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "bad root server record: {}", self.field())
    }
}

/// The root server's image (ADR 0041, rule 3; kernel specification K80):
/// 32 bytes, then 32 per segment.
///
/// | Offset | Size | Field |
/// |---:|---:|---|
/// | 0 | 8 | `base`: the load bias the stub relocated it for |
/// | 8 | 8 | `entry`: the entry point, an offset from `base` |
/// | 16 | 8 | `phdrs`: the program headers' address, an offset from `base` |
/// | 24 | 2 | `phentsize`: 56 |
/// | 26 | 2 | `phnum`: 1 to 32 |
/// | 28 | 4 | the segment count, 1 to 32 |
/// | 32 + 32i | 32 | segment `i`: [`RootSegment`] |
///
/// The segments lie in one allocation of memory type
/// [`MemoryType::RootServerImage`], sorted by offset, page-aligned, with
/// RELRO's pages a read-only segment of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootServerImage {
    pub base: u64,
    pub entry: u64,
    pub phdrs: u64,
    pub phentsize: u16,
    pub phnum: u16,
    count: usize,
    segments: [RootSegment; Self::MAX_SEGMENTS],
}

impl RootServerImage {
    /// The fixed part's length.
    pub const LEN: usize = 32;
    /// One segment's length.
    pub const SEGMENT_LEN: usize = RootSegment::LEN;
    /// At most this many segments: 16 `PT_LOAD`s, and RELRO's split can
    /// cut a writable one in three.
    pub const MAX_SEGMENTS: usize = 32;
    /// The longest payload.
    pub const MAX_LEN: usize = Self::LEN + Self::SEGMENT_LEN * Self::MAX_SEGMENTS;
    /// The program headers' entry size, ELF64's.
    pub const PHENTSIZE: u16 = 56;
    /// At most this many program headers, `aspis-elf`'s bound.
    pub const MAX_PHNUM: u16 = 32;

    /// A record with no segments yet.
    pub const fn new(base: u64, entry: u64, phdrs: u64, phentsize: u16, phnum: u16) -> Self {
        Self {
            base,
            entry,
            phdrs,
            phentsize,
            phnum,
            count: 0,
            segments: [RootSegment {
                phys: 0,
                offset: 0,
                size: 0,
                flags: 0,
            }; Self::MAX_SEGMENTS],
        }
    }

    /// Appends a segment, or `Full` past [`Self::MAX_SEGMENTS`].
    pub fn push(&mut self, s: RootSegment) -> Result<(), Full> {
        let slot = self.segments.get_mut(self.count).ok_or(Full)?;
        *slot = s;
        self.count += 1;
        Ok(())
    }

    /// The segments, in order.
    pub fn segments(&self) -> &[RootSegment] {
        &self.segments[..self.count]
    }

    /// The physical pages the segments span, `[first's phys, last's end)`,
    /// or `None` with no segment or on overflow.
    pub fn phys_span(&self) -> Option<(u64, u64)> {
        let (first, last) = (self.segments().first()?, self.segments().last()?);
        Some((first.phys, last.phys.checked_add(last.size)?))
    }

    /// Writes the payload into `out` and returns its length.
    pub fn write(&self, out: &mut [u8; Self::MAX_LEN]) -> usize {
        out.fill(0);
        out[0..8].copy_from_slice(&self.base.to_le_bytes());
        out[8..16].copy_from_slice(&self.entry.to_le_bytes());
        out[16..24].copy_from_slice(&self.phdrs.to_le_bytes());
        out[24..26].copy_from_slice(&self.phentsize.to_le_bytes());
        out[26..28].copy_from_slice(&self.phnum.to_le_bytes());
        out[28..32].copy_from_slice(&(self.count as u32).to_le_bytes());
        for (i, s) in self.segments().iter().enumerate() {
            let at = Self::LEN + i * Self::SEGMENT_LEN;
            s.write(&mut out[at..at + Self::SEGMENT_LEN]);
        }
        Self::LEN + self.count * Self::SEGMENT_LEN
    }

    /// Reads a payload, checking its framing: the length, the segment
    /// count and the reserved words. [`Self::check`] checks the rest.
    pub fn read(p: &[u8]) -> Result<Self, RootServerError> {
        let short = RootServerError::Length;
        let count = u32_at(p, 28).ok_or(short)? as usize;
        if count == 0 || count > Self::MAX_SEGMENTS {
            return Err(RootServerError::Count);
        }
        if p.len() != Self::LEN + count * Self::SEGMENT_LEN {
            return Err(short);
        }
        let mut r = Self::new(
            u64_at(p, 0).ok_or(short)?,
            u64_at(p, 8).ok_or(short)?,
            u64_at(p, 16).ok_or(short)?,
            u16_at(p, 24).ok_or(short)?,
            u16_at(p, 26).ok_or(short)?,
        );
        for i in 0..count {
            let at = Self::LEN + i * Self::SEGMENT_LEN;
            let seg = RootSegment::read(p.get(at..at + Self::SEGMENT_LEN).ok_or(short)?)?;
            r.push(seg).map_err(|_| RootServerError::Count)?;
        }
        Ok(r)
    }

    /// Checks what the record means, short of the memory map (ADR 0041,
    /// rule 3; K80): the base nonzero and page-aligned; the program
    /// headers' shape; every segment page-aligned, nonzero, readable,
    /// never writable and executable, ending at most at `limit` once the
    /// base is added; the segments sorted, sharing no page, and one
    /// contiguous allocation; the entry point in an executable segment;
    /// and the program headers in a read-only one. The kernel adds the
    /// memory map's checks.
    pub fn check(&self, limit: u64) -> Result<(), RootServerError> {
        use RootServerError as E;
        let page = PAGE_SIZE - 1;
        if self.base == 0 || self.base & page != 0 {
            return Err(E::Base);
        }
        if self.phentsize != Self::PHENTSIZE {
            return Err(E::PhEntSize);
        }
        if self.phnum == 0 || self.phnum > Self::MAX_PHNUM {
            return Err(E::PhNum);
        }
        let segs = self.segments();
        let first = segs.first().ok_or(E::Count)?;
        let mut prev_end: Option<u64> = None;
        for s in segs {
            if s.offset & page != 0 || s.phys & page != 0 || s.size == 0 || s.size & page != 0 {
                return Err(E::SegmentAlignment);
            }
            let end = s.offset.checked_add(s.size).ok_or(E::Limit)?;
            let top = self.base.checked_add(end).ok_or(E::Limit)?;
            if top > limit {
                return Err(E::Limit);
            }
            if prev_end.is_some_and(|p| s.offset < p) {
                return Err(E::Order);
            }
            prev_end = Some(end);
            let rw_x = segment_flags::W | segment_flags::X;
            if s.flags & segment_flags::R == 0
                || s.flags & rw_x == rw_x
                || s.flags & !(segment_flags::R | rw_x) != 0
            {
                return Err(E::Rights);
            }
            // One allocation: each segment sits as far from the first in
            // physical memory as in the address space.
            let phys = first
                .phys
                .checked_add(s.offset - first.offset)
                .ok_or(E::Discontiguous)?;
            if s.phys != phys || s.phys.checked_add(s.size).is_none() {
                return Err(E::Discontiguous);
            }
        }
        // An instruction, 4-aligned, as aspis-elf requires of the entry
        // point.
        if self.entry & 3 != 0
            || !segs
                .iter()
                .any(|s| s.flags & segment_flags::X != 0 && s.holds(self.entry, 4))
        {
            return Err(E::Entry);
        }
        let len = u64::from(self.phentsize) * u64::from(self.phnum);
        if !segs
            .iter()
            .any(|s| s.flags == segment_flags::R && s.holds(self.phdrs, len))
        {
            return Err(E::Phdrs);
        }
        Ok(())
    }
}

/// Why a buffer isn't valid boot information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooShort,
    BadMagic,
    UnsupportedMajor(u16),
    BadHeaderLength,
    BadTotalLength,
    BadRecord {
        offset: usize,
    },
    RecordCountMismatch,
    /// A critical record this reader doesn't know (ADR 0041, rule 2).
    UnknownCritical(u32),
    MissingRequired(u32),
    BadPayload(u32),
}

/// One raw record.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub kind: u32,
    pub payload: &'a [u8],
}

/// Parsed, validated boot information.
#[derive(Clone, Copy, Debug)]
pub struct BootInfo<'a> {
    pub minor: u16,
    records: &'a [u8],
    /// The number of records, as the header gives it.
    pub record_count: u32,
}

impl<'a> BootInfo<'a> {
    /// Validates the header and every record's framing. Rejects unknown
    /// critical records, and checks that the required records (the memory
    /// map and the kernel placement) are present and well formed.
    pub fn parse(buf: &'a [u8]) -> Result<Self, Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::TooShort);
        }
        if buf[0..8] != MAGIC {
            return Err(Error::BadMagic);
        }
        let major = u16_at(buf, 8).ok_or(Error::TooShort)?;
        let minor = u16_at(buf, 10).ok_or(Error::TooShort)?;
        if major != VERSION_MAJOR {
            return Err(Error::UnsupportedMajor(major));
        }
        let header_len = u32_at(buf, 12).ok_or(Error::TooShort)? as usize;
        let total_len = u32_at(buf, 16).ok_or(Error::TooShort)? as usize;
        let count = u32_at(buf, 20).ok_or(Error::TooShort)?;
        if header_len < HEADER_LEN || !header_len.is_multiple_of(8) || header_len > total_len {
            return Err(Error::BadHeaderLength);
        }
        if total_len > buf.len() {
            return Err(Error::BadTotalLength);
        }
        let info = Self {
            minor,
            records: &buf[header_len..total_len],
            record_count: count,
        };
        let mut seen = 0u32;
        let (mut have_map, mut have_placement) = (false, false);
        let mut it = info.raw_records();
        for r in &mut it {
            let r = r?;
            seen = seen.checked_add(1).ok_or(Error::RecordCountMismatch)?;
            match r.kind {
                kind::MEMORY_MAP => {
                    MemoryMap::parse(r.payload).ok_or(Error::BadPayload(r.kind))?;
                    have_map = true;
                }
                kind::KERNEL_PLACEMENT => {
                    KernelPlacement::read(r.payload).ok_or(Error::BadPayload(r.kind))?;
                    have_placement = true;
                }
                k if k & CRITICAL != 0 => return Err(Error::UnknownCritical(k)),
                _ => {}
            }
        }
        if seen != count {
            return Err(Error::RecordCountMismatch);
        }
        if !have_map {
            return Err(Error::MissingRequired(kind::MEMORY_MAP));
        }
        if !have_placement {
            return Err(Error::MissingRequired(kind::KERNEL_PLACEMENT));
        }
        Ok(info)
    }

    /// Every record, in order, including ones this reader doesn't know.
    pub fn records(&self) -> impl Iterator<Item = Record<'a>> + 'a {
        self.raw_records().map_while(Result::ok)
    }

    fn raw_records(&self) -> RawRecords<'a> {
        RawRecords {
            buf: self.records,
            pos: 0,
        }
    }

    fn find(&self, k: u32) -> Option<&'a [u8]> {
        self.records().find(|r| r.kind == k).map(|r| r.payload)
    }

    /// The kernel arguments, ASCII.
    pub fn command_line(&self) -> &'a [u8] {
        self.find(kind::COMMAND_LINE).unwrap_or(&[])
    }

    pub fn memory_map(&self) -> MemoryMap<'a> {
        // `parse` checked that the record exists and is well formed.
        self.find(kind::MEMORY_MAP)
            .and_then(MemoryMap::parse)
            .unwrap_or(MemoryMap { entries: &[] })
    }

    /// The physical address and size of the device tree blob.
    pub fn device_tree(&self) -> Option<(u64, u64)> {
        let p = self.find(kind::DEVICE_TREE)?;
        Some((u64_at(p, 0)?, u64_at(p, 8)?))
    }

    /// The physical address of the ACPI 2.0 RSDP.
    pub fn acpi_rsdp(&self) -> Option<u64> {
        u64_at(self.find(kind::ACPI)?, 0)
    }

    pub fn framebuffer(&self) -> Option<Framebuffer> {
        Framebuffer::read(self.find(kind::FRAMEBUFFER)?)
    }

    pub fn initial_image(&self) -> Option<InitialImage> {
        InitialImage::read(self.find(kind::INITIAL_IMAGE)?)
    }

    pub fn seed(&self) -> Option<Seed> {
        Seed::read(self.find(kind::SEED)?)
    }

    pub fn kernel_placement(&self) -> KernelPlacement {
        self.find(kind::KERNEL_PLACEMENT)
            .and_then(KernelPlacement::read)
            .unwrap_or(KernelPlacement {
                physical_base: 0,
                virtual_base: 0,
                slide: 0,
                size: 0,
            })
    }

    pub fn stub(&self) -> Option<Stub> {
        Stub::read(self.find(kind::STUB)?)
    }

    /// The root server's image: `None` when the stub wrote no record,
    /// because the initial image has no root server, or an error naming
    /// the field when the record's framing is malformed. The caller
    /// checks its meaning with [`RootServerImage::check`].
    pub fn root_server_image(&self) -> Option<Result<RootServerImage, RootServerError>> {
        self.find(kind::ROOT_SERVER_IMAGE)
            .map(RootServerImage::read)
    }

    /// The kernel symbols record: `None` when the stub wrote none, as a
    /// stub built without a table doesn't, or an error when its framing is
    /// malformed. The caller checks its range and the table.
    pub fn kernel_symbols(&self) -> Option<Result<KernelSymbols, KernelSymbolsError>> {
        self.find(kind::KERNEL_SYMBOLS).map(KernelSymbols::read)
    }

    /// The panic region: `None` when the stub wrote no record, because the
    /// firmware wouldn't give it the pages, or one that is too short. The
    /// caller checks its range.
    pub fn panic_region(&self) -> Option<PanicRegion> {
        PanicRegion::read(self.find(kind::PANIC_REGION)?)
    }

    /// Which of the installed systems this is: `None` when the loader wrote no
    /// record, because nobody told it, or one that isn't right.
    pub fn started_system(&self) -> Option<StartedSystem> {
        StartedSystem::read(self.find(kind::STARTED_SYSTEM)?)
    }

    /// The pages with keys. **An address that isn't a page of
    /// [`MemoryType::BootKeys`] in the memory map counts as absent,** and so
    /// does the second of two that are the same. All are absent when the stub
    /// wrote no record, or one that is too short.
    pub fn boot_keys(&self) -> BootKeys {
        let given = self.find(kind::BOOT_KEYS).and_then(BootKeys::read);
        let is_page = |at: &u64| {
            at.is_multiple_of(4096)
                && self.memory_map().iter().any(|r| {
                    MemoryType::from_u32(r.kind) == Some(MemoryType::BootKeys)
                        && at.checked_sub(r.base).is_some_and(|d| d / 4096 < r.pages)
                })
        };
        let given = given.unwrap_or_default();
        let disk = given.disk.filter(is_page);
        BootKeys {
            disk,
            slot: given
                .slot
                .filter(is_page)
                .filter(|_| given.slot != given.disk),
        }
    }
}

struct RawRecords<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for RawRecords<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        let bad = Error::BadRecord { offset: self.pos };
        let rest = &self.buf[self.pos..];
        let (Some(kind), Some(len)) = (u32_at(rest, 0), u32_at(rest, 4)) else {
            self.pos = self.buf.len();
            return Some(Err(bad));
        };
        let len = len as usize;
        let padded = len.checked_add(7).map(|l| l & !7);
        match padded {
            Some(padded) if len >= 8 && padded <= rest.len() => {
                self.pos += padded;
                Some(Ok(Record {
                    kind,
                    payload: &rest[8..len],
                }))
            }
            _ => {
                self.pos = self.buf.len();
                Some(Err(bad))
            }
        }
    }
}

/// The memory map record: a count, an entry size, then the entries.
#[derive(Clone, Copy, Debug)]
pub struct MemoryMap<'a> {
    entries: &'a [u8],
}

impl<'a> MemoryMap<'a> {
    fn parse(p: &'a [u8]) -> Option<Self> {
        let count = u32_at(p, 0)? as usize;
        let size = u32_at(p, 4)? as usize;
        if size != MemoryRange::LEN {
            return None;
        }
        let len = count.checked_mul(size)?;
        Some(Self {
            entries: p.get(8..8usize.checked_add(len)?)?,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len() / MemoryRange::LEN
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = MemoryRange> + 'a {
        self.entries
            .as_chunks::<{ MemoryRange::LEN }>()
            .0
            .iter()
            .filter_map(|c| MemoryRange::read(c))
    }
}

/// Writes boot information into a caller's buffer, without allocating.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
    count: u32,
}

/// The buffer is too small.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Result<Self, Full> {
        if buf.len() < HEADER_LEN {
            return Err(Full);
        }
        buf[..HEADER_LEN].fill(0);
        Ok(Self {
            buf,
            pos: HEADER_LEN,
            count: 0,
        })
    }

    /// Appends a record whose payload is the concatenation of `parts`.
    pub fn record(&mut self, kind: u32, parts: &[&[u8]]) -> Result<(), Full> {
        let payload: usize = parts.iter().map(|p| p.len()).sum();
        let len = payload.checked_add(8).ok_or(Full)?;
        let padded = len.checked_add(7).ok_or(Full)? & !7;
        let end = self.pos.checked_add(padded).ok_or(Full)?;
        if end > self.buf.len() || len > u32::MAX as usize {
            return Err(Full);
        }
        let out = &mut self.buf[self.pos..end];
        out.fill(0);
        out[0..4].copy_from_slice(&kind.to_le_bytes());
        out[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        let mut at = 8;
        for p in parts {
            out[at..at + p.len()].copy_from_slice(p);
            at += p.len();
        }
        self.pos = end;
        self.count += 1;
        Ok(())
    }

    /// Reserves a memory map record for `count` ranges and returns the slice
    /// to fill in later, with [`MemoryRange::write`]. The stub needs this
    /// because the final memory map exists only after `ExitBootServices`.
    pub fn memory_map_slot(&mut self, count: usize) -> Result<core::ops::Range<usize>, Full> {
        let len = count.checked_mul(MemoryRange::LEN).ok_or(Full)?;
        let start = self.pos.checked_add(16).ok_or(Full)?;
        let head = [
            (count as u32).to_le_bytes(),
            (MemoryRange::LEN as u32).to_le_bytes(),
        ]
        .concat_array();
        self.record_with_space(kind::MEMORY_MAP, &head, len)?;
        Ok(start..start + len)
    }

    fn record_with_space(&mut self, kind: u32, head: &[u8], space: usize) -> Result<(), Full> {
        let len = 8usize
            .checked_add(head.len())
            .and_then(|l| l.checked_add(space))
            .ok_or(Full)?;
        let padded = len.checked_add(7).ok_or(Full)? & !7;
        let end = self.pos.checked_add(padded).ok_or(Full)?;
        if end > self.buf.len() || len > u32::MAX as usize {
            return Err(Full);
        }
        let out = &mut self.buf[self.pos..end];
        out.fill(0);
        out[0..4].copy_from_slice(&kind.to_le_bytes());
        out[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        out[8..8 + head.len()].copy_from_slice(head);
        self.pos = end;
        self.count += 1;
        Ok(())
    }

    /// The bytes reserved by [`Writer::memory_map_slot`].
    pub fn slot(&mut self, range: core::ops::Range<usize>) -> &mut [u8] {
        &mut self.buf[range]
    }

    /// Rewrites the count of a reserved memory map whose slot ended up
    /// partly used. `slot_start` is the start returned by `memory_map_slot`.
    pub fn set_memory_map_count(&mut self, slot_start: usize, count: u32) {
        if let Some(c) = self.buf.get_mut(slot_start - 8..slot_start - 4) {
            c.copy_from_slice(&count.to_le_bytes());
        }
    }

    /// Writes the header and returns the total length.
    pub fn finish(self) -> usize {
        let h = &mut self.buf[..HEADER_LEN];
        h[0..8].copy_from_slice(&MAGIC);
        h[8..10].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
        h[10..12].copy_from_slice(&VERSION_MINOR.to_le_bytes());
        h[12..16].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        h[16..20].copy_from_slice(&(self.pos as u32).to_le_bytes());
        h[20..24].copy_from_slice(&self.count.to_le_bytes());
        self.pos
    }
}

trait ConcatArray {
    fn concat_array(self) -> [u8; 8];
}

impl ConcatArray for [[u8; 4]; 2] {
    fn concat_array(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&self[0]);
        out[4..].copy_from_slice(&self[1]);
        out
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(buf: &mut [u8]) -> usize {
        let mut w = Writer::new(buf).unwrap();
        w.record(kind::COMMAND_LINE, &[b"console=fb,uart"]).unwrap();
        let slot = w.memory_map_slot(2).unwrap();
        let r = MemoryRange {
            base: 0x4000_0000,
            pages: 16,
            kind: MemoryType::Usable as u32,
            uefi_type: 7,
            uefi_attributes: 0xf,
        };
        let mut e = [0u8; MemoryRange::LEN];
        r.write(&mut e);
        w.slot(slot.clone())[..32].copy_from_slice(&e);
        w.set_memory_map_count(slot.start, 1);
        let kp = KernelPlacement {
            physical_base: 0x4020_0000,
            virtual_base: 0xffff_8000_0000_0000,
            slide: 0,
            size: 0x10_0000,
        };
        w.record(kind::KERNEL_PLACEMENT, &[&kp.to_bytes()]).unwrap();
        w.record(0x1234, &[b"unknown, skipped"]).unwrap();
        let mut root = [0u8; RootServerImage::MAX_LEN];
        let n = root_server().write(&mut root);
        w.record(kind::ROOT_SERVER_IMAGE, &[&root[..n]]).unwrap();
        w.record(kind::KERNEL_SYMBOLS, &[&kernel_symbols().to_bytes()])
            .unwrap();
        w.record(kind::PANIC_REGION, &[&PANIC.to_bytes()]).unwrap();
        w.record(kind::BOOT_KEYS, &[&KEYS.to_bytes()]).unwrap();
        w.record(kind::STARTED_SYSTEM, &[&STARTED.to_bytes()])
            .unwrap();
        w.finish()
    }

    const PANIC: PanicRegion = PanicRegion {
        address: 0x4800_0000,
        size: 16 << 10,
    };

    const STARTED: StartedSystem = StartedSystem {
        partition: 3,
        once: true,
    };

    /// It names no page of the map, which is all usable.
    const KEYS: BootKeys = BootKeys {
        disk: Some(0x4800_4000),
        slot: None,
    };

    /// A table of 70 KiB right after a 1 MiB kernel span.
    fn kernel_symbols() -> KernelSymbols {
        KernelSymbols {
            phys: 0x4030_0000,
            size: 70 << 10,
            id_kind: build_id_kind::SHA3_256,
            id_len: 32,
            id: core::array::from_fn(|i| i as u8 ^ 0xa5),
        }
    }

    /// A root server of two segments: read-only data holding the program
    /// headers, then code holding the entry point.
    fn root_server() -> RootServerImage {
        let mut r = RootServerImage::new(ROOT_SERVER_BASE, 0x1010, 0x40, 56, 4);
        for (i, flags) in [segment_flags::R, segment_flags::R | segment_flags::X]
            .into_iter()
            .enumerate()
        {
            let i = i as u64;
            r.push(RootSegment {
                phys: 0x4800_0000 + i * 0x1000,
                offset: i * 0x1000,
                size: 0x1000,
                flags,
            })
            .unwrap();
        }
        r
    }

    #[test]
    fn round_trip() {
        let mut buf = [0u8; 512];
        let n = sample(&mut buf);
        let bi = BootInfo::parse(&buf[..n]).unwrap();
        assert_eq!(bi.command_line(), b"console=fb,uart");
        let ranges: [_; 1] = [bi.memory_map().iter().next().unwrap()];
        assert_eq!(ranges[0].base, 0x4000_0000);
        assert_eq!(bi.memory_map().len(), 1);
        assert_eq!(bi.kernel_placement().virtual_base, 0xffff_8000_0000_0000);
        assert!(bi.framebuffer().is_none());
        assert_eq!(bi.records().count(), 9);
        assert_eq!(bi.minor, 6);
        assert_eq!(bi.started_system(), Some(STARTED));
        assert_eq!(bi.boot_keys(), BootKeys::default());
        assert_eq!(bi.panic_region(), Some(PANIC));
        assert_eq!(bi.kernel_symbols(), Some(Ok(kernel_symbols())));
        let root = bi.root_server_image().unwrap().unwrap();
        assert_eq!(root, root_server());
        assert_eq!(root.check(ROOT_SERVER_BASE + (1 << 36)), Ok(()));
        assert_eq!(root.phys_span(), Some((0x4800_0000, 0x4800_2000)));
    }

    /// The kernel symbols record (1.2): not critical, so a 1.1 reader,
    /// which doesn't know its type, skips it; and its framing checks.
    #[test]
    fn kernel_symbols_record() {
        assert_eq!(kind::KERNEL_SYMBOLS & CRITICAL, 0);
        let good = kernel_symbols().to_bytes();
        assert_eq!(good.len(), 56);
        assert_eq!(KernelSymbols::read(&good), Ok(kernel_symbols()));
        // Longer payloads are read: a later minor may add fields.
        let mut longer = [0u8; 64];
        longer[..56].copy_from_slice(&good);
        assert_eq!(KernelSymbols::read(&longer), Ok(kernel_symbols()));
        for n in 0..56 {
            assert_eq!(
                KernelSymbols::read(&good[..n]),
                Err(KernelSymbolsError::Length)
            );
        }
        let mut b = good;
        b[21] = 1;
        assert_eq!(KernelSymbols::read(&b), Err(KernelSymbolsError::Reserved));
        let mut b = good;
        b[16] = 2;
        assert_eq!(KernelSymbols::read(&b), Err(KernelSymbolsError::BuildId));
        let mut b = good;
        b[18] = 64;
        assert_eq!(KernelSymbols::read(&b), Err(KernelSymbolsError::BuildId));

        // Boot information with a malformed record still parses: the
        // record isn't critical, and only its reader refuses it.
        let mut buf = [0u8; 512];
        let n = {
            let mut w = Writer::new(&mut buf).unwrap();
            w.memory_map_slot(0).unwrap();
            w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
            w.record(kind::KERNEL_SYMBOLS, &[&good[..40]]).unwrap();
            w.finish()
        };
        let bi = BootInfo::parse(&buf[..n]).unwrap();
        assert_eq!(bi.kernel_symbols(), Some(Err(KernelSymbolsError::Length)));
        assert_eq!(bi.records().count(), 3);
    }

    /// The panic region's record (1.3): not critical, so a 1.2 reader, which
    /// doesn't know its type, skips it, and boots. It doesn't know the
    /// memory type either, and leaves such memory alone.
    #[test]
    fn panic_region_record() {
        assert_eq!(kind::PANIC_REGION & CRITICAL, 0);
        let good = PANIC.to_bytes();
        assert_eq!(good[..8], 0x4800_0000u64.to_le_bytes());
        assert_eq!(good[8..], 0x4000u64.to_le_bytes());
        for n in 0..good.len() {
            assert_eq!(PanicRegion::read(&good[..n]), None);
        }
        // A later minor may add fields.
        let mut longer = [0u8; 24];
        longer[..16].copy_from_slice(&good);
        assert_eq!(PanicRegion::read(&longer), Some(PANIC));
        // One that is too short is as good as none, and the rest is read.
        let mut buf = [0u8; 512];
        let n = {
            let mut w = Writer::new(&mut buf).unwrap();
            w.memory_map_slot(0).unwrap();
            w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
            w.record(kind::PANIC_REGION, &[&good[..8]]).unwrap();
            w.finish()
        };
        let bi = BootInfo::parse(&buf[..n]).unwrap();
        assert_eq!((bi.panic_region(), bi.records().count()), (None, 3));
    }

    /// The record of the system that was started (1.6): not critical, and one that
    /// isn't right is as good as none.
    #[test]
    fn started_system_record() {
        assert_eq!(kind::STARTED_SYSTEM & CRITICAL, 0);
        let good = STARTED.to_bytes();
        assert_eq!(good, [3, 0, 0, 0, 1, 0, 0, 0]);
        for n in 0..good.len() {
            assert_eq!(StartedSystem::read(&good[..n]), None);
        }
        let usual = StartedSystem {
            once: false,
            ..STARTED
        };
        assert_eq!(StartedSystem::read(&usual.to_bytes()), Some(usual));
        for odd in [2, 1 << 8, 1 << 31] {
            let mut b = good;
            b[4..].copy_from_slice(&u32::to_le_bytes(odd));
            assert_eq!(StartedSystem::read(&b), None, "{odd:#x}");
        }
    }

    /// Boot information with these ranges of memory, each a base, a number
    /// of pages and a type, and this record of the pages with keys.
    fn with_keys(map: &[(u64, u64, u32)], keys: &[u8]) -> BootKeys {
        let mut buf = [0u8; 1024];
        let n = {
            let mut w = Writer::new(&mut buf).unwrap();
            let slot = w.memory_map_slot(map.len()).unwrap();
            let entries = w.slot(slot.clone());
            for (out, &(base, pages, kind)) in entries.as_chunks_mut().0.iter_mut().zip(map) {
                let range = MemoryRange {
                    base,
                    pages,
                    kind,
                    uefi_type: 0x8000_0007,
                    uefi_attributes: 0,
                };
                range.write(out);
            }
            w.set_memory_map_count(slot.start, map.len() as u32);
            w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
            w.record(kind::BOOT_KEYS, &[keys]).unwrap();
            w.finish()
        };
        let bi = BootInfo::parse(&buf[..n]).unwrap();
        assert_eq!(bi.records().count(), 3);
        bi.boot_keys()
    }

    /// The record of the pages with keys (1.4): not critical, as the panic
    /// region's. A short one is as good as none.
    #[test]
    fn boot_keys_record() {
        assert_eq!(kind::BOOT_KEYS & CRITICAL, 0);
        const AT: u64 = 0x4800_4000;
        let both = BootKeys {
            disk: Some(AT),
            slot: Some(AT + 4096),
        };
        let good = both.to_bytes();
        assert_eq!(good[..8], AT.to_le_bytes());
        assert_eq!(good[8..], (AT + 4096).to_le_bytes());
        assert_eq!(KEYS.to_bytes()[8..], [0; 8]);
        for n in 0..good.len() {
            assert_eq!(BootKeys::read(&good[..n]), None);
        }
        let kinds = MemoryType::BootKeys as u32;
        let map = [(AT - 0x4000, 4, 1), (AT, 2, kinds), (AT + 0x2000, 8, 1)];
        assert_eq!(with_keys(&map, &good), both);
        assert_eq!(with_keys(&map, &KEYS.to_bytes()), KEYS);
        // A later minor may add fields.
        let mut longer = [0xffu8; 24];
        longer[..16].copy_from_slice(&good);
        assert_eq!(with_keys(&map, &longer), both);
        // One that is too short is as good as none.
        assert_eq!(with_keys(&map, &good[..12]), BootKeys::default());
        assert_eq!(with_keys(&map, &[0; 16]), BootKeys::default());
    }

    /// An address counts only if it is a page of the type that nobody else
    /// gets.
    #[test]
    fn a_page_with_a_key_is_one_of_its_type() {
        const AT: u64 = 0x4800_4000;
        let kinds = MemoryType::BootKeys as u32;
        let disk = |at| {
            BootKeys {
                disk: Some(at),
                slot: None,
            }
            .to_bytes()
        };
        let own = [(AT, 1, kinds), (AT + 4096, 1, MemoryType::Usable as u32)];
        assert_eq!(with_keys(&own, &disk(AT)).disk, Some(AT));
        for at in [AT - 4096, AT + 4096, AT + 8, AT + 1, 1, u64::MAX, !4095] {
            assert_eq!(with_keys(&own, &disk(at)), BootKeys::default(), "{at:#x}");
        }
        for t in (0..=20).filter(|&t| t != kinds) {
            let keys = with_keys(&[(AT, 1, t)], &disk(AT));
            assert_eq!(keys, BootKeys::default(), "type {t}");
        }
        // Ranges at the end of the address space, or without an end.
        for (base, pages) in [(!4095, 1), (AT, u64::MAX), (0, u64::MAX), (AT, 0)] {
            let keys = with_keys(&[(base, pages, kinds)], &disk(AT));
            assert_eq!(keys.disk.is_some(), base <= AT && pages > 1, "{base:#x}");
        }
        // One page can't be for two servers.
        let twice = BootKeys {
            disk: Some(AT),
            slot: Some(AT),
        };
        let keys = with_keys(&own, &twice.to_bytes());
        assert_eq!((keys.disk, keys.slot), (Some(AT), None));
    }

    #[test]
    fn no_root_server_record() {
        let mut buf = [0u8; 512];
        let n = {
            let mut w = Writer::new(&mut buf).unwrap();
            w.memory_map_slot(0).unwrap();
            w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
            w.finish()
        };
        let bi = BootInfo::parse(&buf[..n]).unwrap();
        assert!(bi.root_server_image().is_none());
        assert!(bi.kernel_symbols().is_none());
        assert!(bi.panic_region().is_none());
        assert!(bi.started_system().is_none());
        assert_eq!(bi.boot_keys(), BootKeys::default());
    }

    #[test]
    fn memory_types() {
        for v in 1..=14 {
            assert_eq!(MemoryType::from_u32(v).map(|t| t as u32), Some(v));
        }
        assert_eq!(MemoryType::from_u32(15), None);
        assert_eq!(MemoryType::from_u32(12), Some(MemoryType::RootServerImage));
    }

    #[test]
    fn rejects_unknown_critical() {
        let mut buf = [0u8; 512];
        let n = {
            let mut w = Writer::new(&mut buf).unwrap();
            w.memory_map_slot(0).unwrap();
            w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
            w.record(CRITICAL | 77, &[b"x"]).unwrap();
            w.finish()
        };
        assert_eq!(
            BootInfo::parse(&buf[..n]).unwrap_err(),
            Error::UnknownCritical(CRITICAL | 77)
        );
    }

    #[test]
    fn requires_memory_map_and_placement() {
        let mut buf = [0u8; 128];
        let n = Writer::new(&mut buf).unwrap().finish();
        assert_eq!(
            BootInfo::parse(&buf[..n]).unwrap_err(),
            Error::MissingRequired(kind::MEMORY_MAP)
        );
    }

    #[test]
    fn never_panics_on_mutation() {
        let mut base = [0u8; 512];
        let n = sample(&mut base);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut b = base;
            let at = (x as usize) % n;
            b[at] = (x >> 32) as u8;
            let cut = ((x >> 16) as usize) % (n + 1);
            if let Ok(bi) = BootInfo::parse(&b[..cut]) {
                let _ = bi.memory_map().iter().count();
                let _ = (bi.framebuffer(), bi.stub(), bi.seed(), bi.initial_image());
                let _ = (bi.kernel_symbols(), bi.panic_region(), bi.boot_keys());
                let _ = bi.started_system();
                if let Some(Ok(r)) = bi.root_server_image() {
                    let _ = (r.check(u64::MAX), r.phys_span(), r.segments().len());
                }
            }
        }
    }
}
