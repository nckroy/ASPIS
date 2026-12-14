// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot memory objects, the root job's record and capability, and the
//! word-wait table
//! (kernel specification, "Boot memory", "What the root server receives";
//! ADR 0048, rule 2; ADR 0041, rule 4; ADR 0021, rule 1; K34).
//!
//! `mm::seal` takes their pages from the boot allocator before it seals it
//! ([`take_pages`]), and places them once the boot capability space exists
//! ([`place`]). Each boot memory object is a contiguous, resident memory
//! object of no job, whose record is a boot page's, so none is ever
//! destroyed or paged:
//!
//! | Root slot | Object |
//! |---|---|
//! | 8 | The initial image, immutable |
//! | 9 | The device tree, immutable |
//! | 10 | The boot information, immutable |
//! | 11 | The framebuffer, mapped normal non-cacheable as the kernel maps it, never executable, outside the direct map |
//! | 12 | The seed's page, outside the direct map: the kernel refuses every call that would make it touch the page, so it never reads the seed. Who reads and clears it is D42's |
//! | 13 | The kernel interface library's image, immutable, with the read right only (C17a; `crate::library`) |
//!
//! A slot whose object the boot didn't give is empty. The original of each
//! capability is in the originals page, slots 24 to 28 and the library's
//! 21, a root of the derivation tree, and the root slot holds a copy, its
//! child, as for the boot CNodes: no delete or revoke through the root
//! CNode removes its last capability. The root server's image object and
//! start area (C17b) take the page's last two records, 6 and 7
//! (`crate::root`), and their capabilities root slots 32 and 33.

use super::pool;
use super::store::KStore;
use crate::cap::boot::{self as cboot, BOOT_MEMORY_OBJECTS};
use crate::mm::boot_objects::{self, Kind};
use kcap::cap::Cap;
use kcap::rights::Rights;
use kmem::PAGE_SIZE;
use kvm::Obj;
use kvm::object::{self, Flags};

/// The pages [`place`] needs: the root job's record and its store's slots,
/// two pages (C16; [`super::pool`]); one for
/// the boot memory objects' records, eight to a page, the library's at
/// [`LIBRARY_RECORD`] and the root server's at [`ROOT_IMAGE_RECORD`] and
/// [`ROOT_START_RECORD`] (C17b; `crate::root`), which fill it; and the
/// word-wait table's two (K34). A later boot memory object takes a second
/// page.
#[derive(Clone, Copy, Debug)]
pub struct Pages {
    pub job_header: u64,
    pub job_slots: u64,
    pub records: u64,
    pub words: [u64; 2],
}

/// The index of the kernel interface library's record in the records page
/// (C17a), past the five boot memory objects'.
const LIBRARY_RECORD: u64 = 5;
/// The indexes of the root server's image object's and start area's
/// records (C17b; `crate::root`).
pub const ROOT_IMAGE_RECORD: u64 = 6;
pub const ROOT_START_RECORD: u64 = 7;
/// Records in the page: 512 bytes each.
const RECORDS: u64 = PAGE_SIZE / 512;
const _: () = assert!(LIBRARY_RECORD >= BOOT_MEMORY_OBJECTS as u64 && LIBRARY_RECORD < RECORDS);
const _: () = assert!(
    LIBRARY_RECORD < ROOT_IMAGE_RECORD
        && ROOT_IMAGE_RECORD < ROOT_START_RECORD
        && ROOT_START_RECORD < RECORDS
);

/// The record `i` of the records page at `records`.
pub const fn record(records: u64, i: u64) -> Obj {
    Obj(records + i * 512)
}

/// Takes the pages, before the seal.
pub fn take_pages() -> Pages {
    Pages {
        job_header: crate::mm::boot_page(),
        job_slots: crate::mm::boot_page(),
        records: crate::mm::boot_page(),
        words: [crate::mm::boot_page(), crate::mm::boot_page()],
    }
}

/// The root slot of each boot object kind, counted from
/// [`crate::cap::boot::BOOT_MEMORY`].
const fn index_of(kind: Kind) -> u64 {
    match kind {
        Kind::InitialImage => 0,
        Kind::DeviceTree => 1,
        Kind::BootInformation => 2,
        Kind::Framebuffer => 3,
        Kind::Seed => 4,
    }
}

/// How each kind maps (module docs).
fn flags_of(kind: Kind) -> Flags {
    let f = Flags::of(object::Kind::Contiguous);
    match kind {
        Kind::InitialImage | Kind::DeviceTree | Kind::BootInformation => Flags {
            immutable: true,
            ..f
        },
        Kind::Framebuffer => Flags {
            non_cacheable: true,
            outside_direct_map: true,
            ..f
        },
        Kind::Seed => Flags {
            outside_direct_map: true,
            ..f
        },
    }
}

/// Makes the root job's record and its capability (C16), the boot memory
/// objects, and the kernel interface library's object (C17a), once the boot
/// capability space exists (module docs).
pub fn place(p: Pages) {
    pool::init(p.job_header, p.job_slots);
    cboot::place_root_job(p.job_header);
    super::word::init(p.words);
    let mut caps: [Option<Cap>; BOOT_MEMORY_OBJECTS] = [None; BOOT_MEMORY_OBJECTS];
    boot_objects::for_each(|o| {
        let i = index_of(o.kind);
        let (start, end) = o.pages();
        let rec = record(p.records, i);
        object::create_boot(
            &mut KStore,
            rec,
            start,
            (end - start) / PAGE_SIZE,
            flags_of(o.kind),
        );
        caps[i as usize] = Some(Cap::MemoryObject {
            ptr: rec.0,
            rights: Rights::READ.union(Rights::WRITE),
            binding: None,
            page: 0,
        });
    });
    cboot::place_boot_memory(&caps);
    crate::library::place(record(p.records, LIBRARY_RECORD));
}
