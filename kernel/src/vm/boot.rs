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
//! | 37 | The panic region, mapped normal non-cacheable as the kernel maps it, never executable, outside the direct map (C73; `crate::panic_region`) |
//! | 38 | The page with the disk's key, for the storage server, outside the direct map as the seed's page is (C22). It is mapped normal non-cacheable: no cache then holds the key, and what clears it at a shutdown writes to memory itself, since EL0 can't clean a cache |
//! | 39 | The page with the key of the genesis slot, for the key service, as the disk key's in everything (C25). CAPS doesn't name it, since the root server's startup block is full: that one knows the slot (`aspis_startup_block::root_server::SLOT_KEY`) |
//!
//! A slot whose object the boot didn't give is empty. The original of each
//! capability is in the originals page, slots 24 to 28 and 38 to 40 and the
//! library's 21, a root of the derivation tree, and the root slot holds a copy, its
//! child, as for the boot CNodes: no delete or revoke through the root
//! CNode removes its last capability.
//!
//! **The table,** [`OBJECTS`], says for each kind its root slot, its
//! original's, its record and how it maps. A new boot memory object is a
//! [`Kind`], which `mm::boot_objects` records, and a row here.
//!
//! **The records** are eight to a page, in two pages. The first is full: the
//! five objects of root slots 8 to 12, the library's, and the root server's
//! image object and start area (C17b; `crate::root`), whose capabilities are
//! in root slots 32 and 33. The second has the panic region's, record 8, the
//! disk key's, record 9, the slot key's, record 10, and room for five.

use super::pool;
use super::store::KStore;
use crate::cap::boot as cboot;
use crate::mm::boot_objects::{self, Kind};
use kcap::cap::Cap;
use kcap::rights::Rights;
use kmem::PAGE_SIZE;
use kvm::Obj;
use kvm::object::{self, Flags};

/// The pages [`place`] needs: the root job's record and its store's slots,
/// two pages (C16; [`super::pool`]); two for the boot memory objects'
/// records (module docs); and the word-wait table's two (K34).
#[derive(Clone, Copy, Debug)]
pub struct Pages {
    pub job_header: u64,
    pub job_slots: u64,
    pub records: [u64; RECORD_PAGES],
    pub words: [u64; 2],
}

/// How many pages of records there are.
pub const RECORD_PAGES: usize = 2;
/// The index of the kernel interface library's record in the records pages
/// (C17a).
const LIBRARY_RECORD: u64 = 5;
/// The indexes of the root server's image object's and start area's
/// records (C17b; `crate::root`).
pub const ROOT_IMAGE_RECORD: u64 = 6;
pub const ROOT_START_RECORD: u64 = 7;
/// The size of a record, in bytes.
const RECORD: u64 = 512;
/// Records in a page.
const RECORDS: u64 = PAGE_SIZE / RECORD;

/// One boot memory object: where its capabilities and its record are, and
/// how it maps (module docs).
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub kind: Kind,
    /// The root slot of the root server's capability.
    pub root: u64,
    /// The originals page's slot of the kernel's own.
    pub original: u64,
    /// The index of its record in the records pages.
    pub record: u64,
    pub flags: Flags,
}

const CONTIGUOUS: Flags = Flags::of(object::Kind::Contiguous);
/// Never written.
const IMMUTABLE: Flags = Flags {
    immutable: true,
    ..CONTIGUOUS
};
/// Mapped non-cacheable by everybody: as the kernel maps it, in its device
/// window, or by nobody else at all.
const NON_CACHEABLE: Flags = Flags {
    non_cacheable: true,
    outside_direct_map: true,
    ..CONTIGUOUS
};
/// Never touched by the kernel.
const OUTSIDE: Flags = Flags {
    outside_direct_map: true,
    ..CONTIGUOUS
};

const fn row(kind: Kind, root: u64, original: u64, record: u64, flags: Flags) -> Row {
    Row {
        kind,
        root,
        original,
        record,
        flags,
    }
}

/// The boot memory objects. Each capability has the read and write rights:
/// what is immutable refuses the second itself.
pub const OBJECTS: [Row; 8] = [
    row(Kind::InitialImage, cboot::INITIAL_IMAGE, 24, 0, IMMUTABLE),
    row(Kind::DeviceTree, cboot::DEVICE_TREE, 25, 1, IMMUTABLE),
    row(Kind::BootInformation, cboot::BOOT_INFO, 26, 2, IMMUTABLE),
    row(Kind::Framebuffer, cboot::FRAMEBUFFER, 27, 3, NON_CACHEABLE),
    row(Kind::Seed, cboot::SEED, 28, 4, OUTSIDE),
    row(Kind::PanicRegion, cboot::PANIC_REGION, 38, 8, NON_CACHEABLE),
    row(Kind::DiskKey, cboot::DISK_KEY, 39, 9, NON_CACHEABLE),
    row(Kind::SlotKey, cboot::SLOT_KEY, 40, 10, NON_CACHEABLE),
];

// Each row has a root slot, an original and a record of its own, and a
// record that isn't the library's or the root server's. `cap::boot` checks
// that nothing else has the slots.
const _: () = {
    assert!(LIBRARY_RECORD < ROOT_IMAGE_RECORD && ROOT_IMAGE_RECORD < ROOT_START_RECORD);
    let mut i = 0;
    while i < OBJECTS.len() {
        let a = OBJECTS[i];
        assert!(a.record < RECORDS * RECORD_PAGES as u64);
        assert!(a.record < LIBRARY_RECORD || a.record > ROOT_START_RECORD);
        let mut j = 0;
        while j < i {
            let b = OBJECTS[j];
            assert!(a.root != b.root && a.original != b.original && a.record != b.record);
            assert!(a.kind as u8 != b.kind as u8);
            j += 1;
        }
        i += 1;
    }
};

/// The record `i` of the records pages at `records`.
pub const fn record(records: [u64; RECORD_PAGES], i: u64) -> Obj {
    Obj(records[(i / RECORDS) as usize] + i % RECORDS * RECORD)
}

/// Takes the pages, before the seal.
pub fn take_pages() -> Pages {
    Pages {
        job_header: crate::mm::boot_page(),
        job_slots: crate::mm::boot_page(),
        records: core::array::from_fn(|_| crate::mm::boot_page()),
        words: [crate::mm::boot_page(), crate::mm::boot_page()],
    }
}

/// Makes the root job's record and its capability (C16), the boot memory
/// objects, and the kernel interface library's object (C17a), once the boot
/// capability space exists (module docs).
pub fn place(p: Pages) {
    pool::init(p.job_header, p.job_slots);
    cboot::place_root_job(p.job_header);
    super::word::init(p.words);
    boot_objects::for_each(|o| {
        let Some(r) = OBJECTS.iter().find(|r| r.kind == o.kind) else {
            panic!("no row for the boot object {:?}", o.kind);
        };
        let (start, end) = o.pages();
        let rec = record(p.records, r.record);
        let pages = (end - start) / PAGE_SIZE;
        object::create_boot(&mut KStore, rec, start, pages, r.flags);
        cboot::place_boot_memory(
            r.original,
            r.root,
            Cap::MemoryObject {
                ptr: rec.0,
                rights: Rights::READ.union(Rights::WRITE),
                binding: None,
                page: 0,
            },
        );
    });
    crate::library::place(record(p.records, LIBRARY_RECORD));
}
