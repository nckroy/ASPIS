// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ITS's registers, tables and commands (C13b; Arm IHI 0069; kernel
//! specification K38 and K39).

use kirq::its::{
    self, Baser, BaserType, COMMAND_BYTES, Command, CommandError, DeviceError, LayoutError,
    MAX_DEVICE_TABLE, MAX_MSIS, PageSize, Probed, QUEUE_BYTES, QUEUE_COMMANDS, Queue, RdBase, Role,
    Typer, WaitStep, op,
};

/// QEMU's `GITS_TYPER`: physical, 12-byte ITT entries, 16 event ID bits,
/// 16 device ID bits, `PTA` 0, `HCC` 0, `CIL` 0.
const QEMU_TYPER: u64 = 1 | (12 - 1) << 4 | (16 - 1) << 8 | (16 - 1) << 13;

fn qemu() -> Typer {
    Typer::decode(QEMU_TYPER)
}

/// The QEMU base registers' probe: 8-byte entries, 64 KiB pages.
fn probed(page: PageSize) -> Probed {
    Probed {
        page,
        entry_size: 8,
    }
}

#[test]
fn typer_decodes() {
    let t = qemu();
    assert!(t.physical && !t.pta);
    assert_eq!(
        (t.itt_entry_size, t.id_bits, t.dev_bits, t.hcc, t.cid_bits),
        (12, 16, 16, 0, 16)
    );
    assert!(t.needs_collection_table(1));
    // CIL set: CIDbits counts.
    let t = Typer::decode(1 << 36 | 3 << 32 | 1 << 19 | 4 << 24);
    assert_eq!(t.cid_bits, 4);
    assert!(t.pta);
    assert!(t.needs_collection_table(5) && !t.needs_collection_table(4));
    // Every field different, so a decode that read one from another's
    // place fails (IHI 0069, GITS_TYPER: ITT_entry_size 7:4, ID_bits 12:8
    // and Devbits 17:13, each less one; PTA 19; HCC 31:24; CIDbits 35:32,
    // less one, with CIL 36).
    let w = 1
        | (8 - 1) << 4
        | (20 - 1) << 8
        | (18 - 1) << 13
        | 1 << 19
        | 2 << 24
        | (12 - 1) << 32
        | 1 << 36;
    let t = Typer::decode(w);
    assert!(t.physical && t.pta);
    assert_eq!(
        (t.itt_entry_size, t.id_bits, t.dev_bits, t.hcc, t.cid_bits),
        (8, 20, 18, 2, 12)
    );
    assert!(!Typer::decode(w & !1).physical);
}

#[test]
fn commands_encode_per_ihi0069() {
    // Hand-built from Arm IHI 0069's command layouts, as Linux's
    // its_encode_* write them.
    let rd = RdBase::new(false, 0, 3).unwrap();
    let cases = [
        (
            Command::mapd(0x1234, 5, 0x4_0000_0100, true).unwrap(),
            [0x1234_0000_0008, 4, 1 << 63 | 0x4_0000_0100, 0],
        ),
        (
            Command::mapd(7, 1, 0x4_0000_0100, false).unwrap(),
            [0x7_0000_0008, 0, 0x4_0000_0100, 0],
        ),
        (
            Command::mapc(2, rd, true),
            [0x09, 0, 1 << 63 | 3 << 16 | 2, 0],
        ),
        (
            Command::mapti(0x10, 5, 8197, 2),
            [0x10_0000_000a, 8197 << 32 | 5, 2, 0],
        ),
        (Command::inv(0x10, 5), [0x10_0000_000c, 5, 0, 0]),
        (Command::discard(0x10, 63), [0x10_0000_000f, 63, 0, 0]),
        (Command::clear(1, 2), [0x1_0000_0004, 2, 0, 0]),
        (Command::int(1, 2), [0x1_0000_0003, 2, 0, 0]),
        (Command::invall(7), [0x0d, 0, 7, 0]),
        (Command::sync(rd), [0x05, 0, 3 << 16, 0]),
    ];
    for (c, words) in cases {
        assert_eq!(c.0, words, "{:#x}", c.op());
    }
    assert_eq!(Command::sync(rd).op(), op::SYNC);
    assert_eq!(COMMAND_BYTES, 32);
}

#[test]
fn fields_out_of_range_refused() {
    // An ITT not aligned to 256 bytes, or past 2^52.
    assert_eq!(Command::mapd(0, 1, 0x80, true), Err(CommandError::Itt));
    assert_eq!(Command::mapd(0, 1, 1 << 52, true), Err(CommandError::Itt));
    // Event ID bits of 0, or past 32.
    assert_eq!(Command::mapd(0, 0, 0, true), Err(CommandError::Size));
    assert_eq!(Command::mapd(0, 33, 0, true), Err(CommandError::Size));
    assert!(Command::mapd(0, 32, 0, true).is_ok());
    // RDbase with PTA: aligned to 64 KiB, below 2^52.
    assert_eq!(RdBase::new(true, 0x80a_8000, 0), None);
    assert_eq!(RdBase::new(true, 1 << 52, 0), None);
    // A device ID past the table, an event count past ID_bits, an ICID past
    // CIDbits: see devid_beyond_table_refused.
}

#[test]
fn rdbase_pta_and_procnum() {
    // PTA: the redistributor's address bits 51:16.
    let rd = RdBase::new(true, 0x80c_0000, 9).unwrap();
    assert_eq!(rd.value(), 0x80c);
    assert_eq!(Command::sync(rd).0[2], 0x80c_0000);
    assert_eq!(
        RdBase::new(true, 0xf_ffff_ffff_0000, 0).unwrap().value(),
        0xf_ffff_ffff
    );
    // No PTA, as QEMU: the processor number.
    let rd = RdBase::new(false, 0x80c_0000, 9).unwrap();
    assert_eq!(rd.value(), 9);
    assert_eq!(Command::mapc(9, rd, true).0[2], 1 << 63 | 9 << 16 | 9);
}

#[test]
fn baser_encode_decode() {
    for page in [PageSize::K4, PageSize::K16, PageSize::K64] {
        for pages in [1, 8, 256] {
            for coherent in [false, true] {
                let pa = 0xabc_0000_0000 & !(page.bytes() - 1);
                let b = Baser::table(BaserType::Devices, 8, pa, page, pages, coherent);
                assert_eq!(Baser::decode(b.encode()), b, "{page:?} {pages}");
            }
        }
    }
    // 52-bit addresses with 64 KiB pages: bits 51:48 sit in 15:12.
    let b = Baser::table(
        BaserType::Collections,
        16,
        0xf_1234_5678_0000,
        PageSize::K64,
        1,
        true,
    );
    let v = b.encode();
    assert_eq!(v >> 12 & 0xf, 0xf);
    assert_eq!(v & 0xffff_ffff_0000, 0x1234_5678_0000);
    assert_eq!(Baser::decode(v), b);
    // Fields in place.
    let v = Baser::table(BaserType::Devices, 8, 0x4_0000_0000, PageSize::K64, 8, true).encode();
    assert_eq!(v >> 63, 1);
    assert_eq!(v >> 59 & 7, 0b111);
    assert_eq!(v >> 56 & 7, 1);
    assert_eq!(v >> 48 & 0x1f, 7);
    assert_eq!(v >> 10 & 3, 1);
    assert_eq!(v >> 8 & 3, 2);
    assert_eq!(v & 0xff, 7);
    // Indirect (bit 62) and OuterCache (55:53) are clear in the kernel's
    // words, and decode from their own bits.
    assert_eq!(v >> 62 & 1, 0);
    assert_eq!(v >> 53 & 7, 0);
    assert!(Baser::decode(1 << 62).indirect);
    assert_eq!(Baser::decode(0b101 << 53).outer_cache, 0b101);
    assert_eq!(Baser::decode(0b101 << 53).inner_cache, 0);
    // With 4 KiB and 16 KiB pages, bits 15:12 are address bits 15:12, not
    // PA[51:48] as with 64 KiB pages (IHI 0069, GITS_BASER).
    let v = Baser::table(BaserType::Devices, 8, 0x4_0000_5000, PageSize::K4, 1, true).encode();
    assert_eq!(
        v,
        1 << 63 | 0b111 << 59 | 1 << 56 | 7 << 48 | 0x4_0000_5000 | 1 << 10
    );
    assert_eq!(Baser::decode(v).pa, 0x4_0000_5000);
    let v = Baser::table(BaserType::Devices, 8, 0x4_0000_c000, PageSize::K16, 2, true).encode();
    assert_eq!(
        v,
        1 << 63 | 0b111 << 59 | 1 << 56 | 7 << 48 | 0x4_0000_c000 | 1 << 10 | 1 << 8 | 1
    );
    assert_eq!(Baser::decode(v).pa, 0x4_0000_c000);
    // Types read back as they are.
    for (code, ty) in [
        (0u64, BaserType::None),
        (1, BaserType::Devices),
        (2, BaserType::Vpes),
        (4, BaserType::Collections),
        (5, BaserType::Reserved(5)),
    ] {
        assert_eq!(Baser::decode(code << 56).ty, ty);
    }
    // The command queue: valid, inner write-back, 16 pages.
    let c = its::cbaser(0x4_0001_0000, true);
    assert_eq!(c, 1 << 63 | 0b111 << 59 | 0x4_0001_0000 | 1 << 10 | 15);
    assert_eq!(its::cbaser(0x4_0001_0000, false) >> 59 & 7, 0b001);
    assert_eq!(its::cbaser(0x4_0001_0000, false) >> 10 & 3, 0);
    // It took the queue if Valid, the address and Size read back as
    // written, whatever its attributes.
    let pa = 0x4_0001_0000;
    assert!(its::cbaser_took(c, pa));
    assert!(its::cbaser_took(its::cbaser(pa, false), pa));
    assert!(its::cbaser_took(c & !(3 << 10), pa));
    assert!(!its::cbaser_took(c & !(1 << 63), pa));
    assert!(!its::cbaser_took(c & !(1 << 34), pa));
    assert!(!its::cbaser_took(c & !0xff, pa));
    assert!(!its::cbaser_took(0, pa));
}

#[test]
fn page_size_fallback() {
    // Takes 64 KiB.
    assert_eq!(its::probe_page_size(|p| p), Some(PageSize::K64));
    // Only 16 KiB and 4 KiB.
    let mut tried = Vec::new();
    let got = its::probe_page_size(|p| {
        tried.push(p);
        if p == PageSize::K64 { PageSize::K16 } else { p }
    });
    assert_eq!(got, Some(PageSize::K16));
    assert_eq!(tried, [PageSize::K64, PageSize::K16]);
    // Only 4 KiB; and none.
    assert_eq!(its::probe_page_size(|_| PageSize::K4), Some(PageSize::K4));
    assert_eq!(
        its::probe_page_size(|p| if p == PageSize::K4 {
            PageSize::K64
        } else {
            PageSize::K4
        }),
        None
    );
    // The device table takes 64 KiB and the collection table only 4 KiB:
    // the layout uses each.
    let l = its::layout(
        &qemu(),
        probed(PageSize::K64),
        probed(PageSize::K4),
        0xffff,
        4,
    )
    .unwrap();
    assert_eq!(l.bits(Role::DeviceTable), Some(19));
    assert_eq!(l.bits(Role::CollectionTable), Some(12));
    assert_eq!(l.device_pages, 8);
    assert_eq!(l.collection_pages, 1);
    // A probe word has Valid clear and the page size asked for.
    let w = Baser::probe(BaserType::Devices, 8, PageSize::K16).encode();
    assert_eq!(w >> 63, 0);
    assert_eq!(Baser::decode(w).page, PageSize::K16);
}

#[test]
fn shareability_fallback() {
    // A non-shareable readback means non-cacheable, cleaned to the point
    // of coherency.
    let b = Baser::table(BaserType::Devices, 8, 0x4_0000_0000, PageSize::K64, 8, true);
    let readback = b.encode() & !(3 << 10);
    assert!(kirq::lpi::rewrite_nc(readback) && kirq::lpi::needs_flush(readback));
    // Outer Shareable keeps write-back attributes, but is cleaned.
    let outer = b.encode() & !(3 << 10) | 0b10 << 10;
    assert!(!kirq::lpi::rewrite_nc(outer) && kirq::lpi::needs_flush(outer));
    let again = Baser::table(
        BaserType::Devices,
        8,
        0x4_0000_0000,
        PageSize::K64,
        8,
        false,
    );
    assert_eq!(again.inner_cache, 0b001);
    assert_eq!(again.shareability, 0);
    assert!(!kirq::lpi::rewrite_nc(b.encode()) && !kirq::lpi::needs_flush(b.encode()));
}

#[test]
fn layout_and_need_bits() {
    // QEMU: 65,536 device IDs of 8 bytes, 512 KiB; the queue 64 KiB; one
    // 64 KiB page of collections: 640 KiB, so a 1 MiB piece, 20 bits.
    let l = its::layout(
        &qemu(),
        probed(PageSize::K64),
        probed(PageSize::K64),
        0xffff,
        4,
    )
    .unwrap();
    assert_eq!(
        l.tables(),
        [
            (Role::DeviceTable, 19),
            (Role::CommandQueue, 16),
            (Role::CollectionTable, 16)
        ]
    );
    assert_eq!(l.total(), 640 * 1024);
    assert_eq!(l.need_bits(), 20);
    assert_eq!(l.device_entries, 65536);
    assert!(l.fits(0, 1 << 20));
    assert!(!l.fits(0, 1 << 19));
    // From a watermark: aligned up to the first table's size.
    assert!(l.fits(4096, 1 << 21));
    assert!(!l.fits(4096, 1 << 20));
    assert!(l.fits(1 << 19, 1 << 21));
    assert!(!l.fits(u64::MAX - 4096, u64::MAX));
    // The interleaved retype C13b's fixer closed: half the piece taken
    // before the setup's first table, so the device table alone would fit
    // but the queue wouldn't. The check covers every missing table.
    assert!(!l.fits(1 << 19, 1 << 20));
    // Only the tables still missing count, for the fit and for need_bits.
    let dev_made = |r: Role| r == Role::DeviceTable;
    assert!(l.fits_missing(0, 1 << 17, dev_made));
    assert!(!l.fits_missing(0, 1 << 16, dev_made));
    assert_eq!(l.need_bits_missing(dev_made), 17);
    assert_eq!(l.need_bits_missing(|_| true), 12);
    assert!(l.fits_missing(1 << 20, 1 << 20, |_| true));
    // HCC covering every core: no collection table.
    let t = Typer { hcc: 8, ..qemu() };
    let l = its::layout(&t, probed(PageSize::K64), probed(PageSize::K64), 0xffff, 8).unwrap();
    assert_eq!(l.bits(Role::CollectionTable), None);
    assert_eq!(l.collection_pages, 0);
    // A small device table goes after the queue, largest first.
    let l = its::layout(&qemu(), probed(PageSize::K4), probed(PageSize::K4), 15, 4).unwrap();
    assert_eq!(
        l.tables(),
        [
            (Role::CommandQueue, 16),
            (Role::DeviceTable, 12),
            (Role::CollectionTable, 12)
        ]
    );
    // A 4 KiB page holds 512 entries, though only 16 were asked for.
    assert_eq!(l.device_entries, 512);
    // The bounds: past 2 MiB, or past 256 pages.
    let t = Typer {
        dev_bits: 20,
        ..qemu()
    };
    assert_eq!(
        its::layout(
            &t,
            probed(PageSize::K64),
            probed(PageSize::K64),
            (1 << 20) - 1,
            4
        ),
        Err(LayoutError::DeviceTableTooLarge { bytes: 8 << 20 })
    );
    assert_eq!(
        its::layout(
            &t,
            probed(PageSize::K4),
            probed(PageSize::K4),
            (1 << 18) - 1,
            4
        ),
        Err(LayoutError::DeviceTableTooLarge { bytes: 2 << 20 }),
        "512 pages of 4 KiB"
    );
    assert!(
        its::layout(
            &t,
            probed(PageSize::K64),
            probed(PageSize::K64),
            (1 << 18) - 1,
            4
        )
        .is_ok()
    );
    assert_eq!(MAX_DEVICE_TABLE, 2 << 20);
    // The device IDs are capped at 2^Devbits.
    let t = Typer {
        dev_bits: 8,
        ..qemu()
    };
    let l = its::layout(&t, probed(PageSize::K4), probed(PageSize::K4), 0xffff, 4).unwrap();
    assert_eq!(l.device_entries, 256);
    // Entry sizes of 0, or too many collections for a page.
    let bad = Probed {
        page: PageSize::K4,
        entry_size: 0,
    };
    assert_eq!(
        its::layout(&qemu(), bad, probed(PageSize::K4), 15, 4),
        Err(LayoutError::EntrySize)
    );
    let huge = Probed {
        page: PageSize::K4,
        entry_size: 1024,
    };
    assert_eq!(
        its::layout(&qemu(), probed(PageSize::K4), huge, 15, 8),
        Err(LayoutError::CollectionTableTooSmall)
    );
}

#[test]
fn devid_beyond_table_refused() {
    let l = its::layout(
        &qemu(),
        probed(PageSize::K64),
        probed(PageSize::K64),
        0xff,
        4,
    )
    .unwrap();
    // 256 IDs of 8 bytes round up to one 64 KiB page: 8192 entries.
    assert_eq!(l.device_entries, 8192);
    assert!(its::devid_ok(8191, l.device_entries));
    assert!(!its::devid_ok(8192, l.device_entries));
    assert!(!its::devid_ok(u32::MAX, l.device_entries));
    // An event count past ID_bits.
    let t = Typer {
        id_bits: 4,
        ..qemu()
    };
    assert_eq!(its::device_object_bits(16, &t), Ok(9));
    assert_eq!(its::device_object_bits(17, &t), Err(DeviceError::Events));
    // An ICID past CIDbits.
    let t = Typer {
        cid_bits: 2,
        ..qemu()
    };
    assert!(t.icid_ok(3) && !t.icid_ok(4));
    assert!(qemu().icid_ok(0xffff) && !qemu().icid_ok(0x1_0000));
}

#[test]
fn device_objects() {
    let t = qemu();
    // 2 events at least, rounded up to a power of two.
    assert_eq!([1, 2, 3, 4, 5, 64].map(its::event_bits), [1, 1, 2, 2, 3, 6]);
    // 256 + 2^m × 12, rounded up, at least 512.
    assert_eq!(its::device_object_bits(1, &t), Ok(9));
    assert_eq!(its::device_object_bits(16, &t), Ok(9));
    assert_eq!(its::device_object_bits(17, &t), Ok(10));
    assert_eq!(its::device_object_bits(64, &t), Ok(10));
    // The largest entry, 16 bytes, still fits 4 KiB.
    let big = Typer {
        itt_entry_size: 16,
        ..t
    };
    assert_eq!(its::device_object_bits(MAX_MSIS, &big), Ok(11));
    assert_eq!(its::device_object_bits(0, &t), Err(DeviceError::Count));
    assert_eq!(its::device_object_bits(65, &t), Err(DeviceError::Count));
}

#[test]
fn batch_sizes_fit_queue() {
    // 64 events over 8 cores.
    let (e, c) = (MAX_MSIS as u64, 8);
    assert_eq!(its::alloc_first_batch(e, c), 137);
    assert_eq!(its::alloc_second_batch(e, c), 72);
    assert_eq!(its::teardown_batch(e, c), 73);
    assert_eq!(its::setup_batch(c), 24);
    assert_eq!(QUEUE_BYTES, 64 * 1024);
    assert_eq!(QUEUE_COMMANDS, 2048);
    // An empty queue holds every one of them.
    let q = Queue::new(QUEUE_BYTES);
    for n in [137, 72, 73, 24] {
        assert!(n <= q.space(0));
    }
}

#[test]
fn queue_offsets_wrap_and_space() {
    let mut q = Queue::new(QUEUE_BYTES);
    assert_eq!(q.space(0), QUEUE_COMMANDS - 1);
    for i in 0..QUEUE_COMMANDS - 1 {
        assert_eq!(q.push(0), Some(i * 32));
    }
    // Full: one slot stays empty.
    assert_eq!(q.space(0), 0);
    assert_eq!(q.push(0), None);
    assert_eq!(q.write(), QUEUE_BYTES - 32);
    // The ITS reads on; the offset wraps to 0.
    assert_eq!(q.space(64), 2);
    assert_eq!(q.push(64), Some(QUEUE_BYTES - 32));
    assert_eq!(q.write(), 0);
    assert_eq!(q.push(64), Some(0));
    assert_eq!(q.space(64), 0);
    assert_eq!(q.next(QUEUE_BYTES - 32), 0);
    q.reset();
    assert_eq!(q.write(), 0);
    // The wait: done when CREADR reaches the target, stalled on bit 0.
    assert_eq!(its::wait_step(0x40, 0x40), WaitStep::Done);
    assert_eq!(its::wait_step(0x20, 0x40), WaitStep::Pending);
    assert_eq!(its::wait_step(0x41, 0x40), WaitStep::Stalled);
    assert_eq!(its::wait_step(0x20 | 1, 0x40), WaitStep::Stalled);
    // Bits outside 19:5 don't count.
    assert_eq!(its::wait_step(0x10_0040, 0x40), WaitStep::Done);
    assert_eq!(its::WAIT_BOUND, 1 << 20);
}

#[test]
fn device_header_round_trips() {
    use its::{DEVICE_MAGIC, DeviceHeader, header};
    let h = DeviceHeader {
        devid: 0xffff,
        rid: 0x1_0008,
        count: 64,
        lpi_base: 8192 + 64,
        cores: 0b1010_0101,
        mapped: true,
        event_bits: 6,
        events: u64::MAX,
    };
    let w = h.encode();
    assert_eq!(w[0], DEVICE_MAGIC);
    assert_eq!(DeviceHeader::decode(w), Some(h));
    assert!(h.has_event(0) && h.has_event(63) && !h.has_event(64));
    let small = DeviceHeader {
        count: 3,
        events: 0b101,
        mapped: false,
        ..h
    };
    assert_eq!(DeviceHeader::decode(small.encode()), Some(small));
    assert!(!small.has_event(1));
    // A wrong magic word, an unowned bit, a count of 0 or 65, an event at
    // or past the count, and an all-zero object are refused.
    let mut bad = small.encode();
    bad[0] ^= 1;
    assert_eq!(DeviceHeader::decode(bad), None);
    let mut bad = small.encode();
    bad[3] |= 1 << 9;
    assert_eq!(DeviceHeader::decode(bad), None);
    for count in [0, 65] {
        let mut bad = small.encode();
        bad[2] = (bad[2] & !0xffff_ffff) | count;
        assert_eq!(DeviceHeader::decode(bad), None);
    }
    let mut bad = small.encode();
    bad[4] = 1 << 3;
    assert_eq!(DeviceHeader::decode(bad), None);
    assert_eq!(DeviceHeader::decode([0; DeviceHeader::WORDS]), None);
    // The header fits the object's 256 bytes.
    assert!(DeviceHeader::WORDS as u64 * 8 <= its::DEVICE_HEADER);
    // The interrupt table's header: QEMU's 65,536 device-table entries
    // take 8 KiB of bitmap after 0x500, so three pages.
    assert_eq!(header::bytes(65_536), 0x500 + 8192);
    assert_eq!(header::bytes(65_536).div_ceil(4096), 3);
    assert_eq!(header::bytes(1), 0x508);
    assert_eq!(
        [Role::CommandQueue, Role::DeviceTable, Role::CollectionTable].map(Role::slot),
        [0, 1, 2]
    );
}
