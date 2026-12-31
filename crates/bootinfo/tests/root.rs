// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's record (ADR 0041, rule 3; kernel specification K80):
//! the stub's `record_for` on planned ELF files, every refusal, RELRO's
//! split, and the record's own framing and checks.

use aspis_elf::writer::{Phdr, Writer, layout};
use aspis_elf::{PF_R, PT_GNU_RELRO, PT_GNU_STACK, PT_PHDR, PT_TLS, Plan};
use bootinfo::root::{RootError, record_for};
use bootinfo::segment_flags::{R, W, X};
use bootinfo::{
    BootInfo, ROOT_SERVER_BASE, ROOT_SERVER_STACK, RootSegment, RootServerError, RootServerImage,
    Writer as InfoWriter, kind,
};

/// Where the tests place the span.
const PHYS: u64 = 0x4_8000_0000;
/// The limit the kernel checks against: the library's base.
const LIMIT: u64 = 0x0000_7ff0_0000_0000;

fn plan(w: &Writer) -> Plan {
    aspis_elf::plan(&w.build()).unwrap_or_else(|e| panic!("refused: {e}"))
}

fn seg(phys: u64, offset: u64, size: u64, flags: u32) -> RootSegment {
    RootSegment {
        phys,
        offset,
        size,
        flags,
    }
}

/// The record's payload, through the boot information and back.
fn round_trip(r: &RootServerImage) -> RootServerImage {
    let mut payload = [0u8; RootServerImage::MAX_LEN];
    let n = r.write(&mut payload);
    assert_eq!(n, 32 + 32 * r.segments().len());
    let mut buf = vec![0u8; 4096];
    let len = {
        let mut w = InfoWriter::new(&mut buf).unwrap();
        w.memory_map_slot(0).unwrap();
        w.record(kind::KERNEL_PLACEMENT, &[&[0u8; 32]]).unwrap();
        w.record(kind::ROOT_SERVER_IMAGE, &[&payload[..n]]).unwrap();
        w.finish()
    };
    let info = BootInfo::parse(&buf[..len]).unwrap();
    // The record came in 1.1, 1.2 added the kernel symbols record, 1.3 the
    // panic region's, 1.4 that of the pages with keys, 1.5 a way to start the
    // stub, and 1.6 the record of the system that was started (ADR 0041, rule 2).
    assert_eq!(info.minor, bootinfo::VERSION_MINOR);
    assert_eq!(bootinfo::VERSION_MINOR, 6);
    info.root_server_image().unwrap().unwrap()
}

/// The canonical program: read-only headers, code, a writable segment
/// that RELRO covers whole, and writable data. RELRO's segment becomes
/// read-only, and every address follows the span's.
#[test]
fn the_canonical_program() {
    let p = plan(&Writer::program());
    let r = record_for(&p, PHYS, ROOT_SERVER_BASE).unwrap();
    assert_eq!(r.base, ROOT_SERVER_BASE);
    assert_eq!(r.entry, layout::TEXT);
    assert_eq!(r.phdrs, layout::PHOFF);
    assert_eq!((r.phentsize, r.phnum), (56, 8));
    assert_eq!(
        r.segments(),
        [
            seg(PHYS, 0, 0x1000, R),
            seg(PHYS + 0x1000, 0x1000, 0x1000, R | X),
            seg(PHYS + 0x2000, 0x2000, 0x1000, R),
            seg(PHYS + 0x3000, 0x3000, 0x1000, R | W),
        ]
    );
    assert_eq!(r.phys_span(), Some((PHYS, PHYS + 0x4000)));
    assert_eq!(r.check(LIMIT), Ok(()));
    assert_eq!(round_trip(&r), r);
}

/// lld's two other layouts: segments that share a file page but no
/// virtual page give the same kind of record.
#[test]
fn other_layouts() {
    for w in [Writer::separate_code(), Writer::packed()] {
        let p = plan(&w);
        let r = record_for(&p, PHYS, ROOT_SERVER_BASE).unwrap();
        assert_eq!(r.segments().len(), 4);
        assert_eq!(r.check(LIMIT), Ok(()));
        for (s, l) in r.segments().iter().zip(p.segments()) {
            assert_eq!(s.offset, l.pages().0);
            assert_eq!(s.phys, PHYS + s.offset - p.span().start);
        }
        assert_eq!(round_trip(&r), r);
    }
}

/// RELRO in the middle of a writable segment of three pages cuts it in
/// three: writable, read-only, writable (K79).
#[test]
fn relro_splits_its_segment() {
    let mut w = Writer::program();
    w.load(2).memsz = 0x3000;
    let relro = w.find(PT_GNU_RELRO);
    relro.vaddr = 0x3000;
    relro.offset = 0x3000;
    relro.filesz = 0;
    relro.memsz = 0x1000;
    let data = w.load(3);
    data.vaddr = 0x6000;
    data.offset = 0x3000;
    w.relas.last_mut().unwrap().offset = 0x6000;
    let r = record_for(&plan(&w), PHYS, ROOT_SERVER_BASE).unwrap();
    assert_eq!(
        r.segments(),
        [
            seg(PHYS, 0, 0x1000, R),
            seg(PHYS + 0x1000, 0x1000, 0x1000, R | X),
            seg(PHYS + 0x2000, 0x2000, 0x1000, R | W),
            seg(PHYS + 0x3000, 0x3000, 0x1000, R),
            seg(PHYS + 0x4000, 0x4000, 0x1000, R | W),
            seg(PHYS + 0x6000, 0x6000, 0x1000, R | W),
        ]
    );
    assert_eq!(r.check(LIMIT), Ok(()));

    // RELRO at the segment's end: two pieces, writable then read-only.
    let mut w = Writer::program();
    w.load(2).memsz = 0x2000;
    let relro = w.find(PT_GNU_RELRO);
    relro.vaddr = 0x3000;
    relro.offset = 0x3000;
    relro.filesz = 0;
    relro.memsz = 0x1000;
    let data = w.load(3);
    data.vaddr = 0x5000;
    data.offset = 0x3000;
    w.relas.last_mut().unwrap().offset = 0x5000;
    let r = record_for(&plan(&w), PHYS, ROOT_SERVER_BASE).unwrap();
    let flags: Vec<_> = r.segments().iter().map(|s| s.flags).collect();
    assert_eq!(flags, [R, R | X, R | W, R, R | W]);

    // No RELRO: the writable segment stays whole and writable.
    let mut w = Writer::program();
    w.remove(PT_GNU_RELRO);
    let r = record_for(&plan(&w), PHYS, ROOT_SERVER_BASE).unwrap();
    let flags: Vec<_> = r.segments().iter().map(|s| s.flags).collect();
    assert_eq!(flags, [R, R | X, R | W, R | W]);
}

/// The stub's refusals beyond the load policy (K80).
#[test]
fn refusals() {
    // Thread-local storage.
    let mut w = Writer::program();
    w.phdrs.push(Phdr {
        kind: PT_TLS,
        flags: PF_R,
        offset: layout::RELRO + 0x100,
        vaddr: layout::RELRO + 0x100,
        filesz: 0x40,
        memsz: 0x80,
        align: 8,
    });
    assert_eq!(
        record_for(&plan(&w), PHYS, ROOT_SERVER_BASE),
        Err(RootError::Tls)
    );

    // A stack larger than the kernel gives; exactly that much is fine,
    // and so is a PT_GNU_STACK that asks for nothing.
    let mut w = Writer::program();
    w.find(PT_GNU_STACK).memsz = ROOT_SERVER_STACK + 0x1000;
    assert_eq!(
        record_for(&plan(&w), PHYS, ROOT_SERVER_BASE),
        Err(RootError::Stack(ROOT_SERVER_STACK + 0x1000))
    );
    w.find(PT_GNU_STACK).memsz = ROOT_SERVER_STACK;
    assert!(record_for(&plan(&w), PHYS, ROOT_SERVER_BASE).is_ok());
    w.remove(PT_GNU_STACK);
    assert!(record_for(&plan(&w), PHYS, ROOT_SERVER_BASE).is_ok());

    // Program headers loaded in the code segment, not a read-only one.
    let mut w = Writer::program();
    w.remove(PT_PHDR);
    w.phoff = layout::TEXT + 0x200;
    w.load(1).filesz = 0x400;
    w.load(1).memsz = 0x400;
    let p = plan(&w);
    assert!(p.phdrs().is_some() && !p.phdrs_read_only());
    assert_eq!(
        record_for(&p, PHYS, ROOT_SERVER_BASE),
        Err(RootError::Phdrs)
    );

    // Program headers in no loaded segment at all.
    let mut w = Writer::program();
    w.remove(PT_PHDR);
    w.phoff = layout::DATA + 0x100;
    let p = plan(&w);
    assert!(p.phdrs().is_none());
    assert_eq!(
        record_for(&p, PHYS, ROOT_SERVER_BASE),
        Err(RootError::Phdrs)
    );

    // A span whose physical address isn't page-aligned.
    assert_eq!(
        record_for(&plan(&Writer::program()), PHYS + 8, ROOT_SERVER_BASE),
        Err(RootError::Record(RootServerError::SegmentAlignment))
    );
    // The base given is the record's, and the check refuses a bad one.
    let r = record_for(
        &plan(&Writer::program()),
        PHYS,
        ROOT_SERVER_BASE + 0x10_0000,
    )
    .unwrap();
    assert_eq!(r.base, ROOT_SERVER_BASE + 0x10_0000);
    assert_eq!(
        record_for(&plan(&Writer::program()), PHYS, ROOT_SERVER_BASE + 8),
        Err(RootError::Record(RootServerError::Base))
    );
    // Every refusal names its cause.
    for e in [
        RootError::Tls,
        RootError::Stack(1 << 20),
        RootError::Phdrs,
        RootError::TooManySegments,
        RootError::Record(RootServerError::Base),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

/// A valid record of three segments, for the check's refusals.
fn valid() -> RootServerImage {
    let mut r = RootServerImage::new(ROOT_SERVER_BASE, 0x1004, 0x40, 56, 6);
    r.push(seg(PHYS, 0, 0x1000, R)).unwrap();
    r.push(seg(PHYS + 0x1000, 0x1000, 0x2000, R | X)).unwrap();
    r.push(seg(PHYS + 0x4000, 0x4000, 0x1000, R | W)).unwrap();
    r
}

/// `r` with segment `i` changed by `f`.
fn with(i: usize, f: impl FnOnce(&mut RootSegment)) -> RootServerImage {
    let v = valid();
    let mut segs: Vec<RootSegment> = v.segments().to_vec();
    f(&mut segs[i]);
    let mut r = RootServerImage::new(v.base, v.entry, v.phdrs, v.phentsize, v.phnum);
    for s in segs {
        r.push(s).unwrap();
    }
    r
}

#[test]
fn the_records_check() {
    use RootServerError as E;
    assert_eq!(valid().check(LIMIT), Ok(()));
    // A gap between segments is fine, as long as the physical addresses
    // keep it.
    assert_eq!(valid().segments()[2].offset, 0x4000);

    let changed = |f: &dyn Fn(&mut RootServerImage)| {
        let mut r = valid();
        f(&mut r);
        r.check(LIMIT)
    };
    assert_eq!(changed(&|r| r.base = 0), Err(E::Base));
    assert_eq!(changed(&|r| r.base = ROOT_SERVER_BASE + 8), Err(E::Base));
    assert_eq!(changed(&|r| r.phentsize = 64), Err(E::PhEntSize));
    for phnum in [0, 33] {
        assert_eq!(changed(&|r| r.phnum = phnum), Err(E::PhNum));
    }
    assert_eq!(
        RootServerImage::new(ROOT_SERVER_BASE, 0, 0, 56, 1).check(LIMIT),
        Err(E::Count)
    );

    for bad in [
        with(1, |s| s.offset += 8),
        with(1, |s| s.phys += 8),
        with(1, |s| s.size = 0),
        with(1, |s| s.size = 0x1800),
    ] {
        assert_eq!(bad.check(LIMIT), Err(E::SegmentAlignment));
    }
    // Ending exactly at the limit is fine; a page past it isn't, nor an
    // end that overflows.
    assert_eq!(valid().check(ROOT_SERVER_BASE + 0x5000), Ok(()));
    assert_eq!(valid().check(ROOT_SERVER_BASE + 0x4000), Err(E::Limit));
    let r = with(2, |s| s.size = !0xfff);
    assert_eq!(r.check(u64::MAX), Err(E::Limit));

    // Overlapping or out of order.
    assert_eq!(
        with(2, |s| {
            s.offset = 0x2000;
            s.phys = PHYS + 0x2000;
        })
        .check(LIMIT),
        Err(E::Order)
    );
    assert_eq!(
        with(0, |s| {
            s.offset = 0x5000;
            s.phys = PHYS + 0x5000;
        })
        .check(LIMIT),
        Err(E::Order)
    );

    for flags in [0, W, X, W | X, R | W | X, R | 8, R | (1 << 31)] {
        assert_eq!(with(2, |s| s.flags = flags).check(LIMIT), Err(E::Rights));
    }
    assert_eq!(
        with(2, |s| s.phys += 0x1000).check(LIMIT),
        Err(E::Discontiguous)
    );
    assert_eq!(
        with(0, |s| s.phys = !0xfff).check(u64::MAX),
        Err(E::Discontiguous)
    );

    // The entry point in no executable segment, or off an instruction's
    // alignment.
    for entry in [0x10, 0x3000, 0x4010, 0x9000, valid().entry + 2] {
        assert_eq!(changed(&|r| r.entry = entry), Err(E::Entry));
    }
    // The program headers outside a read-only segment, or running past
    // its end.
    for phdrs in [0x1000, 0x4000, 0x1000 - 56 * 6 + 8] {
        assert_eq!(changed(&|r| r.phdrs = phdrs), Err(E::Phdrs));
    }
    assert_eq!(changed(&|r| r.phdrs = 0x1000 - 56 * 6), Ok(()));
    for e in [E::Base, E::Discontiguous, E::Phdrs] {
        assert!(e.to_string().starts_with("bad root server record: "));
    }
}

/// The payload's framing: length, count and the reserved words.
#[test]
fn the_records_framing() {
    let mut payload = [0u8; RootServerImage::MAX_LEN];
    let n = valid().write(&mut payload);
    assert_eq!(RootServerImage::read(&payload[..n]), Ok(valid()));
    for len in [0, 8, 31, n - 1, n + 1, n + 32] {
        let got = RootServerImage::read(payload.get(..len).unwrap_or(&payload));
        assert!(
            matches!(got, Err(RootServerError::Length)),
            "{len}: {got:?}"
        );
    }
    let mut bad = payload;
    bad[28..32].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        RootServerImage::read(&bad[..32]),
        Err(RootServerError::Count)
    );
    bad[28..32].copy_from_slice(&33u32.to_le_bytes());
    assert_eq!(RootServerImage::read(&bad), Err(RootServerError::Count));
    let mut bad = payload;
    bad[32 + 32 + 28] = 1;
    assert_eq!(
        RootServerImage::read(&bad[..n]),
        Err(RootServerError::Reserved)
    );

    // The most segments a record holds.
    let mut r = RootServerImage::new(ROOT_SERVER_BASE, 0x1000, 0, 56, 1);
    for i in 0..RootServerImage::MAX_SEGMENTS as u64 {
        let flags = if i == 1 { R | X } else { R };
        r.push(seg(PHYS + i * 0x1000, i * 0x1000, 0x1000, flags))
            .unwrap();
    }
    assert!(r.push(seg(0, 0, 0x1000, R)).is_err());
    assert_eq!(r.check(LIMIT), Ok(()));
    let mut payload = [0u8; RootServerImage::MAX_LEN];
    assert_eq!(r.write(&mut payload), RootServerImage::MAX_LEN);
    assert_eq!(RootServerImage::read(&payload), Ok(r));
}
