// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry table: a written table reads back, and each way a table can
//! be wrong is refused.

use aspis_kil_format::{
    DEPRECATED, ENTRY_SIZE, Entry, Error, HEADER_SIZE, MAGIC, Spec, Table, header, write,
};

const CODE: u32 = 0x1000;
const END: u32 = 0x3000;

/// A library of two code pages, with eventcount 1, endpoint 1 and 2,
/// and an interface with no methods.
fn library(specs: &[Spec<'_>]) -> Vec<u8> {
    let mut b = vec![0u8; END as usize];
    let n = write(&mut b, specs, CODE, END).expect("write");
    assert!(n <= CODE as usize);
    b
}

fn specs() -> Vec<Spec<'static>> {
    vec![
        Spec {
            interface: 0x0100,
            major: 1,
            minor: 0,
            flags: 0,
            functions: &[0, 0x1000, 0x1010, 0x1020],
        },
        Spec {
            interface: 0x0100,
            major: 2,
            minor: 3,
            flags: 0,
            functions: &[0, 0, 0x2ffc],
        },
        Spec {
            interface: 0x0103,
            major: 1,
            minor: 0,
            flags: DEPRECATED,
            functions: &[0, 0x1100],
        },
        Spec {
            interface: 0x010f,
            major: 1,
            minor: 0,
            flags: 0,
            functions: &[0],
        },
    ]
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn a_written_table_reads_back() {
    let b = library(&specs());
    let t = Table::read(&b).expect("read");
    let h = t.header();
    assert_eq!((h.code_start, h.code_end, h.entry_count), (CODE, END, 4));
    assert_eq!(h.entries as usize, HEADER_SIZE);
    assert_eq!(t.len(), 4);
    let es: Vec<Entry> = t.entries().collect();
    assert_eq!(es.len(), 4);
    for (e, s) in es.iter().zip(specs()) {
        assert_eq!(
            (e.interface, e.major, e.minor),
            (s.interface, s.major, s.minor)
        );
        assert_eq!(e.functions as usize, s.functions.len());
        for (m, &f) in s.functions.iter().enumerate() {
            let want = (f != 0).then_some(f);
            assert_eq!(t.function(e, m as u16), want, "{e:?} method {m}");
        }
        assert_eq!(t.function(e, e.functions), None);
    }
    assert!(es[2].deprecated() && !es[0].deprecated());
    assert_eq!(t.find(0x0100, 2), Some(es[1]));
    assert_eq!(t.find(0x0100, 3), None);
    assert_eq!(t.find(0x0104, 1), None);
    assert_eq!(header(&b), Ok(h));
}

#[test]
fn an_empty_table_reads() {
    let b = library(&[]);
    let t = Table::read(&b).expect("read");
    assert!(t.is_empty());
    assert_eq!(t.entries().count(), 0);
}

#[test]
fn header_refusals() {
    let good = library(&specs());
    let refuse = |f: &dyn Fn(&mut Vec<u8>), want: Error| {
        let mut b = good.clone();
        f(&mut b);
        assert_eq!(Table::read(&b).err(), Some(want));
    };
    refuse(&|b| b.truncate(HEADER_SIZE - 1), Error::Short);
    refuse(&|b| b.truncate(END as usize - 1), Error::Short);
    refuse(&|b| b[0] = b'X', Error::Magic);
    refuse(&|b| put16(b, 8, 2), Error::Version);
    // A header shorter than 32 octets, or one longer that runs into the
    // entries, which start at 32 here; an entry size version 1 lacks.
    refuse(&|b| put16(b, 10, 24), Error::Header);
    refuse(&|b| put16(b, 10, 40), Error::Header);
    refuse(&|b| put16(b, 14, 24), Error::Header);
    // A build ID that runs into the entries.
    refuse(&|b| put16(b, 30, 8), Error::Header);
    refuse(&|b| put32(b, 20, 0x1004), Error::Code);
    refuse(&|b| put32(b, 24, 0x2ffc), Error::Code);
    refuse(&|b| put32(b, 20, END), Error::Code);
    refuse(&|b| put32(b, 24, END + 0x1000), Error::Short);
    let _ = MAGIC;
}

#[test]
fn what_a_later_library_adds_is_ignored() {
    // `aspis_kil_format`, "Extending the table": header flags and entry
    // flags this version doesn't know, and an entry's reserved field, are
    // ignored, so a later library that sets them still installs; the
    // table version alone breaks.
    let good = library(&specs());
    let e = |i: usize| HEADER_SIZE + i * ENTRY_SIZE;
    for f in [
        &(|b: &mut Vec<u8>| put16(b, 28, 0x8001)) as &dyn Fn(&mut Vec<u8>),
        &|b| put16(b, e(0) + 6, 0xfffe),
        &|b| put16(b, e(0) + 10, 0xffff),
    ] {
        let mut b = good.clone();
        f(&mut b);
        let t = Table::read(&b).expect("a later library's additions");
        assert_eq!(
            t.entries()
                .map(|x| (x.interface, x.major))
                .collect::<Vec<_>>(),
            Table::read(&good)
                .unwrap()
                .entries()
                .map(|x| (x.interface, x.major))
                .collect::<Vec<_>>()
        );
    }
}

/// `good`, as a later library would lay it out: a header of `size`
/// octets, its octets past 32 nonzero, then a build ID of `id` octets, and
/// the entries and function tables after them, each table's offset moved
/// with them. The code is where it was.
fn lengthen(good: &[u8], size: u16, id: u16) -> Vec<u8> {
    let shift = usize::from(size) + usize::from(id) - HEADER_SIZE;
    let code = CODE as usize;
    assert!(
        good[code - shift..code].iter().all(|&x| x == 0),
        "no room to move the tables"
    );
    let mut b = good.to_vec();
    b.copy_within(HEADER_SIZE..code - shift, HEADER_SIZE + shift);
    for (i, x) in b[HEADER_SIZE..HEADER_SIZE + shift].iter_mut().enumerate() {
        *x = 0xa5 ^ i as u8;
    }
    put16(&mut b, 10, size);
    put16(&mut b, 30, id);
    let entries = (HEADER_SIZE + shift) as u32;
    put32(&mut b, 16, entries);
    let count = usize::from(u16::from_le_bytes([b[12], b[13]]));
    for i in 0..count {
        let at = entries as usize + i * ENTRY_SIZE + 12;
        let t = u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        put32(&mut b, at, t + shift as u32);
    }
    b
}

#[test]
fn a_longer_header_and_a_build_id_are_read_past() {
    // `aspis_kil_format`, "Extending the table": a header longer than 32
    // octets, whatever its octets past them hold, and a build ID after it,
    // are skipped to the entries, which read as before.
    let good = library(&specs());
    let want = Table::read(&good).unwrap();
    for (size, id) in [(48, 0), (32, 16), (48, 8)] {
        let b = lengthen(&good, size, id);
        let t = Table::read(&b).unwrap_or_else(|e| panic!("header {size}, build ID {id}: {e:?}"));
        let h = t.header();
        assert_eq!((h.size, h.build_id_len), (size, id));
        assert_eq!(h.entries as usize, usize::from(size + id));
        assert_eq!(t.len(), want.len());
        for (e, w) in t.entries().zip(want.entries()) {
            assert_eq!(
                (e.interface, e.major, e.minor, e.functions),
                (w.interface, w.major, w.minor, w.functions)
            );
            for m in 0..=e.functions {
                assert_eq!(t.function(&e, m), want.function(&w, m), "{e:?} method {m}");
            }
        }
    }
}

#[test]
fn entry_refusals() {
    let good = library(&specs());
    let e = |i: usize| HEADER_SIZE + i * ENTRY_SIZE;
    let refuse = |f: &dyn Fn(&mut Vec<u8>), want: Error| {
        let mut b = good.clone();
        f(&mut b);
        assert_eq!(Table::read(&b).err(), Some(want));
    };
    // Entries past the code segment's start, or misaligned.
    refuse(&|b| put16(b, 12, 300), Error::Entries);
    refuse(&|b| put32(b, 16, 34), Error::Entries);
    // Out of order, and a major twice.
    refuse(&|b| put16(b, e(1) + 2, 1), Error::Order);
    refuse(&|b| put16(b, e(2), 0x00ff), Error::Order);
    // No slot 0.
    refuse(&|b| put16(b, e(3) + 8, 0), Error::Entry);
    // A function table in the code, misaligned, or over the entries.
    refuse(&|b| put32(b, e(0) + 12, CODE - 8), Error::FunctionTable);
    refuse(&|b| put32(b, e(0) + 12, 0x102), Error::FunctionTable);
    refuse(&|b| put32(b, e(0) + 12, e(1) as u32), Error::FunctionTable);
}

#[test]
fn function_refusals() {
    for (bad, why) in [
        (0x0ffc, "before the code"),
        (END, "at its end"),
        (0x1002, "misaligned"),
    ] {
        let s = [Spec {
            interface: 0x0103,
            major: 1,
            minor: 0,
            flags: 0,
            functions: &[0, bad],
        }];
        assert_eq!(
            Table::read(&library(&s)).err(),
            Some(Error::Function),
            "{why}"
        );
    }
    let s = [Spec {
        interface: 0x0103,
        major: 1,
        minor: 0,
        flags: 0,
        functions: &[0x1000],
    }];
    assert_eq!(
        Table::read(&library(&s)).err(),
        Some(Error::Function),
        "slot 0"
    );
}

#[test]
fn write_refuses_what_doesnt_fit() {
    let mut small = [0u8; 40];
    assert_eq!(write(&mut small, &specs(), CODE, END), Err(Error::Short));
}

#[test]
fn reading_never_panics_on_any_truncation_or_byte() {
    let good = library(&specs());
    let used = HEADER_SIZE + 4 * ENTRY_SIZE + 4 * 10;
    for i in 0..used {
        for v in [0u8, 1, 0x7f, 0xff] {
            let mut b = good.clone();
            b[i] = v;
            let _ = Table::read(&b);
        }
        let _ = Table::read(&good[..i]);
    }
}

#[test]
fn a_trusted_table_reads_as_the_checked_one() {
    let b = library(&specs());
    let checked = Table::read(&b).expect("read");
    let trusted = Table::trusted(&b).expect("trusted");
    assert_eq!(trusted.header(), checked.header());
    assert!(trusted.entries().eq(checked.entries()));
    let e = trusted.find(0x0100, 1).expect("endpoint 1");
    assert_eq!(trusted.function(&e, 2), Some(0x1010));
    assert_eq!(trusted.function(&e, 4), None);
    // Only the header is checked: a short or foreign one is still refused.
    assert_eq!(Table::trusted(&b[..16]).err(), Some(Error::Short));
    assert_eq!(
        Table::trusted(&b[..CODE as usize]).err(),
        Some(Error::Short)
    );
    let mut bad = b.clone();
    bad[0] = b'X';
    assert_eq!(Table::trusted(&bad).err(), Some(Error::Magic));
    // A function slot changed since the check, outside the code segment or
    // misaligned, gives no function: the runtime never jumps there.
    let slot = e.table as usize + 2 * 4;
    for f in [0x100u32, CODE - 4, 0x1012, END, u32::MAX] {
        let mut changed = b.clone();
        changed[slot..slot + 4].copy_from_slice(&f.to_le_bytes());
        let t = Table::trusted(&changed).expect("trusted");
        assert_eq!(t.function(&e, 2), None, "offset {f:#x}");
    }
}
