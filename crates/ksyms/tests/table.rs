// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic symbol table: a written table reads back, lookups find the
//! symbol that holds an offset and nothing outside one, each way a table
//! can be wrong is refused, and the writer keeps one symbol per address
//! by K68's rule.

use aspis_ksyms::{
    BUILD_ID_LEN, Candidate, ENTRY_SIZE, Error, HEADER_SIZE, MAGIC, MAX_NAME, MAX_SIZE, Symbol,
    Table, WriteError, fit_name, header, select, write,
};

const ID: [u8; BUILD_ID_LEN] = [0xa5; BUILD_ID_LEN];
const TEXT_END: u32 = 0x1000;

fn sym(offset: u32, size: u32, name: &str) -> Symbol {
    Symbol {
        offset,
        size,
        name: name.into(),
    }
}

/// A label at 0, two functions with a gap between them, a label that runs
/// to the last function, and the last function, which ends at the text's
/// end.
fn symbols() -> Vec<Symbol> {
    vec![
        sym(0, 0, "_start"),
        sym(0x100, 0x40, "aspis_kernel::a"),
        sym(0x200, 0x10, "<aspis_kernel::b::B as core::fmt::Debug>::fmt"),
        sym(0x300, 0, "aspis_vectors"),
        sym(0xf00, 0x100, "kernel_main"),
    ]
}

fn table() -> Vec<u8> {
    write(&symbols(), TEXT_END, &ID).expect("write")
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// The offset of entry `i`'s field at `field` (0 offset, 4 size, 8 name).
fn entry(i: usize, field: usize) -> usize {
    HEADER_SIZE + i * ENTRY_SIZE + field
}

#[test]
fn a_written_table_reads_back() {
    let bytes = table();
    let t = Table::parse(&bytes).expect("parse");
    assert_eq!(t.len(), 5);
    assert!(!t.is_empty());
    assert_eq!(t.build_id(), &ID);
    assert_eq!(t.header().text_end, TEXT_END);
    let read: Vec<Symbol> = t.iter().map(|e| sym(e.offset, e.size, e.name)).collect();
    assert_eq!(read, symbols());
    assert_eq!(header(&bytes).unwrap(), *t.header());

    // The layout the module docs give.
    assert_eq!(&bytes[..8], &MAGIC);
    assert_eq!(get32(&bytes, 20), HEADER_SIZE as u32);
    assert_eq!(get32(&bytes, 24), (HEADER_SIZE + 5 * ENTRY_SIZE) as u32);
    assert_eq!(
        get32(&bytes, 24) as usize + get32(&bytes, 28) as usize,
        bytes.len()
    );
    assert_eq!(&bytes[40..72], &ID);
}

#[test]
fn an_empty_table_reads_back_and_finds_nothing() {
    let bytes = write(&[], TEXT_END, &ID).unwrap();
    assert_eq!(bytes.len(), HEADER_SIZE);
    let t = Table::parse(&bytes).unwrap();
    assert!(t.is_empty());
    assert_eq!(t.lookup(0), None);
    assert_eq!(t.lookup(0x500), None);
    assert_eq!(t.get(0), None);
}

#[test]
fn lookups() {
    let bytes = table();
    let t = Table::parse(&bytes).unwrap();
    let at = |offset| t.lookup(offset).map(|f| (f.entry.name, f.delta));

    // At a label, and inside it up to the next symbol.
    assert_eq!(at(0), Some(("_start", 0)));
    assert_eq!(at(0xff), Some(("_start", 0xff)));
    // At a function, inside it, and its last octet.
    assert_eq!(at(0x100), Some(("aspis_kernel::a", 0)));
    assert_eq!(at(0x13f), Some(("aspis_kernel::a", 0x3f)));
    // Between two functions: past the first's size, before the second.
    assert_eq!(at(0x140), None);
    assert_eq!(at(0x1ff), None);
    assert_eq!(
        at(0x204),
        Some(("<aspis_kernel::b::B as core::fmt::Debug>::fmt", 4))
    );
    // A label runs to the next symbol.
    assert_eq!(at(0x300), Some(("aspis_vectors", 0)));
    assert_eq!(at(0xeff), Some(("aspis_vectors", 0xbff)));
    // The last entry, up to the text's end, and past it.
    assert_eq!(at(0xf00), Some(("kernel_main", 0)));
    assert_eq!(at(0xfff), Some(("kernel_main", 0xff)));
    assert_eq!(at(TEXT_END), None);
    assert_eq!(at(u32::MAX), None);

    // Before the first entry.
    let bytes = write(&[sym(0x10, 4, "f")], TEXT_END, &ID).unwrap();
    let t = Table::parse(&bytes).unwrap();
    assert_eq!(t.lookup(0), None);
    assert_eq!(t.lookup(0xf), None);
    assert_eq!(t.lookup(0x10).unwrap().entry.name, "f");
    // A last label runs to the text's end.
    let bytes = write(&[sym(0x10, 0, "l")], TEXT_END, &ID).unwrap();
    let t = Table::parse(&bytes).unwrap();
    assert_eq!(t.lookup(TEXT_END - 1).unwrap().delta, TEXT_END - 1 - 0x10);
    assert_eq!(t.lookup(TEXT_END), None);
}

/// Every offset of a larger table finds what a linear scan finds.
#[test]
fn lookup_agrees_with_a_linear_scan() {
    let symbols: Vec<Symbol> = (0..300u32)
        .map(|i| {
            sym(
                i * 16 + (i % 3),
                if i % 5 == 0 { 0 } else { 8 },
                &format!("f{i}"),
            )
        })
        .collect();
    let end = 300 * 16 + 8;
    let bytes = write(&symbols, end, &ID).unwrap();
    let t = Table::parse(&bytes).unwrap();
    for offset in 0..end + 4 {
        let want = symbols
            .iter()
            .rev()
            .find(|s| s.offset <= offset)
            .filter(|s| offset < end && (s.size == 0 || offset - s.offset < s.size))
            .map(|s| (s.name.as_str(), offset - s.offset));
        assert_eq!(
            t.lookup(offset).map(|f| (f.entry.name, f.delta)),
            want,
            "at {offset:#x}"
        );
    }
}

#[test]
fn refusals() {
    let good = table();
    let refuse = |b: &[u8], e: Error| assert_eq!(Table::parse(b).unwrap_err(), e, "{b:?}");

    // Too short for the header, at every length.
    for n in 0..HEADER_SIZE {
        refuse(&good[..n], Error::Short);
    }
    // Too large.
    let mut big = good.clone();
    big.resize(MAX_SIZE + 1, 0);
    refuse(&big, Error::TooLarge);

    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        b
    };
    refuse(&with(&|b| b[0] = b'X'), Error::Magic);
    refuse(&with(&|b| put16(b, 8, 2)), Error::Version);
    refuse(&with(&|b| put16(b, 10, 80)), Error::Header);
    refuse(&with(&|b| put16(b, 12, 16)), Error::Header);
    refuse(&with(&|b| put16(b, 14, 1)), Error::Header);
    refuse(&with(&|b| put16(b, 36, 2)), Error::BuildId);
    refuse(&with(&|b| put16(b, 38, 64)), Error::BuildId);

    // The layout: entries right after the header, names right after the
    // entries, to the table's end.
    refuse(&with(&|b| put32(b, 20, 76)), Error::Layout);
    refuse(
        &with(&|b| {
            let v = get32(b, 24) + 4;
            put32(b, 24, v)
        }),
        Error::Layout,
    );
    refuse(
        &with(&|b| {
            let v = get32(b, 28) - 1;
            put32(b, 28, v)
        }),
        Error::Layout,
    );
    refuse(&with(&|b| put32(b, 28, u32::MAX)), Error::Layout);
    refuse(&with(&|b| put32(b, 16, 6)), Error::Layout);
    refuse(&with(&|b| put32(b, 16, u32::MAX)), Error::Layout);
    refuse(&with(&|b| b.push(0)), Error::Layout);
    refuse(&good[..good.len() - 1], Error::Layout);

    // Unsorted, and a duplicate offset.
    refuse(&with(&|b| put32(b, entry(2, 0), 0x80)), Error::Order);
    refuse(&with(&|b| put32(b, entry(2, 0), 0x100)), Error::Order);
    // Past the text's end, ending past it, and a size that wraps.
    refuse(&with(&|b| put32(b, 32, 0xf00)), Error::Bounds);
    refuse(&with(&|b| put32(b, 32, 0xfff)), Error::Bounds);
    refuse(&with(&|b| put32(b, entry(4, 4), 0x101)), Error::Bounds);
    refuse(&with(&|b| put32(b, entry(4, 4), u32::MAX)), Error::Bounds);

    // Names: out of bounds, running out of bounds, empty, not printable.
    let names = get32(&good, 24) as usize;
    let names_size = get32(&good, 28);
    refuse(&with(&|b| put32(b, entry(0, 8), names_size)), Error::Name);
    refuse(&with(&|b| put32(b, entry(0, 8), u32::MAX)), Error::Name);
    let last = get32(&good, entry(4, 8)) as usize;
    refuse(&with(&|b| b[names + last] = 200), Error::Name);
    refuse(&with(&|b| b[names] = 0), Error::Name);
    refuse(&with(&|b| b[names + 1] = 0x7f), Error::Name);
    refuse(&with(&|b| b[names + 1] = 0x1f), Error::Name);
    refuse(&with(&|b| b[names + 1] = 0xc3), Error::Name);
}

#[test]
fn the_writer_refuses() {
    let w = |s: &[Symbol]| write(s, TEXT_END, &ID).unwrap_err();
    assert_eq!(
        w(&[sym(8, 0, "a"), sym(4, 0, "b")]),
        WriteError::Order { offset: 4 }
    );
    assert_eq!(
        w(&[sym(8, 0, "a"), sym(8, 0, "b")]),
        WriteError::Order { offset: 8 }
    );
    assert_eq!(
        w(&[sym(TEXT_END, 0, "a")]),
        WriteError::Bounds { offset: TEXT_END }
    );
    assert_eq!(
        w(&[sym(0, TEXT_END + 1, "a")]),
        WriteError::Bounds { offset: 0 }
    );
    assert_eq!(
        w(&[sym(4, u32::MAX, "a")]),
        WriteError::Bounds { offset: 4 }
    );
    assert_eq!(w(&[sym(0, 0, "")]), WriteError::EmptyName { offset: 0 });
    assert_eq!(
        w(&[sym(0, 0, "caf\u{e9}")]),
        WriteError::NotAscii("caf\u{e9}".into())
    );
    assert_eq!(w(&[sym(0, 0, "a\nb")]), WriteError::NotAscii("a\nb".into()));
    // Too many symbols for 1 MiB.
    let many: Vec<Symbol> = (0..70_000u32).map(|i| sym(i, 1, "abcdefgh")).collect();
    assert!(matches!(
        write(&many, 70_000, &ID).unwrap_err(),
        WriteError::TooLarge(_)
    ));
}

#[test]
fn long_names_are_cut() {
    assert_eq!(fit_name("short").unwrap(), "short");
    let exact = "x".repeat(MAX_NAME);
    assert_eq!(fit_name(&exact).unwrap(), exact);
    let long = "y".repeat(MAX_NAME + 1);
    let cut = fit_name(&long).unwrap();
    assert_eq!(cut.len(), MAX_NAME);
    assert!(cut.ends_with("..."));
    assert!(cut.starts_with(&"y".repeat(MAX_NAME - 3)));

    let bytes = write(&[sym(0, 4, &"z".repeat(2000))], TEXT_END, &ID).unwrap();
    let t = Table::parse(&bytes).unwrap();
    let name = t.get(0).unwrap().name;
    assert_eq!(name.len(), MAX_NAME);
    assert!(name.ends_with("..."));
}

fn cand(offset: u32, size: u32, name: &str, function: bool, global: bool) -> Candidate {
    Candidate {
        offset,
        size,
        name: name.into(),
        function,
        global,
    }
}

/// One symbol per address: a function over a label, global over local,
/// larger over smaller, then the name that sorts first; in any input
/// order.
#[test]
fn select_keeps_one_symbol_per_address() {
    let candidates = vec![
        cand(0x40, 0, "label", false, true),
        cand(0x40, 8, "local_fn", true, false),
        cand(0x10, 0, "z_label", false, false),
        cand(0x10, 0, "a_label", false, false),
        cand(0x20, 4, "small", true, true),
        cand(0x20, 8, "large", true, true),
        cand(0x30, 8, "local", true, false),
        cand(0x30, 8, "global", true, true),
        cand(0x50, 8, "b", true, true),
        cand(0x50, 8, "a", true, true),
    ];
    let want = vec![
        sym(0x10, 0, "a_label"),
        sym(0x20, 8, "large"),
        sym(0x30, 8, "global"),
        sym(0x40, 8, "local_fn"),
        sym(0x50, 8, "a"),
    ];
    assert_eq!(select(candidates.clone()), want);
    let mut reversed = candidates.clone();
    reversed.reverse();
    assert_eq!(select(reversed), want);
    let mut rotated = candidates;
    rotated.rotate_left(3);
    assert_eq!(select(rotated), want);
}

/// The same symbols write the same octets.
#[test]
fn writing_is_deterministic() {
    assert_eq!(table(), table());
}
