// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `place`, the boot stub's contiguous loader (kernel specification K80),
//! against a reference copy, and `relocations` given another file than
//! the plan's.

use aspis_elf::writer::{Rela, Writer, layout};
use aspis_elf::*;

/// The root server's default base (C17b; ADR 0041, rule 3).
const BASE: u64 = 0x40_0000;

/// What `place` should give: the span zeroed, each segment's file data
/// at its place, and each relative relocation written, computed here
/// without the crate's helpers.
fn reference(w: &Writer, base: u64) -> Vec<u8> {
    let file = w.build();
    let loads: Vec<_> = w.phdrs.iter().filter(|p| p.kind == PT_LOAD).collect();
    let start = loads[0].vaddr & !0xfff;
    let last = loads.last().unwrap();
    let end = (last.vaddr + last.memsz).div_ceil(0x1000) * 0x1000;
    let mut out = vec![0u8; (end - start) as usize];
    for p in &loads {
        let to = (p.vaddr - start) as usize;
        let from = p.offset as usize;
        out[to..to + p.filesz as usize].copy_from_slice(&file[from..from + p.filesz as usize]);
    }
    for r in &w.relas {
        if r.info == u64::from(R_AARCH64_RELATIVE) {
            let to = (r.offset - start) as usize;
            out[to..to + 8].copy_from_slice(&base.wrapping_add(r.addend).to_le_bytes());
        }
    }
    out
}

/// Places `w` into a buffer with guard octets on both sides, checks it
/// against the reference, and that the guards are untouched.
fn placed(w: &Writer, base: u64) {
    let file = w.build();
    let plan = plan(&file).unwrap();
    let len = plan.span().len() as usize;
    let mut buf = vec![0xaa; len + 128];
    // Stale octets inside the span, which `place` must zero.
    buf[64..64 + len].fill(0xff);
    place(&plan, &file, &mut buf[64..64 + len], base).unwrap();
    assert!(buf[..64].iter().all(|b| *b == 0xaa));
    assert!(buf[64 + len..].iter().all(|b| *b == 0xaa));
    assert_eq!(buf[64..64 + len], reference(w, base));
}

#[test]
fn every_shape_places_like_the_reference() {
    for w in [Writer::program(), Writer::separate_code(), Writer::packed()] {
        for base in [0, BASE, 0x7ff0_0000_0000, !0xfff] {
            placed(&w, base);
        }
    }
}

#[test]
fn the_canonical_program_placed() {
    let w = Writer::program();
    let file = w.build();
    let plan = plan(&file).unwrap();
    let mut dst = vec![0xffu8; 0x4000];
    place(&plan, &file, &mut dst, BASE).unwrap();
    let word = |at: usize| u64::from_le_bytes(dst[at..at + 8].try_into().unwrap());
    // The relocated pointers.
    assert_eq!(word(0x2000), BASE + layout::TEXT);
    assert_eq!(word(0x2008), BASE + layout::DATA);
    assert_eq!(word(0x3000), BASE + layout::RELRO);
    // The code and data copied, and the tails zeroed.
    assert!(dst[0x1000..0x1100].iter().all(|b| *b == 0xd5));
    assert!(dst[0x1100..0x2000].iter().all(|b| *b == 0));
    assert_eq!(dst[0x3008..0x3010], [0x22; 8]);
    assert!(dst[0x3010..].iter().all(|b| *b == 0));
}

#[test]
fn a_destination_of_another_length_is_refused() {
    let w = Writer::program();
    let file = w.build();
    let plan = plan(&file).unwrap();
    for len in [0, 0x3fff, 0x4001, 0x8000] {
        let mut dst = vec![0x5a; len];
        assert_eq!(place(&plan, &file, &mut dst, BASE), Err(Error::Destination));
        assert!(dst.iter().all(|b| *b == 0x5a), "written before refusing");
    }
}

/// A plan used with a file other than its own: never applied in silence.
#[test]
fn another_file_than_the_plans() {
    let w = Writer::program();
    let file = w.build();
    let plan = plan(&file).unwrap();
    let mut dst = vec![0; 0x4000];

    // Too short for a segment.
    assert_eq!(
        place(&plan, &file[..0x3008], &mut dst, BASE),
        Err(Error::Truncated)
    );

    // Too short for the relocation table: the iterator says so once.
    let short = &file[..layout::RELA as usize + 30];
    let mut r = relocations(&plan, short);
    assert_eq!(r.next(), Some(Err(Error::RelocationsOutsideFile)));
    assert_eq!(r.next(), None);
    assert_eq!(r.next(), None);

    // A relocation another file holds instead: refused as it is read,
    // after the good ones before it.
    let mut other = w.clone();
    other.relas[1] = Rela::relative(layout::TEXT, 0);
    let other = other.build();
    let got: Vec<_> = relocations(&plan, &other).collect();
    assert_eq!(got.len(), 2);
    assert!(got[0].is_ok());
    assert_eq!(got[1], Err(Error::TargetNotWritable));
    assert_eq!(
        place(&plan, &other, &mut dst, BASE),
        Err(Error::TargetNotWritable)
    );

    let mut other = w.clone();
    other.relas[0].info = (5 << 32) | u64::from(R_AARCH64_RELATIVE);
    let got: Vec<_> = relocations(&plan, &other.build()).collect();
    assert_eq!(got, [Err(Error::SymbolicRelocation)]);
}

/// A plan with no relocations relocates nothing.
#[test]
fn no_relocations() {
    let mut w = Writer::program();
    w.remove(PT_DYNAMIC);
    let file = w.build();
    let plan = plan(&file).unwrap();
    assert_eq!(relocations(&plan, &file).count(), 0);
    let mut dst = vec![0; 0x4000];
    place(&plan, &file, &mut dst, BASE).unwrap();
    // The RELRO segment's file data, unrelocated: zeros where the
    // pointers would be.
    assert_eq!(dst[0x2000..0x2010], [0; 16]);
}
