// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shapes the policy accepts, and the plan it gives for each
//! (kernel specification K79, K66).

use aspis_elf::writer::{Phdr, Rela, Writer, layout};
use aspis_elf::*;

/// Plans `w`'s file through the fuzz entry, so every accepted shape also
/// passes the entry's own invariant checks.
fn planned(w: &Writer) -> Plan {
    let file = w.build();
    fuzz::load_plan(&file).unwrap_or_else(|e| panic!("refused: {e}"))
}

#[test]
fn the_canonical_program() {
    let w = Writer::program();
    let p = planned(&w);
    let segs = p.segments();
    assert_eq!(segs.len(), 4);
    assert_eq!(
        segs[0],
        Segment {
            vaddr: 0,
            memsz: 0x900,
            filesz: 0x900,
            offset: 0,
            align: 0x1000,
            flags: PF_R,
        }
    );
    assert!(segs[1].executable() && !segs[1].writable());
    assert!(segs[2].writable() && segs[3].writable());
    assert_eq!(
        p.span(),
        Span {
            start: 0,
            end: 0x4000
        }
    );
    assert_eq!(p.span().len(), 0x4000);
    assert_eq!(p.entry(), layout::TEXT);
    assert_eq!(
        p.relro(),
        Some(Relro {
            start: 0x2000,
            end: 0x3000,
            segment: 2,
        })
    );
    assert_eq!(p.stack_size(), None);
    assert_eq!(p.tls(), None);
    assert_eq!(
        p.phdrs(),
        Some(Phdrs {
            vaddr: layout::PHOFF,
            segment: 0,
        })
    );
    assert!(p.phdrs_read_only());
    assert_eq!((p.phentsize(), p.phnum()), (56, 8));
    assert_eq!(
        p.rela(),
        Some(RelaTable {
            offset: layout::RELA,
            count: 4,
        })
    );
    assert_eq!(p.relocation_count(), 3);
    let file = w.build();
    let relocs: Vec<Reloc> = relocations(&p, &file).map(Result::unwrap).collect();
    assert_eq!(
        relocs,
        [
            Reloc {
                offset: layout::RELRO,
                addend: layout::TEXT,
            },
            Reloc {
                offset: layout::RELRO + 8,
                addend: layout::DATA,
            },
            Reloc {
                offset: layout::DATA,
                addend: layout::RELRO,
            },
        ]
    );
    assert_eq!(relocs[0].value(0x40_0000), 0x40_1000);
}

/// lld's `-z separate-code` layout: the data segment starts mid-page in
/// the file, congruent to its address (C17b).
#[test]
fn segments_sharing_a_file_page_but_no_virtual_page() {
    let p = planned(&Writer::separate_code());
    let data = p.segments()[3];
    assert_eq!((data.offset, data.vaddr), (0x2800, 0x3800));
    assert_eq!(p.span().end, 0x4000);
    let p = planned(&Writer::packed());
    assert_eq!(p.segments()[1].vaddr, 0x1900);
    assert_eq!(p.entry(), 0x1900);
}

#[test]
fn null_note_eh_frame_and_property_segments_are_ignored() {
    let mut w = Writer::program();
    w.phdrs.push(Phdr::default()); // PT_NULL, even past the file
    w.phdrs.push(Phdr {
        kind: PT_NULL,
        offset: u64::MAX,
        filesz: u64::MAX,
        ..Phdr::default()
    });
    for kind in [PT_NOTE, PT_GNU_EH_FRAME, PT_GNU_PROPERTY, PT_NOTE] {
        w.phdrs.push(Phdr {
            kind,
            flags: PF_R,
            offset: 0x100,
            vaddr: 0x100,
            filesz: 0x40,
            memsz: 0x40,
            align: 8,
        });
    }
    let p = planned(&w);
    assert_eq!(p.segments().len(), 4);
    assert_eq!(p.phnum(), 14);
}

#[test]
fn without_optional_segments() {
    // No PT_PHDR: the headers' place comes from e_phoff.
    let mut w = Writer::program();
    w.remove(PT_PHDR);
    let p = planned(&w);
    assert_eq!(p.phdrs().map(|h| h.vaddr), Some(layout::PHOFF));

    // No RELRO, no stack header, no dynamic table: nothing to relocate.
    let mut w = Writer::program();
    w.remove(PT_GNU_RELRO);
    w.remove(PT_GNU_STACK);
    w.remove(PT_DYNAMIC);
    let p = planned(&w);
    assert_eq!(p.relro(), None);
    assert_eq!(p.rela(), None);
    assert_eq!(p.relocation_count(), 0);
    assert_eq!(relocations(&p, &w.build()).count(), 0);

    // A dynamic table with no relocation tags.
    let mut w = Writer::program();
    for t in [DT_RELA, DT_RELASZ, DT_RELAENT, DT_RELACOUNT] {
        w.remove_tag(t);
    }
    assert_eq!(planned(&w).rela(), None);

    // A zero DT_RELASZ, with or without DT_RELA.
    let mut w = Writer::program();
    w.set_tag(DT_RELASZ, 0);
    assert_eq!(planned(&w).relocation_count(), 0);
    w.remove_tag(DT_RELA);
    assert_eq!(planned(&w).rela(), None);
}

/// Program headers outside every load, or in a writable or executable
/// one, give no read-only place (the stub refuses such a root server;
/// K80).
#[test]
fn where_the_program_headers_are() {
    let mut w = Writer::program();
    w.remove(PT_PHDR);
    w.phoff = layout::RELRO + 0x80;
    let p = planned(&w);
    assert_eq!(
        p.phdrs(),
        Some(Phdrs {
            vaddr: layout::RELRO + 0x80,
            segment: 2,
        })
    );
    assert!(!p.phdrs_read_only());

    let mut w = Writer::program();
    w.remove(PT_PHDR);
    w.phoff = layout::LEN; // past every segment, still in the file
    w.len = layout::LEN + 0x400;
    let p = planned(&w);
    assert_eq!(p.phdrs(), None);
    assert!(!p.phdrs_read_only());
}

#[test]
fn relro_rounding() {
    // RELRO starting mid-segment and mid-page: its start rounds down,
    // its end rounds down.
    let mut w = Writer::program();
    let r = w.find(PT_GNU_RELRO);
    r.vaddr = layout::RELRO + 0x10;
    r.offset = layout::RELRO + 0x10;
    r.memsz = 0xff0;
    let p = planned(&w);
    assert_eq!(
        p.relro(),
        Some(Relro {
            start: 0x2000,
            end: 0x3000,
            segment: 2,
        })
    );

    // Shorter than a page after rounding: none.
    let mut w = Writer::program();
    w.find(PT_GNU_RELRO).memsz = 0xff0;
    assert_eq!(planned(&w).relro(), None);

    // In a writable segment of three pages, covering the first two and
    // part of the third; the data segment moves above it.
    let mut w = Writer::program();
    let data = w.load(3);
    data.vaddr = 0x6000;
    data.offset = 0x3000;
    w.relas.last_mut().unwrap().offset = 0x6000;
    w.load(2).memsz = 0x3000;
    w.find(PT_GNU_RELRO).memsz = 0x2800;
    let p = planned(&w);
    assert_eq!(
        p.relro(),
        Some(Relro {
            start: 0x2000,
            end: 0x4000,
            segment: 2,
        })
    );
}

#[test]
fn stack_and_tls() {
    let mut w = Writer::program();
    w.find(PT_GNU_STACK).memsz = MAX_STACK;
    assert_eq!(planned(&w).stack_size(), Some(MAX_STACK));

    for align in [1, 8, 16, 64, MAX_TLS_ALIGN] {
        let mut w = Writer::program();
        w.phdrs.push(Phdr {
            kind: PT_TLS,
            flags: PF_R,
            offset: layout::RELRO + 0x100,
            vaddr: layout::RELRO + 0x100,
            filesz: 0x40,
            memsz: MAX_TLS,
            align,
        });
        let t = planned(&w).tls().unwrap();
        assert_eq!(
            t,
            Tls {
                vaddr: 0x2100,
                filesz: 0x40,
                memsz: MAX_TLS,
                align,
            }
        );
        assert_eq!(t.offset(), tls_offset(0x2100, align));
    }
}

/// Variables that all start as zero: `.tbss` alone. lld gives it the address
/// after the segment before it, rounded up, where no segment is (C26a).
#[test]
fn tls_without_file_data() {
    let end = planned(&Writer::program()).span().end;
    for vaddr in [layout::RELRO - 8, layout::RELRO, end] {
        let mut w = Writer::program();
        w.phdrs.push(Phdr {
            kind: PT_TLS,
            flags: PF_R,
            offset: layout::RELRO,
            vaddr,
            filesz: 0,
            memsz: 56,
            align: 8,
        });
        let t = planned(&w).tls().unwrap();
        assert_eq!((t.vaddr, t.filesz, t.memsz), (vaddr, 0, 56));
        assert_eq!(t.offset(), 16);
    }
}

/// The TLS rule against its formula: 16 + ((vaddr − 16) mod align), and
/// the residue it keeps (K65; C17b's correction of the research's
/// "TP + alignUp(16, p_align)").
#[test]
fn tls_offset_formula() {
    for align in [0u64, 1, 2, 8, 16, 32, 64, 4096] {
        let a = align.max(1);
        for vaddr in [
            0u64,
            1,
            15,
            16,
            17,
            0x2100,
            0x2108,
            0x2fff,
            0x7_0010,
            u64::MAX,
        ] {
            let off = tls_offset(vaddr, align);
            let want = 16 + (vaddr as i128 - 16).rem_euclid(a as i128) as u64;
            assert_eq!(off, want, "vaddr {vaddr:#x}, align {align}");
            assert!((16..16 + a).contains(&off));
            assert_eq!(off % a, vaddr % a);
        }
    }
    // Where the two rules differ: a template not aligned to its alignment
    // at address 0 of the thread pointer's alignment.
    assert_eq!(tls_offset(0x2010, 64), 16);
    assert_eq!(tls_offset(0x2030, 64), 48);
    // An alignment the plan refuses gives some offset, never a panic.
    for align in [3u64, u64::MAX, 1 << 63] {
        for vaddr in [0u64, 16, u64::MAX, u64::MAX - 1] {
            let _ = tls_offset(vaddr, align);
        }
    }
}

#[test]
fn flags_and_tags_accepted() {
    let mut w = Writer::program();
    w.set_tag(DT_FLAGS, 0x8 | 0x10); // DF_BIND_NOW, DF_STATIC_TLS
    w.set_tag(DT_FLAGS_1, 0);
    for t in [
        DT_SYMTAB,
        DT_SYMENT,
        DT_STRTAB,
        DT_STRSZ,
        DT_HASH,
        DT_GNU_HASH,
    ] {
        w.set_tag(t, 0x100);
    }
    // Repeats of tags the loader ignores are harmless.
    w.dynamic.push((DT_DEBUG, 0));
    planned(&w);

    // Exactly MAX_TAGS before DT_NULL.
    let mut w = Writer::program();
    while w.dynamic.len() < MAX_TAGS {
        w.dynamic.push((DT_DEBUG, 0));
    }
    planned(&w);
}

#[test]
fn the_bounds_are_reached() {
    // MAX_PHNUM headers, MAX_LOADS loads.
    let mut w = Writer::program();
    w.remove(PT_PHDR);
    let mut extra = 0u64;
    while w.phdrs.iter().filter(|p| p.kind == PT_LOAD).count() < MAX_LOADS {
        extra += 1;
        w.phdrs.push(Phdr {
            offset: 0,
            ..Phdr::load(0x10_0000 + extra * 0x1000, 0, 0x10, PF_R)
        });
    }
    while w.phdrs.len() < usize::from(MAX_PHNUM) {
        w.phdrs.push(Phdr::default());
    }
    let p = planned(&w);
    assert_eq!(p.segments().len(), MAX_LOADS);
    assert_eq!(p.phnum(), MAX_PHNUM);

    // A load aligned to MAX_ALIGN, the default base's alignment.
    let mut w = Writer::program();
    w.load(1).align = MAX_ALIGN;
    assert_eq!(planned(&w).segments()[1].align, MAX_ALIGN);

    // A span ending exactly at MAX_SPAN.
    let mut w = Writer::program();
    w.phdrs.push(Phdr {
        offset: 0,
        ..Phdr::load(MAX_SPAN - 0x1000, 0, 0x1000, PF_R | PF_W)
    });
    assert_eq!(planned(&w).span().end, MAX_SPAN);

    // MAX_RELOCATIONS relocations, in a table at the end of a longer
    // read-only segment.
    let mut w = Writer::program();
    let n = MAX_RELOCATIONS;
    let table = layout::LEN;
    w.rela_at = table;
    w.relas = (0..n)
        .map(|i| Rela::relative(layout::RELRO + (i % 0x100) * 8, i))
        .collect();
    w.set_tag(DT_RELA, 0x10_0000);
    w.set_tag(DT_RELASZ, n * RELA_LEN);
    w.set_tag(DT_RELACOUNT, n);
    w.phdrs.push(Phdr {
        offset: table,
        ..Phdr::load(0x10_0000, n * RELA_LEN, n * RELA_LEN, PF_R)
    });
    let p = planned(&w);
    assert_eq!(p.relocation_count(), n);
    assert_eq!(p.rela().map(|t| t.offset), Some(table));
}

/// A relocation in RELRO, in the data segment's tail past its file data,
/// and at the last 8 octets of a writable segment.
#[test]
fn relocation_targets() {
    let mut w = Writer::program();
    w.relas.push(Rela::relative(layout::DATA + 0xf8, 1));
    w.relas.push(Rela::relative(layout::RELRO + 0xff8, 2));
    w.set_tag(DT_RELASZ, w.relas.len() as u64 * RELA_LEN);
    assert_eq!(planned(&w).relocation_count(), 5);
}

/// The entry may be the last whole instruction of the text's file data,
/// with a zero-filled tail after it (K79).
#[test]
fn an_entry_at_the_last_word_of_the_file_data() {
    let mut w = Writer::program();
    w.load(1).memsz = 0x200;
    w.entry = layout::TEXT + 0xfc;
    assert_eq!(planned(&w).entry(), layout::TEXT + 0xfc);
}
