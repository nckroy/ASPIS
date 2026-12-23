// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every refusal of the policy, as a file the writer builds (feature
//! `writer`): at least one input per [`Error`] variant that [`plan`]
//! returns. The crate's tests check that `plan` and the fuzz entry refuse
//! each with its error, and the fuzz gate takes them as `elf-load-plan`'s
//! seeds, so every kind has one (ADR 0068, rule 5).
//!
//! [`plan`]: crate::plan

// A test tool: a misuse is a panic.
#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used
)]

use alloc::vec::Vec;

use crate::writer::{Phdr, Rela, Writer, layout};
use crate::*;

/// One refusal: what was changed, the error `plan` gives, and the file.
#[derive(Clone, Debug)]
pub struct Refusal {
    /// What was changed, in a few words.
    pub what: &'static str,
    /// The error [`plan`](crate::plan) refuses the file with.
    pub want: Error,
    /// The file.
    pub file: Vec<u8>,
}

/// The refusals built so far.
#[derive(Default)]
struct Cases(Vec<Refusal>);

impl Cases {
    /// `w`'s file, refused with `want`.
    fn refuses(&mut self, what: &'static str, w: &Writer, want: Error) {
        self.bytes(what, &w.build(), want);
    }

    fn bytes(&mut self, what: &'static str, file: &[u8], want: Error) {
        self.0.push(Refusal {
            what,
            want,
            file: file.to_vec(),
        });
    }

    /// The canonical program after `f` changes it, refused with `want`.
    fn changed(&mut self, what: &'static str, f: impl FnOnce(&mut Writer), want: Error) {
        let mut w = Writer::program();
        f(&mut w);
        self.refuses(what, &w, want);
    }
}

/// A tag list with `tag` added.
fn with_tag(tag: u64, v: u64) -> impl FnOnce(&mut Writer) {
    move |w| w.dynamic.push((tag, v))
}

/// Every refusal (module docs), in the policy's order: the ELF header,
/// the segment types, the loads, the other segments, the dynamic tags and
/// the relocations.
pub fn refusals() -> Vec<Refusal> {
    let mut s = Cases::default();
    let good = Writer::program().build();

    // The ELF header.
    for len in [0, 3, 10, 16, 63] {
        s.bytes("short file", &good[..len], Error::Truncated);
    }
    let mut bad = good.clone();
    bad[0] = 0x7e;
    s.bytes("magic", &bad, Error::BadMagic);
    s.changed("ELF32", |w| w.class = 1, Error::NotElf64);
    s.changed("big-endian", |w| w.encoding = 2, Error::NotLittleEndian);
    s.changed("ident version", |w| w.ident_version = 0, Error::BadVersion);
    s.changed("e_version", |w| w.version = 2, Error::BadVersion);
    s.changed("x86-64", |w| w.machine = 62, Error::NotAarch64);
    s.changed("ET_EXEC", |w| w.kind = 2, Error::NotDyn);
    s.changed("e_phentsize", |w| w.phentsize = 64, Error::BadPhentsize);
    s.changed("no headers", |w| w.phnum = Some(0), Error::BadPhnum);
    s.changed("33 headers", |w| w.phnum = Some(33), Error::BadPhnum);
    // The writer grows the file to hold what it writes: cut it back.
    let mut w = Writer::program();
    w.phoff = layout::LEN - 100;
    let mut f = w.build();
    f.truncate(layout::LEN as usize);
    s.bytes("headers past the end", &f, Error::HeadersOutsideFile);
    let mut f = good.clone();
    f[32..40].copy_from_slice(&(u64::MAX - 100).to_le_bytes());
    s.bytes("headers' offset overflows", &f, Error::HeadersOutsideFile);

    // Segment types.
    for kind in [PT_SHLIB, 0x7000_0000, 0x6474_e554, 0xffff_ffff] {
        s.changed(
            "unknown type",
            |w| {
                w.phdrs.push(Phdr {
                    kind,
                    ..Phdr::default()
                })
            },
            Error::UnknownSegment,
        );
    }
    for kind in [
        PT_DYNAMIC,
        PT_GNU_RELRO,
        PT_GNU_STACK,
        PT_PHDR,
        PT_GNU_PROPERTY,
        PT_TLS,
    ] {
        s.changed(
            "repeated",
            |w| {
                let p = Phdr {
                    kind,
                    flags: PF_R,
                    offset: 0x100,
                    vaddr: 0x100,
                    filesz: 8,
                    memsz: 8,
                    align: 8,
                };
                w.phdrs.push(p);
                w.phdrs.push(p);
            },
            Error::RepeatedSegment,
        );
    }
    s.changed(
        "interpreter",
        |w| {
            w.phdrs.push(Phdr {
                kind: PT_INTERP,
                ..Phdr::default()
            })
        },
        Error::Interp,
    );
    for kind in [PT_NOTE, PT_GNU_EH_FRAME, PT_GNU_PROPERTY] {
        s.changed(
            "ignored segment outside the file",
            |w| {
                w.phdrs.push(Phdr {
                    kind,
                    flags: PF_R,
                    offset: layout::LEN - 8,
                    filesz: 9,
                    ..Phdr::default()
                })
            },
            Error::SegmentOutsideFile,
        );
    }

    // The loads.
    s.changed(
        "no load",
        |w| w.phdrs.retain(|p| p.kind != PT_LOAD),
        Error::NoLoad,
    );
    s.changed(
        "17 loads",
        |w| {
            for i in 0..13 {
                w.phdrs.push(Phdr {
                    offset: 0,
                    ..Phdr::load(0x10_0000 + i * 0x1000, 0, 8, PF_R)
                });
            }
        },
        Error::TooManyLoads,
    );
    s.changed(
        "loads out of order",
        |w| {
            let i = w.phdrs.iter().position(|p| p.kind == PT_LOAD).unwrap();
            w.phdrs.swap(i + 1, i + 2);
        },
        Error::LoadsOutOfOrder,
    );
    s.changed(
        "two loads at one address",
        |w| {
            let text = *w.load(1);
            w.phdrs.insert(3, text);
        },
        Error::LoadsOutOfOrder,
    );
    for align in [0, 1, 0x800, 0x3000, MAX_ALIGN << 1, 1 << 40] {
        s.changed("p_align", |w| w.load(1).align = align, Error::BadAlign);
    }
    s.changed(
        "offset not congruent",
        |w| w.load(1).offset = layout::TEXT + 0x10,
        Error::NotCongruent,
    );
    s.changed(
        "file above memory",
        |w| w.load(3).filesz = 0x101,
        Error::FileAboveMemory,
    );
    s.changed(
        "file data far above memory",
        |w| w.load(3).filesz = 0x100 + layout::LEN,
        Error::FileAboveMemory,
    );
    s.changed(
        "file data past the end",
        |w| {
            w.load(3).filesz = 0x10;
            w.len = layout::DATA + 8;
            w.patches.retain(|(at, _)| *at < layout::DATA);
        },
        Error::SegmentOutsideFile,
    );
    s.changed(
        "empty load",
        |w| {
            let d = w.load(3);
            d.filesz = 0;
            d.memsz = 0;
        },
        Error::EmptyLoad,
    );
    s.changed(
        "end overflows",
        |w| {
            w.phdrs.push(Phdr {
                offset: 0,
                ..Phdr::load(0xffff_ffff_ffff_f000, 0, 0x2000, PF_R)
            })
        },
        Error::AddressOverflow,
    );
    s.changed(
        "rounded end overflows",
        |w| {
            w.phdrs.push(Phdr {
                offset: 0,
                ..Phdr::load(0xffff_ffff_ffff_f000, 0, 0xfff, PF_R)
            })
        },
        Error::AddressOverflow,
    );
    // Disjoint in octets, sharing the page at 0x3000.
    s.changed(
        "two loads in one page",
        |w| {
            w.load(2).memsz = 0x1080;
            let d = w.load(3);
            d.vaddr = 0x3800;
            d.offset = 0x3800;
        },
        Error::SharedPage,
    );
    s.changed(
        "overlapping loads",
        |w| w.load(1).memsz = 0x1001,
        Error::SharedPage,
    );
    s.changed(
        "span past 64 GiB",
        |w| {
            w.phdrs.push(Phdr {
                offset: 0,
                ..Phdr::load(MAX_SPAN, 0, 0x1000, PF_R)
            })
        },
        Error::SpanTooLarge,
    );
    s.changed(
        "span ending past 64 GiB",
        |w| {
            w.phdrs.push(Phdr {
                offset: 0,
                ..Phdr::load(MAX_SPAN - 0x1000, 0, 0x1001, PF_R)
            })
        },
        Error::SpanTooLarge,
    );
    s.changed(
        "execute-only",
        |w| w.load(1).flags = PF_X,
        Error::NotReadable,
    );
    s.changed("write-only", |w| w.load(3).flags = PF_W, Error::NotReadable);
    s.changed(
        "W and X",
        |w| w.load(3).flags = PF_R | PF_W | PF_X,
        Error::WritableExecutable,
    );

    // The stack and TLS.
    s.changed(
        "executable stack",
        |w| w.find(PT_GNU_STACK).flags = PF_R | PF_W | PF_X,
        Error::ExecutableStack,
    );
    s.changed(
        "stack over 1 GiB",
        |w| w.find(PT_GNU_STACK).memsz = MAX_STACK + 1,
        Error::StackTooLarge,
    );
    let tls = Phdr {
        kind: PT_TLS,
        flags: PF_R,
        offset: 0x2100,
        vaddr: 0x2100,
        filesz: 0x40,
        memsz: 0x80,
        align: 16,
    };
    for (what, t) in [
        ("TLS align 0", Phdr { align: 0, ..tls }),
        ("TLS align 3", Phdr { align: 3, ..tls }),
        ("TLS align 8192", Phdr { align: 8192, ..tls }),
        (
            "TLS file above memory",
            Phdr {
                filesz: 0x81,
                ..tls
            },
        ),
        (
            "TLS over 1 MiB",
            Phdr {
                memsz: MAX_TLS + 1,
                ..tls
            },
        ),
        (
            "TLS template unloaded",
            Phdr {
                vaddr: 0x5000,
                ..tls
            },
        ),
        (
            "TLS template across loads",
            Phdr {
                vaddr: 0x2ff0,
                ..tls
            },
        ),
        (
            "TLS template without file data past the span",
            Phdr {
                vaddr: 0x5001,
                filesz: 0,
                ..tls
            },
        ),
        (
            "TLS template overflows",
            Phdr {
                vaddr: u64::MAX,
                ..tls
            },
        ),
    ] {
        s.changed(what, |w| w.phdrs.push(t), Error::BadTls);
    }

    // The entry point.
    // Off an instruction's alignment, as well as outside the text.
    for entry in [
        0,
        layout::RELRO,
        layout::TEXT + 0x100,
        layout::TEXT + 2,
        0x5000,
        u64::MAX,
    ] {
        s.changed("entry", |w| w.entry = entry, Error::EntryNotExecutable);
    }
    // In the text's zero-filled tail, and an instruction that runs past
    // the end of the text's file data: inside its memory, outside its file
    // data (K79).
    s.changed(
        "entry in the text's zero-filled tail",
        |w| {
            w.load(1).memsz = 0x200;
            w.entry = layout::TEXT + 0x100;
        },
        Error::EntryNotExecutable,
    );
    s.changed(
        "entry's instruction past the file data",
        |w| {
            w.load(1).filesz = 0x102;
            w.load(1).memsz = 0x200;
            w.entry = layout::TEXT + 0x100;
        },
        Error::EntryNotExecutable,
    );

    // PT_PHDR.
    s.changed(
        "PT_PHDR address",
        |w| w.find(PT_PHDR).vaddr = 0x80,
        Error::BadPhdr,
    );
    s.changed(
        "PT_PHDR offset",
        |w| w.find(PT_PHDR).offset = 0x80,
        Error::BadPhdr,
    );
    s.changed(
        "PT_PHDR, headers unloaded",
        |w| {
            w.phoff = layout::LEN;
            w.len = layout::LEN + 0x400;
            let p = w.find(PT_PHDR);
            p.offset = layout::LEN;
            p.vaddr = layout::LEN;
        },
        Error::BadPhdr,
    );

    // RELRO.
    s.changed(
        "RELRO over the code",
        |w| {
            let r = w.find(PT_GNU_RELRO);
            r.vaddr = layout::TEXT;
            r.memsz = 0x100;
        },
        Error::BadRelro,
    );
    // Its start, rounded down, would leave its writable segment: it
    // starts in the code segment's page.
    s.changed(
        "RELRO starting before its segment",
        |w| {
            let r = w.find(PT_GNU_RELRO);
            r.vaddr = layout::RELRO - 0x10;
            r.memsz = 0x1000;
        },
        Error::BadRelro,
    );
    s.changed(
        "RELRO past its segment",
        |w| w.find(PT_GNU_RELRO).memsz = 0x1001,
        Error::BadRelro,
    );
    s.changed(
        "RELRO across two writable segments",
        |w| w.find(PT_GNU_RELRO).memsz = 0x1010,
        Error::BadRelro,
    );

    // The dynamic table.
    s.changed(
        "no DT_NULL",
        |w| {
            w.terminate = false;
            w.find(PT_DYNAMIC).filesz = w.dynamic.len() as u64 * 16;
        },
        Error::BadDynamic,
    );
    s.changed(
        "dynamic table unloaded",
        |w| {
            let d = w.find(PT_DYNAMIC);
            d.vaddr = 0x5000;
        },
        Error::BadDynamic,
    );
    s.changed(
        "dynamic table past file data",
        |w| w.find(PT_DYNAMIC).filesz = 0x501,
        Error::BadDynamic,
    );
    s.changed(
        "dynamic table's offset and address disagree",
        |w| w.find(PT_DYNAMIC).offset = layout::DYNAMIC + 0x10,
        Error::BadDynamic,
    );
    s.changed(
        "repeated DT_RELA",
        with_tag(DT_RELA, layout::RELA),
        Error::BadDynamic,
    );
    // Each tag the policy reads (K79) is refused when repeated. C17b's
    // coverage review found these four repeats reached only by the fuzz
    // corpus, and DT_FLAGS's not at all.
    s.changed(
        "repeated DT_RELASZ",
        with_tag(DT_RELASZ, 3 * RELA_LEN),
        Error::BadDynamic,
    );
    s.changed(
        "repeated DT_RELAENT",
        with_tag(DT_RELAENT, RELA_LEN),
        Error::BadDynamic,
    );
    s.changed(
        "repeated DT_RELACOUNT",
        with_tag(DT_RELACOUNT, 3),
        Error::BadDynamic,
    );
    s.changed(
        "repeated DT_FLAGS",
        |w| w.dynamic.extend([(DT_FLAGS, 0), (DT_FLAGS, 0)]),
        Error::BadDynamic,
    );
    s.changed(
        "repeated DT_FLAGS_1",
        with_tag(DT_FLAGS_1, DF_1_PIE),
        Error::BadDynamic,
    );
    s.changed(
        "DT_RELASZ not a multiple of 24",
        |w| w.set_tag(DT_RELASZ, 4 * RELA_LEN + 8),
        Error::BadDynamic,
    );
    s.changed(
        "DT_RELASZ without DT_RELA",
        |w| w.remove_tag(DT_RELA),
        Error::BadDynamic,
    );
    s.changed(
        "65 tags",
        |w| {
            while w.dynamic.len() <= MAX_TAGS {
                w.dynamic.push((DT_DEBUG, 0));
            }
        },
        Error::TooManyTags,
    );
    for tag in [3, 12, 13, 14, 15, 16, 24, 25, 26, 0x6fff_fffe, u64::MAX] {
        s.changed("unknown tag", with_tag(tag, 0), Error::UnknownTag);
    }
    s.changed("DT_TEXTREL", with_tag(DT_TEXTREL, 0), Error::TextRel);
    s.changed("DF_TEXTREL", with_tag(DT_FLAGS, DF_TEXTREL), Error::TextRel);
    for tag in [DT_RELR, DT_RELRSZ, DT_RELRENT] {
        s.changed("RELR", with_tag(tag, 8), Error::Relr);
    }
    for tag in [DT_REL, DT_RELSZ, DT_RELENT] {
        s.changed("REL", with_tag(tag, 16), Error::Rel);
    }
    for tag in [DT_JMPREL, DT_PLTREL, DT_PLTRELSZ] {
        s.changed("PLT", with_tag(tag, 7), Error::JmpRel);
    }
    s.changed("DT_NEEDED", with_tag(DT_NEEDED, 1), Error::Needed);
    s.changed(
        "DF_1_NOW",
        |w| w.set_tag(DT_FLAGS_1, DF_1_PIE | 1),
        Error::BadFlags,
    );
    s.changed(
        "DT_RELAENT",
        |w| w.set_tag(DT_RELAENT, 16),
        Error::BadRelaEnt,
    );
    s.changed(
        "DT_RELA without DT_RELASZ",
        |w| w.remove_tag(DT_RELASZ),
        Error::MissingRelaSize,
    );

    // The relocations. A size past the bound is refused before the table
    // is looked for, in a file far smaller than it.
    s.changed(
        "65,537 relocations",
        |w| w.set_tag(DT_RELASZ, (MAX_RELOCATIONS + 1) * RELA_LEN),
        Error::TooManyRelocations,
    );
    s.changed(
        "a table of 2^64 octets",
        |w| w.set_tag(DT_RELASZ, u64::MAX),
        Error::TooManyRelocations,
    );
    s.changed(
        "table past its segment's file data",
        |w| w.set_tag(DT_RELA, layout::DATA),
        Error::RelocationsOutsideFile,
    );
    s.changed(
        "table unloaded",
        |w| w.set_tag(DT_RELA, 0x5000),
        Error::RelocationsOutsideFile,
    );
    s.changed(
        "table address overflows",
        |w| w.set_tag(DT_RELA, u64::MAX - 8),
        Error::RelocationsOutsideFile,
    );
    for info in [257u64, 1025, 1026, 1028, 1030, 1031, 1032, 0xffff_ffff] {
        s.changed(
            "relocation type",
            |w| w.relas[0].info = info,
            Error::BadRelocationType,
        );
    }
    for info in [(1u64 << 32) | 1027, 1 << 32, (7 << 32) | 257] {
        s.changed(
            "symbolic relocation",
            |w| w.relas[1].info = info,
            Error::SymbolicRelocation,
        );
    }
    for target in [
        0,
        layout::RELA,
        layout::TEXT,
        // Straddles the RELRO segment's end and the data segment's start.
        layout::DATA - 4,
        layout::DATA + 0xf9,
        0x5000,
        u64::MAX - 4,
    ] {
        s.changed(
            "relocation target",
            |w| w.relas[3] = Rela::relative(target, 0),
            Error::TargetNotWritable,
        );
    }

    s.0
}
