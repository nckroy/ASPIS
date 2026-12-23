// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `elf-load-plan` wraps [`load_plan`] in libFuzzer inside
//! `fuzz/`, its own workspace; nothing here depends on a fuzz crate. The
//! function is plain and public, so this crate's tests run it over every
//! input they build.
//!
//! [`load_plan`] runs [`plan`](crate::plan) and, for an accepted file,
//! checks every invariant of the policy again, independently of how
//! `plan` reached it, with `assert!`, so a broken property is a panic:
//! the plan's own fields, and the refusals (K79), which it checks by
//! reading the file's header, program headers and dynamic tags itself. It
//! allocates nothing, so the target's memory bound never meets a false
//! finding. It doesn't call [`place`](crate::place): the fuzz gate does,
//! into a buffer of bounded size it allocates itself.

// A broken property is a panic, which the fuzz target reports.
#![allow(clippy::indexing_slicing, clippy::expect_used)]

use crate::{
    DF_1_PIE, DF_TEXTREL, DT_DEBUG, DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_HASH, DT_NULL, DT_RELA,
    DT_RELACOUNT, DT_RELAENT, DT_RELASZ, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB, EM_AARCH64,
    ET_DYN, Error, MAX_ALIGN, MAX_LOADS, MAX_SPAN, MAX_STACK, MAX_TAGS, MAX_TLS, MAX_TLS_ALIGN,
    PAGE, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_PROPERTY, PT_GNU_RELRO,
    PT_GNU_STACK, PT_LOAD, PT_NOTE, PT_NULL, PT_PHDR, PT_TLS, Plan, RELA_LEN, Segment, relocations,
};

/// Plans `data` and, if it is accepted, checks the plan (module docs).
/// Returns the plan, or the refusal the input met, for the gate's kinds.
pub fn load_plan(data: &[u8]) -> Result<Plan, Error> {
    let plan = crate::plan(data)?;
    check(&plan, data);
    Ok(plan)
}

/// Whether `[at, at + len)` is inside `s`'s memory, computed without the
/// crate's helpers.
fn inside(s: &Segment, at: u64, len: u64) -> bool {
    match (at.checked_add(len), s.vaddr.checked_add(s.memsz)) {
        (Some(end), Some(s_end)) => s.vaddr <= at && end <= s_end,
        _ => false,
    }
}

/// The little-endian `u16`, `u32` and `u64` at `at` of `data`; an
/// accepted file holds every field read here.
fn u16_at(data: &[u8], at: u64) -> u16 {
    let at = at as usize;
    u16::from_le_bytes(data[at..at + 2].try_into().expect("two octets"))
}
fn u32_at(data: &[u8], at: u64) -> u32 {
    let at = at as usize;
    u32::from_le_bytes(data[at..at + 4].try_into().expect("four octets"))
}
fn u64_at(data: &[u8], at: u64) -> u64 {
    let at = at as usize;
    u64::from_le_bytes(data[at..at + 8].try_into().expect("eight octets"))
}

/// The segment types an accepted file may have (K79). `PT_INTERP`,
/// `PT_SHLIB` and every other type are refused.
const SEGMENT_TYPES: [u32; 10] = [
    PT_NULL,
    PT_LOAD,
    PT_DYNAMIC,
    PT_NOTE,
    PT_PHDR,
    PT_TLS,
    PT_GNU_EH_FRAME,
    PT_GNU_STACK,
    PT_GNU_RELRO,
    PT_GNU_PROPERTY,
];

/// The segment types an accepted file has at most one of.
const SINGLE_TYPES: [u32; 6] = [
    PT_DYNAMIC,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_TLS,
    PT_PHDR,
    PT_GNU_PROPERTY,
];

/// The dynamic tags an accepted file may have, before `DT_NULL` (K79):
/// the `RELA` table's, the flags, and tags a loader ignores. `DT_TEXTREL`,
/// `DT_REL*`, `DT_RELR*`, `DT_JMPREL`, `DT_PLTREL*`, `DT_NEEDED` and
/// every other tag are refused.
const DYNAMIC_TAGS: [u64; 13] = [
    DT_RELA,
    DT_RELASZ,
    DT_RELAENT,
    DT_RELACOUNT,
    DT_FLAGS,
    DT_FLAGS_1,
    DT_DEBUG,
    DT_SYMTAB,
    DT_SYMENT,
    DT_STRTAB,
    DT_STRSZ,
    DT_HASH,
    DT_GNU_HASH,
];

/// The refusals an accepted file must have escaped (K79), read from the
/// file itself rather than from the plan: its header's class, order, type
/// and machine; each program header's type, with no `PT_INTERP`, at most
/// one of each single type, no executable `PT_GNU_STACK`, and each
/// `PT_LOAD`'s p_align a power of two from 4096 to [`MAX_ALIGN`]; and each
/// dynamic tag, with no `DF_TEXTREL` in `DT_FLAGS` and nothing but
/// `DF_1_PIE` in `DT_FLAGS_1`.
fn check_refusals(plan: &Plan, data: &[u8]) {
    assert!(data.len() >= 64, "a header");
    assert_eq!(&data[..4], b"\x7fELF");
    assert_eq!((data[4], data[5]), (2, 1), "not ELF64 little-endian");
    assert_eq!(u16_at(data, 16), ET_DYN, "not ET_DYN");
    assert_eq!(u16_at(data, 18), EM_AARCH64, "not AArch64");
    let phoff = u64_at(data, 32);
    let phentsize = u16_at(data, 54);
    let phnum = u16_at(data, 56);
    assert_eq!((phentsize, phnum), (plan.phentsize(), plan.phnum()));

    let mut seen = [0u32; SINGLE_TYPES.len()];
    let mut dynamic = None;
    for i in 0..u64::from(phnum) {
        let at = phoff + i * u64::from(phentsize);
        let kind = u32_at(data, at);
        let flags = u32_at(data, at + 4);
        assert!(
            SEGMENT_TYPES.contains(&kind),
            "segment type {kind:#x} accepted"
        );
        if let Some(j) = SINGLE_TYPES.iter().position(|&t| t == kind) {
            seen[j] += 1;
            assert!(seen[j] == 1, "two segments of type {kind:#x}");
        }
        if kind == PT_GNU_STACK {
            assert!(flags & PF_X == 0, "an executable stack accepted");
        }
        if kind == PT_LOAD {
            let align = u64_at(data, at + 48);
            assert!(
                align.is_power_of_two() && (PAGE..=MAX_ALIGN).contains(&align),
                "p_align {align:#x} accepted"
            );
        }
        if kind == PT_DYNAMIC {
            dynamic = Some((u64_at(data, at + 8), u64_at(data, at + 32)));
        }
    }

    let Some((offset, filesz)) = dynamic else {
        return;
    };
    let mut i = 0u64;
    loop {
        assert!((i + 1) * 16 <= filesz, "dynamic table without DT_NULL");
        let tag = u64_at(data, offset + i * 16);
        let value = u64_at(data, offset + i * 16 + 8);
        if tag == DT_NULL {
            break;
        }
        assert!(i < MAX_TAGS as u64, "more than {MAX_TAGS} tags");
        assert!(DYNAMIC_TAGS.contains(&tag), "dynamic tag {tag:#x} accepted");
        if tag == DT_FLAGS {
            assert!(value & DF_TEXTREL == 0, "DF_TEXTREL accepted");
        }
        if tag == DT_FLAGS_1 {
            assert!(value & !DF_1_PIE == 0, "DT_FLAGS_1 {value:#x} accepted");
        }
        i += 1;
    }
}

/// The oracle alone: checks `plan`, which [`plan`](crate::plan) accepted,
/// against `data`, and panics on any invariant broken (module docs).
/// [`load_plan`] calls it on the file it planned; the crate's tests also
/// call it with a file that differs from the planned one in one refused
/// field, to show the oracle catches each refusal.
pub fn check(plan: &Plan, data: &[u8]) {
    check_refusals(plan, data);

    let segs = plan.segments();
    assert!(!segs.is_empty() && segs.len() <= MAX_LOADS);

    // Each segment alone.
    for s in segs {
        assert!(s.flags & PF_R != 0, "unreadable segment");
        assert!(s.flags & (PF_W | PF_X) != (PF_W | PF_X), "W and X");
        assert!(
            s.align.is_power_of_two() && (PAGE..=MAX_ALIGN).contains(&s.align),
            "p_align out of range"
        );
        assert_eq!(s.offset % PAGE, s.vaddr % PAGE, "not congruent");
        assert!(s.filesz <= s.memsz && s.memsz > 0);
        let file_end = s.offset.checked_add(s.filesz).expect("file end");
        assert!(file_end <= data.len() as u64, "segment outside the file");
        s.vaddr.checked_add(s.memsz).expect("segment end");
    }

    // Sorted, disjoint by page, and inside the span.
    let span = plan.span();
    assert_eq!(span.start % PAGE, 0);
    assert_eq!(span.end % PAGE, 0);
    assert!(span.start < span.end && span.end <= MAX_SPAN);
    for pair in segs.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        assert!(a.vaddr < b.vaddr, "out of order");
        let a_end = (a.vaddr + a.memsz).div_ceil(PAGE) * PAGE;
        assert!(a_end <= b.vaddr / PAGE * PAGE, "shared page");
    }
    for s in segs {
        assert!(s.vaddr >= span.start && s.vaddr + s.memsz <= span.end);
    }

    // The entry point: 4-aligned, its whole instruction in an executable
    // segment's file data (K79).
    let entry = plan.entry();
    assert!(
        entry.is_multiple_of(4),
        "entry off an instruction's alignment"
    );
    assert!(
        segs.iter().any(|s| s.flags & PF_X != 0
            && entry
                .checked_add(4)
                .zip(s.vaddr.checked_add(s.filesz))
                .is_some_and(|(end, s_end)| s.vaddr <= entry && end <= s_end)),
        "entry outside the code's file data"
    );

    // RELRO: whole pages inside its writable segment.
    if let Some(r) = plan.relro() {
        let s = segs.get(r.segment).expect("RELRO's segment");
        assert!(s.flags & PF_W != 0);
        assert!(r.start % PAGE == 0 && r.end % PAGE == 0 && r.start < r.end);
        assert!(r.start >= s.vaddr / PAGE * PAGE);
        assert!(r.end <= (s.vaddr + s.memsz).div_ceil(PAGE) * PAGE);
    }

    if let Some(size) = plan.stack_size() {
        assert!(size > 0 && size <= MAX_STACK);
    }

    if let Some(t) = plan.tls() {
        assert!(t.align.is_power_of_two() && t.align <= MAX_TLS_ALIGN);
        assert!(t.filesz <= t.memsz && t.memsz <= MAX_TLS);
        let span = plan.span();
        let empty = t.filesz == 0 && t.vaddr >= span.start && t.vaddr <= span.end;
        assert!(empty || segs.iter().any(|s| inside(s, t.vaddr, t.filesz)));
        let off = t.offset();
        assert!((16..16 + t.align.max(1)).contains(&off));
        // The template keeps its residue once the thread pointer is
        // aligned to max(align, 16).
        assert_eq!(off % t.align, t.vaddr % t.align);
    }

    if let Some(p) = plan.phdrs() {
        let s = segs.get(p.segment).expect("the headers' segment");
        let len = u64::from(plan.phentsize()) * u64::from(plan.phnum());
        assert!(inside(s, p.vaddr, len));
        assert!(
            p.vaddr + len <= s.vaddr + s.filesz,
            "headers past file data"
        );
    }

    // Every relocation: 8 octets inside a writable segment, and the count
    // the plan gives.
    let mut n = 0u64;
    for r in relocations(plan, data) {
        let r = r.expect("a relocation of an accepted plan");
        assert!(
            segs.iter()
                .any(|s| s.flags & PF_W != 0 && inside(s, r.offset, 8)),
            "relocation target not writable"
        );
        assert!(r.offset >= span.start && r.offset + 8 <= span.end);
        n += 1;
    }
    assert_eq!(n, plan.relocation_count());
    match plan.rela() {
        Some(t) => {
            assert!(n <= t.count && t.count <= crate::MAX_RELOCATIONS);
            let end = t.offset + t.count * RELA_LEN;
            assert!(end <= data.len() as u64);
        }
        None => assert_eq!(n, 0),
    }
}
