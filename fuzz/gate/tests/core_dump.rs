// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The core writer's second oracle (C70; ADR 0061, rule 5; kernel
//! specification K72): the `object` crate, which `elf-load-plan` already
//! uses as its oracle, parses every golden core of `aspis-core-dump` and
//! cores of generated snapshots, and this test checks what it reads
//! against the snapshots themselves: the ELF header, the program headers,
//! every note's owner, type and size, the registers in each
//! `NT_PRSTATUS`, and each `PT_LOAD`'s octets. The writer's own reader
//! isn't used here, so a mistake shared by the writer and its reader
//! still shows. The snapshots come from the crate's tests, included by
//! path, as `crypto_repo` includes aspis-crypto's test reader; `object`
//! stays in the fuzz workspace only (ADR 0068, rule 3).

use object::{
    LittleEndian as LE,
    elf::{FileHeader64, ProgramHeader64},
    read::elf::{FileHeader as _, ProgramHeader as _},
};

#[path = "../../../crates/core-dump/tests/common/mod.rs"]
mod cases;

use aspis_core_dump::PAGE;
use cases::Fixture;

const ET_CORE: u16 = 4;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// The notes Linux's AArch64 layout and the ASPIS notes give `f`, as
/// (owner, type, size), written out here from the layout rather than
/// taken from the writer.
fn expected_notes(f: &Fixture) -> Vec<(Vec<u8>, u32, usize)> {
    let core = |t, n| (b"CORE".to_vec(), t, n);
    let mut v = Vec::new();
    let order = cases::ordered(f);
    for (i, t) in order.iter().enumerate() {
        v.push(core(1, 392));
        if i == 0 {
            v.push(core(3, 136));
            if t.fault.is_some() {
                v.push(core(0x5349_4749, 128));
            }
            if f.program.is_some() {
                v.push(core(6, 7 * 16));
            }
        }
        v.push(core(2, 528));
        v.push((b"LINUX".to_vec(), 0x401, 8));
    }
    let id = f.id.as_ref().map_or(0, Vec::len);
    v.push((b"ASPIS".to_vec(), 0x4153_0001, 88 + id));
    for t in &order {
        let m = t.fault.as_ref().map_or(0, |(_, _, m)| m.len());
        v.push((b"ASPIS".to_vec(), 0x4153_0002, 24 + m));
    }
    v.push((b"ASPIS".to_vec(), 0x4153_0003, 8 + 40 * f.mappings.len()));
    v.push((b"ASPIS".to_vec(), 0x4153_0004, 24 + 8 * 16));
    v
}

fn word(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}

/// Parses `data` with `object` and checks it against `f`.
fn check(f: &Fixture, data: &[u8], what: &str) {
    let h = FileHeader64::<LE>::parse(data).unwrap_or_else(|e| panic!("{what}: {e}"));
    let ident = h.e_ident();
    assert_eq!(ident.class.0, 2, "{what}: ELF64");
    assert_eq!(ident.data.0, 1, "{what}: little-endian");
    assert_eq!(ident.os_abi.0, 0, "{what}: OS ABI 0, as Linux writes");
    assert_eq!(h.e_type(LE).0, ET_CORE, "{what}");
    assert_eq!(h.e_machine(LE).0, EM_AARCH64, "{what}");
    assert_eq!(h.e_shnum(LE), 0, "{what}: no sections");
    let phdrs: &[ProgramHeader64<LE>] = h.program_headers(LE, data).expect("program headers");
    assert!(!phdrs.is_empty(), "{what}");
    assert_eq!(phdrs[0].p_type(LE).0, PT_NOTE, "{what}: the note first");

    // The notes.
    let mut notes = phdrs[0]
        .notes(LE, data)
        .expect("the notes read")
        .expect("a note segment");
    let mut got = Vec::new();
    let mut prstatus = Vec::new();
    let mut descs = Vec::new();
    while let Some(n) = notes.next().expect("each note reads") {
        if n.name() == b"CORE" && n.n_type(LE).0 == 1 {
            prstatus.push(n.desc().to_vec());
        }
        descs.push((n.name().to_vec(), n.n_type(LE).0, n.desc().to_vec()));
        got.push((n.name().to_vec(), n.n_type(LE).0, n.desc().len()));
    }
    assert_eq!(got, expected_notes(f), "{what}: the notes");

    // Each thread's registers, at 112, in the written order, and its
    // display number at 32.
    let order = cases::ordered(f);
    for (d, t) in prstatus.iter().zip(&order) {
        let r = &t.registers;
        for (i, x) in r.x.iter().enumerate() {
            assert_eq!(word(d, 112 + 8 * i), *x, "{what}: x{i}");
        }
        assert_eq!(word(d, 112 + 8 * 31), r.sp, "{what}: sp");
        assert_eq!(word(d, 112 + 8 * 32), r.pc, "{what}: pc");
        assert_eq!(word(d, 112 + 8 * 33), r.pstate, "{what}: pstate");
        let pid = i32::from_le_bytes(d[32..36].try_into().unwrap());
        assert_eq!(pid, aspis_core_dump::display_pid(t.join), "{what}");
    }
    // Each thread's TPIDR_EL0 and FPSR, in the same order.
    let tls: Vec<u64> = descs
        .iter()
        .filter(|(n, t, _)| n == b"LINUX" && *t == 0x401)
        .map(|(_, _, d)| word(d, 0))
        .collect();
    let want: Vec<u64> = order.iter().map(|t| t.tpidr).collect();
    assert_eq!(tls, want, "{what}: TPIDR_EL0");
    let fpsr: Vec<u32> = descs
        .iter()
        .filter(|(n, t, _)| n == b"CORE" && *t == 2)
        .map(|(_, _, d)| u32::from_le_bytes(d[512..516].try_into().unwrap()))
        .collect();
    let want: Vec<u32> = order.iter().map(|t| t.fp.fpsr).collect();
    assert_eq!(fpsr, want, "{what}: FPSR");

    // The segments: page-aligned in the file and in memory, in address
    // order, each inside one mapping, holding the snapshot's octets, or
    // zeros where a page was evicted after the plan.
    let mut last = 0u64;
    for p in &phdrs[1..] {
        assert_eq!(p.p_type(LE).0, PT_LOAD, "{what}");
        assert_eq!(p.p_align(LE), PAGE as u64, "{what}");
        assert_eq!(p.p_offset(LE) % PAGE as u64, 0, "{what}");
        assert_eq!(p.p_filesz(LE), p.p_memsz(LE), "{what}");
        let address = p.p_vaddr(LE);
        assert!(address >= last, "{what}: in address order");
        last = address + p.p_memsz(LE);
        let m = f
            .mappings
            .iter()
            .find(|m| address >= m.address && last <= m.address + m.pages * PAGE as u64)
            .unwrap_or_else(|| panic!("{what}: {address:#x} lies in one mapping"));
        let rights = m.flags & 7;
        let flags = (rights & 1) << 2 | (rights & 2) | (rights & 4) >> 2;
        assert_eq!(u64::from(p.p_flags(LE).0), flags, "{what}: {address:#x}");
        let octets = p.data(LE, data).expect("the segment's octets");
        for (i, page) in octets.chunks(PAGE).enumerate() {
            let a = address + (i * PAGE) as u64;
            assert!(f.resident.contains(&a), "{what}: {a:#x} is resident");
            if f.evicted.contains(&a) {
                assert!(page.iter().all(|b| *b == 0), "{what}: {a:#x} is a hole");
            } else {
                assert_eq!(page, cases::page_contents(a), "{what}: {a:#x}");
            }
        }
    }
}

#[test]
fn object_reads_the_golden_cores_as_their_snapshots_say() {
    for mut f in cases::cases() {
        let path = cases::data_dir().join(format!("{}.core", f.name));
        let golden = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let (written, _) = cases::write_core(&mut f).expect("the case writes");
        assert!(written == golden, "{} is current", path.display());
        check(&f, &golden, f.name);
    }
}

#[test]
fn object_reads_cores_of_generated_snapshots() {
    let mut written = 0;
    for seed in 0..64 {
        let mut f = cases::generated(seed);
        let Ok((data, _)) = cases::write_core(&mut f) else {
            continue;
        };
        check(&f, &data, &format!("seed {seed}"));
        written += 1;
    }
    assert!(written > 32, "most seeds write a core");
}
