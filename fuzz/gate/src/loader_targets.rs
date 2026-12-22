// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The loader's targets (C17b): `elf-load-plan` for the ELF load policy
//! every spawner and the boot stub use, `startup-block` for the decoder
//! every process runs on its startup block, and `initfs-parse` for the
//! initial image's reader in the stub (ADR 0068, rules 1, 4 and 5; kernel
//! specification K79, K65 and K80; docs/design/call-language.md,
//! "Trust-boundary parsers").
//!
//! - **`elf-load-plan`** runs [`aspis_elf::fuzz::load_plan`], which checks
//!   an accepted plan's invariants itself, then two checks that need
//!   `std`. **The placement:** a plan whose span is at most [`PLACE_MAX`]
//!   is placed with [`aspis_elf::place`] into a buffer of exactly its
//!   span, between guard octets, and the result is compared with a copy
//!   made here, segment by segment and relocation by relocation; a buffer
//!   a page short is refused with [`Error::Destination`] and left as it
//!   was. A larger span is its own kind, `not-placed`, so the target's
//!   memory bound never meets a false finding. **The second oracle**
//!   (C17b, Q14): the `object` crate, through its low-level ELF API only
//!   (the header, the program headers, `PT_DYNAMIC`'s tags and the RELA
//!   entries; never `ElfFile::parse` or the section headers, which
//!   `aspis-elf` deliberately ignores), must read every file `aspis-elf`
//!   accepts, and agree with the plan field by field.
//! - **`startup-block`** runs [`aspis_startup_block::fuzz::decode`]: the
//!   round trip both ways, the values through a fresh writer, and the
//!   bounds. On an accepted block it also holds the writer to the two
//!   refusals the decoder can't reach, a record out of type order and a
//!   block past a page, each leaving the writer as it was. There is no
//!   grammar (C17b, Q5).
//! - **`initfs-parse`** runs [`initfs::fuzz::parse`]: the reader's own
//!   properties and the round trip by value (ADR 0068, rule 5; ADR 0037,
//!   rule 2). An accepted image of at most [`INITFS_GRAMMAR_MAX`] octets
//!   must also match `grammars/initfs.abnf`'s context-free shape: the
//!   whole image as `initfs-image`, the header as `header` and each table
//!   entry as `entry`. The check is one way: the grammar's constraints
//!   are prose, which the crate's own tests enforce, and C06's matcher
//!   reads constraints big-endian (call-language, "The gate for each
//!   target", item 3). A larger image is its own kind, `not-matched`.

use aspis_elf::{Error, Plan};
use object::{
    LittleEndian as LE, ReadRef,
    elf::{Dyn64, FileHeader64, Rela64},
    read::elf::{Dyn as _, FileHeader as _, ProgramHeader as _},
};

use crate::{repo, seeds};

// ---- elf-load-plan -----------------------------------------------------

/// The largest span the placement check places: 8 MiB. It allocates the
/// span twice, its own copy and `place`'s buffer, so with an input of up
/// to 1 MiB, 17 MiB at most, under half the target's memory bound
/// (`tests/bounds.rs`).
pub const PLACE_MAX: u64 = 8 << 20;

/// The guard octets each side of the placement's buffer, and their value.
const GUARD: usize = 64;
const GUARD_OCTET: u8 = 0xa5;

/// The load base the placement uses: the root server's
/// (`bootinfo::ROOT_SERVER_BASE`, K80).
const BASE: u64 = 0x40_0000;

kinds! {
    /// The kinds `elf-load-plan` reaches: each [`Error`] of `plan`; an
    /// accepted plan, placed or `not-placed`; and `destination`, which
    /// every placed plan reaches through the short buffer.
    pub const ELF_KINDS = ["accepted", "not-placed"];
    /// The kind of a refusal. Public for `tests/kinds.rs`, which holds
    /// each name to [`Error::name`].
    pub fn elf_kind(e: Error) {
        Error::Truncated => "truncated",
        Error::BadMagic => "bad-magic",
        Error::NotElf64 => "not-elf64",
        Error::NotLittleEndian => "not-little-endian",
        Error::BadVersion => "bad-version",
        Error::NotAarch64 => "not-aarch64",
        Error::NotDyn => "not-dyn",
        Error::BadPhentsize => "bad-phentsize",
        Error::BadPhnum => "bad-phnum",
        Error::HeadersOutsideFile => "headers-outside-file",
        Error::UnknownSegment => "unknown-segment",
        Error::RepeatedSegment => "repeated-segment",
        Error::NoLoad => "no-load",
        Error::TooManyLoads => "too-many-loads",
        Error::LoadsOutOfOrder => "loads-out-of-order",
        Error::BadAlign => "bad-align",
        Error::NotCongruent => "not-congruent",
        Error::FileAboveMemory => "file-above-memory",
        Error::SegmentOutsideFile => "segment-outside-file",
        Error::AddressOverflow => "address-overflow",
        Error::EmptyLoad => "empty-load",
        Error::SharedPage => "shared-page",
        Error::SpanTooLarge => "span-too-large",
        Error::NotReadable => "not-readable",
        Error::WritableExecutable => "writable-executable",
        Error::Interp => "interp",
        Error::ExecutableStack => "executable-stack",
        Error::StackTooLarge => "stack-too-large",
        Error::BadTls => "bad-tls",
        Error::EntryNotExecutable => "entry-not-executable",
        Error::BadPhdr => "bad-phdr",
        Error::BadDynamic => "bad-dynamic",
        Error::TooManyTags => "too-many-tags",
        Error::UnknownTag => "unknown-tag",
        Error::TextRel => "text-rel",
        Error::Relr => "relr",
        Error::Rel => "rel",
        Error::JmpRel => "jmp-rel",
        Error::Needed => "needed",
        Error::BadFlags => "bad-flags",
        Error::BadRelaEnt => "bad-rela-ent",
        Error::MissingRelaSize => "missing-rela-size",
        Error::TooManyRelocations => "too-many-relocations",
        Error::RelocationsOutsideFile => "relocations-outside-file",
        Error::BadRelocationType => "bad-relocation-type",
        Error::SymbolicRelocation => "symbolic-relocation",
        Error::TargetNotWritable => "target-not-writable",
        Error::BadRelro => "bad-relro",
        Error::Destination => "destination",
    }
}

/// Runs `elf-load-plan`'s checks and returns its kinds.
fn run_elf(data: &[u8]) -> Vec<&'static str> {
    let r = aspis_elf::fuzz::load_plan(data);
    // Deterministic, and the fuzz entry is `plan`.
    assert_eq!(r, aspis_elf::plan(data), "the fuzz entry isn't plan");
    match r {
        Err(e) => {
            assert_ne!(e, Error::Destination, "plan refused as place does");
            vec![elf_kind(e)]
        }
        Ok(plan) => {
            check_object(data, &plan);
            if plan.span().len() > PLACE_MAX {
                vec!["accepted", "not-placed"]
            } else {
                check_place(data, &plan);
                vec!["accepted", elf_kind(Error::Destination)]
            }
        }
    }
}

/// The placement (module docs).
fn check_place(data: &[u8], plan: &Plan) {
    let span = plan.span();
    let len = span.len() as usize;
    // What `place` must write, made here: the segments' file data at
    // their addresses, zero elsewhere, then each relocation's value.
    let mut want = vec![0u8; len];
    for s in plan.segments() {
        let at = (s.vaddr - span.start) as usize;
        let (off, n) = (s.offset as usize, s.filesz as usize);
        want[at..at + n].copy_from_slice(&data[off..off + n]);
    }
    for r in aspis_elf::relocations(plan, data) {
        let r = r.expect("an accepted plan's relocations read");
        let at = (r.offset - span.start) as usize;
        want[at..at + 8].copy_from_slice(&BASE.wrapping_add(r.addend).to_le_bytes());
    }

    let mut buf = vec![GUARD_OCTET; len + 2 * GUARD];
    assert_eq!(
        aspis_elf::place(plan, data, &mut buf[GUARD..GUARD + len], BASE),
        Ok(()),
        "an accepted plan places"
    );
    let guarded = |buf: &[u8]| {
        buf[..GUARD]
            .iter()
            .chain(&buf[GUARD + len..])
            .all(|&o| o == GUARD_OCTET)
    };
    assert!(guarded(&buf), "place wrote outside its buffer");
    assert!(
        buf[GUARD..GUARD + len] == want[..],
        "place wrote other octets"
    );

    // A buffer a page short is refused, and nothing is written.
    let short = len - aspis_elf::PAGE as usize;
    assert_eq!(
        aspis_elf::place(plan, data, &mut buf[GUARD..GUARD + short], BASE),
        Err(Error::Destination),
        "a short buffer"
    );
    assert!(
        guarded(&buf) && buf[GUARD..GUARD + len] == want[..],
        "a refusal wrote"
    );
}

/// A `PT_LOAD` as `object` reads it, in `aspis-elf`'s terms.
fn object_segment(p: &object::elf::ProgramHeader64<LE>) -> aspis_elf::Segment {
    aspis_elf::Segment {
        vaddr: p.p_vaddr(LE),
        memsz: p.p_memsz(LE),
        filesz: p.p_filesz(LE),
        offset: p.p_offset(LE),
        align: p.p_align(LE),
        flags: p.p_flags(LE).0,
    }
}

/// The second oracle (module docs): `object` reads the accepted file, and
/// agrees with the plan.
fn check_object(data: &[u8], plan: &Plan) {
    let h = FileHeader64::<LE>::parse(data).expect("object reads an accepted file's header");
    assert!(h.is_little_endian() && h.is_class_64());
    assert_eq!(h.e_type(LE).0, aspis_elf::ET_DYN);
    assert_eq!(h.e_machine(LE).0, aspis_elf::EM_AARCH64);
    assert_eq!(h.e_entry(LE), plan.entry(), "the entry point");
    let phdrs = h
        .program_headers(LE, data)
        .expect("object reads an accepted file's program headers");
    assert_eq!(phdrs.len(), usize::from(plan.phnum()), "the header count");
    let of = |t: u32| phdrs.iter().find(|p| p.p_type(LE).0 == t);

    // The loads, in order.
    let loads: Vec<_> = phdrs
        .iter()
        .filter(|p| p.p_type(LE).0 == aspis_elf::PT_LOAD)
        .map(object_segment)
        .collect();
    assert_eq!(loads, plan.segments(), "the loads");

    // The stack, the TLS template and RELRO.
    let stack = of(aspis_elf::PT_GNU_STACK)
        .map(|p| p.p_memsz(LE))
        .filter(|&n| n != 0);
    assert_eq!(stack, plan.stack_size(), "the stack");
    let tls = of(aspis_elf::PT_TLS).map(|p| aspis_elf::Tls {
        vaddr: p.p_vaddr(LE),
        filesz: p.p_filesz(LE),
        memsz: p.p_memsz(LE),
        align: p.p_align(LE),
    });
    assert_eq!(tls, plan.tls(), "the TLS template");
    let relro = of(aspis_elf::PT_GNU_RELRO).and_then(|p| {
        let (v, n) = (p.p_vaddr(LE), p.p_memsz(LE));
        let (start, end) = (v & !0xfff, (v + n) & !0xfff);
        let segment = loads
            .iter()
            .position(|s| s.writable() && s.holds(v, n))
            .expect("RELRO in a writable load");
        (end > start).then_some(aspis_elf::Relro {
            start,
            end,
            segment,
        })
    });
    assert_eq!(relro, plan.relro(), "RELRO");

    // The program headers' place: e_phoff, mapped through the load whose
    // file data holds them.
    let (phoff, phlen) = (h.e_phoff(LE), u64::from(plan.phnum()) * 56);
    let phdrs_at = loads.iter().enumerate().find_map(|(i, s)| {
        (phoff >= s.offset && phoff + phlen <= s.offset + s.filesz)
            .then(|| (s.vaddr + (phoff - s.offset), i))
    });
    assert_eq!(
        phdrs_at,
        plan.phdrs().map(|p| (p.vaddr, p.segment)),
        "the program headers' place"
    );
    // Whether that load is read-only, by object's flags: the boot stub
    // requires it of the root server (K80; `Plan::phdrs_read_only`).
    let read_only =
        phdrs_at.is_some_and(|(_, i)| loads[i].flags & (aspis_elf::PF_W | aspis_elf::PF_X) == 0);
    assert_eq!(
        plan.phdrs_read_only(),
        read_only,
        "the program headers' load is read-only"
    );

    // The dynamic tags, to DT_NULL, and the relocation table they name.
    // `aspis-elf` reads whole entries inside `p_filesz` until DT_NULL, as
    // a loader does, so a size that isn't a multiple of an entry is no
    // refusal; `ProgramHeader::dynamic` refuses one, so the entries are
    // read here, the whole ones only (a finding of the first smoke run).
    let Some(d) = of(aspis_elf::PT_DYNAMIC) else {
        assert_eq!(plan.rela(), None);
        return;
    };
    let dynamic: &[Dyn64<LE>] = data
        .read_slice_at(
            d.p_offset(LE),
            (d.p_filesz(LE) / aspis_elf::DYN_LEN) as usize,
        )
        .expect("object reads PT_DYNAMIC's whole entries");
    let tags: Vec<(u64, u64)> = dynamic
        .iter()
        .map(|t| (t.d_tag(LE).0 as u64, t.d_val(LE)))
        .take_while(|&(tag, _)| tag != aspis_elf::DT_NULL)
        .collect();
    assert!(tags.len() < dynamic.len(), "object finds no DT_NULL");
    let tag = |t: u64| tags.iter().find(|(k, _)| *k == t).map(|(_, v)| *v);
    let table = match (tag(aspis_elf::DT_RELA), tag(aspis_elf::DT_RELASZ)) {
        (Some(addr), Some(size)) if size > 0 => {
            let offset = loads
                .iter()
                .find(|s| addr >= s.vaddr && addr + size <= s.vaddr + s.filesz)
                .map(|s| s.offset + (addr - s.vaddr))
                .expect("the relocation table in a load's file data");
            Some(aspis_elf::RelaTable {
                offset,
                count: size / aspis_elf::RELA_LEN,
            })
        }
        _ => None,
    };
    assert_eq!(table, plan.rela(), "the relocation table");

    // The relocations, each RELATIVE or NONE, with no symbol.
    let mut relative = Vec::new();
    if let Some(t) = table {
        let entries: &[Rela64<LE>] = data
            .read_slice_at(t.offset, t.count as usize)
            .expect("object reads the relocation table");
        for r in entries {
            let info = r.r_info.get(LE);
            assert_eq!(info >> 32, 0, "a symbolic relocation accepted");
            match info as u32 {
                aspis_elf::R_AARCH64_RELATIVE => {
                    relative.push((r.r_offset.get(LE), r.r_addend.get(LE) as u64));
                }
                aspis_elf::R_AARCH64_NONE => {}
                other => panic!("relocation type {other} accepted"),
            }
        }
    }
    let theirs: Vec<_> = aspis_elf::relocations(plan, data)
        .map(|r| {
            let r = r.expect("an accepted plan's relocations read");
            (r.offset, r.addend)
        })
        .collect();
    assert_eq!(relative, theirs, "the relocations");
}

/// `elf-load-plan`: the load policy on any file (module docs).
pub fn elf_load_plan(data: &[u8]) {
    let _ = run_elf(data);
}

/// The kinds a file reaches in `elf-load-plan`.
pub fn elf_load_plan_kinds(data: &[u8]) -> Vec<&'static str> {
    run_elf(data)
}

/// `elf-load-plan`'s generated seeds: every refusal the crate's writer
/// builds ([`aspis_elf::refusals`]), at least one per error; the writer's
/// three layouts; the accepted shapes no built program has (`PT_TLS`;
/// `PT_GNU_PROPERTY`, `PT_NOTE` and `PT_NULL`; no relocations; a
/// `PT_DYNAMIC` size that ends inside an entry; the most loads and
/// headers); a span of [`PLACE_MAX`] and one past it; and the
/// longest relocation table under `max_len`. The built programs are
/// committed seeds (`fuzz/seeds/elf-load-plan/`, fuzz/README.md).
pub fn elf_load_plan_seeds() -> Vec<(String, Vec<u8>)> {
    use aspis_elf::writer::{Phdr, Rela, Writer, layout};
    use aspis_elf::{
        DT_RELA, DT_RELACOUNT, DT_RELASZ, DYN_LEN, MAX_LOADS, MAX_PHNUM, PF_R, PF_W, PT_DYNAMIC,
        PT_GNU_PROPERTY, PT_LOAD, PT_NOTE, PT_PHDR, PT_TLS, RELA_LEN,
    };

    let mut out = Vec::new();
    let mut n = std::collections::BTreeMap::<&str, usize>::new();
    for r in aspis_elf::refusals::refusals() {
        let k = n.entry(r.want.name()).or_default();
        out.push((format!("refuse-{}-{k}", r.want.name()), r.file));
        *k += 1;
    }
    out.push(("program".into(), Writer::program().build()));
    out.push(("separate-code".into(), Writer::separate_code().build()));
    out.push(("packed".into(), Writer::packed().build()));

    let mut w = Writer::program();
    w.phdrs.push(Phdr {
        kind: PT_TLS,
        flags: PF_R,
        offset: layout::RELRO + 0x100,
        vaddr: layout::RELRO + 0x100,
        filesz: 0x40,
        memsz: 0x1000,
        align: 64,
    });
    out.push(("tls".into(), w.build()));

    let mut w = Writer::program();
    w.phdrs.push(Phdr::default());
    for kind in [PT_NOTE, PT_GNU_PROPERTY] {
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
    out.push(("note-property-null".into(), w.build()));

    let mut w = Writer::program();
    w.relas.clear();
    w.dynamic
        .retain(|(t, _)| ![DT_RELA, DT_RELASZ, DT_RELACOUNT].contains(t));
    out.push(("no-relocations".into(), w.build()));

    // PT_DYNAMIC's size ending half way through an entry after DT_NULL:
    // accepted, since only whole entries are read (the first smoke run's finding, in the
    // oracle).
    let mut w = Writer::program();
    let d = w
        .phdrs
        .iter_mut()
        .find(|p| p.kind == PT_DYNAMIC)
        .expect("the program has PT_DYNAMIC");
    d.filesz -= DYN_LEN / 2;
    d.memsz -= DYN_LEN / 2;
    out.push(("dynamic-partial-entry".into(), w.build()));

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
    out.push(("most-loads".into(), w.build()));

    // A span of exactly PLACE_MAX, the costliest placement, and one past
    // it, accepted but not placed.
    let mut w = Writer::program();
    w.phdrs.push(Phdr {
        offset: 0,
        ..Phdr::load(PLACE_MAX - 0x1000, 0, 0x1000, PF_R | PF_W)
    });
    out.push(("span-at-place-max".into(), w.build()));
    // A writable load at 16 MiB: accepted, not placed.
    let mut w = Writer::program();
    w.phdrs.push(Phdr {
        offset: 0,
        ..Phdr::load(16 << 20, 0, 0x1000, PF_R | PF_W)
    });
    out.push(("span-past-place-max".into(), w.build()));

    // The longest relocation table that fits max_len: 40,960 entries,
    // 960 KiB, in a read-only load after the canonical program.
    let mut w = Writer::program();
    let count = 40_960u64;
    w.rela_at = layout::LEN;
    w.relas = (0..count)
        .map(|i| Rela::relative(layout::RELRO + (i % 0x100) * 8, i))
        .collect();
    w.set_tag(DT_RELA, 0x10_0000);
    w.set_tag(DT_RELASZ, count * RELA_LEN);
    w.set_tag(DT_RELACOUNT, count);
    w.phdrs.push(Phdr {
        offset: layout::LEN,
        ..Phdr::load(0x10_0000, count * RELA_LEN, count * RELA_LEN, PF_R)
    });
    out.push(("most-relocations".into(), w.build()));
    out
}

// ---- startup-block -----------------------------------------------------

kinds! {
    /// The kinds `startup-block` reaches: each decoder error; an accepted
    /// block, and whether it has an unknown record, a higher minor, an ID,
    /// a request-ID prefix, ranges, the feature word or a namespace; and
    /// the writer's two refusals, `write-order` and `too-large`, which
    /// every accepted block reaches.
    pub const BLOCK_KINDS = ["accepted", "unknown-record", "higher-minor", "id-present", "request-id-prefix", "ranges", "cpu-features", "namespace"];
    /// The kind of a refusal. Public for `tests/kinds.rs`, which holds
    /// each name to [`aspis_startup_block::Error::name`].
    pub fn block_kind(e: aspis_startup_block::Error) {
        aspis_startup_block::Error::Truncated => "truncated",
        aspis_startup_block::Error::BadMagic => "bad-magic",
        aspis_startup_block::Error::BadMajor => "bad-major",
        aspis_startup_block::Error::BadHeaderLength => "bad-header-length",
        aspis_startup_block::Error::BadFlags => "bad-flags",
        aspis_startup_block::Error::BadTotalLength => "bad-total-length",
        aspis_startup_block::Error::BadRecordCount => "bad-record-count",
        aspis_startup_block::Error::NonzeroReserved => "nonzero-reserved",
        aspis_startup_block::Error::NonzeroPadding => "nonzero-padding",
        aspis_startup_block::Error::BadRecordLength => "bad-record-length",
        aspis_startup_block::Error::BadRecordType => "bad-record-type",
        aspis_startup_block::Error::OutOfOrder => "out-of-order",
        aspis_startup_block::Error::Repeated => "repeated",
        aspis_startup_block::Error::UnknownCritical => "unknown-critical",
        aspis_startup_block::Error::Missing => "missing",
        aspis_startup_block::Error::TooManyCaps => "too-many-caps",
        aspis_startup_block::Error::BadName => "bad-name",
        aspis_startup_block::Error::DuplicateName => "duplicate-name",
        aspis_startup_block::Error::TooManyPieces => "too-many-pieces",
        aspis_startup_block::Error::BadPiece => "bad-piece",
        aspis_startup_block::Error::ZeroAddress => "zero-address",
        aspis_startup_block::Error::Misaligned => "misaligned",
        aspis_startup_block::Error::BadSelf => "bad-self",
        aspis_startup_block::Error::BadId => "bad-id",
        aspis_startup_block::Error::BadMainThread => "bad-main-thread",
        aspis_startup_block::Error::BadImage => "bad-image",
        aspis_startup_block::Error::BadRange => "bad-range",
        aspis_startup_block::Error::TooManyRanges => "too-many-ranges",
        aspis_startup_block::Error::BadRanges => "bad-ranges",
        aspis_startup_block::Error::TooManyPrefixes => "too-many-prefixes",
        aspis_startup_block::Error::BadNamespace => "bad-namespace",
        aspis_startup_block::Error::BadPrefix => "bad-prefix",
        aspis_startup_block::Error::PrefixOrder => "prefix-order",
        aspis_startup_block::Error::BadPrefixCap => "bad-prefix-cap",
        aspis_startup_block::Error::TooLarge => "too-large",
        aspis_startup_block::Error::WriteOrder => "write-order",
    }
}

/// Runs `startup-block`'s checks and returns its kinds.
fn run_block(data: &[u8]) -> Vec<&'static str> {
    use aspis_startup_block::{Block, Error as E, MINOR, PAGE, Writer, kind};
    if let Err(e) = aspis_startup_block::fuzz::decode(data) {
        assert_eq!(
            Block::decode(data).err(),
            Some(e),
            "the fuzz entry isn't decode"
        );
        return vec![block_kind(e)];
    }
    let b = Block::decode(data).expect("the fuzz entry accepted it");
    let mut kinds = vec!["accepted"];
    if b.unknown_count() > 0 {
        kinds.push("unknown-record");
    }
    if b.minor > MINOR {
        kinds.push("higher-minor");
    }
    if b.id.present {
        kinds.push("id-present");
    }
    if b.request_prefix.is_some() {
        kinds.push("request-id-prefix");
    }
    if b.ranges.is_some() {
        kinds.push("ranges");
    }
    if b.cpu_features.is_some() {
        kinds.push("cpu-features");
    }
    if b.namespace.is_some() {
        kinds.push("namespace");
    }

    // The writer's refusals the decoder can't reach, after the block's
    // known records: each leaves the writer as it was.
    let mut page = [0u8; PAGE];
    let mut w = Writer::new(&mut page);
    b.write_known(&mut w)
        .expect("an accepted block's records write");
    let order = w.record(kind::LAST, &[]).unwrap_err();
    assert_eq!(order, E::WriteOrder);
    let large = w.record(kind::LAST + 1, &[0u8; PAGE]).unwrap_err();
    assert_eq!(large, E::TooLarge);
    let n = w.finish().expect("the writer is as it was").len;
    let mut fresh = [0u8; PAGE];
    let mut w = Writer::new(&mut fresh);
    b.write_known(&mut w).expect("and writes again");
    assert_eq!(w.finish().expect("and finishes").len, n);
    assert!(page == fresh, "a refusal changed the block");
    kinds.extend([block_kind(order), block_kind(large)]);
    kinds
}

/// `startup-block`: the block's decoder on any input (module docs).
pub fn startup_block(data: &[u8]) {
    let _ = run_block(data);
}

/// The kinds an input reaches in `startup-block`.
pub fn startup_block_kinds(data: &[u8]) -> Vec<&'static str> {
    run_block(data)
}

/// A golden block's octets: hex digits, with `#` comment lines
/// (`crates/startup-block/tests/data/`).
fn from_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.bytes().filter(|b| !b.is_ascii_whitespace()))
        .collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// The golden blocks, embedded, so the seeds can't drift from the files
/// the crate's tests check.
macro_rules! golden {
    ($($name:literal),+ $(,)?) => {
        [$(($name, include_str!(concat!(
            "../../../crates/startup-block/tests/data/", $name, ".hex"
        )))),+]
    };
}

/// The golden blocks' names and texts.
pub const GOLDEN: [(&str, &str); 16] = golden!(
    "minimum",
    "maximum",
    "maximum-1-0",
    "maximum-1-1",
    "root-server",
    "id-absent",
    "id-present",
    "request-id-prefix",
    "ranges",
    "cpu-features",
    "namespace",
    "unknown-record",
    "unknown-critical",
    "higher-minor",
    "repeated-unknown",
    "tls",
);

/// The payload offset of `block`'s first record of type `ty`.
fn record(block: &[u8], ty: u32) -> usize {
    let mut at = aspis_startup_block::HEADER_LEN;
    loop {
        let t = u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
        let len = u32::from_le_bytes(block[at + 4..at + 8].try_into().unwrap()) as usize;
        if t == ty {
            return at + 8;
        }
        at += len.div_ceil(8) * 8;
    }
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// `startup-block`'s generated seeds: the golden blocks, and the minimum,
/// maximum, root server's, TLS, RANGES and NAMESPACE blocks changed to reach
/// each decoder error.
pub fn startup_block_seeds() -> Vec<(String, Vec<u8>)> {
    use aspis_startup_block::kind::{
        CAPS, ID, IMAGE, LIBRARY, MAIN_THREAD, NAMESPACE, RANGES, SELF, UNTYPED,
    };
    let golden = |name: &str| from_hex(GOLDEN.iter().find(|(n, _)| *n == name).unwrap().1);
    let mut out: Vec<(String, Vec<u8>)> = GOLDEN
        .iter()
        .map(|(n, t)| (format!("golden-{n}"), from_hex(t)))
        .collect();
    let mut add = |name: &str, base: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = base.to_vec();
        f(&mut b);
        out.push((name.into(), b));
    };

    let min = golden("minimum");
    let lib = record(&min, LIBRARY);
    let slf = record(&min, SELF);
    let id = record(&min, ID);
    let main = record(&min, MAIN_THREAD);
    let image = record(&min, IMAGE);
    add("truncated", &min, &|b| b.truncate(20));
    add("bad-magic", &min, &|b| b[0] = b'X');
    add("bad-major", &min, &|b| b[8] = 2);
    add("bad-header-length", &min, &|b| b[12] = 40);
    add("bad-flags", &min, &|b| b[14] = 1);
    add("bad-total-length", &min, &|b| put32(b, 16, 24));
    add("bad-record-count", &min, &|b| b[20] += 1);
    add("nonzero-reserved", &min, &|b| b[24] = 1);
    add("nonzero-padding", &min, &|b| b.push(1));
    add("bad-record-length", &min, &|b| put32(b, lib - 4, 4));
    add("bad-record-type", &min, &|b| put32(b, lib - 8, 0));
    add("out-of-order", &min, &|b| put32(b, image - 8, 3));
    add("repeated", &min, &|b| put32(b, image - 8, MAIN_THREAD));
    add("unknown-critical", &min, &|b| {
        put32(b, image - 8, 0x8000_0010)
    });
    add("missing", &min, &|b| put32(b, image - 8, 14));
    add("zero-address", &min, &|b| put64(b, image, 0));
    add("misaligned", &min, &|b| {
        let stack = get64(b, main);
        put64(b, main, stack + 8);
    });
    add("bad-self", &min, &|b| b[slf + 8] = 0);
    add("bad-id", &min, &|b| b[id] = 2);
    add("bad-main-thread", &min, &|b| put64(b, main + 8, 0));
    add("bad-image", &min, &|b| put64(b, image + 24, 0));

    // The TLS golden's thread pointer moved 16 octets, so it no longer
    // meets the template's alignment of 64: misaligned, by the TLS check
    // rather than the stack's (C17b's coverage review).
    let tls = golden("tls");
    let tls_main = record(&tls, MAIN_THREAD);
    add("tls-misaligned", &tls, &|b| {
        let tp = get64(b, tls_main + 32);
        put64(b, tls_main + 32, tp + 16);
    });

    let max = golden("maximum");
    let caps = record(&max, CAPS);
    let entry = |i: usize| caps + 8 + i * 48;
    add("too-many-caps", &max, &|b| b[caps] = 65);
    add("bad-name", &max, &|b| b[entry(1) + 9] = b'X');
    add("duplicate-name", &max, &|b| {
        let name0 = b[entry(0) + 8..entry(0) + 41].to_vec();
        b[entry(1) + 8..entry(1) + 41].copy_from_slice(&name0);
    });

    let root = golden("root-server");
    let untyped = record(&root, UNTYPED);
    add("too-many-pieces", &root, &|b| put32(b, untyped + 8, 2049));
    add("bad-piece", &root, &|b| b[untyped + 16] = 11);
    add("bad-range", &root, &|b| put64(b, untyped, u64::MAX - 5));

    let ranged = golden("ranges");
    let ranges = record(&ranged, RANGES);
    add("too-many-ranges", &ranged, &|b| put32(b, ranges, 49));
    add("ranges-empty", &ranged, &|b| put64(b, ranges + 16, 0));
    add("ranges-unaligned", &ranged, &|b| b[ranges + 8] = 2);
    add("ranges-overlap", &ranged, &|b| {
        put64(b, ranges + 16, 0x20_1000)
    });
    add("ranges-ram-after-device", &ranged, &|b| {
        put64(b, ranges + 8, 1)
    });

    // `/`, `//` and `/tmp`.
    let named = golden("namespace");
    let ns = record(&named, NAMESPACE);
    let entry = |i: usize| ns + 8 + i * 56;
    add("too-many-prefixes", &named, &|b| b[ns] = 9);
    add("bad-namespace", &named, &|b| b[ns + 4] = 3);
    add("bad-prefix", &named, &|b| b[entry(2) + 11] = b'/');
    add("prefix-order", &named, &|b| {
        let last = b[entry(2)..entry(2) + 56].to_vec();
        b[entry(1)..entry(1) + 56].copy_from_slice(&last);
    });
    add("bad-prefix-cap", &named, &|b| b[entry(0)] = 3);
    add("prefix-flags", &named, &|b| b[entry(0) + 1] = 2);
    add("prefix-padding", &named, &|b| b[entry(0) + 55] = 1);
    out
}

// ---- initfs-parse ------------------------------------------------------

/// The largest image the grammar check matches: 32 KiB, measured. The
/// check's cost is the table's entries, each matched as `entry`: at
/// 64 KiB, the matcher's input limit in [`crate::FUZZ_LIMITS`], 508
/// entries took 57 ms of the image's 80 ms in the test build and the
/// image 187 ms in the fuzz binary, which a CI runner three times as slow
/// would take to over half the 1 s timeout. At 32 KiB the costliest
/// image, the seed `grammar-max` with the most entries 32 KiB holds,
/// 255, took 37 ms in the test build with its parse and rebuild
/// (`tests/bounds.rs`), and 90 ms in the fuzz binary. Larger images
/// are `not-matched`.
pub const INITFS_GRAMMAR_MAX: usize = 32 << 10;

/// The kinds `initfs-parse` reaches: each refusal, each round trip, and
/// `not-matched` for an accepted image past [`INITFS_GRAMMAR_MAX`].
/// `initfs::fuzz` names them; `tests/kinds.rs`
/// (`initfs_kinds_are_the_crates`) checks this table against its lists.
pub const INITFS_KINDS: &[&str] = &[
    "truncated",
    "bad-magic",
    "unsupported-version",
    "bad-header-length",
    "bad-alignment",
    "reserved-not-zero",
    "length-mismatch",
    "bad-table-offset",
    "table-out-of-bounds",
    "bad-manifest-index",
    "bad-name-length",
    "name-not-utf8",
    "bad-name-character",
    "name-padding-not-zero",
    "duplicate-name",
    "unknown-kind",
    "flags-not-zero",
    "entry-reserved-not-zero",
    "misaligned",
    "entry-out-of-bounds",
    "entry-overlaps-header",
    "entry-overlaps-table",
    "entry-out-of-order",
    "manifest-misplaced",
    "ok",
    "not-rebuilt-names",
    "not-rebuilt-size",
    "not-matched",
];

/// Whether `initfs.abnf`'s `rule` matches `input`, context-free. The
/// grammar is linear, and the input at most [`INITFS_GRAMMAR_MAX`], so
/// running out of a budget is a finding ("The gate for each target",
/// item 6).
fn initfs_matches(rule: &str, input: &[u8]) -> bool {
    let g = repo::loaded("initfs").expect("initfs.abnf is embedded");
    g.matches(g.rule(rule).expect("initfs.abnf's rule"), input)
        .unwrap_or_else(|e| panic!("initfs/{rule}: ran out of a budget ({e:?})"))
}

/// Runs `initfs-parse`'s checks and returns its kinds.
fn run_initfs(data: &[u8]) -> Vec<&'static str> {
    let r = match initfs::fuzz::parse(data) {
        Err(e) => return vec![initfs::fuzz::kind(&e)],
        Ok(r) => r,
    };
    let mut kinds = vec![initfs::fuzz::rebuild_kind(&r)];
    if data.len() > INITFS_GRAMMAR_MAX {
        kinds.push("not-matched");
        return kinds;
    }
    // The one-way grammar check (module docs).
    assert!(initfs_matches("initfs-image", data), "initfs-image");
    assert!(initfs_matches("header", &data[..64]), "header");
    let image = initfs::Image::parse(data).expect("accepted");
    let table = image.table_offset() as usize;
    let len = initfs::ENTRY_LEN as usize;
    for i in 0..image.entry_count() as usize {
        let at = table + i * len;
        assert!(initfs_matches("entry", &data[at..at + len]), "entry {i}");
    }
    kinds
}

/// `initfs-parse`: the initial image's reader on any input (module docs).
pub fn initfs_parse(data: &[u8]) {
    let _ = run_initfs(data);
}

/// The kinds an input reaches in `initfs-parse`.
pub fn initfs_parse_kinds(data: &[u8]) -> Vec<&'static str> {
    run_initfs(data)
}

/// A small image like the crate's tests' sample: `bootfb`, `font.atlas`,
/// the manifest and `root-server`, in that table order, at 4 KiB.
fn initfs_sample() -> Vec<u8> {
    use initfs::{Builder, Kind};
    let mut b = Builder::new(4096);
    b.add(
        "root-server",
        Kind::Executable,
        b"\x7fELF root server".to_vec(),
    )
    .unwrap();
    b.add("bootfb", Kind::Executable, vec![0xab; 5000]).unwrap();
    b.add("font.atlas", Kind::Data, (0..=255u8).collect())
        .unwrap();
    b.manifest(b"root-server\nbootfb\n".to_vec());
    b.build().unwrap()
}

/// `initfs-parse`'s generated seeds: every vector line of
/// `grammars/initfs.vectors`; builder-made images, among them one with a
/// `root-server` entry, the costliest the grammar check matches, one of
/// 1 MiB, and one with the most entries 1 MiB holds; one image per
/// refusal, changed from the sample; and the images the round trip can't
/// rebuild.
pub fn initfs_parse_seeds() -> Vec<(String, Vec<u8>)> {
    use initfs::{Builder, Kind};
    let mut out = seeds::octets_of("initfs");
    let base = initfs_sample();
    out.push(("sample".into(), base.clone()));

    // An image of exactly INITFS_GRAMMAR_MAX octets, its table as long as
    // it can be: 255 empty entries, each at 32 KiB, the table's end.
    let mut b = Builder::new(4096);
    for i in 0..254 {
        b.add(
            &format!("e{i:03}-{}", "x".repeat(35)),
            Kind::Data,
            Vec::new(),
        )
        .unwrap();
    }
    b.manifest(Vec::new());
    let img = b.build().unwrap();
    assert_eq!(img.len(), INITFS_GRAMMAR_MAX);
    out.push(("grammar-max".into(), img));
    // An image of 1 MiB, max_len.
    let mut b = Builder::new(65536);
    b.add(
        "root-server",
        Kind::Executable,
        vec![0x5a; (1 << 20) - 65536],
    )
    .unwrap();
    b.manifest(Vec::new());
    out.push(("one-mib".into(), b.build().unwrap()));
    // The most entries 1 MiB holds: 8,190 empty ones and the manifest, at
    // 1 MiB, the table's end. Their 40-octet names share 35 octets, and
    // the second and third entries' names are swapped, so the names don't
    // ascend and the reader compares each name with every earlier one,
    // its costliest duplicate check. The oracle's checks must stay linear
    // or n log n in the entry count to fit the timeout here (the
    // coverage review's finding: they were quadratic).
    let mut b = Builder::new(4096);
    for i in 0..8190 {
        b.add(&format!("{}{i:05}", "x".repeat(35)), Kind::Data, Vec::new())
            .unwrap();
    }
    b.manifest(Vec::new());
    let mut img = b.build().unwrap();
    assert_eq!(img.len(), 1 << 20);
    let name = |i: usize| 64 + 128 * i + 88..64 + 128 * (i + 1);
    let second = img[name(1)].to_vec();
    img.copy_within(name(2), name(1).start);
    img[name(2)].copy_from_slice(&second);
    out.push(("max-entries".into(), img));

    // One per refusal. The sample's table: bootfb, font.atlas, manifest,
    // root-server.
    let entry = |i: usize| 64 + 128 * i;
    let put = |b: &mut [u8], at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    let mut add = |name: &str, f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = base.clone();
        f(&mut b);
        out.push((name.into(), b));
    };
    add("truncated", &|b| b.truncate(63));
    add("bad-magic", &|b| b[0] = b'a');
    add("unsupported-version", &|b| put(b, 8, &2u16.to_le_bytes()));
    add("bad-header-length", &|b| put(b, 12, &128u32.to_le_bytes()));
    add("bad-alignment", &|b| put(b, 16, &4097u32.to_le_bytes()));
    add("reserved-not-zero", &|b| b[36] = 1);
    add("length-mismatch", &|b| b.push(0));
    add("bad-table-offset", &|b| put(b, 24, &65u64.to_le_bytes()));
    add("table-out-of-bounds", &|b| {
        put(b, 20, &1000u32.to_le_bytes())
    });
    add("bad-manifest-index", &|b| put(b, 32, &4u32.to_le_bytes()));
    add("bad-name-length", &|b| {
        put(b, entry(0), &0u16.to_le_bytes())
    });
    add("name-not-utf8", &|b| b[entry(0) + 88] = 0xff);
    add("bad-name-character", &|b| b[entry(0) + 88] = b'A');
    add("name-padding-not-zero", &|b| b[entry(0) + 88 + 39] = 1);
    add("duplicate-name", &|b| {
        put(b, entry(1), &6u16.to_le_bytes());
        put(b, entry(1) + 88, b"bootfb\0\0\0\0");
    });
    add("unknown-kind", &|b| b[entry(0) + 2] = 9);
    add("flags-not-zero", &|b| b[entry(0) + 3] = 1);
    add("entry-reserved-not-zero", &|b| b[entry(0) + 4] = 1);
    add("misaligned", &|b| b[entry(0) + 8] += 8);
    add("entry-out-of-bounds", &|b| {
        put(b, entry(3) + 16, &u64::MAX.to_le_bytes())
    });
    add("entry-overlaps-header", &|b| {
        put(b, entry(0) + 8, &0u64.to_le_bytes())
    });
    add("entry-overlaps-table", &|b| {
        // The table moved onto bootfb's contents, at 4096.
        let table = b[64..entry(4)].to_vec();
        put(b, 4096, &table);
        put(b, 24, &4096u64.to_le_bytes());
    });
    add("entry-out-of-order", &|b| {
        let first = b[entry(0) + 8..entry(0) + 16].to_vec();
        put(b, entry(1) + 8, &first);
    });
    add("manifest-misplaced", &|b| b[entry(0) + 2] = 3);
    // Accepted, but the builder refuses the names: a data root-server,
    // and an entry named manifest beside the manifest named otherwise.
    add("data-root-server", &|b| b[entry(3) + 2] = 2);
    add("second-manifest-name", &|b| {
        put(b, entry(2) + 88, b"zzzzzzzz");
        put(b, entry(1), &8u16.to_le_bytes());
        put(b, entry(1) + 88, b"manifest\0\0");
    });
    // Accepted, with padding the reader ignores: the same by value.
    add("padding-ignored", &|b| b[entry(4)..4096].fill(0xaa));
    // Empty entries at offset 0 and an alignment of 8 MiB, which the
    // rebuild places at 8 MiB, the costliest rebuild REBUILD_MAX allows;
    // and of 1 GiB, too large to rebuild.
    for (name, alignment) in [("rebuild-max", 1u32 << 23), ("huge-alignment", 1 << 30)] {
        let mut b = Builder::new(4096);
        b.add("a", Kind::Data, Vec::new()).unwrap();
        b.manifest(Vec::new());
        let mut img = b.build().unwrap();
        for i in 0..2 {
            put(&mut img, entry(i) + 8, &0u64.to_le_bytes());
        }
        put(&mut img, 16, &alignment.to_le_bytes());
        out.push((name.into(), img));
    }
    out
}
