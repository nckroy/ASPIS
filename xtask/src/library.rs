// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel interface library's build (ADR 0059, rule 3; ADR 0035,
//! rule 3; kernel specification K58-K60): built once, checked, and
//! flattened into the bytes both kernel flavors embed.
//!
//! [`build`] builds `kernel-interface/` for `aarch64-unknown-none` in its
//! own target directory, `target/library`, with the production flavor's
//! flags. It is compiled with the PIE relocation model, which
//! `.cargo/config.toml` sets for that target and which the flags in
//! `CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS` add to, not replace. Its
//! code reaches its own data PC-relative, and has no addresses to
//! relocate: a pointer in a static would land in `.data.rel.ro` with a
//! dynamic relocation, which `kernel-interface/link.ld`'s assertions
//! refuse at the link, before the checks below run. It then checks the
//! ELF file ([`check`]) and writes into `build/library/`:
//!
//! - `aspis-kernel-interface.elf`, the linked file, for diffoscope;
//! - `aspis-kernel-interface.bin`, the image: its segments laid out from
//!   virtual address 0 to the end of the last, which is page-aligned, with
//!   any gap zero. The kernel embeds these bytes and maps them;
//! - `layout`, the image's size and its code segment's offset and size,
//!   one `name=value` line each, which the kernel's build script reads;
//! - `abi.rs`, the `[kernel]` interfaces' ABI modules, which only the
//!   kernel's test build includes, for its in-QEMU tests of the library.
//!
//! **The checks** refuse, each with the reason:
//!
//! - a writable segment, a RELRO, TLS or interpreter segment, or any
//!   segment whose memory size differs from its file size (no `.bss`);
//! - any relocation: a dynamic `DT_REL*`, `DT_JMPREL` or `DT_TEXTREL`
//!   entry, `DF_TEXTREL`, a needed library, or a non-empty relocation
//!   section; and, as an allow-list, any dynamic tag but the ones the
//!   link emits (`DT_NULL`, `DT_HASH`, `DT_STRTAB`, `DT_SYMTAB`,
//!   `DT_STRSZ`, `DT_SYMENT`, `DT_GNU_HASH`, and `DT_FLAGS_1` with only
//!   `DF_1_PIE`), or a non-empty loaded section of any type but program
//!   data, the dynamic section, its symbols, strings and hash tables, so
//!   a relocation encoding the deny-list doesn't name is refused too;
//! - an undefined symbol, or any symbol of core's panic or formatting
//!   machinery (a name holding the path segment `4core9panicking` or
//!   `4core3fmt`, as both manglings spell them, or `rust_begin_unwind`,
//!   bare or as recent compilers mangle it, in the `___rustc` crate:
//!   a v0 name ending in the segment `17rust_begin_unwind`).
//!   A panic path usually fails the link first, at `link.ld`'s
//!   assertions, since its location is a pointer in a static;
//! - a layout other than one read-only segment at virtual address 0,
//!   holding the entry table at offset 0, then one read-only, executable,
//!   page-aligned code segment;
//! - an entry table `aspis_kil_format::Table::read` refuses, or whose
//!   code range isn't the code segment; or one that sets what a reader
//!   ignores (header flags, a header longer than 32 octets, entry flags,
//!   an entry's reserved field), which this library defines none of yet
//!   (`aspis_kil_format`, "Extending the table"; K61);
//! - entries other than `kabi`'s: an entry for each interface major with
//!   a method the library makes, of the right length, each slot of a
//!   built method holding the offset of `kil_<interface>_v<major>_<method>`,
//!   a function symbol, and every other slot 0; and an entry whose
//!   highest minor isn't the minor its IDL file declares, which aspis-rt
//!   reports to programs (`version_unsupported`, `no_such_method`);
//! - **the SVC scan** (K58): every aligned word of the code segment that
//!   encodes `svc #imm` must have a call number `kabi` lists, and lie
//!   inside a function symbol of nonzero size that the table names for a
//!   method made by that call. Each such function holds an `svc` of its
//!   call's number, and no other (the compiler may duplicate the one the
//!   source holds, on two paths); the library-built functions hold none;
//!   and
//!   every call number appears. Methods made by the same call, with the
//!   same layouts, may share one function: LLVM merges functions whose
//!   code is identical, such as `job/lend` and `job_memory/lend`.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use aspis_kil_format::{PAGE, Table};
use kabi::Impl;

use super::{Code, Flavor, build_dir, fail, root, run_cmd, rustflags, source_date_epoch};

/// The library's files, in `build/library/`.
pub const ELF: &str = "aspis-kernel-interface.elf";
pub const BIN: &str = "aspis-kernel-interface.bin";
pub const LAYOUT: &str = "layout";
pub const ABI: &str = "abi.rs";

/// The ABI module of every `[kernel]` interface `kabi` numbers, as `idlc
/// abi` prints it (ADR 0067, rule 10): each method's `In` and `Out`
/// layouts, its number and the errors it declares. The library's build
/// script generates the same modules for its stubs; the kernel's test
/// build includes these, so its in-QEMU tests call the library's
/// functions with the layouts the stubs read (`kernel/src/syscall/tests.rs`).
fn abi() -> String {
    let mut out = String::new();
    for (_, name) in kabi::iface::ALL {
        let path = format!("interfaces/aspis/kernel/{name}/v1.idl");
        let src = fs::read(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        // A [kernel] interface imports nothing (call-language.md, "Kernel
        // interface names").
        let c = idl::check(&src, &mut |_| None, &idl::Limits::default())
            .unwrap_or_else(|d| fail(format!("{path}: {d:?}")));
        out.push_str(&idl::rust::abi(
            &c,
            "v1.idl",
            &idl::generate::spdx_lines(&src),
        ));
        out.push('\n');
    }
    out
}

/// Builds, checks and flattens the library (module docs). Returns
/// `build/library/`.
pub fn build() -> PathBuf {
    let target = root().join("target/library");
    run_cmd(
        Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .current_dir(root())
            .env("SOURCE_DATE_EPOCH", source_date_epoch())
            .env("CARGO_TARGET_DIR", &target)
            // `Code::Other`: no second `-Crelocation-model=pie`, which
            // the config's target flags already give (module docs).
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS",
                rustflags(Flavor::Production, Code::Other),
            )
            .args([
                "build",
                "--locked",
                "--release",
                "-p",
                "aspis-kernel-interface",
            ])
            .args(["--target", "aarch64-unknown-none"]),
    );
    let elf = target.join("aarch64-unknown-none/release/aspis-kernel-interface");
    let bytes = fs::read(&elf).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
    let image = Image::parse(&bytes).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
    let flat = check(&image, &minors()).unwrap_or_else(|e| {
        fail(format!(
            "the kernel interface library is refused: {e} ({})",
            elf.display()
        ))
    });

    let out = build_dir().join("library");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join(ELF), &bytes).unwrap();
    fs::write(out.join(BIN), &flat.bytes).unwrap();
    fs::write(
        out.join(LAYOUT),
        format!(
            "size={}\ncode_offset={}\ncode_size={}\n",
            flat.bytes.len(),
            flat.code_offset,
            flat.code_size
        ),
    )
    .unwrap();
    fs::write(out.join(ABI), abi()).unwrap();
    eprintln!(
        "xtask: built the kernel interface library ({} KiB, {} KiB of code) in {}",
        flat.bytes.len() / 1024,
        flat.code_size / 1024,
        out.display()
    );
    out
}

/// Fails unless `kernel.elf`'s `.aspis_library` section holds exactly
/// `build/library/`'s image: so both flavors embed the same library.
pub fn check_embedded(kernel: &Path, library: &Path) {
    let k = fs::read(kernel).unwrap_or_else(|e| fail(format!("{}: {e}", kernel.display())));
    let lib =
        fs::read(library.join(BIN)).unwrap_or_else(|e| fail(format!("{}: {e}", library.display())));
    let image = Image::parse(&k).unwrap_or_else(|e| fail(format!("{}: {e}", kernel.display())));
    let Some(s) = image.sections.iter().find(|s| s.name == ".aspis_library") else {
        fail(format!("{}: no .aspis_library section", kernel.display()))
    };
    if s.bytes != lib {
        fail(format!(
            "{}: .aspis_library ({} octets) differs from {} ({} octets)",
            kernel.display(),
            s.bytes.len(),
            BIN,
            lib.len()
        ));
    }
}

/// Checks that two kernels embed the same library: their
/// `.aspis_library` sections are equal, octet for octet.
pub fn same_in_both(a: &Path, b: &Path) {
    let section = |k: &Path| {
        let bytes = fs::read(k).unwrap_or_else(|e| fail(format!("{}: {e}", k.display())));
        let image = Image::parse(&bytes).unwrap_or_else(|e| fail(format!("{}: {e}", k.display())));
        match image.sections.iter().find(|s| s.name == ".aspis_library") {
            Some(s) => s.bytes.to_vec(),
            None => fail(format!("{}: no .aspis_library section", k.display())),
        }
    };
    if section(a) != section(b) {
        fail(format!(
            "{} and {} embed different libraries",
            a.display(),
            b.display()
        ));
    }
    eprintln!("xtask: both flavors embed the same library");
}

// ---------------------------------------------------------------------
// The ELF file, as far as the checks read it.

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_RELR: u32 = 19;
const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_TLS: u64 = 0x400;
const STT_FUNC: u8 = 2;
const DT_NEEDED: u64 = 1;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_FLAGS: u64 = 30;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DF_TEXTREL: u64 = 4;
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_HASH: u32 = 5;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_HASH: u32 = 0x6fff_fff6;

/// A program header, with its file bytes.
#[derive(Clone, Debug, Default)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub vaddr: u64,
    pub memsz: u64,
    pub bytes: Vec<u8>,
}

/// A section header, with its file bytes (none for `SHT_NOBITS`).
#[derive(Clone, Debug, Default)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub size: u64,
    pub bytes: Vec<u8>,
}

/// A symbol of `.symtab`.
#[derive(Clone, Debug, Default)]
pub struct Symbol {
    pub name: String,
    pub kind: u8,
    /// Its section index; 0 for an undefined symbol.
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

/// What the checks read of an ELF file.
#[derive(Clone, Debug, Default)]
pub struct Image {
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// The dynamic section's tags and values.
    pub dynamic: Vec<(u64, u64)>,
}

fn get<const N: usize>(b: &[u8], at: u64) -> Result<[u8; N], String> {
    let at = usize::try_from(at).map_err(|_| "offset past usize")?;
    b.get(at..at.checked_add(N).ok_or("offset overflows")?)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| format!("truncated at {at:#x}"))
}
fn u16_at(b: &[u8], at: u64) -> Result<u16, String> {
    get::<2>(b, at).map(u16::from_le_bytes)
}
fn u32_at(b: &[u8], at: u64) -> Result<u32, String> {
    get::<4>(b, at).map(u32::from_le_bytes)
}
fn u64_at(b: &[u8], at: u64) -> Result<u64, String> {
    get::<8>(b, at).map(u64::from_le_bytes)
}
fn range(b: &[u8], off: u64, len: u64) -> Result<Vec<u8>, String> {
    let s = usize::try_from(off).map_err(|_| "offset past usize")?;
    let n = usize::try_from(len).map_err(|_| "length past usize")?;
    b.get(s..s.checked_add(n).ok_or("range overflows")?)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("range {off:#x}+{len:#x} past the file"))
}
fn c_str(b: &[u8], at: u64) -> String {
    let Some(rest) = usize::try_from(at).ok().and_then(|a| b.get(a..)) else {
        return String::new();
    };
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

impl Image {
    /// Reads a little-endian ELF64 file for AArch64.
    pub fn parse(b: &[u8]) -> Result<Image, String> {
        if b.get(..4) != Some(b"\x7fELF") || b.get(4) != Some(&2) || b.get(5) != Some(&1) {
            return Err("not a little-endian ELF64 file".into());
        }
        if u16_at(b, 18)? != 183 {
            return Err("not an AArch64 file".into());
        }
        let (phoff, shoff) = (u64_at(b, 32)?, u64_at(b, 40)?);
        let (phentsize, phnum) = (u64::from(u16_at(b, 54)?), u16_at(b, 56)?);
        let (shentsize, shnum, shstrndx) = (
            u64::from(u16_at(b, 58)?),
            u16_at(b, 60)?,
            u64::from(u16_at(b, 62)?),
        );
        let mut img = Image::default();
        for i in 0..u64::from(phnum) {
            let h = phoff + i * phentsize;
            let (offset, filesz) = (u64_at(b, h + 8)?, u64_at(b, h + 32)?);
            let seg = Segment {
                kind: u32_at(b, h)?,
                flags: u32_at(b, h + 4)?,
                vaddr: u64_at(b, h + 16)?,
                memsz: u64_at(b, h + 40)?,
                bytes: range(b, offset, filesz)?,
            };
            if seg.kind == PT_DYNAMIC {
                for d in seg.bytes.as_chunks::<16>().0 {
                    let (tag, value) = (u64_at(d, 0)?, u64_at(d, 8)?);
                    if tag == 0 {
                        break;
                    }
                    img.dynamic.push((tag, value));
                }
            }
            img.segments.push(seg);
        }
        let header = |i: u64| shoff + i * shentsize;
        let names = if shnum == 0 {
            Vec::new()
        } else {
            let h = header(shstrndx);
            range(b, u64_at(b, h + 24)?, u64_at(b, h + 32)?)?
        };
        let mut raw = Vec::new();
        for i in 0..u64::from(shnum) {
            let h = header(i);
            let kind = u32_at(b, h + 4)?;
            let (offset, size) = (u64_at(b, h + 24)?, u64_at(b, h + 32)?);
            raw.push((u32_at(b, h + 40)?, u64_at(b, h + 56)?));
            img.sections.push(Section {
                name: c_str(&names, u64::from(u32_at(b, h)?)),
                kind,
                flags: u64_at(b, h + 8)?,
                addr: u64_at(b, h + 16)?,
                size,
                bytes: if kind == SHT_NOBITS {
                    Vec::new()
                } else {
                    range(b, offset, size)?
                },
            });
        }
        if let Some(i) = img.sections.iter().position(|s| s.name == ".symtab") {
            let (link, entsize) = raw[i];
            let strtab = img
                .sections
                .get(link as usize)
                .map(|s| s.bytes.clone())
                .unwrap_or_default();
            let tab = &img.sections[i].bytes;
            let mut symbols = Vec::new();
            for e in tab.chunks_exact(entsize.max(24) as usize).skip(1) {
                symbols.push(Symbol {
                    name: c_str(&strtab, u64::from(u32_at(e, 0)?)),
                    kind: e[4] & 0xf,
                    shndx: u16_at(e, 6)?,
                    value: u64_at(e, 8)?,
                    size: u64_at(e, 16)?,
                });
            }
            img.symbols = symbols;
        }
        Ok(img)
    }
}

// ---------------------------------------------------------------------
// The checks.

/// The flattened image.
#[derive(Debug)]
pub struct Flat {
    pub bytes: Vec<u8>,
    pub code_offset: u64,
    pub code_size: u64,
}

/// `svc #imm`'s encoding: 0xd4000001 with the immediate in bits 5 to 20.
const SVC_MASK: u32 = 0xffe0_001f;
const SVC: u32 = 0xd400_0001;

/// The immediate of `w`, if it encodes `svc`.
pub fn svc_imm(w: u32) -> Option<u16> {
    (w & SVC_MASK == SVC).then_some(((w >> 5) & 0xffff) as u16)
}

/// The library's function for a method: `kil_<interface>_v<M>_<method>`.
/// `kabi::METHODS` by interface and major, in that order, leaving out a
/// major whose methods are all unbuilt: what the table holds an entry for.
/// An interface with no methods, such as `aspis.kernel.its_device`, has an
/// entry for major 1 with no function but slot 0, as the library's build
/// script writes it.
fn by_major() -> Vec<(u16, u16, Vec<&'static kabi::Method>)> {
    let mut out: BTreeMap<(u16, u16), Vec<&'static kabi::Method>> = BTreeMap::new();
    for &(iface, _) in &kabi::iface::ALL {
        if !kabi::METHODS.iter().any(|m| m.interface == iface) {
            out.insert((iface, 1), Vec::new());
        }
    }
    for m in kabi::METHODS {
        out.entry((m.interface, m.major)).or_default().push(m);
    }
    out.into_iter()
        .filter(|(_, rows)| {
            rows.is_empty()
                || !rows
                    .iter()
                    .all(|m| matches!(m.implementation, Impl::Unbuilt(_)))
        })
        .map(|((i, j), rows)| (i, j, rows))
        .collect()
}

fn symbol_of(interface: u16, major: u16, method: &str) -> String {
    let name = kabi::iface::ALL
        .iter()
        .find(|(n, _)| *n == interface)
        .map_or("?", |(_, s)| s);
    format!("kil_{name}_v{major}_{method}")
}

/// The minor each `[kernel]` interface major's IDL file declares, which
/// its entry's highest minor must be (module docs).
fn minors() -> BTreeMap<(u16, u16), u16> {
    let mut out = BTreeMap::new();
    for (iface, major, _) in by_major() {
        let name = kabi::iface::ALL
            .iter()
            .find(|(n, _)| *n == iface)
            .map_or("?", |(_, s)| s);
        let path = format!("interfaces/aspis/kernel/{name}/v{major}.idl");
        let src = fs::read(root().join(&path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let c = idl::check(&src, &mut |_| None, &idl::Limits::default())
            .unwrap_or_else(|d| fail(format!("{path}: {d:?}")));
        out.insert((iface, major), c.unit().version.minor);
    }
    out
}

/// Checks the library (module docs), and flattens it. `minors` gives each
/// entry's highest minor, by interface and major ([`minors`]).
pub fn check(img: &Image, minors: &BTreeMap<(u16, u16), u16>) -> Result<Flat, String> {
    // Segments.
    for s in &img.segments {
        match s.kind {
            PT_INTERP => return Err("an interpreter segment".into()),
            PT_TLS => return Err("a thread-local storage segment".into()),
            PT_GNU_RELRO => return Err("a RELRO segment".into()),
            _ => {}
        }
        if s.kind == PT_LOAD && s.flags & PF_W != 0 {
            return Err(format!("a writable segment at {:#x}", s.vaddr));
        }
        if s.kind == PT_LOAD && s.memsz != s.bytes.len() as u64 {
            return Err(format!(
                "the segment at {:#x} has memory the file doesn't hold (.bss)",
                s.vaddr
            ));
        }
    }
    // Relocations.
    for &(tag, v) in &img.dynamic {
        let what = match tag {
            DT_NEEDED => "a needed library",
            DT_RELA | DT_RELASZ | DT_REL | DT_RELSZ | DT_RELR | DT_RELRSZ | DT_JMPREL => {
                "dynamic relocations"
            }
            DT_TEXTREL => "text relocations",
            DT_FLAGS if v & DF_TEXTREL != 0 => "text relocations",
            _ => continue,
        };
        return Err(format!("{what} (dynamic tag {tag})"));
    }
    // Then the allow-list: only the tags the link emits (module docs).
    for &(tag, v) in &img.dynamic {
        let known = match tag {
            DT_NULL | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_STRSZ | DT_SYMENT | DT_GNU_HASH => true,
            DT_FLAGS_1 => v & !DF_1_PIE == 0,
            _ => false,
        };
        if !known {
            return Err(format!("an unknown dynamic tag {tag:#x} ({v:#x})"));
        }
    }
    for s in &img.sections {
        if matches!(s.kind, SHT_RELA | SHT_REL | SHT_RELR) && s.size != 0 {
            return Err(format!("relocations in {}", s.name));
        }
        if s.flags & SHF_ALLOC != 0 && s.flags & (SHF_WRITE | SHF_TLS) != 0 && s.size != 0 {
            return Err(format!("a writable or thread-local section, {}", s.name));
        }
        if s.flags & SHF_ALLOC != 0
            && s.size != 0
            && !matches!(
                s.kind,
                SHT_PROGBITS | SHT_DYNAMIC | SHT_DYNSYM | SHT_STRTAB | SHT_HASH | SHT_GNU_HASH
            )
        {
            return Err(format!(
                "a loaded section of an unknown type {:#x}, {}",
                s.kind, s.name
            ));
        }
    }
    // Symbols.
    for s in &img.symbols {
        if s.shndx == 0 && !s.name.is_empty() {
            return Err(format!("an undefined symbol, {}", s.name));
        }
        // Path segments, not bare words: a v0 crate disambiguator is a
        // base-62 hash, which could hold "fmt" by chance.
        if s.name.contains("4core9panicking")
            || s.name.contains("4core3fmt")
            || s.name == "rust_begin_unwind"
            || (s.name.starts_with("_R") && s.name.ends_with("17rust_begin_unwind"))
        {
            return Err(format!("panic or formatting machinery, {}", s.name));
        }
    }

    // The layout: a read-only segment at 0, then the code.
    let loads: Vec<&Segment> = img.segments.iter().filter(|s| s.kind == PT_LOAD).collect();
    let [ro, code] = loads[..] else {
        return Err(format!("{} loadable segments, not 2", loads.len()));
    };
    if ro.vaddr != 0 || ro.flags != PF_R {
        return Err("the first segment isn't read-only data at address 0".into());
    }
    let page = u64::from(PAGE);
    if code.flags != PF_R | PF_X
        || code.vaddr % page != 0
        || code.memsz % page != 0
        || code.vaddr < ro.memsz
    {
        return Err("the second segment isn't page-aligned read-only code after the first".into());
    }
    match img.sections.iter().find(|s| s.name == ".kil_table") {
        Some(s) if s.addr == 0 => {}
        _ => return Err("the entry table isn't at offset 0".into()),
    }
    let end = code.vaddr + code.memsz;
    let mut bytes = vec![0u8; end as usize];
    for s in [ro, code] {
        bytes[s.vaddr as usize..][..s.bytes.len()].copy_from_slice(&s.bytes);
    }

    // The table.
    let table = Table::read(&bytes).map_err(|e| format!("the entry table: {e:?}"))?;
    let h = table.header();
    if h.flags != 0 || usize::from(h.size) != aspis_kil_format::HEADER_SIZE {
        return Err(format!(
            "the table's header has flags {:#x} and size {}: this library defines no flag and a 32-octet header",
            h.flags, h.size
        ));
    }
    for (i, e) in table.entries().enumerate() {
        let at = h.entries as usize + i * aspis_kil_format::ENTRY_SIZE + 10;
        let reserved = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        if e.flags != 0 || reserved != 0 {
            return Err(format!(
                "entry {:#06x}/{} has flags {:#x} and reserved {reserved:#x}: nothing marks a major deprecated yet (K61)",
                e.interface, e.major, e.flags
            ));
        }
    }
    if u64::from(h.code_start) != code.vaddr || u64::from(h.code_end) != end {
        return Err(format!(
            "the table's code range {:#x}..{:#x} isn't the code segment's {:#x}..{end:#x}",
            h.code_start, h.code_end, code.vaddr
        ));
    }
    let funcs: BTreeMap<&str, &Symbol> = img
        .symbols
        .iter()
        .filter(|s| s.kind == STT_FUNC)
        .map(|s| (s.name.as_str(), s))
        .collect();
    // Each built method's function, by its offset; and the call each
    // function makes, if any.
    let mut made_by: BTreeMap<u64, (&str, Option<u16>)> = BTreeMap::new();
    let mut want: BTreeMap<(u16, u16), Vec<Option<&kabi::Method>>> = BTreeMap::new();
    for (iface, major, rows) in by_major() {
        let count = rows.iter().map(|m| m.method).max().unwrap_or(0) + 1;
        let mut slots = vec![None; usize::from(count)];
        for m in rows {
            if !matches!(m.implementation, Impl::Unbuilt(_)) {
                slots[usize::from(m.method)] = Some(m);
            }
        }
        want.insert((iface, major), slots);
    }
    let have: Vec<(u16, u16)> = table.entries().map(|e| (e.interface, e.major)).collect();
    let expected: Vec<(u16, u16)> = want.keys().copied().collect();
    if have != expected {
        return Err(format!(
            "the table's entries {have:04x?} aren't kabi's {expected:04x?}"
        ));
    }
    for e in table.entries() {
        match minors.get(&(e.interface, e.major)) {
            Some(&m) if m == e.minor => {}
            m => {
                return Err(format!(
                    "{:#06x}/{}'s entry says minor {}, but its IDL file declares {m:?}",
                    e.interface, e.major, e.minor
                ));
            }
        }
        let slots = &want[&(e.interface, e.major)];
        if usize::from(e.functions) != slots.len() {
            return Err(format!(
                "{:#06x}'s function table has {} slots, not {}",
                e.interface,
                e.functions,
                slots.len()
            ));
        }
        for (i, row) in slots.iter().enumerate() {
            let at = table.function(&e, i as u16).unwrap_or(0);
            let Some(m) = row else {
                if at != 0 {
                    return Err(format!("{:#06x} slot {i} isn't 0", e.interface));
                }
                continue;
            };
            let name = symbol_of(m.interface, m.major, m.name);
            let Some(sym) = funcs.get(name.as_str()) else {
                return Err(format!("no function {name}"));
            };
            if sym.value != u64::from(at) || sym.size == 0 {
                return Err(format!(
                    "{:#06x} slot {i} holds {at:#x}, not {name} at {:#x}",
                    e.interface, sym.value
                ));
            }
            if sym.value < code.vaddr || sym.value + sym.size > end {
                return Err(format!("{name} lies outside the code segment"));
            }
            let call = match m.implementation {
                Impl::Call(n) => Some(n),
                _ => None,
            };
            // Functions with the same code may be merged into one, which
            // the table then names for each: they must make one call.
            match made_by.insert(sym.value, (sym.name.as_str(), call)) {
                Some((other, c)) if c != call => {
                    return Err(format!("{name} and {other} share code but not a call"));
                }
                _ => {}
            }
        }
    }

    // The SVC scan.
    let mut found: BTreeMap<u64, Vec<u16>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let known: BTreeSet<u16> = kabi::call::ALL.iter().copied().collect();
    for (i, w) in code.bytes.as_chunks::<4>().0.iter().enumerate() {
        let Some(imm) = svc_imm(u32::from_le_bytes(*w)) else {
            continue;
        };
        let pc = code.vaddr + 4 * i as u64;
        if !known.contains(&imm) {
            return Err(format!(
                "svc #{imm:#06x} at {pc:#x}: not a kabi call number"
            ));
        }
        let Some(f) = img
            .symbols
            .iter()
            .find(|s| s.kind == STT_FUNC && s.size != 0 && s.value <= pc && pc < s.value + s.size)
        else {
            return Err(format!("svc #{imm:#06x} at {pc:#x}: in no function"));
        };
        match made_by.get(&f.value) {
            Some(&(_, Some(n))) if n == imm => {}
            _ => {
                return Err(format!(
                    "svc #{imm:#06x} at {pc:#x}: in {}, which the table doesn't name for that call",
                    f.name
                ));
            }
        }
        found.entry(f.value).or_default().push(imm);
        seen.insert(imm);
    }
    for (at, (name, call)) in &made_by {
        let got = found.get(at).map(Vec::as_slice).unwrap_or(&[]);
        match call {
            Some(n) if got.is_empty() || got.iter().any(|g| g != n) => {
                return Err(format!("{name} holds svc {got:04x?}, not svc #{n:#06x}"));
            }
            None if !got.is_empty() => {
                return Err(format!(
                    "{name}, built by the library, holds svc {got:04x?}"
                ));
            }
            _ => {}
        }
    }
    if let Some(n) = known.difference(&seen).next() {
        return Err(format!("no function makes call {n:#06x}"));
    }

    Ok(Flat {
        bytes,
        code_offset: code.vaddr,
        code_size: code.memsz,
    })
}

#[cfg(test)]
mod tests {
    //! The checks over hand-built images: the real library's shape, then
    //! one fault at a time.

    use super::*;

    /// `svc #n`.
    fn svc(n: u16) -> [u8; 4] {
        (SVC | u32::from(n) << 5).to_le_bytes()
    }

    /// An image that passes: a table as `kabi` wants it, and a function of
    /// 8 octets for each built method, `svc` then `ret` for a call.
    fn good() -> Image {
        merged(&[])
    }

    /// [`good`], with each `(alias, function)` pair's alias given the
    /// function's code, as LLVM merges identical functions.
    fn merged(pairs: &[(&str, &str)]) -> Image {
        let page = u64::from(PAGE);
        let mut img = Image::default();
        let mut made: BTreeMap<String, u64> = BTreeMap::new();
        let mut specs: Vec<(u16, Vec<u32>)> = Vec::new();
        let mut code = Vec::new();
        for (iface, _, rows) in by_major() {
            let count = rows.iter().map(|m| m.method).max().unwrap_or(0) + 1;
            let mut slots = vec![0u32; usize::from(count)];
            for m in rows {
                let name = symbol_of(m.interface, m.major, m.name);
                let alias = pairs
                    .iter()
                    .find(|(a, _)| *a == name)
                    .and_then(|(_, f)| made.get(*f).copied());
                if let Some(at) = alias {
                    slots[usize::from(m.method)] = at as u32;
                    img.symbols.push(Symbol {
                        name,
                        kind: STT_FUNC,
                        shndx: 2,
                        value: at,
                        size: 8,
                    });
                    continue;
                }
                let at = page + code.len() as u64;
                match m.implementation {
                    Impl::Unbuilt(_) => continue,
                    Impl::Call(n) => code.extend(svc(n)),
                    Impl::Library => code.extend(0xd503_201fu32.to_le_bytes()),
                }
                code.extend(0xd65f_03c0u32.to_le_bytes());
                slots[usize::from(m.method)] = at as u32;
                made.insert(name.clone(), at);
                img.symbols.push(Symbol {
                    name,
                    kind: STT_FUNC,
                    shndx: 2,
                    value: at,
                    size: 8,
                });
            }
            specs.push((iface, slots));
        }
        code.resize(code.len().div_ceil(PAGE as usize) * PAGE as usize, 0);
        let end = page + code.len() as u64;
        let spec: Vec<aspis_kil_format::Spec<'_>> = specs
            .iter()
            .map(|(i, f)| aspis_kil_format::Spec {
                interface: *i,
                major: 1,
                minor: 0,
                flags: 0,
                functions: f,
            })
            .collect();
        let mut ro = vec![0u8; 4096];
        let n = aspis_kil_format::write(&mut ro, &spec, page as u32, end as u32).unwrap();
        ro.truncate(n);
        img.sections.push(Section {
            name: ".kil_table".into(),
            kind: 1,
            flags: SHF_ALLOC,
            addr: 0,
            size: n as u64,
            bytes: ro.clone(),
        });
        img.segments.push(Segment {
            kind: PT_LOAD,
            flags: PF_R,
            vaddr: 0,
            memsz: ro.len() as u64,
            bytes: ro,
        });
        img.segments.push(Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            vaddr: page,
            memsz: code.len() as u64,
            bytes: code,
        });
        img
    }

    /// Every entry's minor as [`merged`] writes it, 0.
    fn zeros() -> BTreeMap<(u16, u16), u16> {
        by_major()
            .into_iter()
            .map(|(i, j, _)| ((i, j), 0))
            .collect()
    }

    #[test]
    fn the_real_minors_are_the_idl_files() {
        // Every [kernel] interface is at 1.0 today but the thread and the
        // address space, at 1.1 since the debugger's calls (C70; ADR 0061,
        // rule 3), job memory and the log ring, at 1.1 since the
        // give-to-store call and the write method (C19a; ADR 0074, rule 3;
        // ADR 0042, rule 5), the endpoint, at 1.1 since the calls-only mark
        // (C18; ADR 0054, rule 2), and the CNode and untyped memory, at 1.2
        // since their `kind` names the device (C20a; ADR 0075, rule 3) and
        // the power object (C72; ADR 0081, rule 1); and each entry the
        // table holds has a minor.
        let mut want = zeros();
        for (iface, minor) in [
            (kabi::iface::ENDPOINT, 1),
            (kabi::iface::THREAD, 1),
            (kabi::iface::ADDRESS_SPACE, 1),
            (kabi::iface::JOB_MEMORY, 1),
            (kabi::iface::LOG_RING, 1),
            (kabi::iface::CNODE, 2),
            (kabi::iface::UNTYPED, 2),
        ] {
            *want.get_mut(&(iface, 1)).expect("a [kernel] interface") = minor;
        }
        assert_eq!(minors(), want);
    }

    #[test]
    fn a_wrong_minor_is_refused() {
        let img = good();
        let mut m = zeros();
        *m.get_mut(&(kabi::iface::EVENTCOUNT, 1))
            .expect("eventcount") = 1;
        match check(&img, &m) {
            Ok(_) => panic!("accepted a wrong minor"),
            Err(e) => assert!(e.contains("says minor 0"), "{e}"),
        }
    }

    #[test]
    fn unknown_dynamic_tags_and_section_types_are_refused() {
        // Relocation encodings the deny-list doesn't name: Android's
        // packed RELA, and AArch64's authenticated RELR.
        for tag in [0x6000_0011, 0x7000_0012] {
            let mut img = good();
            img.dynamic.push((tag, 0));
            refused(&img, "unknown dynamic tag");
        }
        let mut img = good();
        img.dynamic.push((DT_FLAGS_1, DF_1_PIE | 1));
        refused(&img, "unknown dynamic tag");
        let mut img = good();
        img.dynamic.push((DT_FLAGS_1, DF_1_PIE));
        check(&img, &zeros()).expect("the real link's flags");
        for kind in [0x6000_0002, 0x7000_0004, SHT_NOBITS] {
            let mut img = good();
            img.sections.push(Section {
                name: ".relr.auth.dyn".into(),
                kind,
                flags: SHF_ALLOC,
                size: 16,
                ..Section::default()
            });
            refused(&img, "unknown type");
        }
    }

    fn refused(img: &Image, why: &str) {
        match check(img, &zeros()) {
            Ok(_) => panic!("accepted; wanted {why}"),
            Err(e) => assert!(e.contains(why), "{e:?} doesn't say {why:?}"),
        }
    }

    fn code(img: &mut Image) -> &mut Vec<u8> {
        &mut img.segments[1].bytes
    }

    #[test]
    fn the_library_shape_passes() {
        let img = good();
        let flat = check(&img, &zeros()).expect("passes");
        assert_eq!(flat.code_offset, 4096);
        assert_eq!(flat.bytes.len() as u64, 4096 + flat.code_size);
        assert_eq!(&flat.bytes[..8], b"ASPISKIL");
    }

    #[test]
    fn writable_relro_tls_and_bss_are_refused() {
        let mut img = good();
        img.segments[0].flags |= PF_W;
        refused(&img, "writable segment");
        for (kind, why) in [
            (PT_GNU_RELRO, "RELRO"),
            (PT_TLS, "thread-local"),
            (PT_INTERP, "interpreter"),
        ] {
            let mut img = good();
            img.segments.push(Segment {
                kind,
                ..Segment::default()
            });
            refused(&img, why);
        }
        let mut img = good();
        img.segments[0].memsz += 8;
        refused(&img, ".bss");
        let mut img = good();
        img.sections.push(Section {
            name: ".data".into(),
            flags: SHF_ALLOC | SHF_WRITE,
            size: 8,
            ..Section::default()
        });
        refused(&img, "writable or thread-local section");
    }

    #[test]
    fn relocations_are_refused() {
        for tag in [
            DT_RELA, DT_RELASZ, DT_REL, DT_RELR, DT_JMPREL, DT_TEXTREL, DT_NEEDED,
        ] {
            let mut img = good();
            img.dynamic.push((tag, 0));
            assert!(check(&img, &zeros()).is_err(), "tag {tag}");
        }
        let mut img = good();
        img.dynamic.push((DT_FLAGS, DF_TEXTREL));
        refused(&img, "text relocations");
        let mut img = good();
        img.sections.push(Section {
            name: ".rela.dyn".into(),
            kind: SHT_RELA,
            size: 24,
            ..Section::default()
        });
        refused(&img, "relocations in .rela.dyn");
    }

    #[test]
    fn undefined_and_panic_symbols_are_refused() {
        let mut img = good();
        img.symbols.push(Symbol {
            name: "memcpy".into(),
            ..Symbol::default()
        });
        refused(&img, "undefined symbol");
        for name in [
            "_RNvNtCs1_4core9panicking9panic_fmt",
            "_RNvMs_NtCs1_4core3fmt9Formatter",
            "_ZN4core3fmt5write17h0123456789abcdefE",
            "rust_begin_unwind",
            "_RNvCs5WqGp7zLRnA_7___rustc17rust_begin_unwind",
        ] {
            let mut img = good();
            img.symbols.push(Symbol {
                name: name.into(),
                shndx: 2,
                ..Symbol::default()
            });
            refused(&img, "panic or formatting");
        }
        // A crate hash that happens to hold "fmt" is no formatting.
        let mut img = good();
        img.symbols.push(Symbol {
            name: "_RNvNtCs4fmtq2In6jS_10kinterface4copy8low_mask".into(),
            shndx: 2,
            ..Symbol::default()
        });
        assert!(check(&img, &zeros()).is_ok(), "{:?}", check(&img, &zeros()));
    }

    #[test]
    fn a_misplaced_table_or_code_is_refused() {
        let mut img = good();
        img.sections[0].addr = 16;
        refused(&img, "isn't at offset 0");
        let mut img = good();
        img.segments[1].vaddr += 4;
        refused(&img, "page-aligned");
        let mut img = good();
        img.segments[0].bytes[0] ^= 1;
        refused(&img, "entry table");
    }

    #[test]
    fn a_wrong_function_slot_is_refused() {
        let mut img = good();
        let f = img
            .symbols
            .iter_mut()
            .find(|s| s.name == "kil_eventcount_v1_read")
            .unwrap();
        f.name = "kil_eventcount_v1_peek".into();
        refused(&img, "no function kil_eventcount_v1_read");
    }

    #[test]
    fn the_svc_scan() {
        let at = |img: &Image, name: &str| {
            let s = img.symbols.iter().find(|s| s.name == name).unwrap();
            (s.value - 4096) as usize
        };
        // An unknown number.
        let mut img = good();
        let i = at(&img, "kil_eventcount_v1_read");
        code(&mut img)[i..i + 4].copy_from_slice(&svc(0x1400));
        refused(&img, "not a kabi call number");
        // The test trap's number.
        let mut img = good();
        code(&mut img)[i..i + 4].copy_from_slice(&svc(kabi::TRAP));
        refused(&img, "not a kabi call number");
        // The UART read's, test builds' alone (K92).
        let mut img = good();
        code(&mut img)[i..i + 4].copy_from_slice(&svc(kabi::TEST_UART_READ));
        refused(&img, "not a kabi call number");
        // Another call's number in a function.
        let mut img = good();
        code(&mut img)[i..i + 4].copy_from_slice(&svc(kabi::call::EVENTCOUNT_ADVANCE));
        refused(&img, "doesn't name for that call");
        // In padding, past every function.
        let mut img = good();
        let end = img.symbols.iter().map(|s| s.value + s.size).max().unwrap() - 4096;
        let end = end as usize;
        code(&mut img)[end..end + 4].copy_from_slice(&svc(kabi::call::EVENTCOUNT_READ));
        refused(&img, "in no function");
        // In a zero-sized symbol placed over padding.
        let mut img = good();
        img.symbols.push(Symbol {
            name: "kil_hidden".into(),
            kind: STT_FUNC,
            shndx: 2,
            value: 4096 + end as u64,
            size: 0,
        });
        code(&mut img)[end..end + 4].copy_from_slice(&svc(kabi::call::EVENTCOUNT_READ));
        refused(&img, "in no function");
        // A second svc in a function, in place of its `ret`: of its own
        // number, as when the compiler duplicates one, and of another.
        let mut img = good();
        code(&mut img)[i + 4..i + 8].copy_from_slice(&svc(kabi::call::EVENTCOUNT_READ));
        check(&img, &zeros()).expect("a duplicated svc");
        let mut img = good();
        code(&mut img)[i + 4..i + 8].copy_from_slice(&svc(kabi::call::EVENTCOUNT_WAIT));
        refused(&img, "doesn't name for that call");
        // A call function with none, and so a call no function makes.
        let mut img = good();
        code(&mut img)[i..i + 4].copy_from_slice(&0xd503_201fu32.to_le_bytes());
        refused(&img, "not svc #0x0303");
        // A library-built function with one.
        let mut img = good();
        let j = at(&img, "kil_clock_v1_now");
        code(&mut img)[j..j + 4].copy_from_slice(&svc(kabi::call::EVENTCOUNT_READ));
        refused(&img, "doesn't name for that call");
    }

    #[test]
    fn merged_functions_must_make_one_call() {
        let img = merged(&[
            ("kil_job_memory_v1_lend", "kil_job_v1_lend"),
            ("kil_pager_object_v1_info", "kil_memory_v1_info"),
        ]);
        check(&img, &zeros()).expect("one call each");
        let img = merged(&[("kil_eventcount_v1_read", "kil_eventcount_v1_advance")]);
        refused(&img, "share code but not a call");
    }

    #[test]
    fn svc_decoding() {
        assert_eq!(svc_imm(0xd400_0001), Some(0));
        assert_eq!(svc_imm(u32::from_le_bytes(svc(0x0303))), Some(0x0303));
        assert_eq!(svc_imm(0xd400_0002), None, "hvc");
        assert_eq!(svc_imm(0xd420_0000), None, "brk");
    }
}
