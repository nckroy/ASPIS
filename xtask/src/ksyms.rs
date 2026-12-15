// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's panic symbol table and build ID (ADR 0061, rule 2; kernel
//! specification K68, "The panic symbol table").
//!
//! Right after the kernel is linked and its embedded library checked,
//! [`write`] reads `build/<flavor>/kernel.elf` and writes, beside it:
//!
//! - `kernel.syms`, the table in `aspis-ksyms`' format: every function
//!   (`STT_FUNC`) and assembly label (`STT_NOTYPE`) in the kernel's
//!   `.text`, local and global, by offset from the kernel's start, with
//!   names demangled by `rustc-demangle`'s alternate form (`{:#}`, no
//!   hash). Left out are the `$x` and `$d` mapping symbols, which mark code
//!   and data for disassemblers, and the linker script's boundary labels,
//!   such as `__kernel_start` and `__text_start`, whose names start `__`.
//!   Where several symbols share an address, `aspis_ksyms::select` keeps
//!   one;
//! - `kernel.build-id`, the build ID as 64 hex digits and a newline: the
//!   SHA3-256 digest of `kernel.elf` (ADR 0003, rule 3; ADR 0069, rule 2),
//!   which the table's header carries too.
//!
//! The kernel's start is the lowest address a `PT_LOAD` segment loads at,
//! the link base; `cargo xtask symbolize` adds it back to an offset. Both
//! files are functions of `kernel.elf`'s octets alone, so they are as
//! reproducible as it is (ADR 0038, rule 1). The stub carries the table to
//! the kernel; a release keeps `kernel.elf` and `kernel.syms` beside the
//! image (ADR 0061, rule 2).

use std::{fs, path::Path};

use aspis_ksyms::Candidate;
use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionIndex,
    elf::{STB_LOCAL, STT_FUNC, STT_NOTYPE},
    read::elf::ElfFile64,
};

use super::fail;

/// The table's file, in `build/<flavor>/`.
pub const SYMS: &str = "kernel.syms";
/// The build ID's file, in `build/<flavor>/`.
pub const BUILD_ID: &str = "kernel.build-id";

/// Writes [`SYMS`] and [`BUILD_ID`] from `kernel.elf` in `out`.
pub fn write(out: &Path) {
    let path = out.join("kernel.elf");
    let elf = fs::read(&path).unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
    let table = table(&elf).unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
    let id = build_id(&elf);
    fs::write(out.join(SYMS), &table).unwrap();
    fs::write(out.join(BUILD_ID), format!("{}\n", hex(&id))).unwrap();
    let count = aspis_ksyms::header(&table).map_or(0, |h| h.entry_count);
    eprintln!(
        "xtask: kernel build ID {} ({count} symbols, {} KiB of table)",
        hex(&id),
        table.len().div_ceil(1024)
    );
}

/// The build ID: SHA3-256 of the kernel's ELF file.
pub fn build_id(elf: &[u8]) -> [u8; aspis_ksyms::BUILD_ID_LEN] {
    aspis_crypto::hash::sha3_256(elf)
}

/// `bytes` as lowercase hex digits.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The panic symbol table of the ELF file `elf` (module docs).
pub fn table(elf: &[u8]) -> Result<Vec<u8>, String> {
    let file = ElfFile64::<'_, object::Endianness>::parse(elf).map_err(|e| e.to_string())?;
    let (candidates, text_end) = candidates(&file)?;
    let symbols = aspis_ksyms::select(candidates);
    aspis_ksyms::write(&symbols, text_end, &build_id(elf)).map_err(|e| e.to_string())
}

/// The kernel's start: the lowest address a `PT_LOAD` segment loads at.
pub fn base(file: &ElfFile64<'_, object::Endianness>) -> Result<u64, String> {
    file.segments()
        .map(|s| s.address())
        .min()
        .ok_or_else(|| "no PT_LOAD segment".to_string())
}

/// The symbols the table may hold, by offset from the kernel's start, and
/// the end of `.text` as an offset.
fn candidates(file: &ElfFile64<'_, object::Endianness>) -> Result<(Vec<Candidate>, u32), String> {
    let base = base(file)?;
    let text = file
        .section_by_name(".text")
        .ok_or_else(|| "no .text section".to_string())?;
    let text_index: SectionIndex = text.index();
    let offset = |address: u64| {
        address
            .checked_sub(base)
            .and_then(|o| u32::try_from(o).ok())
            .ok_or_else(|| {
                format!("address {address:#x} is not within 4 GiB above the base {base:#x}")
            })
    };
    let text_end = offset(text.address().saturating_add(text.size()))?;
    let mut out = Vec::new();
    for symbol in file.symbols() {
        if symbol.section_index() != Some(text_index) {
            continue;
        }
        let raw = symbol.elf_symbol();
        let kind = raw.st_type();
        if kind != STT_FUNC && kind != STT_NOTYPE {
            continue;
        }
        let name = symbol.name().map_err(|e| e.to_string())?;
        // Mapping symbols ($x, $d and their numbered forms), and the
        // linker script's boundary labels.
        if name.is_empty()
            || name.starts_with('$')
            || (kind == STT_NOTYPE && name.starts_with("__"))
        {
            continue;
        }
        let at = offset(symbol.address())?;
        // A label at the text's end, such as an end marker, names no code.
        if at >= text_end {
            continue;
        }
        out.push(Candidate {
            offset: at,
            size: u32::try_from(symbol.size())
                .map_err(|_| format!("{name}: size {} over 4 GiB", symbol.size()))?,
            name: format!("{:#}", rustc_demangle::demangle(name)),
            function: kind == STT_FUNC,
            global: raw.st_bind() != STB_LOCAL,
        });
    }
    Ok((out, text_end))
}

/// A small `aarch64-unknown-none` ELF file, built once per test run with
/// the pinned toolchain, for the table's and `symbolize`'s tests. On
/// macOS a host-built fixture would be Mach-O, which the ELF reader can't
/// read, so it is built for the kernel's target on every host, with the
/// kernel's frame pointers and the build's path remapping.
#[cfg(test)]
pub mod fixture {
    use std::{fs, path::PathBuf, process::Command, sync::OnceLock};

    use super::super::root;

    /// The fixture's source. `ksyms_fixture::inner::caller` calls the
    /// generic `ksyms_fixture::generic::<u32>`, which calls
    /// `fixture_leaf`; `fixture_label` and `fixture_label_alias` are
    /// assembly labels at one address, and `fixture_local` a local one.
    pub const SOURCE: &str = r#"
#![no_std]
#![no_main]

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn fixture_leaf(x: u64) -> u64 {
    core::hint::black_box(x).wrapping_mul(3)
}

#[inline(never)]
fn generic<T: Into<u64>>(t: T) -> u64 {
    fixture_leaf(t.into()).wrapping_add(1)
}

mod inner {
    #[inline(never)]
    pub fn caller(x: u32) -> u64 {
        super::generic(core::hint::black_box(x)).wrapping_add(2)
    }
}

core::arch::global_asm!(
    ".text",
    ".global fixture_label",
    ".global fixture_label_alias",
    "fixture_label:",
    "fixture_label_alias:",
    "    nop",
    "fixture_local:",
    "    ret",
);

unsafe extern "C" {
    fn fixture_label();
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::hint::black_box(inner::caller(7));
    // A call keeps the labels' section from the linker's garbage
    // collection.
    // SAFETY: `fixture_label` is a `nop` and a `ret`, and touches
    // nothing.
    unsafe { fixture_label() };
    loop {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
"#;

    /// The fixture's path, built on first use.
    pub fn elf() -> PathBuf {
        static ELF: OnceLock<PathBuf> = OnceLock::new();
        ELF.get_or_init(build).clone()
    }

    fn build() -> PathBuf {
        // Under the test binary's own target directory
        // (target/debug/deps/xtask-…), not the source tree.
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap().join("aspis-ksyms-fixture");
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("fixture.rs");
        fs::write(&src, SOURCE).unwrap();
        let out = dir.join("fixture.elf");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let status = Command::new(rustc)
            // The workspace root, so rustup picks the pinned toolchain.
            .current_dir(root())
            .args(["--edition", "2024", "--crate-name", "ksyms_fixture"])
            .args(["--target", "aarch64-unknown-none"])
            .args([
                "-C",
                "panic=abort",
                "-C",
                "opt-level=1",
                "-C",
                "debuginfo=1",
            ])
            .args(["-C", "force-frame-pointers=yes"])
            .arg(format!("--remap-path-prefix={}=/aspis", dir.display()))
            .arg("-o")
            .arg(&out)
            .arg(&src)
            .status()
            .unwrap();
        assert!(status.success(), "building the fixture ELF failed");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_ksyms::Table;

    /// The offset of the fixture's global symbol `name`, from its ELF
    /// file, and its symbol type.
    fn symbol(elf: &[u8], name: &str) -> (u32, object::elf::SymbolType) {
        let file = ElfFile64::<'_, object::Endianness>::parse(elf).unwrap();
        let base = base(&file).unwrap();
        let s = file
            .symbols()
            .find(|s| s.name() == Ok(name))
            .unwrap_or_else(|| panic!("no {name}"));
        ((s.address() - base) as u32, s.elf_symbol().st_type())
    }

    #[test]
    fn the_fixtures_table_names_its_functions_and_labels() {
        let elf = fs::read(fixture::elf()).unwrap();
        let bytes = table(&elf).unwrap();
        let t = Table::parse(&bytes).unwrap();
        assert_eq!(t.build_id(), &build_id(&elf));

        // Every entry is a function or label of .text: no mapping symbol,
        // no linker boundary label, no data.
        for e in t.iter() {
            assert!(!e.name.starts_with('$'), "{}", e.name);
            assert!(!e.name.starts_with("__"), "{}", e.name);
        }
        let names: Vec<&str> = t.iter().map(|e| e.name).collect();

        // Functions, by their demangled names, found at their addresses
        // and inside them.
        for (mangled, want) in [("fixture_leaf", "fixture_leaf"), ("_start", "_start")] {
            let (at, kind) = symbol(&elf, mangled);
            assert_eq!(kind, STT_FUNC);
            let found = t.lookup(at).unwrap();
            assert_eq!((found.entry.name, found.delta), (want, 0));
            assert_eq!(t.lookup(at + 4).unwrap().entry.name, want);
        }
        assert!(names.contains(&"ksyms_fixture::inner::caller"), "{names:?}");
        assert!(
            names.contains(&"ksyms_fixture::generic::<u32>"),
            "{names:?}"
        );

        // Two global labels at one address: one kept, the first name.
        let (at, kind) = symbol(&elf, "fixture_label");
        assert_eq!(kind, STT_NOTYPE);
        assert_eq!(t.lookup(at).unwrap().entry.name, "fixture_label");
        assert!(!names.contains(&"fixture_label_alias"), "{names:?}");
        // A local label is kept, and runs to the next symbol.
        assert!(names.contains(&"fixture_local"), "{names:?}");
        let local = t.iter().find(|e| e.name == "fixture_local").unwrap();
        assert_eq!(local.size, 0);
        assert_eq!(local.offset, at + 4);
    }

    /// The table is a function of the ELF file's octets: written twice, it
    /// is the same.
    #[test]
    fn the_table_is_deterministic() {
        let elf = fs::read(fixture::elf()).unwrap();
        assert_eq!(table(&elf).unwrap(), table(&elf).unwrap());
    }

    #[test]
    fn the_build_id_is_sha3_256_of_the_file() {
        let elf = fs::read(fixture::elf()).unwrap();
        let id = build_id(&elf);
        assert_eq!(id, aspis_crypto::hash::sha3_256(&elf));
        assert_ne!(id, build_id(&elf[1..]));
        let h = hex(&id);
        assert_eq!(h.len(), 64);
        assert!(
            h.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(hex(&[0x00, 0x0f, 0xa0]), "000fa0");
    }

    /// Files that aren't a kernel are refused, not half read.
    #[test]
    fn refusals() {
        assert!(table(b"not an ELF file").is_err());
        let elf = fs::read(fixture::elf()).unwrap();
        assert!(table(&elf[..64]).is_err());
    }
}
