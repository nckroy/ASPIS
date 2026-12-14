// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the library's ABI modules and its entry table from the
//! `[kernel]` interfaces (ADR 0059, rules 3 and 5; kernel specification
//! K59), and links it with its own script.
//!
//! - `abi.rs`: each `[kernel]` interface's ABI module, `<name>_v1`, as
//!   `idlc abi` prints it: each method's `In` and `Out` layouts, its
//!   number, and the errors it declares.
//! - `table.rs`: the entry table, as `global_asm!` in the `.kil_table`
//!   section, which the link script puts at offset 0. An interface has an
//!   entry unless every method of it is unbuilt (`kabi::Impl::Unbuilt`),
//!   as the boot framebuffer's are until C24. Each function slot holds the
//!   base-relative offset of `kil_<name>_v<M>_<method>`, or 0 for an
//!   unbuilt method; slot 0 holds 0.
//!
//! A path with a space in any component is one of iCloud's conflict
//! copies, and is skipped.

use std::{
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use idl::Limits;
use idl_rt::names::InterfaceRef;

/// One entry of the table.
struct Entry {
    interface: u16,
    major: u16,
    minor: u16,
    /// The symbol in each function slot, by method number; `None` for 0.
    functions: Vec<Option<String>>,
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../interfaces");
    let kernel = root.join("aspis/kernel");
    println!("cargo:rerun-if-changed={}", kernel.display());

    let mut abi = String::new();
    let mut entries = Vec::new();
    for f in walk(&kernel) {
        println!("cargo:rerun-if-changed={}", f.display());
        let src = fs::read(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let mut resolve = |r: &InterfaceRef<'_>| {
            let p = root
                .join(r.name.replace('.', "/"))
                .join(format!("v{}.idl", r.major));
            fs::read(p).ok()
        };
        let c = idl::check(&src, &mut resolve, &Limits::default())
            .unwrap_or_else(|d| panic!("{}: {d:?}", f.display()));
        let unit = c.unit();
        if !unit.is_kernel() {
            // The messages the kernel sends, `[local]`: no functions.
            continue;
        }
        let source = f.file_name().unwrap_or_default().to_string_lossy();
        abi.push_str(&idl::rust::abi(
            &c,
            &source,
            &idl::generate::spdx_lines(&src),
        ));
        abi.push('\n');

        let short = unit
            .name
            .strip_prefix("aspis.kernel.")
            .unwrap_or_else(|| panic!("{}: not under aspis.kernel", unit.name));
        let interface = kabi::iface::ALL
            .iter()
            .find(|(_, n)| *n == short)
            .map(|(i, _)| *i)
            .unwrap_or_else(|| panic!("{}: no kabi::iface number", unit.name));
        let major = unit.major();
        let methods: Vec<&idl::ast::Method> = unit
            .members()
            .iter()
            .filter_map(|m| match &m.kind {
                idl::ast::MemberKind::Method(x) => Some(x),
                _ => None,
            })
            .collect();
        let count = methods.iter().map(|m| m.ordinal).max().unwrap_or(0) + 1;
        let mut functions = vec![None; usize::from(count)];
        let mut built = methods.is_empty();
        for m in &methods {
            let row = kabi::method(interface, major, m.ordinal)
                .unwrap_or_else(|| panic!("{}/{}: not in kabi::METHODS", unit.name, m.name.name));
            assert_eq!(row.name, m.name.name, "{}: kabi's name", unit.name);
            if matches!(row.implementation, kabi::Impl::Unbuilt(_)) {
                continue;
            }
            built = true;
            functions[usize::from(m.ordinal)] =
                Some(format!("kil_{short}_v{major}_{}", m.name.name));
        }
        if built {
            entries.push(Entry {
                interface,
                major,
                minor: unit.version.minor,
                functions,
            });
        }
    }
    entries.sort_by_key(|e| (e.interface, e.major));

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    write(&out.join("abi.rs"), &abi);
    write(&out.join("table.rs"), &table(&entries));

    let script = manifest.join("link.ld");
    println!("cargo:rerun-if-changed={}", script.display());
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        for arg in [
            format!("-T{}", script.display()),
            // A PIE with no dynamic linker and, as xtask checks, no
            // relocations: it runs wherever it is mapped (K60).
            "-pie".into(),
            "--no-dynamic-linker".into(),
            // Refuse relocations against read-only sections, keep the
            // dynamic section read-only, and make no RELRO segment, so no
            // segment is writable.
            "-ztext".into(),
            "-zrodynamic".into(),
            "-znorelro".into(),
            "-zmax-page-size=4096".into(),
            // Reproducible, and nothing that depends on the build's path
            // (ADR 0038). A build ID, when the format gains one, is K68's.
            "--build-id=none".into(),
        ] {
            println!("cargo:rustc-link-arg-bins={arg}");
        }
    }
}

/// The table's assembly: the header, the entries, then each entry's
/// function table, as `aspis_kil_format::write` lays them out.
fn table(entries: &[Entry]) -> String {
    const HEADER: usize = 32;
    const ENTRY: usize = 16;
    let mut s = String::new();
    let _ = writeln!(s, "// The entry table, generated by build.rs; don't edit.");
    let _ = writeln!(s, "core::arch::global_asm!(r#\"");
    let _ = writeln!(s, "    .section .kil_table, \"a\", %progbits");
    let _ = writeln!(s, "    .balign 4");
    let _ = writeln!(s, "    .globl __kil_base");
    let _ = writeln!(s, "__kil_base:");
    let _ = writeln!(s, "    .ascii \"ASPISKIL\"");
    let _ = writeln!(s, "    .hword 1, {HEADER}, {}, {ENTRY}", entries.len());
    let _ = writeln!(s, "    .word {HEADER}");
    let _ = writeln!(s, "    .word __kil_code_start - __kil_base");
    let _ = writeln!(s, "    .word __kil_code_end - __kil_base");
    let _ = writeln!(s, "    .hword 0, 0");
    let mut next = HEADER + ENTRY * entries.len();
    for e in entries {
        let _ = writeln!(
            s,
            "    .hword {:#06x}, {}, {}, 0, {}, 0",
            e.interface,
            e.major,
            e.minor,
            e.functions.len()
        );
        let _ = writeln!(s, "    .word {next}");
        next += 4 * e.functions.len();
    }
    for e in entries {
        for f in &e.functions {
            match f {
                Some(sym) => {
                    let _ = writeln!(s, "    .word {sym} - __kil_base");
                }
                None => {
                    let _ = writeln!(s, "    .word 0");
                }
            }
        }
    }
    let _ = writeln!(s, "\"#);");
    s
}

fn write(path: &Path, text: &str) {
    fs::write(path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

/// Every `v<M>.idl` under a root, sorted.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.contains(' ') {
                continue;
            }
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if name.starts_with('v') && name.ends_with(".idl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}
