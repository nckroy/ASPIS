// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the bindings of the program's own interface,
//! `org.example.orders`, from `interfaces/`, and links the program as every
//! ASPIS user program is linked (ADR 0035, rule 5; kernel specification K79).
//!
//! It may name the real interfaces, those of `interfaces/` at the
//! repository's root, whose bindings are `aspis-interfaces`'.
//!
//! No repository check reads that interface, since it is under neither
//! interface root. So this runs the compiler's whole check on it, and any
//! finding fails the build. A path with a space in any component is one of
//! iCloud's conflict copies, and is skipped.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use idl::{
    Limits,
    rust::{Flavor, Tree},
};
use idl_rt::names::InterfaceRef;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    link();
    stack();
    interfaces();
}

/// Asks for a main stack of 1 MiB, four times the default: the keys of
/// ML-DSA-65 are worked out on it.
fn stack() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-zstack-size=0x100000");
    }
}

/// Writes `interfaces.rs`, with a module for each major of each interface
/// under `interfaces/`.
fn interfaces() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("interfaces");
    let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interfaces");
    // The directory is scanned whole, so a new file regenerates too.
    println!("cargo:rerun-if-changed={}", root.display());
    let mut tree = Tree::default();
    for f in walk(&root) {
        println!("cargo:rerun-if-changed={}", f.display());
        let src = fs::read(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let mut resolve = |r: &InterfaceRef<'_>| {
            let file = format!("{}/v{}.idl", r.name.replace('.', "/"), r.major);
            [&root, &real].into_iter().find_map(|d| {
                let src = fs::read(d.join(&file)).ok()?;
                println!("cargo:rerun-if-changed={}", d.join(&file).display());
                Some(src)
            })
        };
        let c = idl::check(&src, &mut resolve, &Limits::default())
            .unwrap_or_else(|d| panic!("{}: {d:?}", f.display()));
        let unit = c.unit();
        let source = f.file_name().unwrap_or_default().to_string_lossy();
        let spdx = idl::generate::spdx_lines(&src);
        let module = format!("v{}", unit.major());
        let code = idl::rust::generate(&c, Flavor::Crate, &module, &source, &spdx);
        tree.add(&unit.name, &module, code);
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("interfaces.rs");
    fs::write(&out, tree.render()).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
}

/// Every `.idl` file under a root, sorted.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            if name.contains(' ') {
                continue;
            }
            if p.is_dir() {
                dirs.push(p);
            } else if name.ends_with(".idl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

// BEGIN the user-program link. Every program's build.rs holds this block
// unchanged; xtask's `programs` tests check that the copies are identical
// and give `programs::LINK_ARGS`.

/// The link flags of every user program, one argument each and none with
/// a space (ADR 0035, rule 5; K79). They reach only the program's binary,
/// not its dependencies, so the dependencies' builds are the same as for
/// any other user of them. `.cargo/config.toml` gives the target
/// `-C relocation-model=pie`, and the `user` profile fat LTO, which
/// compiles the prebuilt `core` with that model too: without LTO, `core`'s
/// read-only data holds absolute addresses that `-z text` refuses.
fn link() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("none") {
        return;
    }
    for arg in [
        // A static position-independent executable (PIE) with no dynamic
        // linker: the spawner, or for the root server the boot stub,
        // relocates it (ADR 0060, rules 3 and 5).
        "-pie",
        "--no-dynamic-linker",
        // No relocation against a read-only section, and no DT_TEXTREL:
        // read-only segments are mapped in place and never written
        // (decision 20; K79).
        "-ztext",
        // 4 KiB pages (ADR 0048, rule 3). lld's AArch64 default is 64 KiB.
        "-zmax-page-size=4096",
        // Every PT_LOAD starts on a page boundary in the file, with its
        // offset equal to its address, so no file page holds two segments'
        // data, and every writable segment but the last ends in zero
        // padding up to the next page (K66).
        "-zseparate-loadable-segments",
        // Reproducible, with nothing from the build's path (ADR 0038,
        // rule 1).
        "--build-id=none",
    ] {
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}

// END the user-program link.
