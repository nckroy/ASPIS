// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the ABI module of every `[kernel]` interface under
//! `interfaces/aspis/kernel/` (ADR 0059, rule 5; ADR 0067, rule 10), as
//! `kernel-interface/build.rs` does for the library, so both see one
//! layout; and turns on `aspis_rt_glue`, under which each module carries
//! the runtime's `Calls` implementation (`idl::rust::abi`).
//!
//! It also generates, into `fixture_abi.rs`, the ABI module and glue of
//! the IDL compiler's `[kernel]` test fixtures (`crates/idl/tests/data/
//! interfaces/`), whose bindings are idl-fixtures', for the crate's tests
//! only (`fixture`): a shape the checker takes must build, though no real
//! interface uses it.
//!
//! And into `conformance_abi.rs`, those of the IDL compiler's `[kernel]`
//! conformance corpus (`crates/idl/tests/data/kernel/ok/`), whose
//! bindings are idl-fixtures' `conformance` tree, for the same tests.
//!
//! A path with a space in any component is one of iCloud's conflict
//! copies, and is skipped.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use idl::Limits;
use idl_rt::names::InterfaceRef;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../../interfaces");
    let kernel = root.join("aspis/kernel");
    println!("cargo:rerun-if-changed={}", kernel.display());
    println!("cargo:rustc-cfg=aspis_rt_glue");

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let abi = abi_of(&root, &kernel);
    fs::write(out.join("abi.rs"), abi).unwrap_or_else(|e| panic!("abi.rs: {e}"));

    // The fixtures' glue names their bindings in idl-fixtures, which the
    // crate's tests depend on, where the real glue names aspis-interfaces.
    let fixtures = manifest.join("../idl/tests/data/interfaces");
    println!("cargo:rerun-if-changed={}", fixtures.display());
    let abi = abi_of(&fixtures, &fixtures).replace("::aspis_interfaces::", "::idl_fixtures::");
    fs::write(out.join("fixture_abi.rs"), abi).unwrap_or_else(|e| panic!("fixture_abi.rs: {e}"));

    // The `[kernel]` conformance corpus, whose bindings are idl-fixtures'
    // `conformance` tree: every shape the checker takes builds.
    let corpus = manifest.join("../idl/tests/data/kernel/ok");
    println!("cargo:rerun-if-changed={}", corpus.display());
    let abi =
        abi_of(&corpus, &corpus).replace("::aspis_interfaces::", "::idl_fixtures::conformance::");
    fs::write(out.join("conformance_abi.rs"), abi)
        .unwrap_or_else(|e| panic!("conformance_abi.rs: {e}"));
}

/// The ABI modules of the `[kernel]` interfaces under `dir`, which names
/// its imports under `root`.
fn abi_of(root: &Path, dir: &Path) -> String {
    let mut abi = String::new();
    for f in walk(dir) {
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
        if !c.unit().is_kernel() {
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
    }
    abi
}

/// Every `v<M>.idl` under a root, and every `.idl` file of the corpus,
/// sorted.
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
            } else if name.ends_with(".idl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}
