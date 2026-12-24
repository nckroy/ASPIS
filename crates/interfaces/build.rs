// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the Rust bindings of every interface under `interfaces/`
//! (ADR 0067, rule 10; docs/design/call-language.md, "Crates"), through
//! crates/idl, deterministically (ADR 0038). `aspis.rpc`'s binding is
//! idl-rt's, and is re-exported as `aspis::rpc::v1`, beside the interfaces
//! whose names begin with `aspis.rpc`.
//!
//! A path with a space in any component is one of iCloud's conflict
//! copies, and is skipped.

use std::{
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use idl::{
    Limits,
    rust::{Flavor, Tree},
};
use idl_rt::names::InterfaceRef;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interfaces");
    // A directory is scanned whole, so a new file regenerates too.
    println!("cargo:rerun-if-changed={}", root.display());
    let mut tree = Tree::default();
    let mut local = String::new();
    for f in walk(&root) {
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
        if unit.name == "aspis.rpc" {
            continue;
        }
        if unit.is_local() || unit.is_kernel() {
            let path = unit.name.replace('.', "::");
            let _ = writeln!(local, "    {path}::v{}::ID,", unit.major());
        }
        let source = f.file_name().unwrap_or_default().to_string_lossy();
        let module = format!("v{}", unit.major());
        let code = idl::rust::generate(
            &c,
            Flavor::Crate,
            &module,
            &source,
            &idl::generate::spdx_lines(&src),
        );
        tree.add(&unit.name, &module, code);
    }
    tree.add_line(
        "aspis.rpc",
        "/// The system errors: idl-rt's binding of `aspis.rpc`.\npub use ::idl_rt::rpc::v1;",
    );
    tree.register("::idl_rt::rpc::v1");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("interfaces.rs");
    let code = format!(
        "{}\n/// The interfaces that no other node can have a session of: each that is\n\
         /// `[local]` or `[kernel]`, once for each major.\n\
         pub const LOCAL: &[::idl_rt::wire::Id] = &[\n{local}];\n",
        tree.render()
    );
    fs::write(&out, code).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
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
