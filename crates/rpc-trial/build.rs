// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the bindings of the crate's own interface,
//! `org.example.rpc_trial`, from `interfaces/`.
//!
//! No repository check reads that interface, since it is under neither
//! interface root. So this runs the compiler's whole check on it, and any
//! finding fails the build.

use std::path::{Path, PathBuf};
use std::{env, fs};

use idl::Limits;
use idl::rust::{Flavor, Tree};

const FILE: &str = "interfaces/org/example/rpc_trial/v1.idl";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={FILE}");
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
    let src = fs::read(&from).unwrap_or_else(|e| panic!("{FILE}: {e}"));
    // It names no other interface.
    let c = idl::check(&src, &mut |_| None, &Limits::default())
        .unwrap_or_else(|d| panic!("{FILE}: {d:?}"));
    let unit = c.unit();
    let spdx = idl::generate::spdx_lines(&src);
    let code = idl::rust::generate(&c, Flavor::Crate, "v1", "v1.idl", &spdx);
    let mut tree = Tree::default();
    tree.add(&unit.name, "v1", code);
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("interfaces.rs");
    fs::write(&out, tree.render()).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
}
