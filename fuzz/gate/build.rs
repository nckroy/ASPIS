// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Embeds the `[kernel]` conformance corpus, `crates/idl/tests/data/kernel/`
//! (`ok/` and `bad/`), for `idl-front-end`'s seeds
//! (`fuzz_gate::idl_repo::KERNEL_CORPUS`). The corpus sits under no
//! interface root, so the interface lists don't reach it; listing its
//! directories here picks up every file added to it, with no list to keep.
//! iCloud's conflict copies have a space in their names, and are skipped.

use std::{env, fs, path::Path};

/// The corpus's directories, from the repository root.
const DIRS: [&str; 2] = [
    "crates/idl/tests/data/kernel/ok",
    "crates/idl/tests/data/kernel/bad",
];

fn main() {
    let root = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let mut out = String::from("&[\n");
    for dir in DIRS {
        let abs = root.join(dir);
        // A directory: cargo reruns the script when a file in it changes,
        // is added or is removed.
        println!("cargo:rerun-if-changed={}", abs.display());
        let mut names: Vec<String> = fs::read_dir(&abs)
            .unwrap_or_else(|e| panic!("{}: {e}", abs.display()))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".idl") && !n.contains(' '))
            .collect();
        names.sort();
        for n in names {
            let file = abs.join(&n).canonicalize().unwrap();
            out.push_str(&format!(
                "    KernelCase {{ path: {:?}, idl: include_bytes!({:?}) }},\n",
                format!("{dir}/{n}"),
                file.display().to_string(),
            ));
        }
    }
    out.push_str("]\n");
    let dest = Path::new(&env::var("OUT_DIR").unwrap()).join("kernel_corpus.rs");
    fs::write(&dest, out).unwrap_or_else(|e| panic!("{}: {e}", dest.display()));
}
