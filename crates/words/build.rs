// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes the help's texts from the comments of `interfaces/` (L32), so that the
//! crate has the finished sentences, and nothing that reads definitions. **A row
//! that names something which there isn't, or which has no comment, stops the
//! build** (K9). What does the work is in `build/texts.rs`, which has tests.
//!
//! The same files give the same texts, octet for octet, on any machine (ADR
//! 0038).

use std::{env, fs, path::Path};

// The table's own files, which need no other crate.
#[allow(dead_code)]
#[path = "src/limits.rs"]
mod limits;
#[allow(dead_code)]
#[path = "src/shell.rs"]
mod shell;
#[allow(dead_code)]
#[path = "src/table.rs"]
mod table;
#[allow(dead_code)]
#[path = "src/taste.rs"]
mod taste;
#[path = "build/texts.rs"]
mod texts;

fn main() {
    for file in ["limits", "shell", "table", "taste"] {
        println!("cargo:rerun-if-changed=src/{file}.rs");
    }
    println!("cargo:rerun-if-changed=build/texts.rs");
    println!("cargo:rerun-if-changed=build.rs");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../interfaces");
    let mut interfaces = texts::Interfaces::new(&root);
    let texts = texts::texts(&shell::SHELL, &mut interfaces);
    for file in &interfaces.files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    let texts = texts.unwrap_or_else(|no| panic!("crates/words/src/shell.rs: {no}"));
    let to = Path::new(&env::var_os("OUT_DIR").expect("OUT_DIR")).join("texts.rs");
    fs::write(&to, texts::rust(&texts)).unwrap_or_else(|no| panic!("{}: {no}", to.display()));
}
