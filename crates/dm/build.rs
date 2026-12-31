// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Turns the logo's file, `assets/logo/aspis-boot.svg`, into the operations with
//! which the login pad draws it (`src/logo.rs`). What reads it is in
//! `build/svg.rs`, which has tests. **Whatever that doesn't know stops the build.**
//! The same file gives the same octets on any machine (ADR 0038).
//!
//! **This is only so until dm can read an SVG file itself** (C44b). Then it reads
//! this one late, when it starts, and another logo needs no new build.

use std::{env, fs, path::Path};

#[path = "build/svg.rs"]
mod svg;

fn main() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/logo/aspis-boot.svg");
    for file in [&*file, Path::new("build.rs"), Path::new("build/svg.rs")] {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    let text = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let logo = svg::logo(&text).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let out = env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    fs::write(Path::new(&out).join("logo.rs"), logo.code()).expect("OUT_DIR can be written");
}
