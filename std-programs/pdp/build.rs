// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Links the program as every ASPIS user program is linked (ADR 0035, rule
//! 5; kernel specification K79).

use std::{env, fs, path::Path, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    link();
    stack();
    if env::var_os("CARGO_FEATURE_FIXED_KEY").is_some() {
        fragments();
    }
}

/// Writes `fragments.rs`, a list of the texts of all committed schema
/// fragments, for the boot test `pdp-limits`.
fn fragments() {
    let here = env::var("CARGO_MANIFEST_DIR").expect("a manifest");
    let top = Path::new(&here).join("../product/interfaces");
    println!("cargo:rerun-if-changed={}", top.display());
    let mut found: Vec<PathBuf> = Vec::new();
    // Folders of interfaces are few, and none is a link.
    let mut open = vec![top];
    while let Some(folder) = open.pop() {
        for entry in fs::read_dir(folder).expect("a folder") {
            let path = entry.expect("an entry").path();
            let name = path.file_name().expect("a name").to_string_lossy();
            // iCloud's conflict copy.
            if name.contains(' ') {
                continue;
            }
            if path.is_dir() {
                open.push(path);
            } else if path.ends_with("v1.cedarschema") {
                found.push(path);
            }
        }
    }
    found.sort();
    let texts: Vec<_> = found
        .iter()
        .map(|path| format!("include_str!({path:?}),\n"))
        .collect();
    let to = PathBuf::from(env::var_os("OUT_DIR").expect("a folder")).join("fragments.rs");
    fs::write(to, format!("&[\n{}]\n", texts.concat())).expect("the list");
}

/// Asks for a main stack of 1 MiB, four times the default: Cedar recurses
/// once for each level of a policy. Cedar is told how much is left (`stacker`).
fn stack() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-zstack-size=0x100000");
    }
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
