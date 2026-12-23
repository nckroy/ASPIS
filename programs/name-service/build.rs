// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Links the name service as every ASPIS user program is linked (ADR 0035,
//! rule 5; kernel specification K79).

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    link();
    stack();
}

/// Asks for a main stack of 512 KiB, twice the default. The server's tables
/// take 55 KiB and are returned by value, so while it starts there are four of
/// them for a moment, and `main`'s frame alone is some 240 KiB.
fn stack() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-zstack-size=0x80000");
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
