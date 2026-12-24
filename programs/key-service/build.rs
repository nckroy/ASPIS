// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Links the key service as every ASPIS user program is linked (ADR 0035,
//! rule 5; kernel specification K79), and gives a test build its keys.

use std::path::PathBuf;
use std::{env, fs};

/// The committed test keys, which protect nothing.
const KEYS: &str = "../../crates/x509/tests/data/keys.json";
/// How many of them the program takes, from the first on.
const STOCK: usize = 12;
/// The octets of a private and of a public key.
const LENGTHS: [usize; 2] = [416, 2_350];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    link();
    stack();
    test_keys();
}

/// Asks for a main stack of 512 KiB, twice the default. The search for a
/// key's primes takes 231 KiB of it, and the clearing after it 320.
fn stack() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-zstack-size=0x80000");
    }
}

/// Writes the stock of test keys for `src/test_keys.rs`: each key's private
/// octets, and then its public ones. **In a test build alone.** A production
/// build has no such file, so a program that asked for it wouldn't build.
fn test_keys() {
    if env::var_os("CARGO_CFG_ASPIS_TEST_BUILD").is_none() {
        return;
    }
    println!("cargo:rerun-if-changed={KEYS}");
    let text = fs::read_to_string(KEYS).expect("the committed test keys");
    let mut stock = Vec::new();
    for key in text.split("\"name\"").skip(1).take(STOCK) {
        for (field, len) in ["private", "public"].into_iter().zip(LENGTHS) {
            let from = key.split(&format!("\"{field}\": \"")).nth(1);
            let digits = from.and_then(|t| t.split('"').next()).expect(field);
            let octet = |i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).expect(field);
            assert_eq!(digits.len(), 2 * len, "{field}");
            stock.extend((0..len).map(octet));
        }
    }
    assert_eq!(stock.len(), STOCK * LENGTHS.iter().sum::<usize>());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("test-keys"), stock).expect("the stock of test keys");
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
