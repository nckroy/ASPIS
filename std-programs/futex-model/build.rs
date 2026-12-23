// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Copies Rust's locks from the toolchain's source, and ASPIS's file under
//! them, for `src/lib.rs` to include. xtask checks that source against a hash
//! (`third_party/rust-std/PIN`).

use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

fn main() {
    let rustc = env::var("RUSTC").unwrap();
    let out = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .unwrap();
    let toolchain = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
    let locks = toolchain.join("lib/rustlib/src/rust/library/std/src/sys/sync");
    let ours = PathBuf::from("../../third_party/rust-std/aspis/futex.rs");
    let to = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut files = vec![(ours, "futex.rs".to_string())];
    for name in ["condvar", "mutex", "once", "rwlock", "thread_parking"] {
        files.push((locks.join(name).join("futex.rs"), format!("{name}.rs")));
    }
    println!("cargo:rerun-if-changed=build.rs");
    for (from, name) in files {
        println!("cargo:rerun-if-changed={}", from.display());
        let text = fs::read_to_string(&from).unwrap_or_else(|e| panic!("{}: {e}", from.display()));
        // Attributes and text of a whole file can't be included. And what is `unsafe` to call is so for the
        // sake of what a lock protects. Here it protects nothing, so the
        // tests need no unsafe code.
        //
        // The locks look 100 times before they go to sleep. With 2 they do go
        // to sleep in short runs.
        let text = text
            .replace("//!", "//")
            .replace("#![forbid(unsafe_op_in_unsafe_fn)]", "")
            .replace("unsafe fn", "fn")
            .replace("let mut spin = 100;", "let mut spin = 2;");
        assert!(!text.contains("spin = 100"), "{name}");
        fs::write(to.join(name), text).unwrap();
    }
}
