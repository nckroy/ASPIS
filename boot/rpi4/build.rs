// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Links the loader with its own linker script, and embeds the kernel's ELF, whose path is in
//! `ASPIS_KERNEL_ELF`, as for the UEFI stub. Without it the loader gets an empty one, and refuses to
//! boot.

use std::{env, fs, path::PathBuf};

fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = dir.join("link.ld");
    println!("cargo:rerun-if-changed={}", script.display());
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    }
    println!("cargo:rerun-if-env-changed=ASPIS_KERNEL_ELF");
    let dest = PathBuf::from(env::var("OUT_DIR").unwrap()).join("kernel.elf");
    match env::var("ASPIS_KERNEL_ELF") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            fs::copy(&path, &dest).unwrap_or_else(|e| panic!("ASPIS_KERNEL_ELF={path}: {e}"));
        }
        Err(_) => fs::write(&dest, []).unwrap(),
    }
}
