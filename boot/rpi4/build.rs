// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Links the loader with its own linker script, and embeds the kernel's ELF and the initial image's
//! digest, whose paths are in `ASPIS_KERNEL_ELF` and `ASPIS_INITFS_DIGEST`, as for the UEFI stub.
//! Without them the loader gets placeholders, and refuses to boot.

use std::{env, fs, path::PathBuf};

fn main() {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = dir.join("link.ld");
    println!("cargo:rerun-if-changed={}", script.display());
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for (var, name, placeholder) in [
        ("ASPIS_KERNEL_ELF", "kernel.elf", &[][..]),
        ("ASPIS_INITFS_DIGEST", "initfs.sha512", &[0u8; 64][..]),
    ] {
        println!("cargo:rerun-if-env-changed={var}");
        let dest = out.join(name);
        match env::var(var) {
            Ok(path) => {
                println!("cargo:rerun-if-changed={path}");
                fs::copy(&path, &dest).unwrap_or_else(|e| panic!("{var}={path}: {e}"));
            }
            Err(_) => fs::write(&dest, placeholder).unwrap(),
        }
    }
}
