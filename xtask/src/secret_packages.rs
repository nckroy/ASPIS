// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The packages that hold secrets: keys, passphrases, or random numbers that
//! become keys. They log fixed words and integers only (`log_lint`).
//!
//! `tools/boot-manifest`'s tests read this file too: they check that each
//! program here is `never_debug` in every table that has it. So it has
//! nothing but the lists.

/// The packages, by their folders. **A package whose code comes to hold a
/// secret goes onto this list in the same change**, and a program with its
/// entry in the boot manifest. Storage has the disk's key, `aspis-unlock` the
/// passphrase that opens it, and the network server the keys of its
/// connections, with the random numbers that they are made of. Every key that a
/// person types comes by the input devices' driver, through `aspis-input` and
/// by the display server's logic, a passphrase's too.
pub const PACKAGES: &[&str] = &[
    "crates/ceremony",
    "crates/crypto",
    "crates/display-svg",
    "crates/entropy",
    "crates/input",
    "crates/key-sessions",
    "crates/keys",
    "crates/network-server",
    "crates/quic",
    "crates/random",
    "crates/rpc",
    "crates/seal",
    "crates/storage",
    "crates/unlock",
    "programs/entropy-service",
    "programs/key-service",
    "programs/network-server",
    "programs/storage-server",
    "programs/unlock",
    "programs/usb-console",
    "programs/virtio-input",
];

/// Files that hold secrets, of packages that aren't on the list: what a
/// keyboard's driver does is in the package of all drivers' logic, which logs
/// numbers in other places.
pub const FILES: &[&str] = &[
    "crates/driver/src/console.rs",
    "crates/driver/src/input.rs",
    "crates/driver/src/usb_serial.rs",
];

/// The executables among them that a table of the boot manifest has.
pub const PROGRAMS: &[&str] = &[
    "entropy-service",
    "key-service",
    "network-server",
    "storage-server",
    "unlock",
    "usb-console",
    "virtio-input",
];
