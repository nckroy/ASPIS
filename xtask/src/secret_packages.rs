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
/// by the display server's logic, a passphrase's too. `aspis-pad` has what a
/// person typed into a window, where people type passphrases by mistake, and the
/// line that a passphrase is typed into, and `aspis-dm` hands both on to programs.
/// `aspis-commands` has the words of such a line, and `aspis-shell` the line.
/// The ceremony has a new realm's recovery key and the first administrator's
/// code.
/// `aspis-provider` checks people's passphrases and codes, and
/// `aspis-provider-sessions` has them in its messages. `aspis-login` has the pad
/// that they are typed into, and logs nothing at all. The process manager can read
/// and stop every program that a person types into.
pub const PACKAGES: &[&str] = &[
    "crates/ceremony",
    "crates/commands",
    "crates/crypto",
    "crates/display-svg",
    "crates/dm",
    "crates/entropy",
    "crates/input",
    "crates/key-sessions",
    "crates/keys",
    "crates/login",
    "crates/network-server",
    "crates/pad",
    "crates/process-manager",
    "crates/provider",
    "crates/provider-sessions",
    "crates/quic",
    "crates/random",
    "crates/rpc",
    "crates/seal",
    "crates/shell",
    "crates/storage",
    "crates/unlock",
    "programs/display-svg",
    "programs/ceremony",
    "programs/dm",
    "programs/entropy-service",
    "programs/key-service",
    "programs/network-server",
    "programs/process-manager",
    "programs/shell",
    "programs/provider",
    "programs/storage-server",
    "programs/virtio-input",
];

/// Files that hold secrets, of packages that aren't on the list: what a
/// keyboard's driver does is in the package of all drivers' logic, which logs
/// numbers in other places.
pub const FILES: &[&str] = &["crates/driver/src/input.rs"];

/// The executables among them that a table of the boot manifest has.
pub const PROGRAMS: &[&str] = &[
    "display-svg",
    "ceremony",
    "dm",
    "entropy-service",
    "key-service",
    "network-server",
    "process-manager",
    "shell",
    "provider",
    "storage-server",
    "virtio-input",
];
