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
/// entry in the boot manifest. Storage has the disk's key,
/// and `aspis-unlock` the passphrase that opens it.
pub const PACKAGES: &[&str] = &[
    "crates/ceremony",
    "crates/crypto",
    "crates/entropy",
    "crates/key-sessions",
    "crates/keys",
    "crates/random",
    "crates/seal",
    "crates/storage",
    "crates/unlock",
    "programs/entropy-service",
    "programs/key-service",
    "programs/storage-server",
];

/// The executables among them that a table of the boot manifest has.
pub const PROGRAMS: &[&str] = &["entropy-service", "key-service", "storage-server"];
