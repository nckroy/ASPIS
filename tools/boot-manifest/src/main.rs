// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `boot-manifest [--empty] [--test] --out FILE [NAME=ELF ...]`
//!
//! Writes a boot manifest's record to `FILE` (the crate's docs), for an
//! image with the executables `NAME`, each from the file `ELF`:
//!
//! - the production table, or with `--empty`, one with no entries, for the
//!   kernel's test images;
//! - checked for a production root server, or with `--test`, for a test
//!   build's, whose boot monitor takes a share of core 0.
//!
//! It prints what the manifest takes, and fails with the entry and the
//! reason when a check refuses it.

use std::path::PathBuf;
use std::process::ExitCode;

use aspis_boot::check::Flavor;
use boot_manifest::{Programs, entries, record, summary, table};

fn run() -> Result<String, String> {
    let (mut out, mut empty, mut flavor) = (None, false, Flavor::Production);
    let mut programs = Programs::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(a) = args.next() {
        let a = a.into_string().map_err(|a| format!("{a:?} isn't UTF-8"))?;
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a file")?)),
            "--empty" => empty = true,
            "--test" => flavor = Flavor::Test,
            _ => {
                let (name, path) = a
                    .split_once('=')
                    .filter(|_| !a.starts_with('-'))
                    .ok_or(format!("what is {a}?"))?;
                let file = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                programs.add(name, &file)?;
            }
        }
    }
    let out = out.ok_or("--out FILE is missing")?;
    let entries = if empty {
        Vec::new()
    } else {
        entries::production()
    };
    let m = table::manifest(entries);
    let (octets, sums) = record(&m, flavor, &programs)?;
    std::fs::write(&out, octets).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(summary(&m, &sums))
}

fn main() -> ExitCode {
    match run() {
        Ok(line) => {
            eprintln!("boot-manifest: {line}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("boot-manifest: {e}");
            ExitCode::FAILURE
        }
    }
}
