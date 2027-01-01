// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `boot-manifest [--empty | --broken | --rpi4 | --table NAME] [--test] --out FILE
//! [--data NAME ...] [NAME=ELF ...]`
//!
//! Writes a boot manifest's record to `FILE` (the crate's docs), for an
//! image with the executables `NAME`, each from the file `ELF`, and with the
//! data entries `NAME`:
//!
//! - the production table, or with `--empty`, one with no entries, for the
//!   kernel's test images, or with `--rpi4`, the Raspberry Pi 4's;
//! - checked for a production root server, or with `--test`, for a test
//!   build's, whose boot monitor takes a share of core 0.
//!
//! With `--test`, `--broken` writes a manifest that no root server takes,
//! unchecked, for the boot test's look at how one is refused.
//!
//! With `--test`, `--table` writes one of the boot test's tables: `main`,
//! `failures` and so on (`test_entries.rs`).
//!
//! It prints what the manifest takes, and fails with the entry and the
//! reason when a check refuses it.

use std::path::PathBuf;
use std::process::ExitCode;

use aspis_boot::check::Flavor;
use boot_manifest::test_entries::Table;
use boot_manifest::{Programs, broken, entries, record_but, summary, table};

fn run() -> Result<String, String> {
    let (mut out, mut flavor) = (None, Flavor::Production);
    let (mut empty, mut bad, mut test_table) = (false, false, None);
    let mut rpi4 = false;
    let mut programs = Programs::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(a) = args.next() {
        let a = a.into_string().map_err(|a| format!("{a:?} isn't UTF-8"))?;
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a file")?)),
            "--empty" => empty = true,
            "--broken" => bad = true,
            "--rpi4" => rpi4 = true,
            "--table" => {
                let name = args.next().and_then(|n| n.into_string().ok());
                let is = |t: &Table| Some(t.name()) == name.as_deref();
                let known = || {
                    let all = Table::ALL.map(Table::name).join(", ");
                    format!("--table needs one of {all}")
                };
                test_table = Some(Table::ALL.into_iter().find(is).ok_or_else(known)?);
            }
            "--data" => {
                let name = args.next().and_then(|n| n.into_string().ok());
                programs.add_data(&name.ok_or("--data needs a name")?)?;
            }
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
    let write = |octets: Vec<u8>| {
        std::fs::write(&out, octets).map_err(|e| format!("{}: {e}", out.display()))
    };
    if rpi4 && (empty || bad || test_table.is_some()) {
        return Err("--rpi4 is a table of its own, and has entries".into());
    }
    if bad {
        if empty || test_table.is_some() || flavor != Flavor::Test {
            return Err("--broken is for a test build, and has an entry".into());
        }
        write(broken()?)?;
        return Ok("one entry, unchecked, which every root server refuses".into());
    }
    if test_table.is_some() && (empty || flavor != Flavor::Test) {
        return Err("--table is for a test build, and has entries".into());
    }
    let m = match test_table {
        Some(t) => t.manifest(),
        None if empty => table::manifest(Vec::new()),
        None if rpi4 => table::manifest(entries::raspberry_pi_4()),
        None => table::manifest(entries::production()),
    };
    let short = |name: &str| test_table.is_some_and(|t| t.may_be_short(name));
    let (octets, sums) = record_but(&m, flavor, &programs, &short)?;
    write(octets)?;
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
