// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `pad-check LETTERS FONT PICTURE...`: says of each picture of a screen (PPM) which
//! login pad it shows, a line for each. LETTERS is the folder that the build put the
//! console's letters in, `build/atlas`, and FONT the file of the pad's font. It ends with 1 if a pad isn't as dm draws
//! it, and with 2 if it can't tell. The boot test runs it
//! (`xtask/src/pad_check.rs`).

#![forbid(unsafe_code)]

use std::{env, fs, path::Path, process::ExitCode};

use pad_check::{Found, Judge, Shown, font, letters};

/// The files of the three sizes.
const SIZES: [&str; 3] = ["atlas-16.bin", "atlas-24.bin", "atlas-32.bin"];

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("pad-check: {e}");
            ExitCode::from(2)
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn run() -> Result<bool, String> {
    let mut args = env::args_os().skip(1);
    let usage = "usage: pad-check LETTERS FONT PICTURE...";
    let (dir, file) = args.next().zip(args.next()).ok_or(usage)?;
    let files = SIZES.map(|name| read(&Path::new(&dir).join(name)));
    let [a, b, c] = files;
    let files = [a?, b?, c?];
    let letters = letters(files.each_ref().map(Vec::as_slice))?;
    let font = font(read(Path::new(&file))?)?;
    let mut judge: Option<Judge> = None;
    let mut are_right = true;
    for path in args {
        let path = Path::new(&path);
        let of = |e: String| format!("{}: {e}", path.display());
        let shown = Shown::parse(&read(path)?).map_err(of)?;
        let judge = match &mut judge {
            Some(judge) if judge.is_for(&shown) => judge,
            other => other.insert(Judge::new((shown.wide, shown.high), letters, &font)?),
        };
        let says = match judge.look(&shown) {
            Ok(Found::NoPad) => "no pad".into(),
            Ok(Found::Pad(boxes)) => format!("the pad, {}", boxes.says()),
            Err(why) => {
                are_right = false;
                format!("WRONG: {why}")
            }
        };
        let name = path.file_name().unwrap_or_default();
        println!("{}: {says}", name.display());
    }
    Ok(are_right)
}
