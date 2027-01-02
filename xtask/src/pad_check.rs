// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Holds the login pad on the screen to dm's own drawing (C46a; ADR 0106,
//! proposed). `tools/pad-check` compares the pixels: the pad's edges, the logo, the
//! rule, the labels and the boxes, all where `crates/dm/src/look.rs` says. It is a
//! program of its own, since dm's crates bring what checks composite signatures,
//! which xtask doesn't build (ADR 0069, rule 2).
//!
//! **Which pad has to be there, a step's own text says** ([`wants`]). And the pad is
//! there if, and only if, the bar says that it is ASPIS's own.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use crate::lines::{SCREEN, SOON};
use crate::ppm::Ppm;
use crate::{build_dir, font_text, root};

/// What the bar says of dm's own pad (`aspis_dm::person::REAL`).
pub const REAL: &str = "This is ASPIS's own pad";
/// The bar's lower end.
const BAR: usize = 30;

const PAD: &str = "the pad, ";
const NO_PAD: &str = "no pad";

/// The file of the test's own font that a step waits for this text in, and the text.
fn made(text: &str) -> Option<(&'static str, &str)> {
    let mut fonts = font_text::MADE.iter();
    fonts.find_map(|(file, _, mark)| Some((*file, text.strip_prefix(mark)?)))
}

/// The font that the pad has in a step's picture, if it isn't the system's: the one in
/// which the step waits for a text of the pad's.
fn chosen(step: &str) -> &'static str {
    let mut texts = step.split(" && ").filter_map(made);
    let of_pad = texts.find(|(_, text)| matches!(wants(text), Some(pad) if pad != NO_PAD));
    of_pad.map_or("", |(file, _)| file)
}

/// How the tool's words on a picture begin after a step that waited for this. Not
/// every step says it.
fn wants(step: &str) -> Option<&'static str> {
    let texts = step.split(" && ").map(|t| made(t).map_or(t, |(_, t)| t));
    let texts: Vec<&str> = texts.collect();
    if texts.iter().any(|t| t.strip_prefix('!') == Some(REAL)) {
        return Some(NO_PAD);
    }
    let has = |text: &str| texts.iter().any(|t| t.starts_with(text));
    let begins = [
        ("Date:", "the pad, date, the keys go to Date:"),
        (
            "New passphrase:",
            "the pad, new, the keys go to New passphrase:",
        ),
        ("Once more:", "the pad, new, "),
        ("Press F12", "the pad, no boxes"),
        ("Lock the screen", "the pad, no boxes"),
        ("Set the date back?", "the pad, no boxes"),
        ("That isn't right.", "the pad, no boxes"),
        ("This node was restored", "the pad, no boxes"),
        ("$", NO_PAD),
    ];
    if let Some((_, pad)) = begins.iter().find(|(text, _)| has(text)) {
        return Some(pad);
    }
    match (has("Username:"), has("Passphrase:")) {
        // Nothing is typed yet.
        (true, false) => Some("the pad, log in, the keys go to Username:"),
        // The keys may not have gone on from the name yet.
        (true, true) => Some("the pad, log in, "),
        (false, true) => Some("the pad, locked, the keys go to Passphrase:"),
        (false, false) => None,
    }
}

/// Looks at every picture that these steps of a boot with these kernel arguments left
/// in `dir`, but for those that were taken while something was still being drawn.
pub fn look(dir: &Path, args: &str, steps: &[(&str, &str)]) -> Result<(), String> {
    let screens = steps.iter().filter_map(|(when, _)| {
        let still = when.strip_prefix(SCREEN).map(Some);
        still.or(when.strip_prefix(SOON).map(|_| None))
    });
    let mut pictures: Vec<(PathBuf, &str)> = Vec::new();
    for (nth, step) in screens.enumerate() {
        if let Some(step) = step {
            pictures.push((dir.join(format!("shown-{nth}.ppm")), step));
        }
    }
    if pictures.is_empty() {
        return Ok(());
    }
    let mut tool = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    tool.current_dir(root())
        .args(["run", "--locked", "--quiet", "-p", "pad-check", "--"])
        .arg(build_dir().join("atlas"))
        .arg(root().join("assets/fonts/NotoSansMono-Regular.ttf"));
    let mut has = "";
    for (path, step) in &pictures {
        let font = chosen(step);
        if font != has {
            let file = (!font.is_empty()).then(|| dir.join(font));
            tool.arg("--chosen").arg(file.unwrap_or_default());
            has = font;
        }
        tool.arg(path);
    }
    let done = tool.output().map_err(|e| format!("tools/pad-check: {e}"))?;
    let says = String::from_utf8_lossy(&done.stdout);
    let says: Vec<&str> = says.lines().collect();
    if says.len() != pictures.len() {
        let why = String::from_utf8_lossy(&done.stderr);
        return Err(format!("tools/pad-check ended with {}: {why}", done.status));
    }
    for ((path, step), says) in pictures.iter().zip(says) {
        let is_real = {
            let file = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let lines = font_text::lines_of_dm(args, &Ppm::parse(&file)?)?;
            let mut bar = lines.iter().filter(|l| l.at.1 < BAR);
            bar.any(|l| l.text.contains(REAL))
        };
        judge(says, step, is_real)?;
    }
    let pads = pictures.len();
    eprintln!("xtask: {pads} pictures have the pad as dm draws it, or none, as the bar says");
    Ok(())
}

/// One line of the tool's, `<file>: <what it shows>`.
fn judge(says: &str, step: &str, is_real: bool) -> Result<(), String> {
    let of = |why: String| Err(format!("{says}: {why}, at the step \"{step}\""));
    let (_, shows) = says.split_once(": ").unwrap_or(("", says));
    if shows.starts_with(PAD) != is_real {
        let bar = if is_real { "says" } else { "doesn't say" };
        return of(format!("the bar {bar} that the pad is ASPIS's own"));
    }
    match wants(step) {
        Some(wants) if !shows.starts_with(wants) => of(format!("it should show {wants}")),
        _ if shows == NO_PAD || shows.starts_with(PAD) => Ok(()),
        _ => of("no pad is so".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_says_which_pad_it_waits_for() {
        for (step, pad) in [
            ("Press F12 to log in. && !$ date", "the pad, no boxes"),
            ("Username:", "the pad, log in, the keys go to Username:"),
            ("Username: && bob && Passphrase:", "the pad, log in, "),
            (
                "Passphrase: && !Type it here && This is ASPIS's own pad",
                "the pad, locked, the keys go to Passphrase:",
            ),
            ("Passphrase: && !This is ASPIS's own pad", NO_PAD),
            ("$ && RIGHTS LEGEND", NO_PAD),
            (
                "Date: && !Set the date back?",
                "the pad, date, the keys go to Date:",
            ),
        ] {
            assert_eq!(wants(step), Some(pad), "{step}");
        }
        assert_eq!(wants("***"), None);
        let named = "[blocks] Username: && [blocks] bob && [blocks] Passphrase:";
        assert_eq!(wants(named), Some("the pad, log in, "));
        for (step, font) in [
            ("[blocks] Username:", "blocks.ttf"),
            (named, "blocks.ttf"),
            ("[turned] Press F12 to log in. && ![blocks]", "turned.ttf"),
            ("Press F12 to log in. && Fonts come and go && ![blocks]", ""),
            ("$ fl blocks.ttf && [blocks] Fonts come and go", ""),
            ("[blocks] $ lfont && loaded", ""),
        ] {
            assert_eq!(chosen(step), font, "{step}");
        }
        assert_eq!(REAL, aspis_dm::person::REAL);
        assert_eq!(BAR, aspis_dm::look::Sizes::default().bar as usize);
    }

    /// The tool's own words, and that the bar and the pad go together.
    #[test]
    fn a_wrong_pad_is_found() {
        let is = |shows: &str, step: &str, is_real| {
            judge(&format!("shown-1.ppm: {shows}"), step, is_real).is_ok()
        };
        let name = "the pad, log in, the keys go to Username:";
        assert!(is(name, "Username:", true));
        assert!(is("no pad", "processes", false));
        assert!(!is(name, "Username:", false));
        assert!(!is("no pad", "Username:", true));
        assert!(!is("the pad, no boxes", "Username:", true));
        assert!(!is("WRONG: 1 of its pixels are wrong", "***", true));
        assert!(!is("WRONG: 1 of its pixels are wrong", "***", false));
        let tool = include_str!("../../tools/pad-check/src/lib.rs");
        for words in [
            "\"no boxes\"",
            "\"log in\"",
            "\"new\"",
            "\"locked\"",
            "\"date\"",
        ] {
            assert!(tool.contains(words), "{words}");
        }
        assert!(tool.contains("{what}, the keys go to {label}"));
        let main = include_str!("../../tools/pad-check/src/main.rs");
        assert!(main.contains("\"no pad\"") && main.contains("\"the pad, {}\""));
    }
}
