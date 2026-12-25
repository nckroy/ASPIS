// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The copyright line that a running system shows speaks for all of ASPIS's
//! code, so its years are those of all the code's notices (ADR 0023, rules 1
//! and 5): from the earliest year in any to the latest.

use crate::{grammars::tracked, root};
use std::{fs, io::Read};

const HOLDER: &str = "Nicole Roy";
/// Written in two parts, so that this file has one notice alone.
const TAG: &str = concat!("SPDX-FileCopyright", "Text");
/// A file's notice is in its first lines. Further down a tag is data.
const TOP: usize = 5;

/// The first and the last year of the holder's notice in a line of a file, or
/// of `REUSE.toml`, which has those of files that can't carry one.
fn years(line: &str) -> Option<(u16, u16)> {
    let (_, notice) = line.split_once(TAG)?;
    let notice = notice.trim_start_matches([':', ' ', '=', '"']);
    let (years, _) = notice.split_once(&format!(" {HOLDER}"))?;
    let (first, last) = years.split_once('-').unwrap_or((years, years));
    Some((first.parse().ok()?, last.parse().ok()?))
}

/// From the earliest year to the latest, as a notice has them.
fn range(all: &[(u16, u16)]) -> Option<String> {
    let first = all.iter().map(|y| y.0).min()?;
    let last = all.iter().map(|y| y.1).max()?;
    Some(match first == last {
        true => first.to_string(),
        false => format!("{first}-{last}"),
    })
}

/// Whether a file is a document: the notice speaks for the code. CI runs no
/// tests on a change of documents alone (ADR 0036, rule 3), so a year that
/// only they have would fail the next change instead.
fn is_a_document(file: &str) -> bool {
    file.starts_with("docs/") || file.ends_with(".md")
}

/// The years of the holder's notices in the code.
fn in_the_code() -> Vec<(u16, u16)> {
    let mut all = Vec::new();
    for file in tracked(&["."]) {
        // A link to a folder, or a file that was deleted and not committed.
        let Ok(open) = fs::File::open(root().join(&file)) else {
            continue;
        };
        if is_a_document(&file) || !open.metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        // The top of a file is short, and some files are long.
        let (most, top) = match file.as_str() {
            "REUSE.toml" => (u64::MAX, usize::MAX),
            _ => (4096, TOP),
        };
        let mut text = Vec::new();
        open.take(most)
            .read_to_end(&mut text)
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        let text = String::from_utf8_lossy(&text);
        all.extend(text.lines().take(top).filter_map(years));
    }
    all
}

#[test]
fn the_notice_has_the_years_of_all_the_code() {
    let all = in_the_code();
    assert!(all.len() > 1000, "only {} notices were found", all.len());
    let range = range(&all).unwrap();
    assert_eq!(
        aspis_version::COPYRIGHT,
        format!("Copyright (c) {range} {HOLDER} and contributors"),
        "the code's notices say {range}. Change COPYRIGHT in crates/version/src/lib.rs, \
         and the years in that file's first line (ADR 0023, rule 5)"
    );
}

#[test]
fn years_are_read_and_joined() {
    for (line, want) in [
        (format!("// {TAG}: 2026 {HOLDER}"), Some((2026, 2026))),
        (
            format!("<!-- {TAG}: 2026-2027 {HOLDER} -->"),
            Some((2026, 2027)),
        ),
        (format!("{TAG} = \"2027 {HOLDER}\""), Some((2027, 2027))),
        // Somebody else's, and none.
        (format!("// {TAG}: 2030 A Contributor"), None),
        (format!("// {TAG}: {HOLDER}"), None),
        (format!("// 2030 {HOLDER}"), None),
    ] {
        assert_eq!(years(&line), want, "{line}");
    }
    assert_eq!(range(&[]), None);
    assert_eq!(range(&[(2026, 2026); 3]).unwrap(), "2026");
    // One file that was changed later is enough.
    let mut all = [(2026, 2026); 3];
    all[1].1 = 2027;
    assert_eq!(range(&all).unwrap(), "2026-2027");
    all[2] = (2028, 2028);
    assert_eq!(range(&all).unwrap(), "2026-2028");
}

#[test]
fn a_documents_years_dont_count() {
    for file in ["README.md", "docs/mockups/dm.svg", "crates/x/README.md"] {
        assert!(is_a_document(file), "{file}");
    }
    for file in ["Cargo.toml", "kernel/src/main.rs", "REUSE.toml"] {
        assert!(!is_a_document(file), "{file}");
    }
}
