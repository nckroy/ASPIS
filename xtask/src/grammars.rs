// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask grammars`: every grammar in `grammars/` and its vectors,
//! and every generated grammar under the interface roots (`interfaces/`
//! and the IDL compiler's fixtures), through the Rust checker,
//! `crates/abnf` (ADR 0062, rule 8; ADR 0013, rule 6; ADR 0067, rule 9).
//! CI runs it on every change, documents included, beside the Python
//! checker. A generated grammar's `; uses:` names resolve in `grammars/`.
//!
//! It also checks that `grammars/core.abnf` and `grammars/names.abnf` are
//! byte for byte the blocks in docs/design/call-language.md ("The core
//! grammar" and "The names grammar"), that `grammars/call-header.abnf` is
//! the two blocks there that make it up ("The call-header grammar" and
//! "The error envelope"), and that `grammars/object-id.abnf`, after its
//! license lines, is the block in ADR 0070, rule 2, so the documents and
//! the files can't drift apart.

use std::{collections::BTreeSet, fs, process::Command};

use abnf::{Grammar, Kind, LoadOptions, vectors};

use crate::{fail, root};

/// The interface roots: one IDL file per interface major, with its
/// generated grammars, vectors and lock (ADR 0067, rule 7).
pub const INTERFACE_ROOTS: [&str; 2] = ["interfaces", "crates/idl/tests/data/interfaces"];

/// The files under `paths`, tracked or new. Listing them with git skips
/// iCloud's conflict copies, which `.gitignore` excludes, and still sees a
/// file that isn't committed yet.
pub fn tracked(paths: &[&str]) -> BTreeSet<String> {
    let out = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .arg("--")
        .args(paths)
        .current_dir(root())
        .output()
        .unwrap_or_else(|e| fail(format!("git ls-files: {e}")));
    if !out.status.success() {
        fail("git ls-files failed");
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

/// The first abnf block after the line that starts with `marker` in the
/// Markdown file `doc`: a heading, or a list item such as an ADR's rule.
/// A block indented inside a list item loses its indent, which every
/// line but an empty one must carry.
fn block_in_doc(doc: &str, marker: &str) -> Option<String> {
    let text = fs::read_to_string(root().join(doc)).ok()?;
    let mut lines = text
        .lines()
        .skip_while(|l| !l.starts_with(marker))
        .skip_while(|l| l.trim_start() != "```abnf");
    let fence = lines.next()?;
    let indent = &fence[..fence.len() - "```abnf".len()];
    let mut block = String::new();
    for l in lines {
        if l.strip_prefix(indent) == Some("```") {
            return Some(block);
        }
        if !l.is_empty() {
            block.push_str(l.strip_prefix(indent)?);
        }
        block.push('\n');
    }
    None
}

/// A grammar file's text after its license lines: the leading `; SPDX-`
/// comments and the empty lines after them.
fn after_license(text: &[u8]) -> &[u8] {
    let mut rest = text;
    while rest.starts_with(b"; SPDX-") || rest.starts_with(b"\n") {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        rest = &rest[end..];
    }
    rest
}

/// `grammars/call-header.abnf` as the call-language note `doc` gives it:
/// the block under "The call-header grammar", whose last line says that the
/// error envelope's rules follow, with that line replaced by the block
/// under "The error envelope".
fn call_header_in_doc(doc: &str) -> Option<String> {
    let header = block_in_doc(doc, "### The call-header grammar")?;
    let (rules, last) = header.trim_end_matches('\n').rsplit_once('\n')?;
    last.starts_with("; ---- The error envelope (ADR 0065) follows ")
        .then_some(())?;
    let envelope = block_in_doc(doc, "### The error envelope")?;
    Some(format!("{rules}\n{envelope}"))
}

/// Checks every grammar and its vectors, and fails if any disagree.
pub fn check() {
    let mut roots = vec!["grammars"];
    roots.extend(INTERFACE_ROOTS);
    let files = tracked(&roots);
    let mut failed = false;

    // The files the documents give in full: the call-language note's
    // (ADR 0062; ADR 0063, rule 1), whole, and ADR 0070's text form
    // (rule 2), after the file's license lines.
    const NOTE: &str = "docs/design/call-language.md";
    const ADR_0070: &str = "docs/decisions/0070-the-object-id-format.md";
    for (file, doc, marker, whole) in [
        ("grammars/core.abnf", NOTE, "### The core grammar", true),
        ("grammars/names.abnf", NOTE, "### The names grammar", true),
        (
            "grammars/object-id.abnf",
            ADR_0070,
            "2. **The text form**",
            false,
        ),
    ] {
        let text = fs::read(root().join(file)).unwrap_or_default();
        let text = if whole {
            &text[..]
        } else {
            after_license(&text)
        };
        match block_in_doc(doc, marker) {
            Some(block) if block.as_bytes() == text => {}
            Some(_) => {
                println!("FAIL {file}: differs from the block in {doc}");
                failed = true;
            }
            None => {
                println!(
                    "FAIL {doc}: no abnf block under \"{}\"",
                    marker.trim_start_matches("### ")
                );
                failed = true;
            }
        }
    }

    let file = "grammars/call-header.abnf";
    let text = fs::read(root().join(file)).unwrap_or_default();
    if call_header_in_doc(NOTE).is_none_or(|b| b.as_bytes() != text) {
        println!("FAIL {file}: differs from its two blocks in {NOTE}");
        failed = true;
    }

    let grammars: Vec<&String> = files.iter().filter(|p| p.ends_with(".abnf")).collect();
    if grammars.is_empty() {
        fail("no grammars in grammars/");
    }
    for path in grammars {
        let name = path
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .trim_end_matches(".abnf");
        let text = fs::read(root().join(path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        let opts = LoadOptions {
            kind: if path == "grammars/core.abnf" {
                Kind::Core
            } else {
                Kind::Auto
            },
            ..LoadOptions::default()
        };
        // A used grammar is a tracked file beside this one.
        let mut resolve = |used: &str| {
            let p = format!("grammars/{used}.abnf");
            files
                .contains(&p)
                .then(|| fs::read(root().join(&p)).ok())
                .flatten()
        };
        let g = match Grammar::load(name, &text, &mut resolve, &opts) {
            Ok(g) => g,
            Err(e) => {
                println!("FAIL {path} ({}):{}: {}", e.file, e.line, e.kind);
                failed = true;
                continue;
            }
        };
        let prose = match g.prose_constraints() {
            0 => String::new(),
            n => format!(" ({n} prose constraints, not checked)"),
        };
        let vpath = format!("{}.vectors", path.trim_end_matches(".abnf"));
        if !files.contains(&vpath) {
            println!("ok   {path}: loads (no vectors){prose}");
            continue;
        }
        let vtext = fs::read(root().join(&vpath)).unwrap_or_else(|e| fail(format!("{vpath}: {e}")));
        let vf = match vectors::parse(&vtext) {
            Ok(vf) => vf,
            Err(e) => {
                println!("FAIL {vpath}:{e}");
                failed = true;
                continue;
            }
        };
        let report = vectors::check(&g, &vf);
        for (line, verdict) in &report.results {
            let tag = vf
                .vectors
                .iter()
                .find(|v| v.line == *line)
                .map_or("?", |v| match v.tag {
                    vectors::Tag::Ok => "ok",
                    vectors::Tag::Err => "err",
                    vectors::Tag::Errc => "errc",
                });
            let why = match *verdict {
                vectors::Verdict::Agrees => continue,
                vectors::Verdict::Disagrees {
                    context_free,
                    constrained,
                } => match (tag, context_free, constrained) {
                    (_, false, _) => "but the grammar rejects it".to_string(),
                    ("err", true, false) => {
                        "but the grammar accepts it, and only a constraint rejects it".to_string()
                    }
                    ("err", true, true) => "but the grammar accepts it".to_string(),
                    (_, true, false) => "but it breaks a constraint".to_string(),
                    (_, true, true) => "but it keeps every constraint".to_string(),
                },
                vectors::Verdict::Exhausted(e) => format!("but {e}"),
                vectors::Verdict::UnknownRule => "but the grammar has no such rule".to_string(),
            };
            println!("FAIL {vpath}:{line}: {tag}, {why}");
        }
        let errc = match report.errc {
            0 => String::new(),
            n => format!(" ({n} errc)"),
        };
        let status = if report.disagree == 0 { "ok  " } else { "FAIL" };
        // The check stops at the first vector over a budget.
        let unjudged = match report.unjudged {
            0 => String::new(),
            n => format!(", {n} not judged"),
        };
        println!(
            "{status} {path}: {} vectors agree{errc}, {} disagree{unjudged}{prose}",
            report.agree, report.disagree
        );
        failed |= report.disagree > 0;
    }
    if failed {
        fail("grammars disagree with their vectors");
    }
    eprintln!("xtask: grammars agree with their vectors");
}
