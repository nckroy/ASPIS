// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask lint`'s check that no secret gets into a log (C74a): in the
//! packages that hold secrets ([`PACKAGES`]) and in some files of others
//! ([`FILES`]), every line of the log is `aspis_log::fixed!`'s, which takes
//! words written in the program and integers. Every other way to log is refused, whatever it would print:
//! nobody has to judge whether a value is a secret.
//!
//! It reads the source, without its comments and texts, for the names of the
//! macros and methods that log. **What it can't see:** a function or a macro
//! of a package that isn't on the list, which formats what it is given, and
//! the text of a panic. For the second, a program here is `never_debug`.
//!
//! The lines that logged before the check was there are in [`OLD`], which
//! may only shrink.

use std::{collections::BTreeMap, fs};

use crate::{
    fail, grammars, root,
    secret_packages::{FILES, PACKAGES, PROGRAMS},
};

/// The macros that log or print, and the one that makes what a log's
/// methods take.
const MACROS: [&str; 15] = [
    "say",
    "log",
    "trace",
    "debug",
    "info",
    "notice",
    "warning",
    "warn",
    "error",
    "print",
    "println",
    "eprint",
    "eprintln",
    "dbg",
    "format_args",
];

/// The methods and functions that log what they are given.
const METHODS: [&str; 2] = ["say", "log"];

/// The files that logged before this check was there, and how many of their
/// lines do. **A number may only go down, and a file only go.** The entropy
/// service's and storage's go when they move to `aspis-log`, and the
/// ceremony's when it becomes a program.
const OLD: &[(&str, usize)] = &[
    ("crates/ceremony/src/run/clear.rs", 1),
    ("crates/ceremony/src/run/clock.rs", 2),
    ("crates/ceremony/src/run/crl.rs", 1),
    ("crates/ceremony/src/run/keys.rs", 1),
    ("crates/ceremony/src/run/look.rs", 7),
    ("crates/ceremony/src/run/mod.rs", 3),
    ("crates/ceremony/src/run/save.rs", 3),
    ("crates/ceremony/src/run/standing.rs", 2),
    ("crates/ceremony/src/run/tell.rs", 1),
    ("crates/storage/src/pager.rs", 4),
    ("crates/storage/src/prefixes.rs", 1),
    ("crates/storage/src/serve.rs", 3),
    ("crates/storage/src/start.rs", 11),
    ("programs/entropy-service/src/sampler.rs", 5),
    ("programs/entropy-service/src/seed.rs", 1),
    ("programs/entropy-service/src/setup.rs", 4),
    ("programs/entropy-service/src/worker.rs", 2),
    ("programs/storage-server/src/main.rs", 16),
];

/// The source of all that holds secrets, by path.
fn sources() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    for package in PACKAGES {
        let sources = format!("{package}/src/*.rs");
        let sources = grammars::tracked(&[&sources]);
        if sources.is_empty() {
            fail(format!("{package}, in secret_packages.rs, has no source"));
        }
        for path in sources {
            // A file that was deleted, and not yet from git's index.
            if let Ok(text) = fs::read_to_string(root().join(&path)) {
                files.insert(path, text);
            }
        }
    }
    for path in FILES {
        match fs::read_to_string(root().join(path)) {
            Ok(text) => files.insert((*path).into(), text),
            Err(e) => fail(format!("{path}, in secret_packages.rs: {e}")),
        };
    }
    files
}

/// Fails if a package that holds secrets logs with anything but `fixed!`.
pub fn check() {
    let faults = faults(&sources(), OLD);
    if !faults.is_empty() {
        fail(faults.join("\nxtask: "));
    }
    eprintln!(
        "xtask: {} packages that hold secrets, {} of them programs, and {} files of others \
         log fixed words only, but for {} old lines",
        PACKAGES.len(),
        PROGRAMS.len(),
        FILES.len(),
        OLD.iter().map(|(_, n)| n).sum::<usize>(),
    );
}

/// What is wrong with these files, by their paths.
fn faults(files: &BTreeMap<String, String>, old: &[(&str, usize)]) -> Vec<String> {
    let mut faults = Vec::new();
    for (path, text) in files {
        let found = uses(text);
        let allowed = old.iter().find(|(p, _)| p == path).map_or(0, |(_, n)| *n);
        if found.len() > allowed {
            let at: Vec<_> = found.iter().map(|(l, n)| format!("{l} ({n})")).collect();
            faults.push(format!(
                "{path} holds secrets and may only log with aspis_log::fixed!, but logs in \
                 another way in {} lines, of which {allowed} are old: line {}",
                found.len(),
                at.join(", "),
            ));
        } else if found.len() < allowed {
            faults.push(format!(
                "{path} has {} of its {allowed} old log lines left: lower its number in \
                 log_lint.rs's OLD",
                found.len(),
            ));
        }
    }
    let gone = old.iter().filter(|(p, _)| !files.contains_key(*p));
    faults.extend(gone.map(|(p, _)| format!("{p} is gone: take it out of log_lint.rs's OLD")));
    faults
}

/// The lines, from 1, that log in another way than `fixed!`, each with the
/// first name that says so.
fn uses(source: &str) -> BTreeMap<usize, String> {
    let words = words(&code(source));
    let mut found = BTreeMap::new();
    let mut in_use = false;
    for (i, (line, word)) in words.iter().enumerate() {
        let next = |n: usize| words.get(i + n).map_or("", |(_, w)| w.as_str());
        let before = i.checked_sub(1).map_or("", |i| words[i].1.as_str());
        match word.as_str() {
            "use" => in_use = true,
            ";" => in_use = false,
            _ => {}
        }
        let is_macro = MACROS.contains(&word.as_str());
        let called = is_macro && next(1) == "!" && next(2) != "=";
        // Under another name it would not be found.
        let renamed = is_macro && in_use && next(1) == "as";
        // `x.log()` gives a log, and writes nothing.
        let method = METHODS.contains(&word.as_str())
            && matches!(before, "." | ":")
            && next(1) == "("
            && next(2) != ")";
        if called || renamed || method {
            found.entry(*line).or_insert_with(|| word.clone());
        }
    }
    found
}

/// The words and the other characters of some code, each with its line.
fn words(code: &str) -> Vec<(usize, String)> {
    let mut words: Vec<(usize, String)> = Vec::new();
    let mut inside = false;
    let mut line = 1;
    for c in code.chars() {
        let part = c.is_alphanumeric() || c == '_';
        match words.last_mut() {
            Some((_, word)) if inside && part => word.push(c),
            _ if !c.is_whitespace() => words.push((line, c.to_string())),
            _ => {}
        }
        inside = part;
        line += usize::from(c == '\n');
    }
    words
}

/// The source without its comments and what is in quotation marks, with the
/// same lines.
fn code(source: &str) -> String {
    let c: Vec<char> = source.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        let from = i;
        let word_before = i > 0 && (at(i - 1).is_alphanumeric() || at(i - 1) == '_');
        i = match at(i) {
            '/' if at(i + 1) == '/' => (i..c.len()).find(|&i| at(i) == '\n').unwrap_or(c.len()),
            '/' if at(i + 1) == '*' => comment_end(&c, i),
            '"' => text_end(&c, i),
            // `r"…"` and `r#"…"#`, also after a `b` or a `c`.
            'r' if !word_before || matches!(at(i.wrapping_sub(1)), 'b' | 'c') => {
                let marks = (i + 1..c.len()).take_while(|&i| at(i) == '#').count();
                if at(i + 1 + marks) == '"' {
                    raw_end(&c, i + 2 + marks, marks)
                } else {
                    i
                }
            }
            // A character, and not a lifetime.
            '\'' if at(i + 1) == '\\' => {
                let end = (i + 3..c.len()).find(|&i| at(i) == '\'');
                end.map_or(c.len(), |e| e + 1)
            }
            '\'' if at(i + 2) == '\'' => i + 3,
            _ => i,
        };
        if i == from {
            out.push(at(i));
            i += 1;
        } else {
            out.push(' ');
            out.extend(c[from..i].iter().filter(|c| **c == '\n'));
        }
    }
    out
}

/// Where the comment ends that begins at `i`. Comments nest.
fn comment_end(c: &[char], mut i: usize) -> usize {
    let mut depth = 0;
    while i < c.len() {
        match (c[i], c.get(i + 1)) {
            ('/', Some('*')) => {
                depth += 1;
                i += 2;
            }
            ('*', Some('/')) => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    break;
                }
            }
            _ => i += 1,
        }
    }
    i.min(c.len())
}

/// Where the text ends whose quotation mark is at `i`.
fn text_end(c: &[char], mut i: usize) -> usize {
    i += 1;
    while i < c.len() && c[i] != '"' {
        i += if c[i] == '\\' { 2 } else { 1 };
    }
    (i + 1).min(c.len())
}

/// Where the raw text ends that begins at `i`, with so many `#`.
fn raw_end(c: &[char], i: usize, marks: usize) -> usize {
    let ends = |i: &usize| {
        c[*i] == '"' && c.iter().skip(i + 1).take_while(|c| **c == '#').count() >= marks
    };
    let end = (i..c.len()).find(ends);
    end.map_or(c.len(), |e| e + 1 + marks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(source: &str) -> Vec<usize> {
        uses(source).into_keys().collect()
    }

    /// The names of all macros that log, planted with a passphrase.
    #[test]
    fn a_passphrase_in_a_line_is_found() {
        for name in MACROS {
            for source in [
                format!("fn f() {{\n    {name}!(LOG, \"it is {{phrase}}\");\n}}"),
                format!("\n aspis_log :: {name} ! [LOG, \"{{:?}}\", phrase];"),
                format!("\nuse aspis_log::{{fixed, {name} as words}};"),
            ] {
                assert_eq!(lines(&source), [2], "{source}");
            }
        }
        assert_eq!(lines("cx.log(phrase)"), [1]);
        assert_eq!(lines("LOG\n.say(\nline, text)"), [2]);
        assert_eq!(lines("Log::say(&LOG, line, text)"), [1]);
    }

    #[test]
    fn what_logs_nothing_is_none() {
        let source = r##"
            //! `say!(log, "{key}")` in a comment
            /* and /* info!(x) */ error!(y) */
            fixed!(LOG, INFO, "say!(x) {}", n);
            let a = r#"debug!("{}")"#; let b = b"warning!(x)"; let c = "\"log!(x)";
            if error != 5 && log.info != 3 { let q = '"'; let e = '\''; p.log() }
            fn info<'a>(x: &'a str) {} info(x); say(x);
            let n = error as u32; write!(f, "{}", x); xsay!(x);
        "##;
        assert_eq!(uses(source), BTreeMap::new());
        // And it goes on after each of them.
        for before in [
            "'\"'",
            "'\\''",
            "'\\u{22}'",
            "r\"\\\"",
            "\"\\\"\"",
            "&'a",
            "/* \" */",
        ] {
            assert_eq!(lines(&format!("{before};\nsay!(x)")), [2], "{before}");
        }
        assert_eq!(lines("\"two\nlines\" /* \n */\nsay!(x)"), [4]);
    }

    /// The files on the list of their own are read too, and none has an old
    /// line that would be let through.
    #[test]
    fn the_files_of_other_packages_are_read_too() {
        let files = sources();
        for path in FILES {
            let text = files.get(*path).expect("read");
            // It holds secrets, so it clears them.
            assert!(text.contains(".zeroize()"), "{path}");
            let planted = format!("{text}\nfn f() {{ say!(p, \"{{key}}\"); }}\n");
            let planted = BTreeMap::from([((*path).to_owned(), planted)]);
            let faults = faults(&planted, &[]);
            assert!(faults[0].contains("in 1 lines, of which 0 are old"));
        }
    }

    /// The list of old lines may only shrink.
    #[test]
    fn an_old_line_may_go_and_none_may_come() {
        let files = |n: usize| BTreeMap::from([("a.rs".to_owned(), "say!(x);\n".repeat(n))]);
        let old = [("a.rs", 2)];
        assert_eq!(faults(&files(2), &old), Vec::<String>::new());
        assert!(faults(&files(3), &old)[0].contains("line 1 (say), 2 (say), 3 (say)"));
        assert!(faults(&files(1), &old)[0].contains("has 1 of its 2"));
        assert!(faults(&files(1), &[])[0].contains("in 1 lines, of which 0 are old"));
        assert!(faults(&BTreeMap::new(), &old)[0].contains("a.rs is gone"));

        let total: usize = OLD.iter().map(|(_, n)| n).sum();
        assert!(total <= 70, "this number may only go down, as OLD's do");
        let listed = |p: &&str| PACKAGES.iter().any(|d| p.starts_with(d));
        assert!(OLD.iter().map(|(p, _)| p).all(listed));
    }
}
