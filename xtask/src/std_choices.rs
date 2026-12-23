// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What Rust's `std` picks for ASPIS's target (C26a). `std` chooses between
//! its parts for each system with `cfg_select!`, whose first arm that holds
//! wins. For a system that it doesn't know, the last arm is often a part that
//! does nothing, or something unsafe with one thread.
//!
//! In other places it chooses with `#[cfg(...)]` on an item, with
//! `#[cfg_attr(...)]`, or with `cfg!(...)`.
//!
//! So [`of`] lists the choice of every `cfg_select!` in a file of `std` that
//! is compiled, and each of the others whose condition asks for the system
//! ([`SYSTEM`]), with whether it holds. `third_party/rust-std/choices.txt`
//! has the list that somebody looked at. A newer compiler with a new choice doesn't build
//! before somebody has looked at that too ([`std_lib`](super::std_lib)).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const HEAD: &str = "\
# What Rust's `std` picks for aarch64-unknown-none, with std.patch (C26a):
# for each `cfg_select!` of a compiled file, the condition that holds and the
# start of what it picks. For each `#[cfg]`, `#[cfg_attr]` and `cfg!` that asks
# for the system, whether it holds, the condition, and the start of the item.
# Then every compiled file of std/src/sys/.
#
# cargo xtask std-programs --write makes this file. Look at each change.
";

/// The names with which a condition asks what system it is for. Those that
/// ask for the processor, its registers or a test aren't here.
const SYSTEM: [&str; 9] = [
    "target_os",
    "target_family",
    "target_vendor",
    "target_env",
    "target_abi",
    "target_thread_local",
    "unix",
    "windows",
    "panic",
];

/// Most characters of a part that is picked.
const SHOWN: usize = 200;

/// Words of an item behind an attribute.
const ITEM: usize = 8;

/// The list, for the files `compiled` below `source`, with the conditions
/// `cfgs`, each as the compiler prints it: `target_os="none"`.
pub fn of(source: &Path, compiled: &[String], cfgs: &[String]) -> Result<String, String> {
    let cfgs: BTreeSet<&str> = cfgs.iter().map(String::as_str).collect();
    let mut list = HEAD.to_string();
    for file in compiled {
        let path = source.join(file);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for (condition, part) in choices(&text, &cfgs).map_err(|e| format!("{file}: {e}"))? {
            let part = match part.as_str() {
                "" if condition.contains("cfg !") => "",
                "" => "    nothing\n",
                part => &format!("    {part}\n"),
            };
            list += &format!("\n{file}: {condition}\n{part}");
        }
    }
    list += "\n# Compiled:\n";
    for file in compiled.iter().filter(|f| f.starts_with("sys/")) {
        list += &format!("{file}\n");
    }
    Ok(list)
}

/// The choices of one file, those inside a picked part too.
fn choices(text: &str, cfgs: &BTreeSet<&str>) -> Result<Vec<(String, String)>, String> {
    let words = words(text);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut found = Vec::new();
    look(&words, cfgs, &mut found)?;
    Ok(found)
}

fn look(
    words: &[&str],
    cfgs: &BTreeSet<&str>,
    found: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let mut at = 0;
    while at < words.len() {
        if !matches!(words[at..], ["cfg_select", "!", "{" | "(", ..]) {
            found.extend(alone(&words[at..], cfgs)?);
            at += 1;
            continue;
        }
        let end = closing(words, at + 2)?;
        let mut arms = &words[at + 3..end];
        let mut picked = false;
        while !arms.is_empty() && !picked {
            let arrow = arrow(arms)?;
            let condition = &arms[..arrow];
            let rest = &arms[arrow + 2..];
            let (part, next) = if rest.first() == Some(&"{") {
                let end = closing(rest, 0)?;
                let comma = usize::from(rest.get(end + 1) == Some(&","));
                (&rest[1..end], end + 1 + comma)
            } else {
                let end = comma(rest)?;
                (&rest[..end], (end + 1).min(rest.len()))
            };
            if let Some(holds) = holds(condition, cfgs)? {
                found.push((holds, shown(part)));
                look(part, cfgs, found)?;
                picked = true;
            }
            arms = &rest[next..];
        }
        if !picked {
            found.push(("nothing holds".into(), String::new()));
        }
        at = end + 1;
    }
    Ok(())
}

/// The choice that `words` begin with, if it is an attribute or a `cfg!` and
/// asks for the system.
fn alone(words: &[&str], cfgs: &BTreeSet<&str>) -> Result<Option<(String, String)>, String> {
    let (open, attribute) = match words {
        ["#", "[", "cfg" | "cfg_attr", "(", ..] => (3, true),
        ["#", "!", "[", "cfg" | "cfg_attr", "(", ..] => (4, true),
        ["cfg", "!", "(" | "[" | "{", ..] => (2, false),
        _ => return Ok(None),
    };
    let end = closing(words, open)?;
    let inside = &words[open + 1..end];
    let condition = &inside[..comma(inside)?];
    if !condition.iter().any(|w| SYSTEM.contains(w)) {
        return Ok(None);
    }
    let is = if holds(condition, cfgs)?.is_some() {
        "holds"
    } else {
        "doesn't hold"
    };
    // Behind the attribute's own bracket.
    let item = if attribute { &words[end + 2..] } else { &[] };
    // An item ends somewhere in there, and its start is enough.
    let item = &item[..item.len().min(ITEM)];
    let what = shown(&words[..=end + usize::from(attribute)]);
    Ok(Some((format!("{is}: {what}"), shown(item))))
}

/// The words of `part` in one line, and not all of a long one.
fn shown(part: &[&str]) -> String {
    let mut line = part.join(" ").replace(": :", "::").replace("- >", "->");
    line = line.replace(":: ", "::").replace(" ::", "::");
    if let Some((at, _)) = line.char_indices().nth(SHOWN) {
        line.truncate(at);
        line += " ...";
    }
    line
}

/// What of a condition holds, in short: of an `any`, the first that does.
/// None if it doesn't hold.
fn holds(condition: &[&str], cfgs: &BTreeSet<&str>) -> Result<Option<String>, String> {
    let bad = || format!("a condition that can't be read: {}", condition.join(" "));
    match condition {
        ["_"] => Ok(Some("_".into())),
        ["true"] => Ok(Some("true".into())),
        ["false"] => Ok(None),
        [name] => Ok(cfgs.contains(name).then(|| name.to_string())),
        [name, "=", value] => {
            let is = cfgs.contains(format!("{name}={value}").as_str());
            Ok(is.then(|| format!("{name} = {value}")))
        }
        [what @ ("any" | "all" | "not"), "(", inside @ .., ")"] => {
            let mut held = Vec::new();
            let mut parts = 0;
            let mut rest = inside;
            while !rest.is_empty() {
                let end = comma(rest)?;
                held.extend(holds(&rest[..end], cfgs)?);
                parts += 1;
                rest = &rest[(end + 1).min(rest.len())..];
            }
            match *what {
                "any" => Ok(held.into_iter().next()),
                "all" => Ok((held.len() == parts).then(|| format!("all({})", held.join(", ")))),
                _ if parts != 1 => Err(bad()),
                _ => Ok(held
                    .is_empty()
                    .then(|| format!("not({})", inside.join(" ")))),
            }
        }
        _ => Err(bad()),
    }
}

/// Where the bracket at `open` closes.
pub(super) fn closing(words: &[&str], open: usize) -> Result<usize, String> {
    let mut depth = 0usize;
    for (at, w) in words.iter().enumerate().skip(open) {
        match *w {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.checked_sub(1).ok_or("a bracket too many")?,
            _ => {}
        }
        if depth == 0 {
            return Ok(at);
        }
    }
    Err("a bracket that isn't closed".into())
}

/// The first comma outside brackets, or the end.
fn comma(words: &[&str]) -> Result<usize, String> {
    let mut at = 0;
    while at < words.len() {
        match words[at] {
            "," => return Ok(at),
            "(" | "[" | "{" => at = closing(words, at)? + 1,
            _ => at += 1,
        }
    }
    Ok(at)
}

/// Where `=>` is.
fn arrow(words: &[&str]) -> Result<usize, String> {
    words
        .windows(2)
        .position(|w| w == ["=", ">"])
        .ok_or_else(|| "an arm without =>".into())
}

/// The words and signs of a Rust text, without its comments and white space.
/// A string is one word.
pub(super) fn words(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    let mut at = 0;
    while at < c.len() {
        let start = at;
        match c[at] {
            w if w.is_whitespace() => {
                at += 1;
                continue;
            }
            '/' if c.get(at + 1) == Some(&'/') => {
                while at < c.len() && c[at] != '\n' {
                    at += 1;
                }
                continue;
            }
            '/' if c.get(at + 1) == Some(&'*') => {
                let mut depth = 0;
                while at < c.len() {
                    match (c[at], c.get(at + 1)) {
                        ('/', Some('*')) => (depth, at) = (depth + 1, at + 2),
                        ('*', Some('/')) => (depth, at) = (depth - 1, at + 2),
                        _ => at += 1,
                    }
                    if depth == 0 {
                        break;
                    }
                }
                continue;
            }
            '"' => {
                at += 1;
                while at < c.len() && c[at] != '"' {
                    at += if c[at] == '\\' { 2 } else { 1 };
                }
                at += 1;
            }
            // A character, and not a lifetime.
            '\'' if c.get(at + 1) == Some(&'\\') || c.get(at + 2) == Some(&'\'') => {
                at += if c[at + 1] == '\\' { 3 } else { 2 };
                while at < c.len() && c[at] != '\'' {
                    at += 1;
                }
                at += 1;
            }
            w if word(w) => {
                while at < c.len() && word(c[at]) {
                    at += 1;
                }
                // A raw string, whose end is its quotation mark and as many
                // signs as it began with.
                let raw = matches!(c[start..at], ['r'] | ['b', 'r'] | ['c', 'r']);
                let signs = c[at..].iter().take_while(|c| **c == '#').count();
                if raw && c.get(at + signs) == Some(&'"') {
                    at += signs + 1;
                    while at < c.len()
                        && !(c[at] == '"'
                            && c[at + 1..].iter().take_while(|c| **c == '#').count() >= signs)
                    {
                        at += 1;
                    }
                    at += 1 + signs;
                }
            }
            _ => at += 1,
        }
        found.push(c[start..at.min(c.len())].iter().collect());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picks(text: &str) -> Result<Vec<(String, String)>, String> {
        let cfgs = [
            "panic=\"abort\"",
            "target_os=\"none\"",
            "target_arch=\"aarch64\"",
        ];
        choices(text, &cfgs.into_iter().collect())
    }

    fn one(text: &str) -> (String, String) {
        let mut all = picks(text).unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    #[test]
    fn the_first_arm_that_holds() {
        let text = r#"
            // cfg_select! { _ => { mod comment; } }
            /* cfg_select! { /* _ => */ } */
            const S: &str = "cfg_select! { _ => { mod string; } }";
            const R: &str = r"cfg_select! { \"; const C: char = '"'; const D: char = '\'';
            fn f<'a>(x: &'a str) {}
            cfg_select! {
                unix => { mod unix; }
                any(windows, all(target_os = "none", target_arch = "aarch64")) => {
                    mod aspis; // ours
                    use aspis as imp;
                }
                _ => { mod unsupported; }
            }
        "#;
        let want = "all(target_os = \"none\", target_arch = \"aarch64\")";
        let (condition, part) = one(text);
        assert_eq!(condition, want);
        assert_eq!(part, "mod aspis ; use aspis as imp ;");
        let (_, part) = one("cfg_select! { _ => { pub use a::b::{c}; } }");
        assert_eq!(part, "pub use a::b::{ c } ;");
    }

    #[test]
    fn conditions_and_forms() {
        for (text, want) in [
            ("cfg_select! { unix => 1, _ => 2 }", ("_", "2")),
            (
                "cfg_select! { unix => f(1, 2), true => g(3, 4), }",
                ("true", "g ( 3 , 4 )"),
            ),
            ("cfg_select! { not(unix) => {} _ => {} }", ("not(unix)", "")),
            (
                "cfg_select! { not(target_os = \"none\") => {} }",
                ("nothing holds", ""),
            ),
            (
                "cfg_select! { any() => {}, all() => { x } }",
                ("all()", "x"),
            ),
            (
                "cfg_select! { panic = \"unwind\" => {} panic = \"abort\" => {} }",
                ("panic = \"abort\"", ""),
            ),
        ] {
            let (condition, part) = one(text);
            assert_eq!((condition.as_str(), part.as_str()), want, "{text}");
        }
    }

    /// A choice without `cfg_select!`: what holds, and what doesn't.
    #[test]
    fn attributes_and_cfg() {
        let text = r#"
            #![cfg_attr(target_os = "none", no_core)]
            #[cfg(not(any(unix, target_os = "wasi")))]
            fn fallback() -> usize { if cfg!(target_family = "unix") { 1 } else { 2 } }
            #[cfg(all(target_thread_local, not(test)))] mod fast;
            #[cfg(test)] mod tests;
            #[cfg(feature = "backtrace")] mod b;
            #[cfg(target_arch = "aarch64")] mod a;
            #[cfg_attr(target_arch = "x86", doc = "unix")] struct S;
            cfg_select! {
                unix => { #[cfg(windows)] mod never; }
                _ => { #[cfg(windows)] mod w; }
            }
        "#;
        let all = picks(text).unwrap();
        let all: Vec<_> = all.iter().map(|(c, p)| (c.as_str(), p.as_str())).collect();
        assert_eq!(
            all,
            [
                (
                    "holds: # ! [ cfg_attr ( target_os = \"none\" , no_core ) ]",
                    "# [ cfg ( not ( any (",
                ),
                (
                    "holds: # [ cfg ( not ( any ( unix , target_os = \"wasi\" ) ) ) ]",
                    "fn fallback ( ) -> usize {",
                ),
                ("doesn't hold: cfg ! ( target_family = \"unix\" )", "",),
                (
                    "doesn't hold: # [ cfg ( all ( target_thread_local , not ( test ) ) ) ]",
                    "mod fast ; # [ cfg ( test",
                ),
                ("_", "# [ cfg ( windows ) ] mod w ;"),
                ("doesn't hold: # [ cfg ( windows ) ]", "mod w ;"),
            ]
        );
    }

    /// One inside a part that isn't picked doesn't count.
    #[test]
    fn one_inside_another() {
        let text = "cfg_select! {
            unix => { cfg_select! { _ => { a } } }
            _ => { b; cfg_select! { unix => { c } _ => { d } } }
        }";
        let all = picks(text).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1], ("_".into(), "d".into()));
    }

    #[test]
    fn what_cant_be_read_ends_the_build() {
        for text in [
            "cfg_select! { unix => { a }",
            "cfg_select! { unix }",
            "cfg_select! { target_os != \"x\" => { a } }",
            "cfg_select! { not(unix, windows) => { a } }",
            "#[cfg(not(unix, windows))] fn f() {}",
            "#[cfg(unix",
        ] {
            assert!(picks(text).is_err(), "{text}");
        }
    }
}
