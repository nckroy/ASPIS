// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Completion: what stands under the cursor, what a choice makes of the line,
//! and that whatever is put in reads back as the name that was chosen.

mod common;

use aspis_words::{
    check::{Value, check},
    complete::{Choice, Put, Under, Wanted, put, put_known, under},
    limits::{CHOICES, LINE},
    parse::{parse, parse_cut},
    shell::SHELL,
    table::Table,
    written::{in_double, quoted, word},
};
use common::{Rng, dm::DM, octets, runs};

/// The line and the cursor in it, which stands at the `¦`.
fn at(line: &str) -> (String, usize) {
    let (before, after) = line.split_once('¦').unwrap();
    (format!("{before}{after}"), before.len())
}

fn look(line: &str) -> Option<Under> {
    let (line, cursor) = at(line);
    under(&line, cursor, &SHELL).unwrap()
}

/// The line after a change, with its cursor.
fn changed(line: &str, put: &Put) -> Option<String> {
    let change = put.change.as_ref()?;
    let (before, after) = (&line[..change.at.start], &line[change.at.end..]);
    let (left, right) = change.text.split_at(change.cursor);
    Some(format!("{before}{left}¦{right}{after}"))
}

fn choices<'a>(names: &[&'a str]) -> Vec<Choice<'a>> {
    let choice = |name: &&'a str| Choice {
        name: name.strip_suffix('/').unwrap_or(name).as_bytes(),
        is_directory: name.ends_with('/'),
    };
    names.iter().map(choice).collect()
}

/// Presses Tab: the line then, or the choices if it can do no more.
fn tab(line: &str, names: &[&str]) -> String {
    let Some(under) = look(line) else {
        return "nothing".into();
    };
    let (line, _) = at(line);
    let put = match under.known() {
        Some(_) => put_known(&line, &under).unwrap(),
        None => put(&line, &under, &choices(names)).unwrap(),
    };
    changed(&line, &put).unwrap_or_else(|| put.shown.join(" "))
}

#[test]
fn what_the_table_knows() {
    for (line, then) in [
        ("p¦", "pst ¦"),
        ("ps¦ -s", "pst¦ -s"),
        ("c¦", "calendar chn crd crl"),
        ("cr¦", "crd crl"),
        ("  net¦", "  netstat ¦"),
        // Filters stand after a `|`, and only there.
        ("f¦", ""),
        ("pst | f¦", "flen fpat"),
        ("pst|s¦", "pst|srf ¦"),
        ("pst | p¦", ""),
        ("logs -l¦", "last level"),
        ("logs -la¦", "logs -last ¦"),
        ("logs -last¦", "logs -last ¦"),
        // What can't stand here any more isn't offered.
        ("logs -last 5 -l¦", "logs -last 5 -level ¦"),
        ("ld -c -¦", "ent nhd tab"),
        ("ld -¦", "a c col ent help lt nhd tab usage version"),
        ("ld -h¦", "ld -help ¦"),
        ("ld /a -h¦", ""),
        ("lusr -me -a¦", ""),
        ("logs -level ¦", "debug error info notice panic warning"),
        ("logs -level w¦", "logs -level warning ¦"),
        ("logs -level 'w¦'", "logs -level 'warning' ¦"),
        ("ld -col ¦", "kind name object position target"),
        ("ld -col n¦", "ld -col name¦"),
        ("ld -col name,¦", "kind object position target"),
        ("ld -col name,k¦", "ld -col name,kind¦"),
        ("lusr -all -col s¦", "lusr -all -col state¦"),
        ("lusr -col s¦", "lusr -col since¦"),
        ("help pi¦", "help pipes ¦"),
        ("help l¦", "ld lo logs lusr"),
        // An option that there isn't is Enter's matter.
        ("logs -xyz -lev¦", "logs -xyz -level ¦"),
        // Nothing to offer, or nothing that can be told.
        ("logs -last ¦", "nothing"),
        ("logs -since ¦", "nothing"),
        ("fpat ¦", "nothing"),
        ("chn /a ¦", "nothing"),
        ("crl a ../¦", "nothing"),
        ("date ¦", "nothing"),
        ("ls ¦", "nothing"),
        ("'l¦", "nothing"),
        ("; l¦", "nothing"),
        ("ld # l¦", "nothing"),
        ("l¦d", "nothing"),
        ("ld a¦b", "nothing"),
        ("ld ¦/a", "nothing"),
        ("ld '/a¦ b'", "nothing"),
        ("ld '/a¦b'", "nothing"),
        ("ld '/a¦'b", "nothing"),
        ("ld \"/a@:0¦", "nothing"),
    ] {
        assert_eq!(tab(line, &[]), then, "{line}");
    }
    // Another table, and one without pipes.
    let under = under("w", 1, &DM).unwrap().unwrap();
    assert_eq!(under.known(), Some(&["wp"][..]));
}

#[test]
fn what_others_have_to_say() {
    let node = [
        "services/",
        "my dir/",
        "my disk",
        "it's",
        "naïve",
        "a\nb",
        "-old",
        "-older",
    ];
    for (line, directory, begins, then) in [
        ("ld /s¦", "/", "s", "ld /services/¦"),
        ("ld -a s¦", "", "s", "ld -a services/¦"),
        ("ld //x/../s¦", "//x/../", "s", "ld //x/../services/¦"),
        ("ld '/s¦'", "/", "s", "ld '/services/¦'"),
        ("ld \"/s¦", "/", "s", "ld \"/services/¦\""),
        ("ld my¦", "", "my", "ld 'my di¦'"),
        ("ld 'my di¦'", "", "my di", "'my dir'/ 'my disk'"),
        ("ld my@ dis¦", "", "my dis", "ld 'my disk' ¦"),
        ("ld my@ dis¦ -a", "", "my dis", "ld 'my disk'¦ -a"),
        ("ld 'my disk'¦", "", "my disk", "ld 'my disk' ¦"),
        ("ld i¦", "", "i", "ld it's ¦"),
        ("ld 'i¦", "", "i", "ld \"it's\" ¦"),
        ("ld na¦|srf", "", "na", "ld naïve¦|srf"),
        ("ld a¦", "", "a", "ld \"a@:0ab\" ¦"),
        // A name that begins with `-` takes a quote, or it is an option.
        ("ld '-¦", "", "-", "ld '-old¦'"),
        ("ld @-olde¦", "", "-olde", "ld '-older' ¦"),
        ("ld x¦", "", "x", ""),
        ("crl a /x/s¦", "/x/", "s", "crl a /x/services/¦"),
        (
            "wd ¦",
            "",
            "",
            "\"a@:0ab\" '-old' '-older' it's 'my dir'/ 'my disk' naïve services/",
        ),
    ] {
        let under = look(line).unwrap_or_else(|| panic!("{line}"));
        assert_eq!(under.wanted, Wanted::Entry, "{line}");
        assert_eq!(under.known(), None, "{line}");
        assert_eq!(under.directory(), directory.as_bytes(), "{line}");
        assert_eq!(under.begins(), begins.as_bytes(), "{line}");
        let then = then.replace("\"a@:0ab\" '-old' '-older'", "'-old' '-older' \"a@:0ab\"");
        assert_eq!(tab(line, &node), then, "{line}");
    }
    assert_eq!(look("logs k¦").unwrap().wanted, Wanted::Server);
    let servers = ["kernel", "storage", "Kay", "k l", "key-service"];
    assert_eq!(tab("logs ke¦", &servers), "kernel key-service");
    assert_eq!(tab("logs ker¦", &servers), "logs kernel ¦");
}

/// A server may answer anything. What is no name never gets into a line.
#[test]
fn what_isnt_a_name_is_left_out() {
    let node = ["a/b", "a\0", "", ".", "..", "abc"];
    assert_eq!(tab("ld ¦", &node), "ld abc ¦");
    assert_eq!(tab("ld .¦", &node), "");
    // The same name twice is one.
    assert_eq!(tab("ld a¦", &["ab", "ab"]), "ld ab ¦");
}

/// The part that all have in common ends between two characters.
#[test]
fn no_character_is_cut() {
    assert_eq!(tab("ld x¦", &["xé", "xè"]), "xè xé");
    assert_eq!(tab("ld ¦", &["aé", "aè"]), "ld a¦");
    let two = [&b"a\xffb"[..], b"a\xffc"].map(|name| Choice {
        name,
        is_directory: false,
    });
    let looked = under("ld ", 3, &SHELL).unwrap().unwrap();
    let put = put("ld ", &looked, &two).unwrap();
    assert_eq!(changed("ld ", &put).unwrap(), "ld \"a@:ff¦\"");
}

#[test]
fn bounds() {
    let names: Vec<String> = (0..CHOICES + 7).map(|n| format!("n{n:04}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let looked = under("ld n0", 5, &SHELL).unwrap().unwrap();
    let all = put("ld n0", &looked, &choices(&names)).unwrap();
    assert_eq!((all.shown.len(), all.more), (CHOICES, 7));

    // A change that would make the line too long isn't made.
    for (blanks, fits) in [(LINE - 10, true), (LINE - 9, false)] {
        let line = format!("ld a{}", " ".repeat(blanks));
        let looked = under(&line, 4, &SHELL).unwrap().unwrap();
        let put = put(&line, &looked, &choices(&["abcdefg"])).unwrap();
        assert_eq!(put.change.is_some(), fits);
        if let Some(line) = changed(&line, &put) {
            assert!(parse(&line.replace('¦', "")).is_ok());
        }
    }
    let long = "a".repeat(LINE + 1);
    assert_eq!(under(&long, 1, &SHELL).unwrap(), None);
    assert_eq!(under(&long, long.len(), &SHELL).unwrap(), None);
    // No place in the line, or none between two characters.
    assert_eq!(under("ld", 3, &SHELL).unwrap(), None);
    assert_eq!(under("ld é", 4, &SHELL).unwrap(), None);
}

/// The path that `dll` gets from a line, whatever stands behind the cursor.
fn argument(line: &str) -> Vec<u8> {
    let read = parse(line).unwrap_or_else(|fault| panic!("{line:?} {fault}"));
    let all = check(&read, &SHELL).unwrap_or_else(|fault| panic!("{line:?} {fault}"));
    let [Value::Octets(path)] = &all[0].arguments[..] else {
        panic!("{line:?}")
    };
    path.clone()
}

/// Any name of any octets is reached by Tab from any beginning of it, however
/// that was typed: each Tab gives a line that reads back as a beginning of the
/// name, and the last one as the name.
#[test]
fn tab_reaches_any_name() {
    let mut steps = 0;
    for seed in 0..runs(20_000) {
        let rng = &mut Rng(seed);
        let mut names: Vec<Vec<u8>> = (0..1 + rng.below(4)).map(|_| octets(rng, 5)).collect();
        // Often they begin alike.
        if rng.below(2) == 0 {
            let front = octets(rng, 4);
            names
                .iter_mut()
                .for_each(|name| *name = [&front[..], name].concat());
        }
        names
            .iter_mut()
            .for_each(|name| name.retain(|c| *c != b'/'));
        names.retain(|name| !matches!(&name[..], b"" | b"." | b".."));
        if names.is_empty() {
            continue;
        }
        let goal = rng.of(&names).clone();
        let front = *rng.of(&[&b""[..], b"/", b"../my dir/", b"a@/"]);
        let is_directory = rng.below(3) == 0;
        let choices: Vec<Choice> = names
            .iter()
            .map(|name| Choice { name, is_directory })
            .collect();

        let mut have = rng.below(goal.len() + 1);
        let whole = [front, &goal].concat();
        for _ in 0..goal.len() + 2 {
            // What is there was typed in one of the ways that there are.
            let typed = &whole[..front.len() + have];
            let typed = match rng.below(4) {
                _ if typed.is_empty() => String::new(),
                0 => word(typed).unwrap(),
                1 => quoted(typed).unwrap(),
                2 => in_double(typed).unwrap(),
                // Without the quote that closes it.
                _ => {
                    let word = in_double(typed).unwrap();
                    word[..word.len() - 1].into()
                }
            };
            let line = format!("dll {typed}");
            let Some(looked) = under(&line, line.len(), &SHELL).unwrap() else {
                panic!("seed {seed}: {line:?}")
            };
            assert_eq!(looked.directory(), front, "seed {seed}: {line:?}");
            assert_eq!(looked.begins(), &goal[..have], "seed {seed}: {line:?}");
            let put = put(&line, &looked, &choices).unwrap();
            steps += 1;
            let Some(line) = changed(&line, &put) else {
                // Nothing in common any more: a person types on.
                assert!(put.shown.len() > 1, "seed {seed}: {line:?}");
                assert!(put.shown.contains(&{
                    let name = word(&goal).unwrap();
                    if is_directory { name + "/" } else { name }
                }));
                have += 1;
                if have > goal.len() {
                    break;
                }
                continue;
            };
            let path = argument(&line.replace('¦', ""));
            let name = path.strip_prefix(front).unwrap();
            if put.shown.is_empty() {
                let end = if is_directory { &b"/"[..] } else { b"" };
                assert_eq!(name, [&goal[..], end].concat(), "seed {seed}: {line:?}");
                break;
            }
            assert!(
                goal.starts_with(name) && name.len() > have,
                "seed {seed}: {line:?}"
            );
            // The next Tab goes on from there.
            let (line, cursor) = at(&line);
            let next = under(&line, cursor, &SHELL).unwrap().unwrap();
            assert_eq!(next.begins(), name, "seed {seed}: {line:?}");
            have = name.len();
        }
    }
    assert!(steps > 20_000, "{steps}");
}

/// The example lines, cut at every place and as they are.
#[test]
fn every_example_line_at_every_place() {
    let (mut looked, mut done) = (0, 0);
    for entry in include_str!("lines.txt").lines() {
        let (table, line): (&'static Table, &str) = match entry.split_once("$ ") {
            Some(("shell", line)) => (&SHELL, line),
            Some(("dm", line)) => (&DM, line),
            _ => continue,
        };
        for (cursor, _) in line.char_indices().chain([(line.len(), ' ')]) {
            for line in [line, &line[..cursor]] {
                looked += 1;
                let Some(under) = under(line, cursor, table).unwrap() else {
                    continue;
                };
                check_place(line, cursor, &under);
                let asked = match under.wanted {
                    Wanted::Server => &["storage", "network-time", "kernel"][..],
                    _ => &["services", "my dir", "x"][..],
                };
                let names = under.known().unwrap_or(asked).iter();
                let names = names.map(|name| name.as_bytes());
                for name in names {
                    done += usize::from(check_choice(line, &under, name));
                }
            }
        }
    }
    assert!(looked > 5_000 && done > 5_000, "{looked} {done}");
}

/// The range is a word and touches the cursor, and what is before it stays as it
/// was read.
fn check_place(line: &str, cursor: usize, under: &Under) {
    let at = under.at.clone();
    assert!(
        at.start <= cursor && cursor <= at.end && at.end <= cursor + 1,
        "{line:?} {cursor}"
    );
    let before = line[..at.start].chars().next_back();
    let after = line[at.end..].chars().next();
    assert!(
        before.is_none_or(|c| " \t|".contains(c)),
        "{line:?} {cursor}"
    );
    assert!(
        after.is_none_or(|c| " \t|".contains(c)),
        "{line:?} {cursor}"
    );
    let words = |to: usize| {
        let line = parse_cut(&line[..to]).unwrap().line;
        let words = line.commands.into_iter().flat_map(|command| command.words);
        words
            .filter(|word| word.at.end < at.start)
            .collect::<Vec<_>>()
    };
    assert_eq!(words(cursor), words(at.start), "{line:?} {cursor}");
}

/// One name alone: the word at its place says it then.
fn check_choice(line: &str, under: &Under, name: &[u8]) -> bool {
    let choice = Choice {
        name,
        is_directory: false,
    };
    let put = put(line, under, &[choice]).unwrap();
    let Some(change) = &put.change else {
        assert!(!name.starts_with(under.begins()));
        return false;
    };
    let now = changed(line, &put).unwrap().replace('¦', "");
    let cut = parse_cut(&now[..change.at.start + change.text.trim_end().len()]).unwrap();
    let word = cut.line.commands.last().unwrap().words.last().unwrap();
    assert_eq!(word.text, [under.directory(), name].concat(), "{now:?}");
    assert!(!cut.open, "{now:?}");
    true
}
