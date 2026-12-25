// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a line, in seeded runs: whatever is typed, there is a tree or a
//! fault with its place, and what a message tells somebody to write does help.

mod common;

use aspis_words::{
    check::{Asked, Value, check},
    fault::{Fault, What, Why},
    letters::is_seen,
    limits::{LINE, WORDS},
    parse::{Kind as Typed, parse},
    shell::SHELL,
    table::{Kind, Table},
    when::{self, Date, Time, When},
    written::{quoted, word},
};
use common::{PARTS, Rng, dm::DM, octets, runs};

fn read(line: &str, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    check(&parse(line)?, table)
}

/// A word that belongs in a line, or nearly.
fn random_word(rng: &mut Rng, table: &'static Table) -> String {
    let command = rng.of(table.commands);
    match rng.below(12) {
        0..=3 => {
            let options: Vec<_> = command.all_options().collect();
            format!("-{}", rng.of(&options).name)
        }
        4 => command.name.to_string(),
        5 => {
            let known = [
                "name",
                "name,state",
                "kind",
                "time",
                "position,name",
                "name,name",
            ];
            rng.of(&known).to_string()
        }
        6 => {
            let known = [
                "20",
                "-1",
                "0",
                "14:02",
                "2026-12-24",
                "2026-12-24T14:05:00Z",
                "warning",
            ];
            rng.of(&known).to_string()
        }
        7 => "|".into(),
        8 => word(&octets(rng, 6)).unwrap(),
        9 => rng.of(PARTS).to_string(),
        10 => rng
            .of(&["keys", "/services", "a/b", "network-time"])
            .to_string(),
        _ => rng
            .of(&["100@%", "'a b'", "-x", "''", "\"@:0a\""])
            .to_string(),
    }
}

fn random_line(rng: &mut Rng, table: &'static Table) -> String {
    let mut words = vec![rng.of(table.commands).name.to_string()];
    for _ in 0..rng.below(7) {
        let word = random_word(rng, table);
        let is_pipe = word == "|";
        words.push(word);
        if is_pipe {
            words.push(rng.of(table.commands).name.to_string());
        }
    }
    words.join(" ")
}

/// The line with something else at the fault's place.
fn mended(line: &str, fault: &Fault, with: &str) -> String {
    let (before, after) = (&line[..fault.at.start], &line[fault.at.end..]);
    format!("{before}{with}{after}")
}

/// What has to hold for any line and any table.
fn hold(line: &str, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    let read = read(line, table);
    let fault = match read {
        Ok(all) => {
            for asked in &all {
                let names: Vec<&str> = asked.command.all_options().map(|o| o.name).collect();
                let place = |given: &str| names.iter().position(|name| *name == given).unwrap();
                let order: Vec<usize> =
                    asked.options.iter().map(|g| place(g.option.name)).collect();
                assert!(order.windows(2).all(|two| two[0] < two[1]), "{line}");
                assert_eq!(
                    asked.columns.is_empty(),
                    asked.command.prints.is_empty(),
                    "{line}"
                );
                assert!(!asked.command.changes || all.len() == 1, "{line}");
            }
            return Ok(all);
        }
        Err(fault) => fault,
    };
    assert!(line.get(fault.at.clone()).is_some(), "{line:?} {fault:?}");
    let told = fault.to_string();
    // Nothing of what was typed gets into a message as it is.
    assert!(told.chars().all(is_seen), "{told:?}");
    assert!(
        told.chars().count() < 400 && told.ends_with(['.', '…', ']'])
            || told.contains("Its form: "),
        "{told:?}"
    );
    Err(fault)
}

/// Whoever writes what a message says has another fault then, or none.
fn check_help(line: &str, fault: &Fault, table: &'static Table) -> bool {
    let told = fault.to_string();
    let with = match fault.what {
        What::NoOption { command, .. } if command.argument(0).is_some() => {
            quoted(&fault.word).unwrap()
        }
        What::NoNumber(..) => quoted(&fault.word).unwrap(),
        What::Value(_, Kind::Sought, Why::Sign) => {
            let (_, with) = told
                .split_once("for just this text, write ")
                .unwrap_or(("", "."));
            with[..with.len() - 1].to_string()
        }
        What::Unseen(c) if c != char::REPLACEMENT_CHARACTER => {
            let (_, with) = told.split_once("write ").unwrap();
            with[..with.len() - 1].to_string()
        }
        What::Needless(_) => {
            let (_, with) = told.split_once("Write ").unwrap();
            // Inside of quotes the character stands as it is.
            if with.contains(['\'', '"']) {
                return false;
            }
            with[..with.len() - 1].to_string()
        }
        _ => return false,
    };
    if with.is_empty() || told.contains("put the word") {
        return false;
    }
    let mended = mended(line, fault, &with);
    if let Err(next) = read(&mended, table) {
        assert!(
            next.at.start > fault.at.start || next.what != fault.what,
            "{line:?} {told} {mended:?}"
        );
    }
    true
}

#[test]
fn any_line_gives_a_tree_or_a_fault() {
    let (mut good, mut helped) = (0, 0);
    for seed in 0..runs(60_000) {
        let rng = &mut Rng(seed);
        let table = if rng.below(8) == 0 { &DM } else { &SHELL };
        let line = random_line(rng, table);
        match hold(&line, table) {
            Ok(_) => good += 1,
            Err(fault) => helped += usize::from(check_help(&line, &fault, table)),
        }
    }
    assert!(good > 5_000 && helped > 3_000, "{good} {helped}");
}

/// The order of a command's options, and where its arguments stand among them,
/// change nothing.
#[test]
fn order_means_nothing() {
    let mut same = 0;
    for seed in 0..runs(40_000) {
        let rng = &mut Rng(seed);
        let line = random_line(rng, &SHELL);
        let Ok(all) = read(&line, &SHELL) else {
            continue;
        };
        let typed = parse(&line).unwrap();
        let mut commands = Vec::new();
        for command in &typed.commands {
            let words: Vec<&str> = command.words.iter().map(|w| &line[w.at.clone()]).collect();
            // An option with its value, or an argument.
            let mut parts: Vec<Vec<&str>> = Vec::new();
            let row = SHELL.commands.iter().find(|c| c.name == words[0]).unwrap();
            let mut n = 1;
            while n < words.len() {
                let is_option = command.words[n].kind == Typed::Option;
                let has_value = is_option && row.option(&words[n][1..]).unwrap().value.is_some();
                let take = 1 + usize::from(has_value);
                parts.push(words[n..n + take].to_vec());
                n += take;
            }
            // The arguments keep their order.
            let (mut options, mut arguments): (Vec<_>, Vec<_>) =
                parts.into_iter().partition(|part| part[0].starts_with('-'));
            let mut mixed = vec![words[0]];
            while !options.is_empty() || !arguments.is_empty() {
                if arguments.is_empty() || !options.is_empty() && rng.below(2) == 0 {
                    let one = rng.below(options.len());
                    mixed.extend(options.remove(one));
                } else {
                    mixed.extend(arguments.remove(0));
                }
            }
            commands.push(mixed.join(" "));
        }
        let mixed = commands.join(" | ");
        assert_eq!(read(&mixed, &SHELL).as_ref(), Ok(&all), "{line} / {mixed}");
        same += 1;
    }
    assert!(same > 3_000, "{same}");
}

/// A name of any octets goes through a command unchanged, quoted or not.
#[test]
fn any_name_gets_to_its_command() {
    for seed in 0..runs(20_000) {
        let mut name = octets(&mut Rng(seed), 8);
        name.retain(|c| *c != b'/');
        if name.is_empty() {
            continue;
        }
        for word in [word(&name).unwrap(), quoted(&name).unwrap()] {
            let all = read(&format!("dll {word}"), &SHELL).unwrap();
            assert_eq!(all[0].arguments, [Value::Octets(name.clone())], "{word}");
        }
    }
}

/// The longest path, with the octets that take most room, fits in a line.
#[test]
fn long_paths() {
    let name = vec![b'\n'; 255];
    let long = [&name[..], &name].join(&b'/');
    let line = format!("dll {}", word(&long).unwrap());
    assert!(line.chars().count() < LINE);
    assert!(read(&line, &SHELL).is_ok());
    let line = |path: &str| read(&format!("dll {path}"), &SHELL).map_err(|f| f.what);
    let long = |what| matches!(what, Err(What::Value(_, Kind::Path, Why::Long)));
    assert!(line(&"a".repeat(255)).is_ok() && long(line(&"a".repeat(256))));
    let path = |last: usize| format!("{0}/{0}/{0}/{0}/{1}", "a".repeat(100), "b".repeat(last));
    assert!(line(&path(108)).is_ok() && long(line(&path(109))));
    // What doesn't count where a path is resolved doesn't count here.
    assert!(line(&format!("/{}/./", path(108).replace('/', "///"))).is_ok());
    assert!(line(&"../".repeat(170)).is_ok() && long(line(&"../".repeat(200))));
}

/// The worst that a line may have: as many words as it can, each a near miss.
#[test]
fn a_full_line() {
    let words = vec!["a"; WORDS - 1].join(" ");
    let all = read(&format!("ld {words}"), &SHELL).unwrap();
    assert_eq!(all[0].arguments.len(), WORDS - 1);
    let long = "a".repeat(LINE - 6);
    let told = read(&format!("ld -{long}"), &SHELL)
        .unwrap_err()
        .to_string();
    assert!(
        told.contains("put the word in '…'") && told.chars().count() < 200,
        "{told}"
    );
}

#[test]
fn numbers() {
    let all = read("logs", &SHELL).unwrap();
    assert_eq!(all[0].number("last"), Some(20));
    assert_eq!(all[0].number("r"), None);
    let all = read("logs -last 7 -r 2", &SHELL).unwrap();
    assert_eq!(
        (all[0].number("last"), all[0].number("r")),
        (Some(7), Some(2))
    );
    assert!(all[0].has("r") && !all[0].has("level"));
}

#[test]
fn dates() {
    let date = |year, month, day| Some(Date { year, month, day });
    let time = |hour, minute, second| {
        Some(Time {
            hour,
            minute,
            second,
        })
    };
    for (text, day, clock) in [
        ("2026-12-24", date(2026, 12, 24), None),
        ("2028-02-29", date(2028, 2, 29), None),
        ("2000-02-29", date(2000, 2, 29), None),
        ("00:00", None, time(0, 0, 0)),
        ("23:59:59", None, time(23, 59, 59)),
        ("2026-12-24T14:02Z", date(2026, 12, 24), time(14, 2, 0)),
    ] {
        let when = When {
            date: day,
            time: clock,
        };
        assert_eq!(when::read(text.as_bytes()), Some(when), "{text}");
    }
    for no in [
        "",
        ":",
        "-",
        "T",
        "TZ",
        "2026",
        "2026-12",
        "2026-13-01",
        "2026-00-01",
        "2026-12-32",
        "2026-04-31",
        "2100-02-29",
        "1969-12-31",
        "26-12-24",
        "2026-1-1",
        "2026-12-24-1",
        "24:00",
        "23:60",
        "23:59:60",
        "1:02",
        "14",
        "14:02:03:04",
        "14:02Z",
        "2026-12-24T14:02",
        "2026-12-24t14:02z",
        "2026-12-24TZ",
        "2026-12-24T14:02ZZ",
        "+026-12-24",
        "２０26-12-24",
    ] {
        assert_eq!(when::read(no.as_bytes()), None, "{no}");
    }
}
