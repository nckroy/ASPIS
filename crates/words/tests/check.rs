// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a line, in seeded runs: whatever is typed, there is a tree or a
//! fault with its place, and what a message tells somebody to write does help.

mod common;

use aspis_words::{
    check::Value,
    fault::{What, Why},
    limits::{LINE, WORDS},
    parse::{Kind as Typed, parse},
    shell::SHELL,
    table::{Kind, Table},
    when::{self, Date, Time, When},
    written::{quoted, word},
};
use common::{
    PARTS, Rng,
    dm::DM,
    hold::{check_help, followed, hold, read},
    octets, runs,
};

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

/// What somebody types in a word, and what it says.
type Part = (&'static str, &'static str);

/// Whoever does what the messages say, one after another, gets the name that was
/// meant. **No message leads to another name.**
#[test]
fn messages_lead_to_the_name_that_was_meant() {
    const PLAIN: &[Part] = &[
        ("a", "a"),
        ("@ ", " "),
        ("@'", "'"),
        ("'", "'"),
        ("\"", "\""),
        ("@@", "@"),
        ("@:0a", "\n"),
        ("@#", "#"),
        ("@x", "@x"),
        ("-", "-"),
        (".", "."),
    ];
    const DOUBLE: &[Part] = &[
        ("a", "a"),
        (" ", " "),
        ("'", "'"),
        ("@\"", "\""),
        ("@@", "@"),
        ("@^", "^"),
        ("@:0a", "\n"),
        ("@x", "@x"),
    ];
    const SINGLE: &[Part] = &[
        ("a", "a"),
        (" ", " "),
        ("\"", "\""),
        ("@", "@"),
        ("^", "^"),
        ("@:0a", "@:0a"),
        ("@@", "@@"),
    ];
    // In both kinds of words that have `@:`.
    const ESCAPES: &[Part] = &[
        ("\u{200d}", "\u{200d}"),
        ("@\u{202e}", "@\u{202e}"),
        ("@:41", "A"),
        ("@:20", " "),
        ("@:27", "'"),
        ("@:22", "\""),
        ("@:40", "@"),
        ("@:5e", "^"),
        ("@:2d", "-"),
        ("@:7c", "|"),
    ];
    const KEPT: &[Part] = &[
        ("*", "*"),
        ("^", "^"),
        (";", ";"),
        ("$", "$"),
        ("@\t", "\t"),
    ];
    let mut mended = 0;
    for seed in 0..runs(20_000) {
        let rng = &mut Rng(seed);
        let (quote, good, bad): (_, _, &[&[Part]]) = match rng.below(3) {
            0 => ("", PLAIN, &[ESCAPES, KEPT]),
            1 => ("\"", DOUBLE, &[ESCAPES, &KEPT[1..2], &[("\t", "\t")]]),
            _ => ("'", SINGLE, &[&ESCAPES[..1], &[("\t", "\t")]]),
        };
        // The word doesn't begin with a quote or as an option, but for `@:2d`.
        let mut line = format!("dll {quote}");
        let mut meant = String::new();
        let mut add = |(typed, says): Part| {
            line += typed;
            meant += says;
        };
        let begins = [("a", "a"), ("a", "a"), ("a", "a"), ("@:2d", "-")];
        add(begins[rng.below(if quote == "'" { 1 } else { 4 })]);
        let most = [3, 6, 60][rng.below(3)];
        for _ in 0..1 + rng.below(most) {
            if rng.below(4) == 0 {
                let parts = bad[rng.below(bad.len())];
                add(*rng.of(parts));
            } else {
                add(*rng.of(good));
            }
        }
        line += quote;

        let first = line.clone();
        let mut turns = 0;
        let read = loop {
            match read(&line, &SHELL) {
                Ok(read) => break read,
                Err(no) => {
                    let next = followed(&line, &no);
                    line = next.unwrap_or_else(|| panic!("{first}: {line}: {no}"));
                }
            }
            turns += 1;
            assert!(turns < 100, "{first}: {line}");
        };
        let is = [Value::Octets(meant.into_bytes())];
        assert_eq!(read[0].arguments, is, "seed {seed}: {first} / {line}");
        mended += usize::from(turns > 0);
    }
    assert!(mended > 5_000, "{mended}");
}

/// The same for a text that is looked for: one message is enough for each sign
/// that isn't a pattern's, and one for all of those.
#[test]
fn messages_lead_to_the_text_that_is_looked_for() {
    for (typed, messages, meant) in [
        ("100%", 1, "100%"),
        ("*", 1, "*"),
        ("%$?*[]{}", 1, "%$?*[]{}"),
        ("it's?", 1, "it's?"),
        ("'100%'", 1, "100%"),
        ("\"100%\"", 1, "100%"),
        ("ada@example.org", 1, "ada@example.org"),
        ("a%;", 1, "a%;"),
        ("a;%", 3, "a;%"),
        ("a@:0a%", 2, "a\n%"),
        ("a@ b%", 2, "a b%"),
    ] {
        let mut line = format!("logs | fpat {typed}");
        for _ in 0..messages {
            line = followed(&line, &read(&line, &SHELL).unwrap_err()).unwrap();
        }
        let is = [Value::Octets(meant.into())];
        assert_eq!(read(&line, &SHELL).unwrap()[1].arguments, is, "{line}");
    }

    // For a long text there is the rule.
    let x = "x".repeat(70);
    for (typed, meant) in [
        (format!("{x}%?"), format!("'{x}@%@?'")),
        (format!("{x}@y"), format!("'{x}@@y'")),
        (format!("'{x}[1]'"), format!("'{x}@[1@]'")),
    ] {
        let told = read(&format!("logs | fpat {typed}"), &SHELL).unwrap_err();
        let rule = "put it in '…', with an @ before each of %$?*[]{}@.";
        assert!(told.to_string().ends_with(rule), "{told}");
        assert!(read(&format!("logs | fpat {meant}"), &SHELL).is_ok());
    }
    // And if that doesn't help, nothing is said that is wrong.
    for typed in [format!("\"{x}@:0a%\""), format!("\"it's {x}%\"")] {
        let told = read(&format!("logs | fpat {typed}"), &SHELL).unwrap_err();
        let told = told.to_string();
        assert!(
            told.ends_with("Look for a shorter part of the text."),
            "{told}"
        );
    }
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
        told.ends_with("put an @ before it.") && told.chars().count() < 200,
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
