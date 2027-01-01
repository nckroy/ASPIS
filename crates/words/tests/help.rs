// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The help, as it stands on the screen. `help.txt` has all of it, and
//! `WORDS_PRINT=1` prints it anew.

mod common;

use aspis_words::{
    check::check,
    help::{ITEMS, Key, errors_of, help, item, keys, list, means, pipes, usage, version},
    letters::is_seen,
    limits::{ROW, SORTED},
    parse::parse,
    screen::{Kind, Line, width},
    shell::SHELL,
    table::{Means, Place},
    taste::PROSE,
};
use common::{dm::DM, node::text};

fn all() -> Vec<(String, Vec<Line>)> {
    let mut pages = vec![
        ("help".to_string(), list(&SHELL).unwrap()),
        ("help pipes".to_string(), pipes().unwrap()),
    ];
    for command in SHELL.commands {
        let name = command.name;
        pages.push((format!("{name} -help"), help(command).unwrap()));
    }
    pages
}

#[test]
fn every_page() {
    let mut now = String::new();
    for (line, page) in all() {
        now += &format!("$ {line}\n");
        for line in &page {
            now += text(line).trim_end();
            now.push('\n');
        }
        now.push('\n');
    }
    if std::env::var_os("WORDS_PRINT").is_some() {
        println!("{now}");
    }
    let file = include_str!("help.txt");
    let (_, kept) = file.split_once("\n\n").unwrap();
    for (now, kept) in now.lines().zip(kept.lines()) {
        assert_eq!(now, kept);
    }
    assert_eq!(now.trim(), kept.trim());
}

/// No line of any page is longer than a pad's, which doesn't wrap it, and what goes on
/// stands below the text that it belongs to.
#[test]
fn no_page_leaves_the_pad() {
    for (name, page) in all() {
        for line in &page {
            assert!(width(&text(line)) <= PROSE, "{name}: {}", text(line));
        }
    }
    for command in SHELL.commands {
        let form = usage(command).unwrap();
        assert!(form.iter().all(|line| width(&text(line)) <= PROSE));
        assert!(form.iter().skip(1).all(|line| text(line).starts_with("  ")));
    }
}

/// The list of the commands is what people read first. Each has one row of it in a pad,
/// which has 80 letters in one. A line that fills it has an empty row behind it.
#[test]
fn the_list_has_a_row_for_each() {
    for line in &list(&SHELL).unwrap() {
        assert!(text(line).chars().count() < 80, "{}", text(line));
    }
}

/// Nothing in the help is empty, and every line that it offers is one that the
/// shell takes.
#[test]
fn what_it_offers_works() {
    for (line, page) in all() {
        assert!(!page.is_empty() && page.last().is_some_and(|line| !line.is_empty()));
        for span in page.iter().flatten() {
            assert!(
                !span.text.is_empty() && span.text.chars().all(is_seen),
                "{line}"
            );
            assert_eq!(span.kind == Kind::Command, span.names.is_some());
            if let Some(offered) = &span.names {
                let asked = check(&parse(offered).unwrap(), &SHELL);
                assert!(
                    asked.is_ok_and(|asked| !asked.is_empty()),
                    "{line}: {offered}"
                );
            }
        }
    }
    for command in SHELL.commands {
        assert!((1..=2).contains(&command.examples.len()), "{command:?}");
        for example in command.examples {
            let asked = check(&parse(example).unwrap(), &SHELL).unwrap();
            assert!(
                asked.iter().any(|asked| asked.command == command),
                "{example}"
            );
            // What somebody keeps names its columns, if it looks at one.
            let first = &asked[0];
            let filtered = asked.len() > 1 && !first.command.prints.is_empty();
            assert!(
                !filtered
                    || example.contains("fpat")
                    || example.contains("-col")
                    || example.contains("flen")
            );
            assert!(command.place == Place::First || asked.len() > 1);
        }
    }
}

/// `-usage` is what `-help` begins with.
#[test]
fn forms() {
    for command in SHELL.commands {
        let (form, help) = (usage(command).unwrap(), help(command).unwrap());
        let of = |lines: &[Line]| lines.iter().map(text).collect::<Vec<_>>();
        assert!((1..=2).contains(&form.len()));
        assert_eq!(of(&form), of(&help[..form.len()]));
    }
}

/// Each command says what can go wrong with what it asks for, and each only
/// once.
#[test]
fn errors() {
    let of = |name: &str| -> Vec<&str> {
        let mut commands = SHELL.commands.iter();
        let command = commands.find(|command| command.name == name).unwrap();
        errors_of(command).map(|error| error.name).collect()
    };
    let system = [
        "no_such_object",
        "bind_refused",
        "deadline_passed",
        "unreachable",
        "overloaded",
    ];
    let dlt = of("dlt");
    assert!(dlt.contains(&"not_empty") && !dlt.contains(&"entry_exists"));
    assert!(of("crd").contains(&"entry_exists"));
    assert_eq!(of("pst"), [&["no_answer"], &system[..]].concat());
    let shut = ["under_way", "no_answer"];
    assert_eq!(of("shut"), [&shut, &system[..]].concat());
    for name in ["srf", "help", "stcode"] {
        assert!(of(name).is_empty());
    }
    for command in SHELL.commands {
        let errors = of(command.name);
        let mut each = errors.clone();
        each.sort_unstable();
        each.dedup();
        assert_eq!(each.len(), errors.len(), "{command:?}");
    }
}

/// Texts that wait for an interface which isn't there yet. **Whoever adds it
/// takes them out of the rows,** and lets them name its items (K11).
#[test]
fn texts_that_wait() {
    let mut waits = Vec::new();
    for command in SHELL.commands {
        for rows in command.prints {
            for column in rows.columns {
                assert!(means(column).ends_with('.'));
                match column.means {
                    Means::Until(interface, _) => {
                        waits.push(format!("{interface} {}.{}", command.name, column.name));
                    }
                    Means::Item(name) => assert_eq!(item(name), Some(means(column))),
                    Means::Words(_) => {}
                }
            }
        }
    }
    assert_eq!(waits, [""; 0]);
    assert_eq!(ITEMS.len(), 15);
}

#[test]
fn what_the_caller_knows() {
    let ld = &SHELL.commands[0];
    let line = |lines: Vec<Line>| lines.iter().map(text).collect::<Vec<_>>().join("\n");
    assert_eq!(
        line(version(ld, "ASPIS SR β1.0").unwrap()),
        "ld: ASPIS SR β1.0"
    );

    let rows = [
        Key {
            name: "F1",
            alone: "tdm",
            shifted: "cp",
        },
        Key {
            name: "F12",
            alone: "Attention",
            shifted: "",
        },
        // Somebody's own `kd`.
        Key {
            name: "F5",
            alone: "",
            shifted: "cp 'a\tb'",
        },
    ];
    assert_eq!(
        line(keys(rows).unwrap()),
        "The function keys\n  F1    tdm. With Shift: cp\n  F12   Attention\n  \
         F5    With Shift: cp 'a@:09b'"
    );
    // Another table has a help of its own.
    let dm = line(list(&DM).unwrap());
    assert!(dm.contains("  pp   Scrolls by pages.") && !dm.contains("pipes"));
}

/// The numbers in the text of `help pipes`.
#[test]
fn numbers_in_the_text() {
    assert_eq!((ROW, SORTED), (8_192, 1 << 20));
}
