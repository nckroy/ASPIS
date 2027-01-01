// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell's table: that its rows hold together, that its columns are those of
//! `columns.lock`, and what it says for others who come later.

mod common;

use std::{collections::BTreeSet, fmt::Write as _};

use aspis_log::Level;
use aspis_words::{
    letters::is_seen,
    parse::is_name,
    shell::{LEVELS, SHELL},
    table::{
        Column, Command, Gives, Holds, Kind, Means, OF_ROWS, PATTERN_SIGNS, Place, Shown, Table,
    },
    taste::FAMILIAR,
};
use common::dm::DM;

const LOCK: &str = include_str!("../columns.lock");

/// Every sentence of a table that a person may see.
fn sentences(command: &Command) -> Vec<&'static str> {
    let options = command.all_options().map(|option| option.does);
    let columns = command.prints.iter().flat_map(|rows| rows.columns);
    let means = columns.filter_map(|column| match column.means {
        Means::Words(words) | Means::Until(_, words) => Some(words),
        Means::Item(_) => None,
    });
    options.chain(means).chain([command.does]).collect()
}

fn check_table(table: &'static Table) {
    let mut names = BTreeSet::new();
    for command in table.commands {
        assert!(is_name(command.name.as_bytes()), "{command:?}");
        assert!(names.insert(command.name), "{command:?} is there twice");
        for text in sentences(command) {
            assert!(
                text.ends_with('.') && text.chars().all(is_seen),
                "{command:?}: {text}"
            );
        }

        let mut options = BTreeSet::new();
        for option in command.all_options() {
            // `-1` is a number, so no option begins with a digit.
            assert!(
                is_name(option.name.as_bytes()),
                "{command:?} -{}",
                option.name
            );
            assert!(
                options.insert(option.name),
                "{command:?} -{} is there twice",
                option.name
            );
        }
        for option in command.all_options() {
            let known = option.not_with.iter().all(|other| options.contains(other));
            assert!(known, "{command:?} -{}", option.name);
            if let Gives::Also(column) | Gives::Only(column) = option.gives {
                let mut all = command.prints.iter().flat_map(|rows| rows.columns);
                assert!(
                    all.any(|c| c.name == column),
                    "{command:?} -{}",
                    option.name
                );
            }
            if let Some((name, kind)) = option.value {
                assert!(!name.is_empty());
                assert_eq!(kind == Kind::Columns, option.gives == Gives::Named);
                // Two words are for arguments alone.
                assert!(kind != Kind::DateAndTime);
            }
        }

        let arguments = &command.arguments;
        assert!(arguments.needed <= arguments.each.len(), "{command:?}");
        assert!(!arguments.more || !arguments.each.is_empty(), "{command:?}");
        assert!(
            !command.changes || command.place == Place::First,
            "{command:?}"
        );

        // The last form of its table is the one that nobody has to ask for.
        if let Some((last, others)) = command.prints.split_last() {
            assert_eq!(last.with, None, "{command:?}");
            for rows in others {
                assert!(
                    rows.with.is_some_and(|option| options.contains(option)),
                    "{command:?}"
                );
            }
        }
        let with_all = |c: &Column| c.shown == Shown::WithAll;
        let has_more = command
            .prints
            .iter()
            .any(|rows| rows.columns.iter().any(with_all));
        let has_all = command
            .options
            .iter()
            .any(|option| option.gives == Gives::All);
        assert_eq!(has_more, has_all, "{command:?}");
        for rows in command.prints {
            let mut columns = BTreeSet::new();
            for column in rows.columns {
                assert!(
                    is_name(column.name.as_bytes()),
                    "{command:?} {}",
                    column.name
                );
                assert!(columns.insert(column.name), "{command:?} {}", column.name);
                // What is given back to a command is never missing, but for the
                // target of what is no link.
                let is_given_back = matches!(column.holds, Holds::Name | Holds::Path);
                let can_lack = column.may_lack && is_given_back;
                assert!(
                    !can_lack || column.shown == Shown::Asked,
                    "{command:?} {}",
                    column.name
                );
            }
            // The fixed ones come first, in the order in which they show.
            let order = |c: &Column| {
                [Shown::Always, Shown::WithAll, Shown::Asked]
                    .iter()
                    .position(|s| *s == c.shown)
            };
            assert!(rows.columns.iter().map(order).is_sorted(), "{command:?}");
        }
    }
    for topic in table.topics {
        assert!(!names.contains(topic), "{topic}");
    }
    for other in table.elsewhere {
        assert!(
            is_name(other.as_bytes()) && !names.contains(other),
            "{other}"
        );
    }
    for (theirs, ours) in table.familiar {
        assert!(
            is_name(theirs.as_bytes()) && names.contains(ours),
            "{theirs}"
        );
        assert!(
            !names.contains(theirs) && !table.elsewhere.contains(theirs),
            "{theirs}"
        );
    }
    for (_, says) in table.says {
        assert!(says.ends_with('.') && says.chars().all(is_seen), "{says}");
    }
}

#[test]
fn tables_hold_together() {
    check_table(&SHELL);
    check_table(&DM);
    assert!(FAMILIAR.is_sorted());
    assert_eq!(OF_ROWS.len(), 2);
}

/// The commands of the plan, in the order in which `help` lists them.
#[test]
fn the_commands_are_there() {
    let names: Vec<&str> = SHELL.commands.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        [
            "ld", "crd", "chn", "dlt", "crl", "dll", "obty", "date", "calendar", "netstat", "pst",
            "logs", "lusr", "lfont", "fl", "stfont", "dlfont", "shut", "fpat", "srf", "flen", "wd",
            "help", "stcode", "lo",
        ]
    );
    let changes = SHELL.commands.iter().filter(|c| c.changes).map(|c| c.name);
    let changes: Vec<&str> = changes.collect();
    assert_eq!(
        changes,
        [
            "crd", "chn", "dlt", "crl", "dll", "calendar", "fl", "stfont", "dlfont", "shut", "lo"
        ]
    );
}

fn lock() -> String {
    let mut lock = String::new();
    for line in LOCK.lines().take_while(|line| line.starts_with('#')) {
        writeln!(lock, "{line}").unwrap();
    }
    for command in SHELL.commands {
        for rows in command.prints {
            write!(lock, "{}", command.name).unwrap();
            if let Some(option) = rows.with {
                write!(lock, " -{option}").unwrap();
            }
            for (shown, title) in [
                (Shown::Always, "always"),
                (Shown::WithAll, "with -a"),
                (Shown::Asked, "by name"),
            ] {
                let mut columns = rows.columns.iter().filter(|c| c.shown == shown).peekable();
                if columns.peek().is_some() {
                    write!(lock, "\n  {title}:").unwrap();
                }
                for column in columns {
                    write!(lock, " {}", column.name).unwrap();
                }
            }
            writeln!(lock).unwrap();
        }
    }
    lock
}

/// `columns.lock` says what a change of the table does to lines that people
/// keep. From when on it binds, its head says.
#[test]
fn the_columns_are_those_of_the_lock() {
    let now = lock();
    assert_eq!(LOCK, now, "columns.lock would be:\n{now}");
}

/// What stands in the rows only until somebody builds the interface: nothing any
/// more. Whoever plans a command for an interface that isn't there names it here.
#[test]
fn what_waits_for_others() {
    let mut texts = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut of_the_node = BTreeSet::new();
    for command in SHELL.commands {
        for column in command.prints.iter().flat_map(|rows| rows.columns) {
            if let Means::Until(interface, _) = column.means {
                texts.insert((command.name, interface));
            }
        }
        for call in command.calls {
            if !call.is_there {
                calls.insert((command.name, call.interface));
            }
            if call.interface == "aspis.node/1" {
                of_the_node.insert(command.name);
            }
        }
    }
    let texts: Vec<_> = texts.into_iter().collect();
    assert_eq!(texts, []);
    let calls: Vec<_> = calls.into_iter().collect();
    assert_eq!(calls, []);
    let of_the_node: Vec<_> = of_the_node.into_iter().collect();
    let all = [
        "calendar", "date", "dlfont", "fl", "lfont", "logs", "netstat", "pst", "shut", "stfont",
    ];
    assert_eq!(of_the_node, all);
}

/// The shell asks the managers that check a person, and none of the servers
/// behind the node manager.
#[test]
fn whom_the_commands_ask() {
    let calls = SHELL.commands.iter().flat_map(|c| c.calls);
    let asked: BTreeSet<_> = calls.map(|call| call.interface).collect();
    let managers = [
        "aspis.base/1",
        "aspis.collection/1",
        "aspis.directory/1",
        "aspis.node/1",
        "aspis.pad/1",
        "aspis.people/1",
    ];
    assert_eq!(asked.into_iter().collect::<Vec<_>>(), managers);
}

/// `-level` counts by the levels of a log, in the order of their numbers there.
#[test]
fn levels_go_from_the_least_to_the_worst() {
    let theirs = [
        ("debug", Level::DEBUG),
        ("info", Level::INFO),
        ("notice", Level::NOTICE),
        ("warning", Level::WARNING),
        ("error", Level::ERROR),
        ("panic", Level::PANIC),
    ];
    assert!(theirs.is_sorted_by_key(|(_, level)| level.0));
    assert!(LEVELS.iter().eq(theirs.iter().map(|(name, _)| name)));
}

/// The same signs as in a pad's search.
#[test]
fn a_searchs_signs() {
    let theirs = aspis_pad::search::PATTERN_SIGNS.map(|sign| sign as u8);
    assert_eq!(PATTERN_SIGNS, theirs);
}
