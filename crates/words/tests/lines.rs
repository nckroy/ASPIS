// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The list of example lines, `lines.txt`: each line gives its commands, or
//! its error in the exact words. **The list is a part of what describes the
//! language** (ADR 0105). Its first part has every example of the plan.
//!
//! `WORDS_PRINT=1 cargo test -p aspis-words --test lines -- --nocapture` prints
//! the list as it would be now. Whoever changes it reads every line of the
//! difference.

mod common;

use std::{collections::HashSet, fmt::Write as _};

use aspis_words::{
    check::{Asked, Value, Wants, check},
    fault::Fault,
    parse::parse,
    shell::SHELL,
    table::Table,
    when::When,
    written::in_double,
};
use common::dm::DM;

const LINES: &str = include_str!("lines.txt");

/// The file writes what can't be seen in it as Rust does.
fn unescaped(text: &str) -> String {
    let mut parts = text.split("\\u{");
    let mut line = parts.next().unwrap().to_string();
    for part in parts {
        let (code, rest) = part.split_once('}').unwrap();
        line.push(char::from_u32(u32::from_str_radix(code, 16).unwrap()).unwrap());
        line.push_str(rest);
    }
    line
}

fn when(when: &When) -> String {
    let date = when
        .date
        .map(|d| format!("{}-{:02}-{:02}", d.year, d.month, d.day));
    let time = when
        .time
        .map(|t| format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second));
    [date, time]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
}

fn value(value: &Value) -> String {
    match value {
        Value::Octets(text) => in_double(text).unwrap(),
        Value::OneOf(word) => word.to_string(),
        Value::Number(n) => n.to_string(),
        Value::When(w) => when(w),
        Value::Columns => "columns".into(),
    }
}

/// A command as the check gives it: its name, its arguments, its options, and
/// the columns that it shows.
fn tree(asked: &Asked) -> String {
    let mut said = asked.command.name.to_string();
    for argument in &asked.arguments {
        write!(said, " {}", value(argument)).unwrap();
    }
    for given in &asked.options {
        write!(said, " -{}", given.option.name).unwrap();
        if let Some(v) = &given.value {
            write!(said, "={}", value(v)).unwrap();
        }
    }
    if !asked.columns.is_empty() {
        let names: Vec<&str> = asked.columns.iter().map(|c| c.name).collect();
        write!(said, " [{}]", names.join(" ")).unwrap();
    }
    if asked.wants != Wants::Run {
        write!(said, " ({:?})", asked.wants).unwrap();
    }
    said
}

fn read(line: &str, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    check(&parse(line)?, table)
}

/// What the list has to say of a line.
fn said(line: &str, table: &'static Table) -> Vec<String> {
    match read(line, table) {
        Ok(all) if all.is_empty() => vec!["nothing".into()],
        Ok(all) => all.iter().map(tree).collect(),
        Err(fault) => vec![format!("! {}..{} {fault}", fault.at.start, fault.at.end)],
    }
}

/// The table and the line of an entry's first line.
fn entry(line: &str) -> Option<(&'static Table, String)> {
    if line.starts_with([' ', '#']) {
        return None;
    }
    let (table, line) = line.split_once("$ ")?;
    let table = match table {
        "shell" => &SHELL,
        "dm" => &DM,
        other => panic!("no table {other}"),
    };
    Some((table, unescaped(line)))
}

#[test]
fn every_example_line_gives_its_tree_or_its_error() {
    let mut now = String::new();
    for line in LINES.lines() {
        // What it had to say is made anew.
        if line.starts_with("  ") {
            continue;
        }
        writeln!(now, "{line}").unwrap();
        if let Some((table, line)) = entry(line) {
            for said in said(&line, table) {
                writeln!(now, "  {said}").unwrap();
            }
        }
    }
    if std::env::var("WORDS_PRINT").is_ok() {
        println!("{now}");
    }
    for (n, (listed, now)) in LINES.lines().zip(now.lines()).enumerate() {
        assert_eq!(listed, now, "line {}", n + 1);
    }
    assert_eq!(LINES.lines().count(), now.lines().count());
}

/// The list has every fault that there is, but for what only completion or a
/// lack of memory gives, and the bounds that have tests of their own.
#[test]
fn the_list_has_every_fault_and_every_command() {
    let mut faults = HashSet::new();
    let mut commands = HashSet::new();
    for (table, line) in LINES.lines().filter_map(entry) {
        match read(&line, table) {
            Ok(all) => commands.extend(all.iter().map(|asked| asked.command.name)),
            Err(fault) => {
                assert!(line.get(fault.at.clone()).is_some(), "{line}");
                let name = format!("{:?}", fault.what);
                let name = name.split([' ', '(', '{']).next().unwrap().to_string();
                faults.insert(name);
            }
        }
    }
    for command in SHELL.commands {
        assert!(commands.contains(command.name), "{command:?}");
    }
    let mut faults: Vec<String> = faults.into_iter().collect();
    faults.sort();
    let every = [
        "Against",
        "BadName",
        "BehindQuote",
        "Caret",
        "Changes",
        "ColumnTwice",
        "Dash",
        "Digits",
        "Dots",
        "Elsewhere",
        "FilterFirst",
        "Kept",
        "LineEnd",
        "ManyArguments",
        "ManyCommands",
        "Missing",
        "Needless",
        "NoColumn",
        "NoCommand",
        "NoFilter",
        "NoNumber",
        "NoOption",
        "NoPipes",
        "NoTopic",
        "NoValue",
        "NotAlone",
        "NothingAfter",
        "NothingBefore",
        "OpenQuote",
        "PathAsName",
        "QuotedName",
        "Twice",
        "Unseen",
        "UnseenSingle",
        "Value",
        "Zero",
    ];
    assert_eq!(faults, every);
}
