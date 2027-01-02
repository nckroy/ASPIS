// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `typed.txt`: what a person types, and exactly what the pad shows then. Its
//! head says how it is read.
//!
//! `TYPED_PRINT=1 cargo test -p aspis-commands --test typed -- --nocapture`
//! prints the file as it would be now. Whoever changes it reads every line of
//! the difference.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use aspis_interfaces::aspis::node::v1::types::State;
use aspis_session::testing::Fault;
use aspis_words::{
    ending::{Changed, Ending},
    shell::SHELL,
    table::Place,
};
use common::{stand_in::Instead, town::Town};

const TYPED: &str = include_str!("typed.txt");
/// Of an answer that makes no sense to the caller's own runtime.
const UNREAD: &str = "- One of the two couldn't read what the other sent.";

/// What can't be seen in a file is written as Rust does.
fn escaped(text: &str) -> String {
    let mut to = String::new();
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}') {
            write!(to, "\\u{{{:x}}}", c as u32).unwrap();
        } else {
            to.push(c);
        }
    }
    to
}

fn ending(ending: &Ending) -> String {
    let changed = match ending.changed {
        Changed::No => "",
        Changed::Yes => ", changed",
        Changed::Unknown => ", nobody knows whether changed",
    };
    format!("{}{changed}", ending.severity.word())
}

/// One word of a `!` line, and what it does to the town.
fn arrange(town: &mut Town, directory: &mut String, text: &str) {
    let mut words = text.split(' ');
    let what = words.next().unwrap();
    let rest: Vec<&str> = words.collect();
    let mut stand = town.stand.borrow_mut();
    match (what, &rest[..]) {
        ("wd", [path]) => *directory = path.to_string(),
        ("clock", ["unset"]) => (stand.state, stand.now) = (State::UNSET, None),
        ("clock", ["unsure"]) => stand.state = State::UNSYNCHRONIZED,
        ("clock", ["alone"]) => stand.state = State::HOLDOVER,
        ("lost", [n]) => stand.lost = n.parse().unwrap(),
        ("under-way", []) => stand.under_way = true,
        ("fonts", words) => assert!(stand.fonts.arrange(&words.join(" ")), "{text}"),
        ("forbids", []) => {
            stand.instead = Some(Instead::Forbids);
            drop(stand);
            town.hands.may_no_names = true;
        }
        ("fails", []) => stand.instead = Some(Instead::Fails),
        ("circles", []) => stand.instead = Some(Instead::Circles),
        ("no-answer", []) => stand.instead = Some(Instead::NoAnswer),
        ("silent", ["names"]) => {
            drop(stand);
            town.silence(true);
        }
        ("silent", ["node"]) => {
            drop(stand);
            town.silence(false);
        }
        ("rounds", [n]) => {
            drop(stand);
            town.hands.rounds = n.parse().unwrap();
        }
        ("call", [n, how]) => {
            let fault = match *how {
                "unanswered" => Fault::TimeOutAfter,
                "ends" => Fault::Exit,
                "unreadable" => Fault::Unreadable,
                other => panic!("{other}"),
            };
            drop(stand);
            town.at_call(n.parse::<usize>().unwrap() - 1, move || Some(fault));
        }
        ("stop", [n]) => {
            drop(stand);
            let stopped = town.hands.stopped.clone();
            town.at_call(n.parse::<usize>().unwrap() - 1, move || {
                stopped.set(true);
                Some(Fault::CancelAfter)
            });
        }
        _ => panic!("no such arrangement: {text}"),
    }
}

#[test]
fn every_typed_line_shows_exactly_this() {
    let mut now = String::new();
    let mut town = Town::new();
    let mut directory = String::from("/");
    let mut lines = TYPED.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with("  ") || line.starts_with("= ") {
            // What came of a line, which is worked out anew.
            continue;
        }
        writeln!(now, "{line}").unwrap();
        if line.starts_with("== ") {
            town = Town::new();
            directory = "/".into();
        } else if let Some(text) = line.strip_prefix("! ") {
            arrange(&mut town, &mut directory, text);
        } else if let Some(text) = line.strip_prefix("$ ") {
            while let Some(answer) = lines.peek().and_then(|l| l.strip_prefix("< ")) {
                writeln!(now, "< {answer}").unwrap();
                town.hands.answers.push_back(answer.into());
                lines.next();
            }
            let ended = town.enter_in(&directory, text);
            for line in town.said() {
                writeln!(now, "  {}", escaped(&line)).unwrap();
            }
            let each: Vec<String> = ended.each.iter().map(|told| ending(&told.ending)).collect();
            writeln!(now, "= {}", each.join(" | ")).unwrap();
        } else {
            assert!(line.is_empty() || line.starts_with('#'), "{line}");
        }
    }
    if std::env::var_os("TYPED_PRINT").is_some() {
        println!("{now}");
        return;
    }
    for (n, (now, then)) in now.lines().zip(TYPED.lines()).enumerate() {
        assert_eq!(now, then, "line {}", n + 1);
    }
    assert_eq!(now, TYPED);
}

/// The file has each command, by its exact words, on a server that refuses, that
/// fails, that never answers and that ends in the middle.
#[test]
fn each_command_is_there_with_each_failure() {
    let mut seen: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for line in TYPED.lines().filter(|line| line.starts_with("  ?")) {
        let Some((_, rest)) = line.split_once("? (") else {
            continue;
        };
        let (command, rest) = rest.split_once(')').unwrap();
        let how = if rest.contains("- No answer came in time.") {
            "never answers"
        } else if rest.contains("- No answer came.") {
            "ends"
        } else if rest.contains("- Something went wrong in the server.") || rest.contains(UNREAD) {
            "fails"
        } else if rest.ends_with("(aspis.rpc)") || rest.ends_with("(aspis.directory)") {
            "refuses"
        } else {
            continue;
        };
        seen.entry(command).or_default().insert(how);
    }
    let commands = SHELL.commands.iter().filter(|c| c.place == Place::First);
    let ours = commands.filter(|c| !["wd", "help", "stcode", "lo"].contains(&c.name));
    for command in ours {
        let seen = seen.remove(command.name).unwrap_or_default();
        let all = ["ends", "fails", "never answers", "refuses"];
        assert_eq!(seen, all.into(), "{}", command.name);
    }
}
