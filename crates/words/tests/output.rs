// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The list of example output, `output.txt`: what a line gives on a node that
//! never was (`common/node.rs`), to the letter: on the screen, with `-tab`, and
//! after its filters. Some of its names and texts are written to deceive.
//!
//! `WORDS_PRINT=1 cargo test -p aspis-words --test output -- --nocapture` prints
//! the list as it would be now. Whoever changes it reads every line of the
//! difference.

mod common;

use aspis_words::{
    check::check,
    ending::{Why, Work, fault},
    letters::is_seen,
    parse::parse,
    pipe::End,
    shell::SHELL,
};
use common::node::{run, text};

const OUTPUT: &str = include_str!("output.txt");

/// What the pad has after this line: its text, then its messages. `cut $` says
/// that the first command's rows are cut short.
fn pad(typed: &str, end: End) -> Vec<String> {
    let out = match run(typed, b"", end) {
        Ok(out) => out,
        Err(no) => {
            let lines = fault("shell", &no).unwrap();
            return lines.iter().map(text).collect();
        }
    };
    let mut lines: Vec<String> = out.lines.iter().map(text).collect();
    for (command, stop) in out.stops {
        let report = Work::new(command, &[]).ends(Why::Filter(stop));
        lines.extend(report.lines.unwrap().iter().map(text));
    }
    lines
}

#[test]
fn every_line_gives_what_the_list_says() {
    let mut now = String::new();
    let mut lines = OUTPUT.lines().peekable();
    while let Some(line) = lines.next() {
        now += line;
        now.push('\n');
        let (end, typed) = match (line.strip_prefix("$ "), line.strip_prefix("cut $ ")) {
            (Some(typed), _) => (End::Complete, typed),
            (_, Some(typed)) => (End::Cut, typed),
            _ => continue,
        };
        while lines.next_if(|line| line.starts_with("  ")).is_some() {}
        for line in pad(typed, end) {
            // A tab is the one character that nobody sees, and only -tab has it.
            assert!(line.chars().all(|c| c == '\t' || is_seen(c)), "{line:?}");
            assert!(!line.contains('\t') || typed.contains("-tab"));
            now += &format!("  {}\n", line.replace('\t', "<tab>"));
        }
    }
    if std::env::var_os("WORDS_PRINT").is_some() {
        println!("{now}");
    }
    for (now, kept) in now.lines().zip(OUTPUT.lines()) {
        assert_eq!(now, kept);
    }
    assert_eq!(now, OUTPUT);
}

/// What `-tab` shows is what a filter gets: `fpat` with nothing to hold back
/// hands on the same lines.
#[test]
fn tab_shows_what_a_pipe_gets() {
    let mut lines = 0;
    for command in SHELL.commands {
        if command.prints.is_empty() {
            continue;
        }
        let word = if command.name == "obty" {
            "/services"
        } else {
            ""
        };
        let columns = command.prints[0].columns.iter().map(|column| column.name);
        let columns = columns.collect::<Vec<_>>().join(",");
        let line = format!("{} {word} -col {columns}", command.name);
        // The first form of its table, which an option asks for.
        let line = match command.prints[0].with {
            Some(option) => line.replace(" -col", &format!(" -{option} -col")),
            None => line,
        };
        let shown = run(&format!("{line} -tab"), b"", End::Complete)
            .unwrap()
            .lines;
        let asked = check(&parse(&line).unwrap(), &SHELL).unwrap();
        for shown in &shown {
            assert_eq!(shown.len(), 1);
            let fields = shown[0].text.split('\t').count();
            assert_eq!(fields, asked[0].columns.len());
        }
        lines += shown.len();
    }
    assert!(lines > 20);
}
