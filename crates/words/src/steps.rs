// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much work a line and a filter make, **counted and not timed**: how often a reader
//! looks at a character. For tests alone.

use core::cell::Cell;
use std::{format, string::String, thread_local, vec::Vec};

use crate::{
    check::check,
    complete::{Choice, put, under},
    fault::What,
    filter::Chain,
    limits::{LINE, WORDS},
    parse::{parse, parse_cut},
    pipe::{End, Put, Record, Taken},
    shell::SHELL,
    written::{decoded, written},
};

thread_local! {
    static STEPS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn count() {
    STEPS.with(|steps| steps.set(steps.get() + 1));
}

pub(crate) fn of<T>(what: impl FnOnce() -> T) -> usize {
    STEPS.with(|steps| steps.set(0));
    drop(what());
    STEPS.with(Cell::get)
}

/// Texts of which a careless reader goes over the same part again and again.
fn hostile() -> Vec<(&'static str, String)> {
    [
        "a",
        " ",
        "@",
        "@@",
        "@:0a",
        "'",
        "\"",
        "@\"",
        ".",
        ".../",
        "@.../",
        "a/",
        "-1",
        "-",
        "#",
        "\u{600}",
        "\u{301}",
        "\u{1f1e6}",
        "\u{10ffff}",
        "|",
        "a|",
        "é ",
        "\u{202e}",
    ]
    .into_iter()
    .flat_map(|part| {
        ["", "x ", "x '", "x \"", "x #", "x -"]
            .map(|before| (part, format!("{before}{}", part.repeat(LINE * 2))))
    })
    .collect()
}

/// The line at half its bound and at the whole one.
fn cut(line: &str, to: usize) -> &str {
    let end = line.char_indices().nth(to).map_or(line.len(), |(at, _)| at);
    &line[..end]
}

#[test]
fn a_line_is_read_once() {
    for (part, line) in hostile() {
        for to in [LINE / 2, LINE] {
            let steps = of(|| parse(cut(&line, to)));
            // Each character, and a few times more at each word.
            assert!(steps <= 2 * to + 200, "{part:?}: {steps} for {to}");
        }
    }
}

/// A line past its bound costs no more than one that is at it.
#[test]
fn a_line_that_is_too_long_isnt_read() {
    for (part, line) in hostile() {
        assert_eq!(of(|| parse(&line)), 0, "{part:?}");
    }
}

/// What the writer and the reader of a field ask of each character.
#[test]
fn a_field_is_written_and_read_once() {
    for (part, line) in hostile() {
        for to in [LINE / 2, LINE] {
            let text = cut(&line, to);
            let steps = of(|| {
                let field = written(text.as_bytes()).unwrap();
                assert_eq!(decoded(&field).unwrap(), text.as_bytes());
            });
            // Up to four octets for a character, and each is read again.
            assert!(steps <= 6 * to + 10, "{part:?}: {steps} for {to}");
        }
    }
}

/// The check and Tab go through a line's words a fixed number of times, whatever
/// stands in them. **Twice the line is twice the work,** and never four times.
#[test]
fn a_line_is_checked_and_completed_once() {
    // A line has 64 words at most, and one word can hold many columns.
    let short = WORDS / 2 - 2;
    for (before, part, count) in [
        ("ld ", "a ", short),
        ("ld ", "-c ", short),
        ("logs ", "-x ", short),
        ("logs ", "-last 5 ", short / 2),
        ("logs ", "-last 5 -r 2 ", short / 4),
        ("ld -col ", "name,", LINE / 11),
        ("ld -col ", ",", LINE / 3),
        ("fpat '", "%", LINE / 3),
        ("fpat ", "a@@%", LINE / 11),
        ("dll ", "a/", LINE / 5),
    ] {
        for more in ["", " ", " -"] {
            let work = |count: usize| {
                let line = format!("{before}{}{more}", part.repeat(count));
                assert!(!matches!(
                    parse_cut(&line).map_err(|fault| fault.what),
                    Err(What::LongLine | What::ManyWords)
                ));
                let checked = of(|| parse(&line).map(|line| check(&line, &SHELL)));
                (checked, of(|| under(&line, line.len(), &SHELL)))
            };
            let (once, twice) = (work(count), work(2 * count));
            let line = format!("{before}{part}{more}");
            assert!(twice.0 <= 2 * once.0 + 10, "{line}: {once:?} {twice:?}");
            assert!(twice.1 <= 2 * once.1 + 10, "{line}: {once:?} {twice:?}");
        }
    }
}

/// Only the choices that are shown are written.
#[test]
fn choices_cost_what_is_shown() {
    let names: Vec<String> = (0..4_000).map(|n| format!("n@{n:05}")).collect();
    let work = |count: usize| {
        let names = names.iter().take(count);
        let choices: Vec<Choice<'_>> = names
            .map(|name| Choice {
                name: name.as_bytes(),
                is_directory: false,
            })
            .collect();
        let under = under("ld ", 3, &SHELL).unwrap().unwrap();
        of(|| put("ld ", &under, &choices))
    };
    assert!(work(200) < 200 * 40, "{}", work(200));
    assert_eq!(work(2_000), work(4_000));
}

/// The steps of a line's filters for these lines.
fn filtering(typed: &str, lines: &[String]) -> usize {
    let line = check(&parse(typed).unwrap(), &SHELL).unwrap();
    let mut chain = Chain::new(&line).unwrap().unwrap();
    let lines: Vec<Record> = lines
        .iter()
        .map(|line| Record::text(line.as_bytes()).unwrap())
        .collect();
    of(|| {
        let mut lines = lines.iter().peekable();
        for _ in 0..1_000_000 {
            while let Some(line) = lines.peek()
                && chain.input().unwrap().put(line).unwrap() == Put::Taken
            {
                lines.next();
            }
            if lines.peek().is_none() {
                chain.input().unwrap().finish(End::Complete);
            }
            chain.step();
            while let Taken::Record(_) = chain.output().unwrap().take().unwrap() {}
            if chain.output().unwrap().end().is_some() {
                return;
            }
        }
        panic!("{typed} has no end");
    })
}

/// A text is looked for in one pass, whatever it is and whatever the line is:
/// also one of which nearly all is there, again and again.
#[test]
fn a_text_is_found_in_one_pass() {
    let half = LINE / 2 - 100;
    for (sought, line) in [
        ("x".into(), "a".repeat(2 * half)),
        ("a".repeat(half) + "b", "a".repeat(2 * half)),
        (format!("b{}", "a".repeat(half)), "a".repeat(2 * half)),
        ("ab".repeat(half / 2) + "x", "ab".repeat(half)),
        (
            "a".repeat(half / 2) + "b",
            ("a".repeat(half / 2 - 1) + "c").repeat(4),
        ),
        ("ä".repeat(half) + "b", "Ä".repeat(2 * half)),
    ] {
        let lines = std::vec![line.clone(); 100];
        for option in ["", "-i ", "-x "] {
            let steps = filtering(&format!("ld | fpat {option}{sought}"), &lines);
            // Each octet is read, made small, and looked at twice at most.
            let octets = 100 * line.len() + 2 * sought.len();
            assert!(
                steps <= 5 * octets,
                "{option}{}: {steps} {octets}",
                &sought[..2]
            );
        }
    }
}

/// Lines in an order that is bad for a careless sort, all with the same long
/// beginning.
#[test]
fn a_sort_has_few_comparisons() {
    let count = 4_096;
    let orders: [&dyn Fn(usize) -> usize; 6] = [
        &|n| n,
        &|n| count - n,
        &|_| 0,
        &|n| n % 2,
        &|n| n.min(count - n),
        &|n| n * 2_654_435_761 % 4_093,
    ];
    let long = "a".repeat(40);
    for (n, order) in orders.iter().enumerate() {
        let lines: Vec<String> = (0..count)
            .map(|n| format!("{long}{:05}", order(n)))
            .collect();
        for option in ["", "-r", "-f", "-num"] {
            let steps = filtering(&format!("ld | srf {option}"), &lines);
            // Three times as many comparisons as it needs, and two steps for each
            // octet of both lines.
            let most = 3 * count * 12 * 4 * 48;
            assert!(steps <= most, "order {n} {option}: {steps} {most}");
        }
    }
}
