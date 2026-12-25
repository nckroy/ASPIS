// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much work a line makes, **counted and not timed**: how often a reader
//! looks at a character. For tests alone.

use core::cell::Cell;
use std::{format, string::String, thread_local, vec::Vec};

use crate::{
    limits::LINE,
    parse::parse,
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
