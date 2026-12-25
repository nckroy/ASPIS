// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Times and sizes, for a person to read. **Nothing here can fail for being
//! slow:** the bounds that hold are counted, in `src/steps`. Run it by itself:
//!
//! `cargo test --release -p aspis-words --test measure -- --ignored --nocapture`

mod common;

use std::{hint::black_box, mem::size_of_val, time::Instant};

use aspis_words::{
    check::check,
    complete::under,
    filter::Chain,
    help::{CALLS, ERRORS, ITEMS, help, list},
    limits::{LINE, SORTED, WORDS},
    parse::parse,
    pipe::{End, Put, Record, Taken},
    shell::SHELL,
    table::{Command, Means},
};
use common::Rng;

/// The best of several times, in microseconds.
fn best<T>(mut what: impl FnMut() -> T) -> f64 {
    let once = |_| {
        let start = Instant::now();
        black_box(what());
        start.elapsed().as_secs_f64() * 1e6
    };
    (0..20).map(once).fold(f64::INFINITY, f64::min)
}

#[test]
#[ignore = "prints times: run it by name, in a release build"]
fn times_of_the_longest_line() {
    let wide = |part: &str, before: &str| {
        let each = part.chars().count();
        before.to_string() + &part.repeat((LINE - before.len() - 1) / each)
    };
    // Words of the length that makes as many of them as a line can have.
    let word = "a".repeat(LINE / WORDS - 2) + " ";
    for (what, line) in [
        ("one word", wide("a", "ld ")),
        ("64 words", "ld ".to_string() + &word.repeat(WORDS - 1)),
        ("escapes", wide("@:0a", "ld \"") + "\""),
        ("wide characters", wide("字", "ld ")),
        ("columns", wide("name,", "ld -col ")),
        ("a path", wide("a/", "ld ")),
    ] {
        let line = line.trim_end();
        let end = line.len();
        println!(
            "{what:16} {:5} characters: parse {:5.0} us, and check {:5.0} us, complete {:5.0} us",
            line.chars().count(),
            best(|| parse(line)),
            best(|| parse(line).map(|line| check(&line, &SHELL))),
            best(|| under(line, end, &SHELL)),
        );
    }
}

#[test]
#[ignore = "prints times: run it by name, in a release build"]
fn times_of_a_mebibyte() {
    let rng = &mut Rng(1);
    let mut lines = Vec::new();
    let mut octets = 0;
    while octets < SORTED - 100 {
        let word = |rng: &mut Rng| -> String {
            let letter = |_| char::from(b'a' + rng.below(26) as u8);
            (0..8).map(letter).collect()
        };
        let words: Vec<String> = (0..6).map(|_| word(rng)).collect();
        let text = format!("{} Ada@example.org {}", rng.below(100_000), words.join(" "));
        let line = Record::text(text.as_bytes()).unwrap();
        octets += line.as_str().len() + 1;
        lines.push(line);
    }
    println!("{} lines, {octets} octets", lines.len());
    for typed in [
        "fpat ada",
        "fpat -i 'ada@@example.org'",
        "fpat -x -l running",
        "fpat -c aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
        "srf",
        "srf -f",
        "srf -num -r",
        "flen",
        "fpat -i a | srf | flen",
    ] {
        let asked = check(&parse(&format!("ld | {typed}")).unwrap(), &SHELL).unwrap();
        let mut out = 0;
        let time = best(|| {
            out = 0;
            let mut chain = Chain::new(&asked).unwrap().unwrap();
            let mut next = lines.iter().peekable();
            for turn in 0.. {
                assert!(turn < 1_000_000, "{typed} has no end");
                let into = chain.input().unwrap();
                while let Some(line) = next.peek()
                    && into.put(line).unwrap() == Put::Taken
                {
                    next.next();
                }
                if next.peek().is_none() {
                    into.finish(End::Complete);
                }
                chain.step();
                loop {
                    match chain.output().unwrap().take().unwrap() {
                        Taken::Record(_) => out += 1,
                        Taken::Waits => break,
                        Taken::End(_) => return,
                    }
                }
            }
        });
        println!("{typed:42} {:6.1} ms, {out} lines", time / 1_000.0);
    }
}

/// The longest time for which nobody can stop a line: the slowest single step of
/// a sort, with as many lines as it takes, all of which begin alike.
#[test]
#[ignore = "prints times: run it by name, in a release build"]
fn the_slowest_step() {
    let short = (0..60_000).map(|n| format!("aaaaaaaaaa{:05}", n * 7_919 % 60_000));
    let long = (0..127).map(|n| format!("{}{:05}", "a".repeat(8_000), n * 31 % 127));
    let sets: [(&str, Vec<String>); 2] = [("short", short.collect()), ("long", long.collect())];
    for (what, lines) in &sets {
        let lines: Vec<Record> = lines
            .iter()
            .map(|line| Record::text(line.as_bytes()).unwrap())
            .collect();
        for typed in ["srf", "srf -f", "srf -num"] {
            let asked = check(&parse(&format!("ld | {typed}")).unwrap(), &SHELL).unwrap();
            let mut chain = Chain::new(&asked).unwrap().unwrap();
            let mut next = lines.iter().peekable();
            let (mut slowest, mut all, mut out) = (0.0_f64, 0.0, 0);
            for turn in 0.. {
                assert!(turn < 1_000_000, "{typed} has no end");
                let into = chain.input().unwrap();
                while let Some(line) = next.peek()
                    && into.put(line).unwrap() == Put::Taken
                {
                    next.next();
                }
                if next.peek().is_none() {
                    into.finish(End::Complete);
                }
                let start = Instant::now();
                chain.step();
                let took = start.elapsed().as_secs_f64() * 1e3;
                (slowest, all) = (slowest.max(took), all + took);
                let output = chain.output().unwrap();
                while let Taken::Record(_) = output.take().unwrap() {
                    out += 1;
                }
                if output.end().is_some() {
                    break;
                }
            }
            assert_eq!(out, lines.len());
            println!("{what:6} {typed:9} slowest step {slowest:6.2} ms of {all:7.1} ms");
        }
    }
}

/// The octets of a row's texts, which a program has once each at most.
fn texts(command: &Command) -> usize {
    let options = command.options.iter();
    let columns = command.prints.iter().flat_map(|rows| rows.columns);
    command.name.len()
        + command.does.len()
        + options.map(|o| o.name.len() + o.does.len()).sum::<usize>()
        + command.examples.iter().map(|e| e.len()).sum::<usize>()
        + columns
            .map(|column| {
                column.name.len()
                    + match column.means {
                        Means::Words(text) | Means::Until(_, text) => text.len(),
                        Means::Item(_) => 0,
                    }
            })
            .sum::<usize>()
}

#[test]
#[ignore = "prints sizes: run it by name"]
fn sizes() {
    let commands = SHELL.commands;
    let rows: usize = commands
        .iter()
        .map(|command| {
            let columns = command.prints.iter().map(|rows| size_of_val(rows.columns));
            size_of_val(command)
                + size_of_val(command.options)
                + size_of_val(command.prints)
                + size_of_val(command.arguments.each)
                + size_of_val(command.calls)
                + size_of_val(command.examples)
                + columns.sum::<usize>()
        })
        .sum();
    let words: usize = commands.iter().map(texts).sum();
    let items = ITEMS.iter().map(|(name, text)| name.len() + text.len());
    let errors = ERRORS.iter().map(|e| e.name.len() + e.says.len());
    let calls = CALLS.iter().map(|(name, all)| name.len() + 2 * all.len());
    let built = size_of_val(ITEMS) + size_of_val(ERRORS) + size_of_val(CALLS);
    let built = built + items.sum::<usize>() + errors.sum::<usize>() + calls.sum::<usize>();
    println!(
        "{} commands: {rows} octets of rows, {words} of texts",
        commands.len()
    );
    println!(
        "from the interfaces: {built} octets, {} errors",
        ERRORS.len()
    );

    let pages = commands.iter().map(|command| help(command).unwrap());
    let longest = pages.map(|page| page.len()).max().unwrap();
    println!(
        "the longest help: {longest} lines, the list {}",
        list(&SHELL).unwrap().len()
    );
}
