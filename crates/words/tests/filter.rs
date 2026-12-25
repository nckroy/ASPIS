// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `fpat`, `srf` and `flen`, against plain ones that work on whole lists of
//! rows: in chains, with inputs that are complete or cut, with one line at a
//! time or as many as fit, and with fields of any octets.

mod common;

use std::collections::HashSet;

use aspis_words::{
    check::{Asked, check},
    filter::{Chain, Filter, Stop, columns},
    limits::{ROW, SORTED, SORTED_LINES, STEP},
    parse::parse,
    pipe::{End, Pipe, Put, Record, Taken},
    shell::SHELL,
    table::{Holds, Place},
};
use common::{
    Rng,
    filters::{Plain, Row, record, run, typed},
    octets, runs,
};

fn line(text: &str) -> Vec<Asked> {
    let line = parse(text).unwrap_or_else(|fault| panic!("{text}: {fault}"));
    check(&line, &SHELL).unwrap_or_else(|fault| panic!("{text}: {fault}"))
}

/// One filter as it is typed, and the texts that it looks for.
fn some_filter(rng: &mut Rng, rows: &[Row]) -> (String, Vec<Vec<u8>>) {
    let mut options = Vec::new();
    let pick = |rng: &mut Rng, all: &[&'static str], options: &mut Vec<&'static str>| {
        for option in all {
            if rng.below(3) == 0 {
                options.push(*option);
            }
        }
    };
    match rng.below(3) {
        0 => {
            let sets: [&[&str]; 4] = [&["-i", "-l"], &["-x", "-i"], &["-a", "-l"], &["-c", "-a"]];
            let set = sets[rng.below(4)];
            pick(rng, set, &mut options);
            if rng.below(3) == 0 {
                options.push(["-rm 1", "-rm 3", "-rm 1000"][rng.below(3)]);
            }
            let texts: Vec<Vec<u8>> = (0..1 + rng.below(3))
                .map(|_| {
                    // A part of a row, or something else.
                    let field = match rng.below(4) {
                        0 => octets(rng, 2),
                        1 => b"a".to_vec(),
                        _ if rows.is_empty() => b"b".to_vec(),
                        _ => {
                            let row = rng.of(rows);
                            rng.of(row).clone()
                        }
                    };
                    let from = rng.below(field.len() + 1);
                    let to = from + rng.below((field.len() - from).min(6) + 1);
                    let mut text = field[from..to].to_vec();
                    text.retain(|c| *c != 0);
                    if text.is_empty() {
                        text = b"a".to_vec();
                    }
                    text
                })
                .collect();
            let words: Vec<String> = texts.iter().map(|text| typed(text)).collect();
            (
                format!("fpat {} {}", options.join(" "), words.join(" ")),
                texts,
            )
        }
        1 => {
            pick(rng, &["-r", "-f", "-num"], &mut options);
            (format!("srf {}", options.join(" ")), vec![])
        }
        _ => {
            pick(rng, &["-l", "-w", "-c"], &mut options);
            (format!("flen {}", options.join(" ")), vec![])
        }
    }
}

fn some_rows(rng: &mut Rng) -> Vec<Row> {
    let count = [0, 1, 5, 40, 3 * STEP][rng.below(5)];
    let field = |rng: &mut Rng| match rng.below(6) {
        0 => octets(rng, 6),
        1 => rng
            .of(&[
                "0",
                "7",
                "-7",
                "007",
                "-0",
                "12 x",
                "120",
                "-",
                "9".repeat(30).as_str(),
                "-9",
                &format!("-{}", "9".repeat(50)),
                &format!("00{}1", "9".repeat(50)),
            ])
            .as_bytes()
            .to_vec(),
        2 => rng
            .of(&["Σς", "İ", "ǅ", "STORAGE", "Storage", "ada@example.org"])
            .as_bytes()
            .to_vec(),
        _ => (0..rng.below(4)).map(|_| *rng.of(b"abAB @\0")).collect(),
    };
    (0..rng.below(count + 1))
        .map(|_| vec![field(rng), field(rng)])
        .collect()
}

#[test]
fn chains_do_what_plain_filters_do() {
    let mut reached = HashSet::new();
    for seed in 0..runs(4_000) {
        let rng = &mut Rng(seed);
        let rows = some_rows(rng);
        let end = [End::Complete, End::Complete, End::Cut][rng.below(3)];
        let input: Vec<Record> = rows.iter().map(record).collect();
        let mut plain = Plain {
            rows,
            end,
            stops: vec![],
        };

        let filters: Vec<_> = (0..rng.below(4))
            .map(|_| some_filter(rng, &plain.rows))
            .collect();
        let mut typed = "pst -col name,note".to_string();
        for (filter, _) in &filters {
            typed = format!("{typed} | {filter}");
        }
        let asked = line(&typed);
        for (asked, (_, texts)) in asked[1..].iter().zip(&filters) {
            plain.filter(asked, texts);
        }

        let mut chain = Chain::new(&asked).unwrap().unwrap();
        let (out, end) = run(&mut chain, &input, end, rng);
        assert_eq!(end, plain.end, "seed {seed}: {typed}");
        // The writer hands each row on as it came, so the same fields are the
        // same line.
        let fields: Vec<Row> = out
            .iter()
            .map(|r| {
                r.fields()
                    .map(|f| aspis_words::written::decoded(f).unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(fields, plain.rows, "seed {seed}: {typed}");
        // Each filter whose work was still wanted says how it ended.
        let early = asked[1..].iter().any(|asked| asked.has("rm"));
        if !early {
            let stops: Vec<Stop> = chain.stops().map(|(_, stop)| stop.unwrap()).collect();
            assert_eq!(stops, plain.stops, "seed {seed}: {typed}");
        }
        // And the screen knows which columns the lines have.
        let shown = columns(&asked).unwrap();
        for row in &fields {
            assert_eq!(shown.len(), row.len(), "seed {seed}: {typed}");
        }
        reached.insert((end == End::Cut, fields.len().min(2), filters.len()));
    }
    assert!(reached.len() >= 20, "{}", reached.len());
}

/// What a line's filters make of texts, each a row with one field.
fn filtered(typed: &str, rows: &[&str], end: End) -> (Vec<String>, End) {
    let asked = line(&format!("pst | {typed}"));
    let mut chain = Chain::new(&asked).unwrap().unwrap();
    let input: Vec<Record> = rows
        .iter()
        .map(|row| Record::text(row.as_bytes()).unwrap())
        .collect();
    let (out, end) = run(&mut chain, &input, end, &mut Rng(1));
    (out.iter().map(|r| r.as_str().to_string()).collect(), end)
}

/// Texts that begin again within themselves, where a reader can go wrong that
/// looks at each octet once.
#[test]
fn texts_of_two_letters() {
    let mut found = 0;
    for seed in 0..runs(4_000) {
        let rng = &mut Rng(seed);
        let some = |rng: &mut Rng, most: usize| -> String {
            (0..1 + rng.below(most))
                .map(|_| *rng.of(&['a', 'b']))
                .collect()
        };
        let (text, field) = (some(rng, 6), some(rng, 16));
        let (out, _) = filtered(&format!("fpat {text}"), &[&field], End::Complete);
        assert_eq!(out.len() == 1, field.contains(&text), "{text} in {field}");
        found += out.len();
    }
    assert!(found > 1_000, "{found}");
}

#[test]
fn examples() {
    let names = [
        "network-time",
        "storage",
        "Storage 2",
        "ada@example.org",
        "-",
    ];
    for (typed, out) in [
        ("fpat storage", &["storage"][..]),
        ("fpat -i STORAGE", &["storage", "Storage 2"]),
        ("fpat -x o", &["-"]),
        ("fpat -a e '-'", &["network-time"]),
        ("fpat -l o -rm 2", &["1\tnetwork-time", "2\tstorage"]),
        ("fpat -c o", &["4"]),
        ("fpat -c zzz", &["0"]),
        ("fpat zzz", &[]),
        // The plan's: the `@` of an address, in a pipe that has it as `@@`.
        ("fpat 'ada@@example.org'", &["ada@@example.org"]),
        ("fpat \"ada@@@@example.org\"", &["ada@@example.org"]),
        ("fpat ada@@@@example.org", &["ada@@example.org"]),
        (
            "srf",
            &[
                "-",
                "Storage 2",
                "ada@@example.org",
                "network-time",
                "storage",
            ],
        ),
        (
            "srf -f -r",
            &[
                "Storage 2",
                "storage",
                "network-time",
                "ada@@example.org",
                "-",
            ],
        ),
        ("flen", &["5\t6\t44"]),
        ("flen -c -l", &["5\t44"]),
        ("srf | fpat -rm 1 a", &["Storage 2"]),
        ("fpat a | flen -l", &["3"]),
    ] {
        let (lines, end) = filtered(typed, &names, End::Complete);
        assert_eq!(lines, out, "{typed}");
        assert_eq!(end, End::Complete);
    }
    let numbers = ["10 b", "9", "x", "-3", "09", "", "10 a", "-12"];
    let sorted = ["-12", "-3", "9", "09", "10 b", "10 a", "x", ""];
    assert_eq!(filtered("srf -num", &numbers, End::Complete).0, sorted);
    let backwards = ["x", "", "10 b", "10 a", "9", "09", "-3", "-12"];
    assert_eq!(
        filtered("srf -num -r", &numbers, End::Complete).0,
        backwards
    );
    // Characters as a person sees them.
    let seen = ["e\u{301}", "\u{1112}\u{1161}\u{11ab}", "\u{1f1f3}\u{1f1f1}"];
    assert_eq!(filtered("flen -c", &seen, End::Complete).0, ["3"]);
}

/// A number that is made from a part looks like the right one, so there is none.
#[test]
fn what_was_cut_isnt_counted_or_sorted() {
    let names = ["a", "b", "ab"];
    for (typed, out, stop) in [
        ("fpat a", &["a", "ab"][..], Stop::Done),
        ("fpat -c a", &[], Stop::InputCut),
        ("srf", &[], Stop::InputCut),
        ("flen", &[], Stop::InputCut),
        ("fpat a | flen -l", &[], Stop::InputCut),
        ("srf | fpat a", &[], Stop::Done),
    ] {
        let (lines, end) = filtered(typed, &names, End::Cut);
        assert_eq!(
            (lines.as_slice(), end),
            (
                &out.iter().map(|s| s.to_string()).collect::<Vec<_>>()[..],
                End::Cut
            ),
            "{typed}"
        );
        let asked = line(&format!("pst | {typed}"));
        let mut chain = Chain::new(&asked).unwrap().unwrap();
        chain.input().unwrap().finish(End::Cut);
        until_it_waits(&mut chain);
        assert_eq!(chain.stops().last().unwrap().1, Some(stop), "{typed}");
    }
    // Enough was found before the cut.
    assert_eq!(
        filtered("fpat -rm 1 a", &names, End::Cut),
        (vec!["a".into()], End::Complete)
    );
    assert_eq!(
        filtered("fpat -rm 2 -c a", &names, End::Cut),
        (vec!["2".into()], End::Complete)
    );
}

fn until_it_waits(chain: &mut Chain) {
    assert!((0..1_000).any(|_| !chain.step()), "it never waits");
}

/// `fpat -rm 1` tells the commands before it that they can end.
#[test]
fn whoever_has_enough_ends_the_others() {
    let asked = line("pst | fpat a | fpat -rm 1 b");
    let mut chain = Chain::new(&asked).unwrap().unwrap();
    let ab = Record::text(b"ab").unwrap();
    assert_eq!(chain.input().unwrap().put(&ab).unwrap(), Put::Taken);
    until_it_waits(&mut chain);
    assert!(chain.stops().all(|(_, stop)| stop == Some(Stop::Done)));
    assert_eq!(chain.input().unwrap().put(&ab).unwrap(), Put::Unread);
    let out = chain.output().unwrap();
    assert_eq!(out.take().unwrap(), Taken::Record(ab));
    assert_eq!(out.take().unwrap(), Taken::End(End::Complete));
}

/// `srf` keeps 1 MiB and 65,536 lines, says so past either, and hands nothing on.
#[test]
fn srf_has_an_end() {
    let try_with = |record: &Record, count: usize| {
        let mut srf = Filter::new(&line("pst | srf")[1]).unwrap().unwrap();
        let (mut from, mut to) = (Pipe::new(), Pipe::new());
        let mut left = count;
        for _ in 0..4 * SORTED_LINES {
            while left > 0 && from.put(record).unwrap() == Put::Taken {
                left -= 1;
            }
            if left == 0 {
                from.finish(End::Complete);
            }
            if let aspis_words::filter::Turn::Ended(stop) = srf.step(&mut from, &mut to) {
                return (stop, to.end());
            }
            while let Taken::Record(_) = to.take().unwrap() {}
        }
        panic!("no end");
    };
    let done = (Stop::Done, Some(End::Complete));
    let much = (Stop::Much, Some(End::Cut));
    let empty = Record::text(b"").unwrap();
    assert_eq!(try_with(&empty, SORTED_LINES), done);
    assert_eq!(try_with(&empty, SORTED_LINES + 1), much);
    let long = Record::text(&vec![b'x'; ROW - 1]).unwrap();
    assert_eq!(try_with(&long, SORTED / ROW), done);
    assert_eq!(try_with(&long, SORTED / ROW + 1), much);
}

/// No step does more than its share, whoever writes how much.
#[test]
fn a_step_is_bounded() {
    let asked = line("pst | fpat a");
    let mut find = Filter::new(&asked[1]).unwrap().unwrap();
    let (mut from, mut to) = (Pipe::new(), Pipe::new());
    let a = Record::text(b"a").unwrap();
    // More than a step takes, and all of it fits.
    for _ in 0..2 * STEP {
        assert_eq!(from.put(&a).unwrap(), Put::Taken);
    }
    find.step(&mut from, &mut to);
    let mut count = 0;
    while let Taken::Record(_) = to.take().unwrap() {
        count += 1;
    }
    assert_eq!(count, STEP);
}

/// Every command that may stand behind a `|` is one of these.
#[test]
fn every_filter_of_the_table_is_here() {
    for command in SHELL.commands {
        let filter = command.place == Place::Behind;
        let text = if command.name == "fpat" { "a" } else { "" };
        if filter {
            let asked = line(&format!("pst | {} {text}", command.name));
            assert!(Filter::new(&asked[1]).unwrap().is_some(), "{command:?}");
            assert!(Chain::new(&asked).unwrap().is_some());
        } else {
            assert!(!["fpat", "srf", "flen"].contains(&command.name));
        }
    }
    let own = columns(&line("date | fpat -l 2026")).unwrap();
    let holds: Vec<Holds> = own.iter().map(|column| column.holds).collect();
    assert_eq!(holds, [Holds::Number, Holds::Text]);
}
