// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `fpat`, `srf` and `flen`, against plain ones that work on whole lists of
//! rows: in chains, with inputs that are complete or cut, with one line at a
//! time or as many as fit, and with fields of any octets.

mod common;

use std::{cmp::Ordering, collections::HashSet};

use aspis_words::{
    check::{Asked, check},
    filter::{Chain, Filter, Stop, columns},
    limits::{ROW, SORTED, SORTED_LINES, STEP},
    parse::parse,
    pipe::{End, Field, Pipe, Put, Record, Taken},
    shell::SHELL,
    table::{Holds, Place},
    written::word,
};
use common::{Rng, octets, runs};
use unicode_segmentation::UnicodeSegmentation;

type Row = Vec<Vec<u8>>;

fn line(text: &str) -> Vec<Asked> {
    let line = parse(text).unwrap_or_else(|fault| panic!("{text}: {fault}"));
    check(&line, &SHELL).unwrap_or_else(|fault| panic!("{text}: {fault}"))
}

/// Rows as a command with two columns would write them.
fn record(row: &Row) -> Record {
    let asked = &line("pst -col name,note")[0];
    let of = |column: &aspis_words::table::Column| {
        Field::Octets(&row[usize::from(column.name == "note")])
    };
    Record::row(&asked.columns, of).unwrap()
}

/// Lets a chain work, with input and output as the turn of a die has it.
fn run(chain: &mut Chain, input: &[Record], end: End, rng: &mut Rng) -> (Vec<Record>, End) {
    let mut out = Vec::new();
    let mut next = input.iter().peekable();
    // A step without work is a wait for one of these two, so this has an end.
    for _ in 0..200 * (input.len() + 100) {
        for _ in 0..[0, 1, 1_000][rng.below(3)] {
            let into = chain.input().unwrap();
            let Some(record) = next.peek() else {
                into.finish(end);
                break;
            };
            match into.put(record).unwrap() {
                Put::Taken => drop(next.next()),
                Put::Full => break,
                Put::Unread => next = [].iter().peekable(),
            }
        }
        for _ in 0..rng.below(3) {
            chain.step();
        }
        for _ in 0..[0, 1, 1_000][rng.below(3)] {
            match chain.output().unwrap().take().unwrap() {
                Taken::Record(record) => out.push(record),
                Taken::Waits => break,
                Taken::End(end) => return (out, end),
            }
        }
    }
    panic!("the chain stands still");
}

// ---- The plain filters -----------------------------------------------------

fn small(text: &[u8]) -> Vec<u8> {
    let chunks = text.utf8_chunks();
    chunks
        .flat_map(|chunk| {
            [
                chunk.valid().to_lowercase_each().into_bytes(),
                chunk.invalid().to_vec(),
            ]
        })
        .flatten()
        .collect()
}

/// `str::to_lowercase` looks at the word that a sigma ends, and the filters
/// don't.
trait Each {
    fn to_lowercase_each(&self) -> String;
}

impl Each for str {
    fn to_lowercase_each(&self) -> String {
        self.chars().map(|c| c.to_lowercase().to_string()).collect()
    }
}

fn digits(text: &[u8]) -> Option<i128> {
    let text: String = text.iter().map(|c| char::from(*c)).collect();
    let sign = usize::from(text.starts_with('-'));
    let end = text[sign..].find(|c: char| !c.is_ascii_digit());
    let end = end.map_or(text.len(), |end| end + sign);
    text[..end].parse().ok()
}

/// What a filter makes of whole rows, and whether they are all.
struct Plain {
    rows: Vec<Row>,
    end: End,
    stops: Vec<Stop>,
}

impl Plain {
    fn numbers(&mut self, numbers: &[usize]) {
        self.rows = vec![numbers.iter().map(|n| n.to_string().into_bytes()).collect()];
    }

    fn filter(&mut self, asked: &Asked, texts: &[Vec<u8>]) {
        let mut stop = Stop::Done;
        let whole = self.end == End::Complete;
        match asked.command.name {
            "fpat" => {
                let fold = |text: &[u8]| {
                    if asked.has("i") {
                        small(text)
                    } else {
                        text.to_vec()
                    }
                };
                let has = |row: &Row, text: &Vec<u8>| {
                    let text = fold(text);
                    let within =
                        |field: &Vec<u8>| fold(field).windows(text.len()).any(|part| part == text);
                    row.iter().any(within)
                };
                let mut found = Vec::new();
                let most = asked.number("rm").unwrap_or(i64::MAX) as usize;
                for (n, row) in self.rows.iter().enumerate() {
                    let fits = if asked.has("x") {
                        !texts.iter().any(|text| has(row, text))
                    } else if asked.has("a") {
                        texts.iter().all(|text| has(row, text))
                    } else {
                        texts.iter().any(|text| has(row, text))
                    };
                    if fits && found.len() < most {
                        let mut row = row.clone();
                        if asked.has("l") {
                            row.insert(0, (n + 1).to_string().into_bytes());
                        }
                        found.push(row);
                    }
                }
                // With enough of them it doesn't matter that more were cut off.
                if found.len() == most {
                    self.end = End::Complete;
                }
                if asked.has("c") {
                    if self.end == End::Complete {
                        self.numbers(&[found.len()]);
                    } else {
                        self.rows.clear();
                        stop = Stop::InputCut;
                    }
                } else {
                    self.rows = found;
                }
            }
            _ if !whole => {
                self.rows.clear();
                stop = Stop::InputCut;
            }
            "srf" => {
                let order = |a: &Row, b: &Row| {
                    let order = if asked.has("num") {
                        match (digits(&a[0]), digits(&b[0])) {
                            (Some(a), Some(b)) => a.cmp(&b),
                            (Some(_), None) => Ordering::Less,
                            (None, Some(_)) => Ordering::Greater,
                            (None, None) => Ordering::Equal,
                        }
                    } else if asked.has("f") {
                        let small = |row: &Row| row.iter().map(|f| small(f)).collect::<Row>();
                        small(a).cmp(&small(b))
                    } else {
                        a.cmp(b)
                    };
                    if asked.has("r") {
                        order.reverse()
                    } else {
                        order
                    }
                };
                // The library's is stable.
                self.rows.sort_by(order);
            }
            "flen" => {
                let mut counts = [self.rows.len(), 0, 0];
                for field in self.rows.iter().flatten() {
                    // An octet that is no character becomes one that joins nothing.
                    let mut text = String::new();
                    for chunk in field.utf8_chunks() {
                        text += chunk.valid();
                        chunk.invalid().iter().for_each(|_| text += "\u{1}");
                    }
                    counts[1] += text.split_whitespace().count();
                    counts[2] += text.graphemes(true).count();
                }
                let any = ["l", "w", "c"].iter().any(|o| asked.has(o));
                let shown: Vec<usize> = ["l", "w", "c"]
                    .iter()
                    .zip(counts)
                    .filter_map(|(o, n)| (!any || asked.has(o)).then_some(n))
                    .collect();
                self.numbers(&shown);
            }
            name => panic!("{name}"),
        }
        self.stops.push(stop);
    }
}

/// A text for `fpat`, as it is typed.
fn typed(text: &[u8]) -> String {
    let mut to = Vec::new();
    for octet in text {
        if b"%$?*[]{}@".contains(octet) {
            to.push(b'@');
        }
        to.push(*octet);
    }
    word(&to).unwrap()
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
        while chain.step() {}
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

/// `fpat -rm 1` tells the commands before it that they can end.
#[test]
fn whoever_has_enough_ends_the_others() {
    let asked = line("pst | fpat a | fpat -rm 1 b");
    let mut chain = Chain::new(&asked).unwrap().unwrap();
    let ab = Record::text(b"ab").unwrap();
    assert_eq!(chain.input().unwrap().put(&ab).unwrap(), Put::Taken);
    while chain.step() {}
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
    while from.put(&a).unwrap() == Put::Taken {}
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
