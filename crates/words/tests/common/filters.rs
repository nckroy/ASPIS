// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Plain filters that work on whole lists of rows, and a way to run the real
//! ones. The fuzz target `words-line` has them too.

use std::cmp::Ordering;

use aspis_words::{
    check::{Asked, check},
    filter::{Chain, Stop},
    parse::parse,
    pipe::{End, Field, Put, Record, Taken},
    shell::SHELL,
    table::Column,
    written::word,
};
use unicode_segmentation::UnicodeSegmentation;

use super::Rng;

pub type Row = Vec<Vec<u8>>;

/// Rows as a command with two columns would write them.
pub fn record(row: &Row) -> Record {
    let line = check(&parse("pst -col name,note").unwrap(), &SHELL).unwrap();
    let of = |column: &Column| Field::Octets(&row[usize::from(column.name == "note")]);
    Record::row(&line[0].columns, of).unwrap()
}

/// Lets a chain work, with input and output as the turn of a die has it.
pub fn run(chain: &mut Chain, input: &[Record], end: End, rng: &mut Rng) -> (Vec<Record>, End) {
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

pub fn small(text: &[u8]) -> Vec<u8> {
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
pub trait Each {
    fn to_lowercase_each(&self) -> String;
}

impl Each for str {
    fn to_lowercase_each(&self) -> String {
        self.chars().map(|c| c.to_lowercase().to_string()).collect()
    }
}

/// The whole number that a text begins with, of any length: whether it is below
/// zero, and its digits.
#[derive(PartialEq, Eq)]
pub struct Whole(bool, String);

pub fn digits(text: &[u8]) -> Option<Whole> {
    let text: String = text.iter().map(|c| char::from(*c)).collect();
    let below = text.starts_with('-');
    let text = text.strip_prefix('-').unwrap_or(&text);
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    let short = digits.trim_start_matches('0');
    (!digits.is_empty()).then(|| Whole(below && !short.is_empty(), short.into()))
}

impl Ord for Whole {
    fn cmp(&self, other: &Self) -> Ordering {
        let size = |whole: &Self| (whole.1.len(), whole.1.clone());
        match (self.0, other.0) {
            (true, true) => size(other).cmp(&size(self)),
            (false, false) => size(self).cmp(&size(other)),
            (below, _) => {
                if below {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
        }
    }
}

impl PartialOrd for Whole {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// What a filter makes of whole rows, and whether they are all.
pub struct Plain {
    pub rows: Vec<Row>,
    pub end: End,
    pub stops: Vec<Stop>,
}

impl Plain {
    fn numbers(&mut self, numbers: &[usize]) {
        self.rows = vec![numbers.iter().map(|n| n.to_string().into_bytes()).collect()];
    }

    pub fn filter(&mut self, asked: &Asked, texts: &[Vec<u8>]) {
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
pub fn typed(text: &[u8]) -> String {
    let mut to = Vec::new();
    for octet in text {
        if b"%$?*[]{}@".contains(octet) {
            to.push(b'@');
        }
        to.push(*octet);
    }
    word(&to).unwrap()
}
