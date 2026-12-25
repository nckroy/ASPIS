// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A transcript as a plain list of lines, each worked out from what was
//! written, character by character.

use aspis_pad::{
    clean::clean,
    limits::{LINE_NAMES, LINE_SPANS, LINE_TEXT, NAME},
    transcript::{Kind, Line, Span, Who},
};

use super::{Choose, boundaries, octets, text};

pub const KINDS: [Kind; 9] = [
    Kind::Plain,
    Kind::Dim,
    Kind::Strong,
    Kind::Heading,
    Kind::Warning,
    Kind::Error,
    Kind::Command,
    Kind::Path,
    Kind::Object,
];

/// A span that owns its text.
pub struct Said {
    pub text: Vec<u8>,
    pub kind: Kind,
    pub names: Option<Vec<u8>>,
}

pub fn spans(said: &[Said]) -> Vec<Span<'_>> {
    said.iter()
        .map(|s| Span {
            text: &s.text,
            kind: s.kind,
            names: s.names.as_deref(),
        })
        .collect()
}

/// A line of the model: its parts are where they begin, their text, what they
/// mean and what they name.
#[derive(Clone, Debug, PartialEq)]
pub struct Plain {
    pub key: u64,
    pub who: Who,
    pub text: String,
    pub entered: String,
    pub goes_on: bool,
    pub continues: bool,
    pub parts: Vec<(usize, String, Kind, Option<String>)>,
}

pub fn read(line: Line) -> Plain {
    Plain {
        key: line.key(),
        who: line.who(),
        text: line.text().into(),
        entered: line.entered().into(),
        goes_on: line.goes_on(),
        continues: line.continues(),
        parts: line
            .parts()
            .map(|p| (p.at, p.text.into(), p.kind, p.names.map(String::from)))
            .collect(),
    }
}

/// How the stored lines of one written line look: every character of it with
/// its span, cut into lines, and each line's characters joined to parts.
pub fn plain_lines(who: Who, said: &[Said], key: &mut u64) -> Vec<Plain> {
    let good = |name: &Option<Vec<u8>>| -> Option<String> {
        let name = String::from_utf8(name.clone()?).ok()?;
        let fits = !name.is_empty() && name.len() <= NAME;
        (fits && name.chars().all(|c| clean(c) == c)).then_some(name)
    };
    let mut rest: Vec<(char, usize)> = Vec::new();
    for (nth, span) in said.iter().enumerate() {
        let text = String::from_utf8_lossy(&span.text);
        rest.extend(text.chars().map(|c| (clean(c), nth)));
    }
    // The marks of the line that is being put together: a span and its name.
    let mut marks: Vec<(usize, Option<String>)> = Vec::new();
    // How many of its characters were looked at for the line before.
    let mut known = 0;
    let mut lines = Vec::new();
    loop {
        let mark = |marks: &mut Vec<(usize, Option<String>)>, nth: usize| {
            let there = marks.iter().any(|(n, _)| *n == nth);
            let name = good(&said[nth].names);
            if there || (said[nth].kind, &name) == (Kind::Plain, &None) || marks.len() == LINE_SPANS
            {
                return;
            }
            let long: usize = marks.iter().flat_map(|(_, n)| n).map(String::len).sum();
            let fits = |n: &String| long + n.len() <= LINE_NAMES;
            marks.push((nth, name.filter(fits)));
        };
        // The characters that this line looks at, one past its end at most.
        let mut octets = 0;
        let mut looked = 0;
        let mut last = None;
        for (c, nth) in &rest {
            // A span is marked when its first character comes, or never.
            if last != Some(*nth) && looked >= known {
                mark(&mut marks, *nth);
            }
            last = Some(*nth);
            octets += c.len_utf8();
            looked += 1;
            if octets > LINE_TEXT {
                break;
            }
        }
        let whole: String = rest.iter().map(|(c, _)| c).collect();
        let cut = if octets > LINE_TEXT {
            *boundaries(&whole)
                .iter()
                .rfind(|b| **b <= LINE_TEXT)
                .unwrap()
        } else {
            whole.len()
        };
        let text = &whole[..cut];
        let mut parts: Vec<(usize, String, Kind, Option<String>)> = Vec::new();
        let mut before = None;
        let mut taken = 0;
        for two in boundaries(text).windows(2) {
            let nth = rest[taken].1;
            taken += text[two[0]..two[1]].chars().count();
            let mark = marks.iter().find(|(n, _)| *n == nth);
            if before.is_some() && before == Some(mark.map(|m| m.0)) {
                parts.last_mut().unwrap().1 += &text[two[0]..two[1]];
            } else {
                parts.push((
                    two[0],
                    text[two[0]..two[1]].into(),
                    mark.map_or(Kind::Plain, |_| said[nth].kind),
                    mark.and_then(|m| m.1.clone()),
                ));
            }
            before = Some(mark.map(|m| m.0));
        }
        let prompt = rest[..taken]
            .iter()
            .filter(|(_, nth)| who == Who::Person && *nth == 0);
        let prompt: usize = prompt.map(|(c, _)| c.len_utf8()).sum();
        lines.push(Plain {
            key: *key,
            who,
            text: text.into(),
            entered: text[prompt..].into(),
            goes_on: cut < whole.len(),
            continues: !lines.is_empty(),
            parts,
        });
        *key += 1;
        if cut == whole.len() {
            return lines;
        }
        let past = rest[looked - 1].1;
        let seen: Vec<usize> = rest[taken..looked].iter().map(|(_, nth)| *nth).collect();
        rest.drain(..taken);
        known = looked - taken;
        marks.retain(|(nth, _)| seen.contains(nth));
        mark(&mut marks, past);
    }
}

pub fn some_name(rng: &mut impl Choose) -> Option<Vec<u8>> {
    match rng.below(12) {
        0 => Some(vec![b'x'; NAME + rng.below(2)]),
        1 => Some(octets(rng, 3)),
        2 => Some(Vec::new()),
        3 => Some(format!("/n{}", "é".repeat(rng.below(400))).into()),
        4..=6 => Some(text(rng, 3).into()),
        _ => None,
    }
}

pub fn some_line(rng: &mut impl Choose) -> Vec<Said> {
    let (most, pieces) = match rng.below(12) {
        0 => (3 * LINE_SPANS, 20),
        1 => (5, 2_500),
        _ => (5, 8),
    };
    (0..rng.below(most + 1))
        .map(|_| Said {
            text: octets(rng, pieces),
            kind: *rng.pick(&KINDS),
            names: some_name(rng),
        })
        .collect()
}
