// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A slow and plain reader of lines, written from the rules' text alone, and
//! what it says of a line beside what the parser says. The fuzz target
//! `words-line` has it too.

use std::ops::Range;

use aspis_words::{
    fault::What,
    letters::is_seen,
    parse::{Kind, Quote, Typed, Word, parse},
};

pub type Said = (Vec<u8>, Kind, Option<Quote>, Range<usize>);

/// Characters with their places. It copies its rest at every step.
pub struct Plain {
    rest: Vec<(usize, char)>,
    end: usize,
}

pub const KEPT: &str = ";&()<>*?%[]{}=^!~$\\`";

impl Plain {
    fn at(&self) -> usize {
        self.rest.first().map_or(self.end, |(at, _)| *at)
    }

    fn text(&self) -> String {
        self.rest.iter().map(|(_, c)| *c).collect()
    }

    fn drop(&mut self, n: usize) {
        self.rest = self.rest[n..].to_vec();
    }

    /// Up to the first character that isn't in `of`, as a place.
    fn after(&self, n: usize) -> usize {
        self.rest.get(n).map_or(self.end, |(at, _)| *at)
    }

    /// `@:` and what follows.
    fn escape(&self) -> Result<u8, (What, Range<usize>)> {
        let text = self.text();
        let digits: String = text[2..]
            .chars()
            .take(2)
            .take_while(|c| "0123456789abcdef".contains(*c))
            .collect();
        if digits.len() < 2 {
            let end = self.after(2 + digits.len());
            return Err((What::Digits, self.at()..end));
        }
        let octet = u8::from_str_radix(&digits, 16).unwrap();
        let four = self.at()..self.after(4);
        match octet {
            0 => Err((What::Zero, four)),
            b' '..=b'~' => {
                let c = char::from(octet);
                Err((What::Needless(c, "@\"^".contains(c)), four))
            }
            _ => Ok(octet),
        }
    }

    /// An `@` that is one, with a character behind it that nobody sees.
    fn unseen_behind(&self) -> Option<(What, Range<usize>)> {
        match self.rest[..] {
            [(at, '@'), (_, c), ..] if !is_seen(c) => Some((What::Unseen(c), at..self.after(2))),
            _ => None,
        }
    }

    fn word(&mut self) -> Result<Said, (What, Range<usize>)> {
        let from = self.at();
        let mut said = Vec::new();
        let mut typed = String::new();
        let first = self.rest[0].1;
        if first == '\'' || first == '"' {
            let quote = if first == '\'' {
                Quote::Single
            } else {
                Quote::Double
            };
            self.drop(1);
            loop {
                let Some((at, c)) = self.rest.first().copied() else {
                    return Err((What::OpenQuote(quote), from..from + 1));
                };
                let here = at..self.after(1);
                let text = self.text();
                if c == first {
                    self.drop(1);
                    break;
                }
                if quote == Quote::Double && c == '^' {
                    return Err((What::Caret, here));
                }
                if quote == Quote::Double && text.starts_with("@:") {
                    said.push(self.escape()?);
                    self.drop(4);
                    continue;
                }
                let signs = ["@@", "@\"", "@^"];
                if quote == Quote::Double && signs.iter().any(|s| text.starts_with(s)) {
                    said.extend(text[1..2].bytes());
                    self.drop(2);
                    continue;
                }
                if let Some(no) = self.unseen_behind().filter(|_| quote == Quote::Double) {
                    return Err(no);
                }
                if !is_seen(c) {
                    let what = match quote {
                        Quote::Single if !"\0\u{fffd}".contains(c) => What::UnseenSingle(c),
                        _ => What::Unseen(c),
                    };
                    return Err((what, here));
                }
                said.extend(c.to_string().bytes());
                self.drop(1);
            }
            return match self.rest.first() {
                Some((at, c)) if !" \t|".contains(*c) => {
                    Err((What::BehindQuote, *at..self.after(1)))
                }
                _ => Ok((said, Kind::Word, Some(quote), from..self.at())),
            };
        }
        while let Some((at, c)) = self.rest.first().copied() {
            let here = at..self.after(1);
            let text = self.text();
            let part = typed.is_empty() || typed.ends_with('/');
            // The part of a path that stands here, up to its end.
            let this: String = text.chars().take_while(|c| !" \t|/".contains(*c)).collect();
            if " \t|".contains(c) {
                break;
            }
            let mut take = 1;
            if part && this == "..." {
                return Err((What::Dots, at..self.after(3)));
            } else if part && this == "@..." {
                said.extend(b"...");
                take = 4;
            } else if text == "@" {
                return Err((What::LineEnd, here));
            } else if text.starts_with("@:") {
                said.push(self.escape().map_err(|no| match no {
                    (What::Needless(c, _), at) => {
                        let special = " '\"|#@".to_string() + KEPT;
                        let first = c == '-' && typed.is_empty();
                        (What::Needless(c, special.contains(c) || first), at)
                    }
                    no => no,
                })?);
                take = 4;
            } else if let Some(no) = self.unseen_behind() {
                return Err(no);
            } else if c == '@' && (" '\"|#@".to_string() + KEPT).contains(self.rest[1].1) {
                said.extend(self.rest[1].1.to_string().bytes());
                take = 2;
            } else if text.starts_with("@-") && typed.is_empty() {
                said.push(b'-');
                take = 2;
            } else if KEPT.contains(c) {
                return Err((What::Kept(c), here));
            } else if !is_seen(c) {
                return Err((What::Unseen(c), here));
            } else {
                said.extend(c.to_string().bytes());
            }
            typed.extend(text.chars().take(take));
            self.drop(take);
        }
        let at = from..self.at();
        let kind = if !typed.starts_with('-') {
            Kind::Word
        } else if typed == "-" {
            return Err((What::Dash, at));
        } else if typed[1..].chars().all(|c| "0123456789".contains(c)) {
            Kind::Number
        } else {
            Kind::Option
        };
        Ok((said, kind, None, at))
    }
}

/// The bounds have tests of their own.
pub fn slow(line: &str) -> Result<Vec<Vec<Said>>, (What, Range<usize>)> {
    let mut plain = Plain {
        rest: line.char_indices().collect(),
        end: line.len(),
    };
    let mut commands: Vec<Vec<Said>> = vec![vec![]];
    let mut pipe = None;
    while let Some((at, c)) = plain.rest.first().copied() {
        let command = commands.last_mut().unwrap();
        match c {
            ' ' | '\t' => plain.drop(1),
            '#' => {
                let hidden = |(_, c): &&(usize, char)| !is_seen(*c) && *c != '\t';
                if let Some((at, c)) = plain.rest.iter().find(hidden) {
                    return Err((What::Unseen(*c), *at..at + c.len_utf8()));
                }
                break;
            }
            '|' if command.is_empty() => return Err((What::NothingBefore, at..at + 1)),
            '|' => {
                pipe = Some(at);
                commands.push(vec![]);
                plain.drop(1);
            }
            _ => {
                let word = plain.word()?;
                if command.is_empty() {
                    let name = String::from_utf8_lossy(&word.0).to_string();
                    let letters = name
                        .chars()
                        .all(|c| "abcdefghijklmnopqrstuvwxyz0123456789_".contains(c));
                    let begins = name.starts_with(|c: char| c.is_ascii_lowercase());
                    if word.2.is_some() {
                        return Err((What::QuotedName, word.3));
                    } else if name.contains('/') {
                        return Err((What::PathAsName, word.3));
                    } else if !letters || !begins || name.len() > 32 {
                        return Err((What::BadName, word.3));
                    }
                }
                command.push(word);
            }
        }
    }
    if commands.last().unwrap().is_empty() {
        if let Some(at) = pipe {
            return Err((What::NothingAfter, at..at + 1));
        }
        commands.pop();
    }
    Ok(commands)
}

pub fn fast(line: &str) -> Result<Vec<Vec<Said>>, (What, Range<usize>)> {
    let line = parse(line).map_err(|fault| (fault.what, fault.at))?;
    let words = |command: Typed| {
        let said = |w: Word| (w.text, w.kind, w.quote, w.at);
        command.words.into_iter().map(said).collect()
    };
    Ok(line.commands.into_iter().map(words).collect())
}
