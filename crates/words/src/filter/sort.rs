// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `srf`: sorts lines by what they say, field by field and octet by octet.
//!
//! **Lines that count as the same stay in the order in which they came,** also
//! backwards. So whoever sorts twice sorts by two things.
//!
//! With `-num` a line counts by the whole number that it begins with, however
//! long that is. One that begins with none comes behind all numbers, or before
//! them with `-r`.
//!
//! **It sorts in pieces,** so that a person can stop it: neighbors are merged
//! into runs of two, those into runs of four, and so on, a few lines in each
//! step. Each time all lines are gone through, each is compared once at most.

use alloc::{string::String, vec::Vec};
use core::{char::ToLowercase, cmp::Ordering, ops::Range};

use crate::{
    NoMemory,
    check::Asked,
    limits::{SORTED, SORTED_LINES},
    pipe::Record,
    written::{Inside, inside},
};

/// Places in the text fit, since it is at most this long.
const _: () = assert!(SORTED <= u32::MAX as usize);

pub(super) struct Sort {
    folds: bool,
    by_number: bool,
    backwards: bool,
    /// All lines, one behind another.
    text: String,
    lines: Vec<Range<u32>>,
    merge: Option<Merge>,
    /// How many of the lines were handed on, once they are sorted.
    given: Option<usize>,
}

/// Where the sorting is. In `lines` every `width` lines, counted from the first,
/// are in order.
struct Merge {
    width: usize,
    /// The next lines of the two runs that are merged. The first run ends where
    /// the second one began.
    left: usize,
    right: usize,
    /// The merged lines. It is as long as `lines` in the end, and then takes its
    /// place.
    to: Vec<Range<u32>>,
}

impl Sort {
    pub(super) fn new(asked: &Asked) -> Self {
        Sort {
            folds: asked.has("f"),
            by_number: asked.has("num"),
            backwards: asked.has("r"),
            text: String::new(),
            lines: Vec::new(),
            merge: None,
            given: None,
        }
    }

    /// Keeps a line, if there is room.
    pub(super) fn take(&mut self, record: &Record) -> Result<bool, NoMemory> {
        let line = record.as_str();
        // Each with its end.
        let whole = self.text.len() + self.lines.len() + line.len() + 1;
        if whole > SORTED || self.lines.len() >= SORTED_LINES {
            return Ok(false);
        }
        self.text.try_reserve(line.len())?;
        self.lines.try_reserve(1)?;
        let from = self.text.len() as u32;
        self.text.push_str(line);
        self.lines.push(from..self.text.len() as u32);
        Ok(true)
    }

    pub(super) fn is_sorted(&self) -> bool {
        self.given.is_some()
    }

    /// All lines are there.
    pub(super) fn begin(&mut self) -> Result<(), NoMemory> {
        let mut to = Vec::new();
        to.try_reserve_exact(self.lines.len())?;
        self.merge = Some(Merge {
            width: 1,
            left: 0,
            right: 1,
            to,
        });
        Ok(())
    }

    /// Whether [`step`](Self::step) has something to do.
    pub(super) fn is_sorting(&self) -> bool {
        self.merge.is_some()
    }

    /// Sorts on, by at most so many lines.
    pub(super) fn step(&mut self, most: usize) {
        for _ in 0..most {
            let Some(merge) = &self.merge else { return };
            let all = self.lines.len();
            if merge.width >= all {
                self.merge = None;
                self.given = Some(0);
                return;
            }
            // Where the two runs end that are merged now.
            let pair = merge.to.len() / (2 * merge.width) * 2 * merge.width;
            let middle = (pair + merge.width).min(all);
            let end = (middle + merge.width).min(all);
            let left = self.lines.get(merge.left..middle).and_then(<[_]>::first);
            let right = self.lines.get(merge.right..end).and_then(<[_]>::first);
            // The first one if they count the same: so they keep their order.
            let from_right = match (left, right) {
                (Some(left), Some(right)) => self.order(left, right) == Ordering::Greater,
                (left, _) => left.is_none(),
            };
            let next = if from_right { right } else { left }.cloned();
            let (Some(merge), Some(next)) = (&mut self.merge, next) else {
                return;
            };
            merge.to.push(next);
            if from_right {
                merge.right += 1;
            } else {
                merge.left += 1;
            }
            if merge.to.len() == all {
                core::mem::swap(&mut self.lines, &mut merge.to);
                merge.to.clear();
                merge.width *= 2;
                (merge.left, merge.right) = (0, merge.width);
            } else if merge.to.len() == end {
                (merge.left, merge.right) = (end, end + merge.width);
            }
        }
    }

    fn order(&self, a: &Range<u32>, b: &Range<u32>) -> Ordering {
        #[cfg(any(test, feature = "steps"))]
        crate::steps::count();
        let line = |at: &Range<u32>| {
            let line = self.text.get(at.start as usize..at.end as usize);
            line.unwrap_or("")
        };
        let order = if self.by_number {
            numbers(number(line(a)), number(line(b)))
        } else {
            texts(line(a), line(b), self.folds)
        };
        if self.backwards {
            order.reverse()
        } else {
            order
        }
    }

    /// The next line, once they are sorted.
    pub(super) fn next(&mut self) -> Result<Option<Record>, NoMemory> {
        let given = self.given.get_or_insert(0);
        let Some(at) = self.lines.get(*given) else {
            return Ok(None);
        };
        *given += 1;
        let line = self.text.get(at.start as usize..at.end as usize);
        Record::again(line.unwrap_or("")).map(Some)
    }
}

fn texts(a: &str, b: &str, folds: bool) -> Ordering {
    Said::new(a, folds).cmp(Said::new(b, folds))
}

/// What a line says, octet by octet, counted from 1. A 0 stands between two
/// fields, so a shorter first field comes before a longer one that begins so. It
/// keeps nothing, so that a sort needs little more memory than the lines.
struct Said<'a> {
    rest: &'a str,
    folds: bool,
    /// The rest of a character that was made small. It can be several then.
    small: Option<ToLowercase>,
    octets: [u8; 4],
    waiting: Range<usize>,
}

impl<'a> Said<'a> {
    fn new(line: &'a str, folds: bool) -> Self {
        Said {
            rest: line,
            folds,
            small: None,
            octets: [0; 4],
            waiting: 0..0,
        }
    }
}

impl Iterator for Said<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        loop {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            if let Some(octet) = self.waiting.next().and_then(|at| self.octets.get(at)) {
                return Some(u16::from(*octet) + 1);
            }
            let c = match self.small.as_mut().and_then(Iterator::next) {
                Some(small) => small,
                None => {
                    if let Some(rest) = self.rest.strip_prefix('\t') {
                        self.rest = rest;
                        return Some(0);
                    }
                    // A record is in the written form, so nothing else is there.
                    let (part, taken) = inside(self.rest).unwrap_or((Inside::End, 0));
                    self.rest = self.rest.get(taken..).unwrap_or("");
                    match part {
                        Inside::Char(c) if self.folds => {
                            self.small = Some(c.to_lowercase());
                            continue;
                        }
                        Inside::Char(c) => c,
                        Inside::Octet(octet) => return Some(u16::from(octet) + 1),
                        Inside::Close | Inside::End => return None,
                    }
                }
            };
            self.waiting = 0..c.encode_utf8(&mut self.octets).len();
        }
    }
}

/// The whole number that a line begins with: whether it is below 0, and its
/// digits without zeros in front.
fn number(line: &str) -> Option<(bool, &str)> {
    let digits = line.strip_prefix('-').unwrap_or(line);
    let end = digits.bytes().take_while(u8::is_ascii_digit).count();
    let all = digits.get(..end).filter(|digits| !digits.is_empty())?;
    let digits = all.trim_start_matches('0');
    Some((line.starts_with('-') && !digits.is_empty(), digits))
}

fn numbers(a: Option<(bool, &str)>, b: Option<(bool, &str)>) -> Ordering {
    // More digits are more, and as many go by the first that differs.
    let size = |a: &str, b: &str| (a.len(), a).cmp(&(b.len(), b));
    match (a, b) {
        (Some((false, a)), Some((false, b))) => size(a, b),
        (Some((true, a)), Some((true, b))) => size(b, a),
        (Some((a, _)), Some((b, _))) => b.cmp(&a),
        (a, b) => b.is_some().cmp(&a.is_some()),
    }
}
