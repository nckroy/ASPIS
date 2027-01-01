// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sentences that are longer than a pad's line, broken between two words.
//!
//! A pad doesn't wrap what is above its input line, so that tables stay tables. So
//! whoever has something to say, or to ask, breaks it: messages, questions and the
//! help. **A table's rows, and whatever a pipe gets, are never broken.**
//!
//! - Nothing is lost, and nothing but the blanks at a break: one that can be
//!   chosen stays whole, and so does what stands in `"…"` and in `[…]`. What has no
//!   such place runs on.
//! - What goes on stands below where it began: behind the sign of a message, or in
//!   the second column of the help. So no second line looks like the beginning of
//!   another message, nor like a line that somebody typed.

use alloc::{string::String, vec::Vec};

use crate::{
    NoMemory,
    screen::{Kind, Line, Span, copy, push, width},
    taste::{BEGINS, PROSE},
};

/// These lines, each in as many as it needs.
pub fn folded(lines: Vec<Line>) -> Result<Vec<Line>, NoMemory> {
    let mut to = Vec::new();
    to.try_reserve_exact(lines.len())?;
    for line in lines {
        fold(line, 0, &mut to)?;
    }
    Ok(to)
}

/// A sentence of one kind.
pub fn sentence(text: &str, kind: Kind) -> Result<Vec<Line>, NoMemory> {
    let mut line = Vec::new();
    push(&mut line, Span::new(copy(text)?, kind))?;
    let mut to = Vec::new();
    fold(line, 0, &mut to)?;
    Ok(to)
}

/// Adds the line to `to`. What goes on stands `under` columns to the right at least.
pub fn fold(line: Line, under: usize, to: &mut Vec<Line>) -> Result<(), NoMemory> {
    let wide: usize = line.iter().map(|span| width(&span.text)).sum();
    if wide <= PROSE {
        return push(to, line);
    }
    let mut whole = String::new();
    whole.try_reserve_exact(line.iter().map(|span| span.text.len()).sum())?;
    line.iter().for_each(|span| whole.push_str(&span.text));
    let under = hang(&whole).max(under);
    let gaps = gaps(&line, &whole)?;
    let (mut start, mut room) = (0, PROSE);
    let mut gaps = gaps.into_iter().peekable();
    while start < whole.len() {
        // As many words as fit, and one at least.
        let (mut end, mut next, mut used) = (whole.len(), whole.len(), 0);
        let mut from = start;
        let mut has_one = false;
        while from < whole.len() {
            let (stop, after) = gaps.peek().copied().unwrap_or((whole.len(), whole.len()));
            used += whole.get(from..stop).map_or(0, width);
            if used > room && has_one {
                break;
            }
            (end, next, from, has_one) = (stop, after, stop, true);
            gaps.next();
            if used > room {
                break;
            }
        }
        let mut part = Vec::new();
        if start > 0 && under > 0 {
            let mut blanks = String::new();
            blanks.try_reserve_exact(under)?;
            blanks.extend(core::iter::repeat_n(' ', under));
            push(&mut part, Span::new(blanks, Kind::Plain))?;
        }
        cut(&line, start, end, &mut part)?;
        push(to, part)?;
        start = next;
        room = PROSE.saturating_sub(under);
    }
    Ok(())
}

/// Where the text of a line begins behind what stands first in it: a message's sign,
/// its blanks, or the first of two columns.
fn hang(whole: &str) -> usize {
    for sign in ["?? ", "? "] {
        if whole.starts_with(sign) {
            return sign.len();
        }
    }
    let blanks = whole.len() - whole.trim_start_matches(' ').len();
    let rest = whole.get(blanks..).unwrap_or("");
    let Some(gap) = rest.find("  ").filter(|_| blanks > 0) else {
        return blanks;
    };
    let second = rest.get(gap..).unwrap_or("").trim_start_matches(' ');
    let second = whole.get(..whole.len() - second.len()).map_or(0, width);
    if second <= PROSE / 2 { second } else { blanks }
}

/// The blanks at which the line may be broken, each from where to where.
fn gaps(line: &Line, whole: &str) -> Result<Vec<(usize, usize)>, NoMemory> {
    let count = |sign: char| whole.matches(sign).count();
    // A `"` or a `[` that is alone is what the sentence is about.
    let quotes = (count('"') - whole.matches("@\"").count()).is_multiple_of(2);
    let brackets = count('[') == count(']');
    let begins = hang(whole);
    let mut gaps: Vec<(usize, usize)> = Vec::new();
    let (mut at, mut column) = (0, 0);
    let (mut is_quoted, mut deep, mut before) = (false, 0_usize, ' ');
    for span in line {
        for c in span.text.chars() {
            match c {
                '"' if quotes && before != '@' => is_quoted = !is_quoted,
                '[' if brackets => deep += 1,
                ']' if brackets => deep = deep.saturating_sub(1),
                _ => {}
            }
            let is_one = span.names.is_some() || is_quoted || deep > 0;
            if c == ' ' && !is_one && column >= begins {
                match gaps.last_mut() {
                    Some((_, end)) if *end == at => *end = at + 1,
                    _ => push(&mut gaps, (at, at + 1))?,
                }
            }
            at += c.len_utf8();
            column += 1;
            before = c;
        }
    }
    // Without blanks before it, the next line may not begin as a message does.
    gaps.retain(|(_, end)| {
        let next = whole.get(*end..).and_then(|rest| rest.chars().next());
        next.is_some_and(|c| begins > 0 || !BEGINS.contains(c))
    });
    Ok(gaps)
}

/// What these octets of the line are, in spans.
fn cut(line: &Line, from: usize, to: usize, part: &mut Line) -> Result<(), NoMemory> {
    let mut at = 0;
    for span in line {
        let end = at + span.text.len();
        let (first, last) = (from.clamp(at, end), to.clamp(at, end));
        if first < last {
            let text = span.text.get(first - at..last - at).unwrap_or("");
            let names = span.names.as_deref().map(copy).transpose()?;
            push(
                part,
                Span {
                    text: copy(text)?,
                    kind: span.kind,
                    names,
                },
            )?;
        }
        at = end;
    }
    Ok(())
}
