// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person sees as one character, and how many columns it takes.
//!
//! The boundaries are those of extended grapheme clusters (UAX #29), with a
//! cut of ours: a character of more than [`CLUSTER_CHARS`] code points is cut
//! into several. Where the cuts fall is counted from the character's beginning,
//! so walking forward and backward gives the same places.
//!
//! **Order.** Characters come in the order in which they are stored, also
//! those of scripts that run from right to left. Nothing here reorders.
//!
//! **Time.** A walk over a text takes time linear in it, whatever it holds. So
//! does a walk that goes on where another one stopped, if it is told where the
//! character ends that it stopped in: [`Row`](crate::rows::Row) keeps that. A
//! single question ([`next`], [`before`], [`floor`]) takes time linear in the
//! run of code points around the place that UAX #29 joins.

use unicode_segmentation::GraphemeCursor;
use unicode_width::UnicodeWidthStr;

use crate::{limits::CLUSTER_CHARS, taste::TAB_STOP};

/// One character, and where it stands.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cluster<'a> {
    /// Its first octet in the text.
    pub at: usize,
    pub text: &'a str,
    /// The columns before it in this row.
    pub column: usize,
    /// How many columns it takes: 1 or 2, and up to [`TAB_STOP`] for a tab.
    pub columns: usize,
    /// Whether it can't be seen by itself, such as a mark without a letter. It
    /// is to be shown as [`MARK`](crate::taste::MARK).
    pub unseen: bool,
}

impl Cluster<'_> {
    /// The first octet after it.
    pub fn end(&self) -> usize {
        self.at.saturating_add(self.text.len())
    }
}

/// Says where, and not what: people type passphrases into the wrong line.
impl core::fmt::Debug for Cluster<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cluster")
            .field("at", &self.at)
            .field("octets", &self.text.len())
            .field("column", &self.column)
            .field("columns", &self.columns)
            .finish()
    }
}

/// The boundaries after a place, one after another, up to the text's end.
#[derive(Clone)]
pub(crate) struct Ends<'a> {
    text: &'a str,
    /// The last boundary that was given.
    at: usize,
    /// The end of the cluster of UAX #29 that `at` lies in, or `at` if one
    /// begins there. It is looked for once, also if the cluster is cut a
    /// thousand times.
    whole: usize,
    /// Where the part of the text begins that `cursor` has. It is a boundary of
    /// UAX #29, and none after it depends on what is before it. So nothing
    /// there is ever looked at, such as how many flags came before.
    base: usize,
    cursor: GraphemeCursor,
}

#[cfg(test)]
std::thread_local! {
    /// How many octets all walks of a test have asked UAX #29 about.
    pub(crate) static ASKED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl<'a> Ends<'a> {
    /// A cluster of UAX #29 begins at `at`, or the text ends there.
    pub(crate) fn from(text: &'a str, at: usize) -> Self {
        Self::resume(text, at, at)
    }

    /// Goes on with a walk that was at `at`, with this [`whole`](Self::whole).
    pub(crate) fn resume(text: &'a str, at: usize, whole: usize) -> Self {
        let base = text.floor_char_boundary(whole.max(at));
        Self {
            text,
            at,
            whole: base,
            base,
            cursor: GraphemeCursor::new(0, text.len() - base, true),
        }
    }

    /// Where the cluster of UAX #29 ends that the last boundary lies in. It is
    /// that boundary if it doesn't cut one.
    pub(crate) fn whole(&self) -> usize {
        self.whole
    }

    /// The last boundary that was given, or the one that it began at.
    pub(crate) fn at(&self) -> usize {
        self.at
    }
}

pub(crate) fn ends(text: &str) -> Ends<'_> {
    Ends::from(text, 0)
}

impl Iterator for Ends<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        if self.at >= self.text.len() {
            return None;
        }
        if self.at >= self.whole {
            // It has all of its part, so it lacks nothing and always answers.
            let part = self.text.get(self.base..).unwrap_or("");
            self.whole = match self.cursor.next_boundary(part, 0) {
                Ok(Some(end)) if self.base + end > self.at => self.base + end,
                _ => self.text.len(),
            };
            #[cfg(test)]
            ASKED.with(|asked| asked.set(asked.get() + self.whole - self.at));
        }
        let rest = self.text.get(self.at..self.whole).unwrap_or("");
        let long: usize = rest.chars().take(CLUSTER_CHARS).map(char::len_utf8).sum();
        // The rest has a character, so this moves on. If it hadn't, the walk
        // would end here rather than stand still.
        self.at = if long == 0 {
            self.text.len()
        } else {
            self.at + long
        };
        Some(self.at)
    }
}

/// The characters of a text without line ends, from its beginning.
#[derive(Clone)]
pub struct Clusters<'a> {
    ends: Ends<'a>,
    column: usize,
}

/// The characters of `text`, the first of them in `column`.
pub fn clusters(text: &str, column: usize) -> Clusters<'_> {
    Clusters {
        ends: ends(text),
        column,
    }
}

impl<'a> Iterator for Clusters<'a> {
    type Item = Cluster<'a>;

    fn next(&mut self) -> Option<Cluster<'a>> {
        let at = self.ends.at;
        let end = self.ends.next()?;
        let text = self.ends.text.get(at..end)?;
        let (columns, unseen) = columns(text, self.column);
        let column = self.column;
        self.column = column.saturating_add(columns);
        Some(Cluster {
            at,
            text,
            column,
            columns,
            unseen,
        })
    }
}

/// How many columns one character takes if it begins in `column`, and whether
/// it can't be seen by itself.
pub(crate) fn columns(text: &str, column: usize) -> (usize, bool) {
    if text == "\t" {
        return (TAB_STOP - column % TAB_STOP, false);
    }
    match text.width() {
        0 => (1, true),
        wide => (wide.min(2), false),
    }
}

/// How many columns a text without line ends takes from `column` on.
pub fn width(text: &str, column: usize) -> usize {
    clusters(text, column).fold(0, |sum, c| sum.saturating_add(c.columns))
}

/// The walk that is at the boundary at or before `at`.
fn around(text: &str, at: usize) -> Ends<'_> {
    let at = text.floor_char_boundary(at);
    let mut cursor = GraphemeCursor::new(at, text.len(), true);
    if cursor.is_boundary(text, 0) == Ok(true) {
        return Ends::from(text, at);
    }
    let whole = match cursor.prev_boundary(text, 0) {
        Ok(Some(whole)) => whole,
        _ => 0,
    };
    // Where our cuts fall is counted from there.
    let mut here = Ends::from(text, whole);
    let mut after = here.clone();
    while after.next().is_some_and(|end| end <= at) {
        here = after.clone();
    }
    here
}

/// The boundary at or before `at`.
pub fn floor(text: &str, at: usize) -> usize {
    around(text, at).at()
}

/// The boundary at or after `at`.
pub fn ceil(text: &str, at: usize) -> usize {
    let below = floor(text, at);
    if below >= at.min(text.len()) {
        below
    } else {
        next(text, below)
    }
}

/// The boundary after `at`, which is one itself. At the text's end, that end.
pub fn next(text: &str, at: usize) -> usize {
    around(text, at).next().unwrap_or(text.len())
}

/// The boundary before `at`. At the text's beginning, 0.
pub fn before(text: &str, at: usize) -> usize {
    floor(text, at.min(text.len()).saturating_sub(1))
}

/// Whether a character begins or ends at `at`.
pub fn is_boundary(text: &str, at: usize) -> bool {
    at <= text.len() && floor(text, at) == at
}
