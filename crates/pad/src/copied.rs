// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What was copied last. dm has one of these for all windows of a login, and
//! clears it when that ends, as Apollo did.
//!
//! A line of a passphrase never comes here: a
//! [`SecretLine`](crate::secret::SecretLine) gives out no text.

use core::{fmt, ops::Range};

use crate::{
    Refused,
    limits::COPIED,
    transcript::{Place, Transcript},
    wiped::Wiped,
};

/// See the [module](self). What was in it is wiped when something else comes
/// and when it ends.
pub struct Copied {
    text: Wiped,
    most: usize,
}

impl Copied {
    /// For at most [`COPIED`] octets.
    pub const fn new() -> Self {
        Self::with_room(COPIED)
    }

    pub const fn with_room(most: usize) -> Self {
        Self {
            text: Wiped::new(),
            most,
        }
    }

    /// The text, with line ends between lines.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        self.text.memory()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn clear(&mut self) {
        self.text.clear();
    }

    /// Takes these parts, one after another, in the place of what is here. If
    /// they are too long or there is no memory, that stays. Nothing takes the
    /// place of nothing.
    pub(crate) fn take<'a>(
        &mut self,
        parts: impl Iterator<Item = &'a str> + Clone,
    ) -> Result<bool, Refused> {
        let long = parts.clone().map(str::len).sum();
        if long == 0 {
            return Ok(false);
        }
        if long > self.most {
            return Err(Refused::TooLong);
        }
        let mut text = Wiped::new();
        text.reserve(long)?;
        for part in parts {
            let end = text.len();
            text.splice(end..end, part);
        }
        self.text = text;
        Ok(true)
    }
}

impl Default for Copied {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Copied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Copied")
            .field("octets", &self.text.len())
            .finish()
    }
}

/// The text of a transcript between two places. A line end is between two
/// lines, and none where a long one was cut.
pub fn text_of(transcript: &Transcript, range: Range<Place>) -> impl Iterator<Item = &str> + Clone {
    let Range { start, end } = range;
    let lines = start.line..=end.line;
    lines.flat_map(move |number| {
        let line = transcript.line(number);
        let text = line.map_or("", |l| l.text());
        let from = if number == start.line { start.at } else { 0 };
        let last = number == end.line;
        let to = if last { end.at } else { text.len() };
        let ends = !last && line.is_some_and(|l| !l.goes_on());
        [
            text.get(from..to).unwrap_or(""),
            if ends { "\n" } else { "" },
        ]
    })
}

/// The end of the line that a program or a person wrote, also if it is stored
/// in several.
pub(crate) fn whole_end(transcript: &Transcript, from: Place) -> Place {
    let mut line = from.line;
    while transcript.line(line).is_some_and(|l| l.goes_on()) {
        line += 1;
    }
    crate::view::end_of(transcript, line)
}
