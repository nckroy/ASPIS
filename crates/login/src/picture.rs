// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a pad says, **without a place, a size or a color:** the fields, the lines
//! below them, the choices, and what the keys do. Whoever draws it finds the
//! places (`aspis-dm`, whose own pads after F12 are such pictures too).
//!
//! **Any text here may have been typed,** also a passphrase in the wrong field. So
//! each is wiped when it goes, and there is no `Debug`.

use alloc::{string::String, vec::Vec};

use zeroize::Zeroizing;

/// How a line looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Title,
    Plain,
}

/// A line. An empty one keeps its place, so that what is below it doesn't move.
#[derive(Clone, PartialEq, Eq)]
pub struct Line {
    pub text: Zeroizing<String>,
    pub look: Look,
}

/// A word, and what is typed or known behind it.
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    pub label: &'static str,
    /// All of a name, and a mark for each letter of a passphrase, up to
    /// [`FIELD`](crate::taste::FIELD). Whoever draws it shows the end of what fits.
    pub shown: Zeroizing<String>,
    /// The next letter goes here.
    pub is_here: bool,
    /// Whether letters can go here at all. If not, nothing looks as if.
    pub is_typed: bool,
}

/// One of several things to take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub text: &'static str,
    /// Enter takes this one.
    pub is_chosen: bool,
}

/// All that a pad says, from its top to its end.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Picture {
    /// At most two.
    pub fields: Vec<Field>,
    pub lines: Vec<Line>,
    pub choices: Vec<Choice>,
    /// What the keys do. Empty if there is nothing to say of them.
    pub keys: &'static str,
}

fn copy(text: &str) -> Zeroizing<String> {
    let mut copy = Zeroizing::new(String::with_capacity(text.len()));
    copy.push_str(text);
    copy
}

impl Picture {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn title(&mut self, text: &str) {
        self.put(text, Look::Title);
    }

    pub fn line(&mut self, text: &str) {
        self.put(text, Look::Plain);
    }

    pub fn lines(&mut self, texts: &[&str]) {
        for text in texts {
            self.line(text);
        }
    }

    fn put(&mut self, text: &str, look: Look) {
        let text = copy(text);
        self.lines.push(Line { text, look });
    }

    /// Empty lines, until there are so many.
    pub fn fill(&mut self, lines: usize) {
        while self.lines.len() < lines {
            self.line("");
        }
    }

    /// A field to type in.
    pub fn field(&mut self, label: &'static str, shown: &str, is_here: bool) {
        self.fields.push(Field {
            label,
            shown: copy(shown),
            is_here,
            is_typed: true,
        });
    }

    /// Something that is known, and that nobody can type here.
    pub fn known(&mut self, label: &'static str, shown: &str) {
        self.fields.push(Field {
            label,
            shown: copy(shown),
            is_here: false,
            is_typed: false,
        });
    }

    pub fn choice(&mut self, text: &'static str, is_chosen: bool) {
        self.choices.push(Choice { text, is_chosen });
    }
}
