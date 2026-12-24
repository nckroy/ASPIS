// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server says of a process that panicked.
//!
//! **Of an entry that holds secrets, only the place is said:** the file and
//! the line. Rust formats a panic's text from whatever `expect` or
//! `assert_eq!` was given, so a key can be in it, and the root server's lines
//! reach the serial port. The entry's mark in the boot manifest is
//! `never_debug`, so no server has to remember this.
//!
//! The place comes first in the text (`aspis_rt::exit::panic`), and it is taken
//! only if it looks like one. Nothing else of the text is said.

use core::fmt;

/// The most octets of a file's path that are said.
const FILE_LEN: usize = 100;
/// The most digits of a line's number.
const LINE_LEN: usize = 7;

/// What is said of a panic: its text, or only where it came from.
#[derive(Clone, Copy, Debug)]
pub struct LastWords<'a> {
    /// None if it couldn't be read.
    pub text: Option<&'a str>,
    /// Whether the entry holds secrets.
    pub secret: bool,
}

impl fmt::Display for LastWords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.secret {
            return f.write_str(self.text.unwrap_or("its message can't be read"));
        }
        match self.text.and_then(place) {
            Some((file, line)) => write!(f, "{file}:{line}")?,
            None => f.write_str("its place can't be read")?,
        }
        f.write_str(", and it holds secrets, so its message isn't said")
    }
}

/// The file and the line that a panic's text begins with, if they look like
/// that: a path of letters, digits, `_`, `-`, `.` and `/` that ends in `.rs`,
/// and a number, with a colon and a space after it.
fn place(text: &str) -> Option<(&str, &str)> {
    let (file, rest) = text.split_once(':')?;
    let (line, _) = rest.split_once(": ")?;
    let of_a_path = |b: u8| b.is_ascii_alphanumeric() || b"_-./".contains(&b);
    let is_file = file.len() <= FILE_LEN && file.ends_with(".rs") && file.bytes().all(of_a_path);
    let is_line = (1..=LINE_LEN).contains(&line.len()) && line.bytes().all(|b| b.is_ascii_digit());
    (is_file && is_line).then_some((file, line))
}
