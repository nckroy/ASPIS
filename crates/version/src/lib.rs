// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name of ASPIS's version, and the notice with its copyright and its
//! rights legend (ADR 0101).
//!
//! The workspace's version in `Cargo.toml` is the only source. This crate
//! turns it into the name that people see, while it is compiled, and nothing
//! else reads `CARGO_PKG_VERSION`. So the kernel, dm, the shell and the build
//! tool can't name different versions.
//!
//! | Version | [`NAME`] | [`NAME_ASCII`] |
//! |---|---|---|
//! | `1.0.0-beta.1` | `ASPIS SR β1.0` | `ASPIS SR beta 1.0` |
//! | `1.0.0-beta.2` | `ASPIS SR β1.0-2` | `ASPIS SR beta 1.0-2` |
//! | `1.0.0` | `ASPIS SR 1.0` | the same |
//! | `1.0.1` | `ASPIS SR 1.0.1` | the same |
//! | `1.1.0` | `ASPIS SR 1.1` | the same |
//!
//! **On this branch alone, [`NAME`] is [`PREVIEW`] instead,** the name of a preview
//! that comes before the first beta. The packages keep the version that it leads to,
//! since Semantic Versioning has no `0.01a`.
//!
//! Any other form has no name, and the build fails: major 0, `-alpha.1`,
//! `-rc.1`, `-beta` without a number, and build metadata. Two versions never
//! have the same name.

#![no_std]
#![forbid(unsafe_code)]

mod notice;

pub use notice::{Line, Lines, WIDTH, lines};

/// ASPIS's version, in the form of Semantic Versioning 2.0.0.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What this preview is called, wherever a version's name is shown.
pub const PREVIEW: &str = "ASPIS 0.01a";

/// The version that the preview leads to.
pub const NEXT: Version = match Version::parse(VERSION) {
    Some(version) => version,
    None => panic!(
        "the workspace's version has no name. It must be MAJOR.MINOR.PATCH or \
         MAJOR.MINOR.PATCH-beta.N, such as 1.0.0 or 1.0.0-beta.1, with MAJOR and N \
         from 1 on (ADR 0101)"
    ),
};

/// The name that people see.
pub const NAME: &str = PREVIEW;

/// The name for a place that can't show a β.
pub const NAME_ASCII: &str = PREVIEW;

/// The copyright line. Its years are those of all the code's notices, which
/// a test in `xtask` compares (`years.rs`; ADR 0023, rule 5), and never a
/// clock's: builds are reproducible (ADR 0038). A change here changes this
/// file's first line too.
pub const COPYRIGHT: &str = "Copyright (c) 2026-2027 Nicole Roy and contributors";

/// The rights legend's title.
pub const LEGEND_TITLE: &str = "RIGHTS LEGEND";

/// The rights legend, in the words that the project owner accepted.
pub const LEGEND: &str = "Use, duplication, modification or disclosure of this software, by the \
     U.S. Government or anyone else, is subject to the Mozilla Public License 2.0. For the \
     Government it is commercial computer software, provided under its public license (DFARS \
     227.7202-1, FAR 12.212).";

/// A version that has a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    major: u32,
    minor: u32,
    patch: u32,
    /// The N of `-beta.N`, from 1 on.
    beta: Option<u32>,
}

impl Version {
    /// Reads `MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-beta.N`, with MAJOR
    /// and N from 1 on. `None` for a version without a name.
    pub const fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        let Some((major, at)) = number(b, 0) else {
            return None;
        };
        let Some((minor, at)) = number(b, after(b, at, b".")) else {
            return None;
        };
        let Some((patch, at)) = number(b, after(b, at, b".")) else {
            return None;
        };
        if major == 0 {
            return None;
        }
        let beta = if at == b.len() {
            None
        } else {
            match number(b, after(b, at, b"-beta.")) {
                Some((n, end)) if n > 0 && end == b.len() => Some(n),
                _ => return None,
            }
        };
        Some(Self {
            major,
            minor,
            patch,
            beta,
        })
    }

    /// The name, with a β for a prerelease.
    pub const fn name(&self) -> Name {
        self.with_mark("β")
    }

    /// The name in ASCII, with `beta ` for a prerelease.
    pub const fn name_ascii(&self) -> Name {
        self.with_mark("beta ")
    }

    const fn with_mark(&self, mark: &str) -> Name {
        let mut name = Name::EMPTY.text("ASPIS SR ");
        if self.beta.is_some() {
            name = name.text(mark);
        }
        name = name.number(self.major).text(".").number(self.minor);
        if self.patch != 0 {
            name = name.text(".").number(self.patch);
        }
        match self.beta {
            Some(n) if n > 1 => name.text("-").number(n),
            _ => name,
        }
    }
}

/// The place after `what`, if it stands in `b` at `at`. Otherwise the end,
/// where no number stands.
const fn after(b: &[u8], at: usize, what: &[u8]) -> usize {
    let mut i = 0;
    while i < what.len() {
        if at + i >= b.len() || b[at + i] != what[i] {
            return b.len();
        }
        i += 1;
    }
    at + i
}

/// The decimal number at `at`, without leading zeros, and where it ends.
const fn number(b: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut end = at;
    let mut value = 0u32;
    while end < b.len() && b[end].is_ascii_digit() {
        value = match value.checked_mul(10) {
            Some(tens) => match tens.checked_add((b[end] - b'0') as u32) {
                Some(sum) => sum,
                None => return None,
            },
            None => return None,
        };
        end += 1;
    }
    if end == at || (b[at] == b'0' && end > at + 1) {
        return None;
    }
    Some((value, end))
}

/// The longest name: `ASPIS SR beta `, four numbers of ten digits and three
/// marks between them.
const LONGEST: usize = 14 + 4 * 10 + 3;

/// A name's text, made while the crate is compiled.
#[derive(Clone, Copy)]
pub struct Name {
    octets: [u8; LONGEST],
    len: usize,
}

impl Name {
    const EMPTY: Self = Self {
        octets: [0; LONGEST],
        len: 0,
    };

    const fn text(mut self, text: &str) -> Self {
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            self.octets[self.len] = b[i];
            self.len += 1;
            i += 1;
        }
        self
    }

    const fn number(mut self, n: u32) -> Self {
        let mut unit = 1;
        while n / unit >= 10 {
            unit *= 10;
        }
        while unit > 0 {
            self.octets[self.len] = b'0' + (n / unit % 10) as u8;
            self.len += 1;
            unit /= 10;
        }
        self
    }

    pub const fn as_str(&self) -> &str {
        match core::str::from_utf8(self.octets.split_at(self.len).0) {
            Ok(text) => text,
            Err(_) => panic!("a name is made of whole texts"),
        }
    }
}
