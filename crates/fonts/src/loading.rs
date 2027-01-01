// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Checking files one after another, and remembering which one ended the
//! program.
//!
//! **A check should never end a program.** It counts its steps, and no file
//! makes it panic, as far as anybody knows. If one does all the same, the
//! service is started again and has that file again. So before each check its
//! digest is written into memory that the program's next run gets
//! ([`Memory`]), and taken out after it. A run that finds one there knows whose
//! check the last run ended in, and refuses it.
//!
//! **The run after that tries once more,** since a program can also end in a
//! check for a reason of its own: somebody ended it. The second time the file
//! is refused until the machine starts again.

use crate::{Check, Checked, Refused, Tables, service::Digest};

/// Words that stay when the program ends, all 0 when the machine starts.
pub trait Words {
    fn get(&self, at: usize) -> u64;
    fn set(&mut self, at: usize, word: u64);
}

/// How many words [`Memory`] needs.
pub const WORDS: usize = 2 + 2 * FILES;
/// Files that it can say something about.
const FILES: usize = 32;
/// The first word, once it was used: `fontmem1`.
const MAGIC: u64 = u64::from_be_bytes(*b"fontmem1");
/// The place of the file that is being checked, and of the first pair of a file
/// and how many runs it ended.
const NOW: usize = 1;
const FIRST: usize = 2;
/// So many runs may end in a file's check.
const ENDS: u64 = 2;

/// Which files ended a run (module docs).
#[derive(Debug)]
pub struct Memory<W> {
    words: W,
    /// The last run ended in this one's check.
    last: Option<u64>,
}

/// The first eight octets of a digest. Whoever makes a file that has those of
/// another one needs some 2^64 tries.
fn key(digest: &Digest) -> u64 {
    let (first, _) = digest.split_first_chunk().unwrap_or((&[0; 8], &[]));
    // 0 is no file.
    u64::from_be_bytes(*first).max(1)
}

impl<W: Words> Memory<W> {
    /// At the start of a run.
    pub fn new(words: W) -> Self {
        let mut this = Self { words, last: None };
        if this.words.get(0) != MAGIC {
            for at in (0..WORDS).rev() {
                this.words.set(at, 0);
            }
            this.words.set(0, MAGIC);
        }
        let now = this.words.get(NOW);
        if now != 0 {
            this.last = Some(now);
            let at = this.place(now);
            this.words.set(at, now);
            this.words
                .set(at + 1, this.words.get(at + 1).saturating_add(1));
            this.words.set(NOW, 0);
        }
        this
    }

    /// The place of a file, or a free one, or else the first.
    fn place(&self, key: u64) -> usize {
        let mut places = (0..FILES).map(|i| FIRST + 2 * i);
        let of = |file| move |at: &usize| self.words.get(*at) == file;
        let is = places.clone().find(of(key));
        is.or_else(|| places.find(of(0))).unwrap_or(FIRST)
    }

    /// Whether the last run ended in this file's check, or two runs did.
    pub fn refuses(&self, digest: &Digest) -> bool {
        let key = key(digest);
        let at = self.place(key);
        self.last == Some(key) || self.words.get(at) == key && self.words.get(at + 1) >= ENDS
    }

    fn begins(&mut self, digest: &Digest) {
        self.words.set(NOW, key(digest));
    }

    /// The check has an end, whatever it said.
    fn ended(&mut self) {
        self.words.set(NOW, 0);
    }
}

/// Why a file isn't used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unused {
    Refused(Refused),
    /// The last run ended in its check, or two did.
    EndedTheRun,
}

impl core::fmt::Display for Unused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused(why) => why.fmt(f),
            Self::EndedTheRun => f.write_str("the font service ended while it checked it"),
        }
    }
}

/// So many steps of a check come between two calls of `rests`, some 5 ms on a
/// slow core.
const PIECE: u32 = 1 << 16;

/// Checks a file, if `memory` doesn't speak against it. `rests` is called now
/// and then, and at the end of a check that finds nothing wrong.
pub fn check<W: Words>(
    file: &[u8],
    digest: &Digest,
    memory: &mut Memory<W>,
    mut rests: impl FnMut(),
) -> Result<Checked, Unused> {
    if memory.refuses(digest) {
        return Err(Unused::EndedTheRun);
    }
    memory.begins(digest);
    let mut go = || {
        let tables = Tables::open(file)?;
        let mut check = Check::new(&tables);
        loop {
            let done = check.go(file, &tables, PIECE)?;
            rests();
            if let Some(checked) = done {
                return Ok(checked);
            }
        }
    };
    let done = go().map_err(Unused::Refused);
    memory.ended();
    done
}
