// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the last boot ended.
//!
//! The panic region can't tell. It is gone after a power cut, and it says the
//! same after an orderly shutdown as after a good start: nothing. So the log
//! service leaves a **mark** on the disk in its `stop`, with the boot's
//! number. The next boot then says what it finds:
//!
//! | Found | Words |
//! |---|---|
//! | The kernel's report of the last boot | A kernel panic |
//! | The root server's own words there | It started itself again, and why |
//! | The mark, for that boot | Stopped in order: how, why, who asked |
//! | **None of the three** | **Not stopped in order: a power cut, a reset or a hang** |
//!
//! If two or three are there, it says all of them, in the order in which they
//! can have happened. If none is, and the log service itself was given up in
//! that boot or had ended three times, it says so, since then perhaps nobody
//! could have left the mark.

use core::fmt;

/// What is found of the last boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Found<'a> {
    /// The last boot's number, or `None` if the log knows of none.
    pub boot: Option<u32>,
    /// The kernel left a panic report.
    pub report: bool,
    /// Lines of it are missing.
    pub cut: bool,
    /// Why the root server had the node start again.
    pub words: Option<&'a str>,
    /// The mark: the boot that it is of, and its words.
    pub mark: Option<(u32, &'a str)>,
    /// The log service was given up in that boot, or may have been.
    pub given_up: bool,
}

impl<'a> Found<'a> {
    /// The mark's words, if it is of the last boot. One of another boot says
    /// nothing about this one.
    pub fn in_order(&self) -> Option<&'a str> {
        let (boot, words) = self.mark?;
        (Some(boot) == self.boot).then_some(words)
    }
}

impl fmt::Display for Found<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = 0;
        let mut then = |f: &mut fmt::Formatter<'_>| {
            parts += 1;
            f.write_str(if parts > 1 { "; then " } else { "" })
        };
        match self.boot {
            Some(boot) => write!(f, "boot {boot}: ")?,
            None => f.write_str("a boot before this log: ")?,
        }
        if let Some(words) = self.in_order() {
            then(f)?;
            f.write_str("stopped in order")?;
            if !words.is_empty() {
                write!(f, ": {words}")?;
            }
        }
        if let Some(words) = self.words {
            then(f)?;
            write!(f, "started itself again: {words}")?;
        }
        if self.report {
            then(f)?;
            f.write_str("a kernel panic, with its report")?;
            f.write_str(if self.cut {
                ", of which lines are missing"
            } else {
                ""
            })?;
        }
        if parts == 0 {
            match self.boot {
                None => f.write_str("nothing is known of it")?,
                Some(_) => {
                    f.write_str("not stopped in order: a power cut, a reset or a hang")?;
                    if self.given_up {
                        f.write_str(
                            ". The log service had ended too often in it, \
                             so nobody could say more",
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}
