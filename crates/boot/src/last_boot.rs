// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server does at its start with what the last boot left in the
//! panic region (ADR 0082, rule 8; C73): it says it in the log, takes it
//! away, and counts this boot as one that hasn't settled.
//!
//! **A report is taken away only once the ring has all of it.** So a report
//! that the ring never took is there for the next boot, and one that it took
//! is said once.
//!
//! **The count goes up by one before the first entry starts,** whatever came of
//! the rest. It is 0 again when the boot settles ([`crate::settled`]), or when
//! somebody has the node shut down. So it is how many boots in a row went
//! wrong, this one included until then.

use core::fmt;

use aspis_panic_record::{Memory, Owner, clear, count, read, set_count};

/// Where the lines go.
pub trait Ring {
    /// Writes a line. False if the ring refuses it now.
    fn write(&mut self, line: fmt::Arguments<'_>) -> bool;
    /// Waits a little before the same line is tried again. False if the time
    /// for all of this is over: then nothing more is tried.
    fn wait(&mut self) -> bool;
}

/// What became of the last boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// How many boots in a row before this one didn't settle.
    pub failed: u32,
    /// The kernel's panic report.
    pub report: Text,
    /// The root server's own words on why it had the node reboot.
    pub why: Text,
}

/// What became of a text that the last boot left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    /// It left none, or one that isn't whole.
    None,
    /// The log has it, and it is taken away.
    Said,
    /// The log doesn't have all of it, so it stays.
    Kept,
}

/// Writes a line, and tries again as long as there is time.
fn say(ring: &mut impl Ring, line: fmt::Arguments<'_>) -> bool {
    while !ring.write(line) {
        if !ring.wait() {
            return false;
        }
    }
    true
}

/// Says one text, and takes it away once it is said.
fn text(mem: &mut impl Memory, ring: &mut impl Ring, owner: Owner) -> Text {
    let Ok(record) = read(mem, owner) else {
        return Text::None;
    };
    let mut lines = record.lines(mem);
    if !lines.all(|l| say(ring, format_args!("last boot: {}", l.as_str()))) {
        return Text::Kept;
    }
    clear(mem, owner);
    Text::Said
}

/// Does all of it (module docs).
pub fn tell(mem: &mut impl Memory, ring: &mut impl Ring) -> Told {
    let report = text(mem, ring, Owner::Kernel);
    let why = text(mem, ring, Owner::RootServer);
    let failed = count(mem).unwrap_or(0);
    if failed > 0 && (report, why) == (Text::None, Text::None) {
        // A reset that nobody announced: the watchdog's, or a person's.
        say(ring, format_args!("last boot: ended without a word"));
    }
    set_count(mem, failed.saturating_add(1));
    Told {
        failed,
        report,
        why,
    }
}
