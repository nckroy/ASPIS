// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has more pages in an object of its own pager's than it may hold at once,
//! writes them, and reads them again. What it reads is what it wrote, though
//! most of them were evicted meanwhile, the dirty ones after they were
//! written back.
//!
//! In the table `attack` its limit is far, and nobody asks for its pages
//! until another job takes all there is. Then it loses what it holds above
//! its reservation and its floor, and still goes on with that.

use core::sync::atomic::Ordering::Relaxed;

use aspis_rt::window::Rw;
use aspis_session::memory::{NoMemory, Short};

use crate::attack::report;
use crate::lent::{self, Session, by};
use crate::paged::{self, ASKED, ASKED_US, EVICTED, How, SUPPLIED, WRITTEN};
use crate::waits::{Waits, now_us};
use crate::{PAGE, Process, stay};

/// What a page holds after it was written this often: its first word and its
/// last.
fn holds(n: u64, round: u64) -> [u64; 2] {
    if round == 0 {
        return [0, 0];
    }
    let word = (n << 32 | round).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    [word, !word]
}

fn check(there: &Rw, n: u64, round: u64) {
    let is = [0, PAGE - 8].map(|at| there.read_word(n * PAGE + at).unwrap_or(1));
    assert_eq!(is, holds(n, round), "the page {n} after {round} rounds");
}

/// `OBJECT`: the pages. `CLEAN`: of so many pages one is never written, and
/// stays clean; 0 for the first alone. `ROUNDS`: how often it writes the
/// others. `CORE`: where its share is. `HOLDS`: 1 if it reads them again only
/// after somebody else needed its pages, and then makes its condition. `UP`:
/// whose limit it is at then, if any, by generations.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (pages, rounds) = (p.number("OBJECT"), p.number("ROUNDS"));
    let (core, clean) = (p.number("CORE") as u16, p.number("CLEAN"));
    let session = Session::of(p);
    let there = paged::start(p, session, How::Honestly, pages, core);
    let waits = Waits::new();
    let each = |n: u64, round, write: bool| {
        let began = now_us();
        let is_written = !n.is_multiple_of(clean);
        check(&there, n, if is_written { round } else { 0 });
        if write && is_written {
            for (at, word) in [0, PAGE - 8].into_iter().zip(holds(n, round + 1)) {
                there.write_word(n * PAGE + at, word);
            }
        }
        waits.note(now_us().saturating_sub(began));
    };
    for round in 0..rounds {
        for n in 0..pages {
            each(n, round, true);
        }
    }
    if p.number("HOLDS") == 1 {
        assert_eq!(ASKED.load(Relaxed), 0, "somebody asked already");
        say!(p, "holds {pages} pages");
        p.ready();
        lent::wait_until("the need of others", || ASKED.load(Relaxed) > 0);
        // They have what they can get.
        lent::wait_until("the end of that", || {
            now_us().saturating_sub(ASKED_US.load(Relaxed)) > 2_000_000
        });
        let [asked, n] = [&ASKED, &EVICTED].map(|n| n.load(Relaxed));
        say!(p, "was asked {asked} times, and gave {n} pages for others");
    }
    for n in 0..pages {
        each(n, rounds, false);
    }
    let [asked, evicted, written, supplied] =
        [&ASKED, &EVICTED, &WRITTEN, &SUPPLIED].map(|n| n.load(Relaxed));
    say!(
        p,
        "each of {pages} pages holds what was written: asked {asked} times, it evicted {evicted}, \
         wrote {written} back and supplied {supplied}; {waits}"
    );
    assert!(evicted >= written && written > 0 && supplied > pages);
    waits.check();
    if p.number("HOLDS") == 1 {
        report(p);
    }
    if let Ok(up) = p.text("UP").parse() {
        // The job above has 64 pages of its own, so its limit leaves 64
        // fewer than this one's does.
        let more = if up == 0 { pages as u32 } else { 64 };
        let r = session.memory(p.caller).pages(more, by());
        let why = NoMemory::AtLimit { up };
        assert_eq!(r, Err(Short { lent: 0, why }));
        say!(p, "is at the limit {up} above its own");
    }
    p.ready();
    stay()
}
