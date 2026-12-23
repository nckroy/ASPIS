// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service's processor time goes to, for the boot test (C23): its
//! start, and with the variable `meter=1` each turn. No production build has
//! it.
//!
//! **It reads the context's `consumed`,** the processor time since it was last
//! read. So a wait costs nothing here, and neither does the time after the
//! budget has ended.
//!
//! With `meter=1` the service takes one turn at a time, and doesn't
//! [`run`](Names::run) as in production, where an answer and the next receive
//! are one call of the kernel's. So each turn costs one such call more here,
//! and the reading of the time, which is another. Without it, the boot test
//! runs what production does.

use aspis_call::MAX_INLINE;
use aspis_driver::{Process, say};
use aspis_names::server::{Directories, Names};
use aspis_rt::interfaces::sched_context::v1::Calls as _;
use aspis_rt::kernel::SchedContext;
use aspis_rt::time;
use aspis_session::{Rt, Stop, Turn};
use idl_rt::kernel::Slot;

/// How many turns each line about them is for.
const TURNS: usize = 100;
/// How many of the first ones have a line of their own: the root server's
/// `mint` and `allow` are among them.
const FIRST: usize = 8;

pub struct Meter {
    context: SchedContext,
    /// Microseconds.
    turns: [u32; TURNS],
}

impl Meter {
    /// Logs what the start took. None unless each turn is to be measured too.
    pub fn started(p: &Process<'_, '_>) -> Option<Meter> {
        let m = Meter {
            context: SchedContext::from(Slot(p.start.block.self_.main_sc)),
            turns: [0; TURNS],
        };
        say!(p, "the start took {} us of processor time", m.used());
        let each = p.text("meter") == "1";
        each.then(|| {
            // What the line took is no turn's.
            m.used();
            m
        })
    }

    /// The processor time since this was last called, in microseconds.
    fn used(&self) -> u32 {
        let counts = self.context.consumed().unwrap_or(0);
        time::to_nanos(counts).map_or(0, |ns| (ns / 1_000) as u32)
    }

    /// Serves until something stops the server.
    pub fn serve(
        &mut self,
        p: &Process<'_, '_>,
        names: &mut Names<'_>,
        directories: &mut Directories<'_, '_, Rt>,
        buf: &mut [u8; MAX_INLINE],
    ) -> Stop {
        let mut first = true;
        loop {
            let turns = if first { FIRST } else { TURNS };
            for n in 0..turns {
                if let Turn::Stop(why) = names.turn(directories, buf) {
                    return why;
                }
                let took = self.used();
                if let Some(t) = self.turns.get_mut(n) {
                    *t = took;
                }
            }
            self.say(p, turns, first);
            first = false;
            self.used();
        }
    }

    fn say(&mut self, p: &Process<'_, '_>, turns: usize, first: bool) {
        let turns = self.turns.get_mut(..turns).unwrap_or(&mut []);
        if first {
            say!(p, "the first turns took {turns:?} us");
            return;
        }
        let sum: u32 = turns.iter().sum();
        turns.sort_unstable();
        // One in ten turns takes no longer than the first of these.
        let at = |tenths: usize| turns.get(turns.len() * tenths / 10).copied().unwrap_or(0);
        let longest = turns.last().copied().unwrap_or(0);
        say!(
            p,
            "{TURNS} turns took {sum} us: tenths {}, {}, {}, longest {longest}",
            at(1),
            at(5),
            at(9)
        );
    }
}
