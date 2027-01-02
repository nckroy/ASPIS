// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy of restarts: what an entry's end means (ADR 0082, rules 1 and
//! 2; C73).
//!
//! [`Supervisor`] says it for the plan ([`crate::plan`]). The first row that
//! fits decides:
//!
//! | The end | Verdict | Counts |
//! |---|---|---|
//! | Somebody asked for a stop | [`Verdict::GoOn`] | No |
//! | Somebody asked for a restart, or it starts again with its manager | [`Verdict::Restart`] at once | No |
//! | It wasn't started, because a manager or a condition isn't there | [`Verdict::GoOn`], and it waits | No |
//! | It wasn't started, because it needs more cores than there are | [`Verdict::GoOn`], critical or not, and it stays stopped | No |
//! | It wasn't started, because a manager didn't answer, or ended in the middle of a call | [`Verdict::GoOn`], and it waits. Past its bound, as the last row | Only as a failed start in a row |
//! | It ended with [`NOTHING_TO_DO`] before it was up, in a boot without the page that it is there for ([`End::spared`]) | [`Verdict::GoOn`], and it stays stopped | No |
//! | Its manager never gave it its grants again ([`Policy::on_grants`]) | As past its bound, the last row | |
//! | Class once, exit status 0 | [`Verdict::GoOn`] | No |
//! | Class once, any other end | [`Verdict::Reboot`] if critical, else [`Verdict::GoOn`] | |
//! | Class reboot | [`Verdict::Reboot`] | |
//! | Class restart, all of its run numbers used | [`Verdict::Reboot`] if critical, else [`Verdict::GoOn`] | |
//! | Class restart, exit status [`RESTORED`], and the machine was restored since the run was spawned | [`Verdict::Restart`] at once | No |
//! | [Never given up](#never-given-up) | [`Verdict::Restart`] after the wait of [`Again`] | In a row of its own |
//! | Class restart, within its bound | [`Verdict::Restart`] after the backoff | Yes |
//! | Class restart, past its bound, or the last of a row of runs that hung | [`Verdict::Reboot`] if critical, else [`Verdict::GoOn`], and it stays stopped | |
//!
//! An exit with status 0 of an entry of class restart is an end like any
//! other: a server doesn't finish.
//!
//! **The bound.** An entry is past it when, this end included, more than
//! `restarts` ends lie within `window_ms`, or more than `restarts` starts
//! failed in a row, whatever time they took: a start may take longer than
//! the window, and would be tried for ever. A start fails when its run ends
//! without having been up.
//!
//! The same goes for the grants of a client that runs: more than `restarts`
//! runs of its managers in a row that didn't answer when they were to give
//! them again. Each such run is ended, so without a bound a manager that hangs
//! for one client would be ended for ever, slower than its own window counts.
//! These are no failed starts of the client's, and no ends either, so they
//! have a row of their own.
//!
//! And for a server that hangs in each run: more than `restarts` runs in a row
//! that were up, and then left the root server's regular questions unanswered
//! ([`End::worked_ms`]). It takes up to four times its `liveness_ms` to end
//! one, so a window may never hold them all, and the server would be down for
//! good without anybody saying so. A run ends the row if it answered for as
//! long as the window, and as its `liveness_ms`. To have been up isn't enough:
//! each of them was.
//!
//! **An end after a restore.** A process whose secret came from before a
//! restore of the machine has to end, and says so with [`RESTORED`]. That end
//! is free if the root server's own count of restores has moved since it was to
//! spawn the run ([`End::restored`]). No program can hide a crash behind it:
//! only the entropy service, and one more holder of the route, can move the
//! count, and the next run begins with the new one. So each restore frees one
//! end of each entry at most, and an entry that ends with the status again and
//! again is given up as any other is. A panic, a fault or a hang counts, restore
//! or not. A free end changes no row, neither of failed starts nor of runs that
//! hung.
//!
//! **The backoff** is `backoff_ms`, twice that for the second end within the
//! window, and so on, but at most the window. [`waits_ms`] is what they come
//! to. The manifest's check holds it to half of the window: a server that ends
//! as soon as it is up would never get past a bound whose waits fill it.
//!
//! The window is multiplied by the deadline scale (`root.deadline-scale`),
//! since crashes come further apart on a slow machine, and are one loop all
//! the same. The backoff isn't: a longer wait helps nobody.
//!
//! # Never given up
//!
//! The process manager's entry is marked `never_given_up`, and has no bound.
//! However often it ends, and of whatever, it is started again, after waits that
//! get longer up to a minute ([`crate::again`]). It starts the shells, a person's
//! only way to do anything at the screen. A run that exits with status 0 was done.
//! A run that hung counts like any other, and one that somebody ended, or that ends
//! with dm, begins the row anew. If dm doesn't answer when the process manager is
//! started, that one waits for dm's next run. That one comes: the plan ends a
//! manager for a single answer that it misses then, however well it goes on.
//! **Only its last run number leaves it stopped** ([`MAX_RUN`]): with a minute
//! between two runs, that is after nearly three days. If dm itself is past its
//! bound, there is no screen for a shell.

use crate::again::Again;
use crate::check::NOTHING_TO_DO;
use crate::env::MAX_RUN;
use crate::manifest::types::{Class, Manifest, RestartBound};
use crate::plan::{AskedFor, End, How, Past, Policy, Verdict, Why};
use crate::{ENTRIES, PerEntry};

/// The exit status of a process that ends because its machine was restored:
/// `aspis_rt::exit::RESTORED`, which this crate doesn't depend on. The root
/// server checks that they are one.
pub const RESTORED: u64 = 5;

/// The bound of an entry whose row in the manifest has none (ADR 0082,
/// rule 1).
pub const DEFAULT_BOUND: RestartBound = RestartBound {
    restarts: 3,
    window_ms: 60_000,
    backoff_ms: 100,
};

/// The most restarts that a bound may allow within its window, and so the
/// most ends that are remembered of an entry.
pub const MAX_RESTARTS: u32 = 8;
const MOST: usize = MAX_RESTARTS as usize;

/// The waits before the `restarts` restarts that a bound allows, together. So
/// long after the first end comes the one that is too many, if the starts take
/// no time.
pub fn waits_ms(b: &RestartBound) -> u64 {
    let record = Record::new(b, 1);
    (1..=record.restarts.into()).map(|n| record.wait(n)).sum()
}

/// The last and longest of them.
pub fn longest_wait_ms(b: &RestartBound) -> u64 {
    let record = Record::new(b, 1);
    record.wait(record.restarts.into())
}

/// What is remembered of an entry. There are many, on the boot thread's stack.
#[derive(Clone, Copy, Debug)]
struct Record {
    /// The bound: at most [`MAX_RESTARTS`], and the window scaled.
    window: u64,
    backoff: u32,
    restarts: u16,
    /// How many runs in a row were up, and then stopped answering.
    hung: u16,
    /// A run that answers for so long ends that row. Scaled.
    works: u64,
    ends: Ends,
    /// How many of its starts failed since it was last up.
    failed: u32,
    /// How many runs of its managers in a row left it without its grants.
    ungranted: u32,
}

/// What is remembered of an entry's ends that count.
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The times of the last ones. The first `kept` are there, the oldest
    /// first.
    Bounded { at: [u64; MOST], kept: u32 },
    /// The entry is never given up, and has no bound.
    Endless(Again),
}

impl Ends {
    const NONE: Ends = Ends::Bounded {
        at: [0; MOST],
        kept: 0,
    };

    /// An end at `now` that counts: how many there are within the window,
    /// with it. 0 for an entry without a bound.
    fn count(&mut self, now: u64, window: u64) -> u32 {
        let Ends::Bounded { at, kept: last } = self else {
            return 0;
        };
        // Those that lie within the window go to the front.
        let mut kept = 0;
        for n in 0..at.len().min(*last as usize) {
            let Some(&end) = at.get(n) else { break };
            if now.saturating_sub(end) <= window
                && let Some(place) = at.get_mut(kept)
            {
                *place = end;
                kept += 1;
            }
        }
        let ends = kept as u32 + 1;
        if kept == MOST {
            // The oldest makes room. It isn't missed: the entry is past any
            // bound there is.
            at.rotate_left(1);
            kept -= 1;
        }
        if let Some(place) = at.get_mut(kept) {
            *place = now;
        }
        *last = kept as u32 + 1;
        ends
    }
}

impl Record {
    fn new(bound: &RestartBound, scale: u32) -> Record {
        let window = u64::from(bound.window_ms) * u64::from(scale.max(1));
        Record {
            window,
            backoff: bound.backoff_ms,
            restarts: bound.restarts.min(MAX_RESTARTS) as u16,
            hung: 0,
            works: window,
            ends: Ends::NONE,
            failed: 0,
            ungranted: 0,
        }
    }

    /// Whether the entry is never given up.
    fn is_endless(&self) -> bool {
        matches!(self.ends, Ends::Endless(_))
    }

    /// A start failed. How it is past its bound, if it is.
    fn fail(&mut self) -> Option<Past> {
        self.failed = self.failed.saturating_add(1);
        let times = self.failed;
        (times > self.restarts.into()).then_some(Past::NotStarted { times })
    }

    /// A run that was up hung. How the entry is past its bound, if it is.
    fn hang(&mut self) -> Option<Past> {
        self.hung = self.hung.saturating_add(1);
        let times = self.hung.into();
        (self.hung > self.restarts).then_some(Past::NotAnswering { times })
    }

    /// The wait before the restart after the `n`th end, from 1.
    fn wait(&self, n: u32) -> u64 {
        let twice = 1u64.checked_shl(n.saturating_sub(1)).unwrap_or(u64::MAX);
        u64::from(self.backoff)
            .saturating_mul(twice)
            .min(self.window)
    }
}

/// The policy (module docs). It takes some 3.3 KiB.
#[derive(Clone, Debug)]
pub struct Supervisor {
    of: PerEntry<Record>,
    past: Option<Past>,
}

impl Supervisor {
    /// The policy for `m`, whose windows are multiplied by `scale`
    /// (`root.deadline-scale`, from 1).
    pub fn new(m: &Manifest<'_>, scale: u32) -> Supervisor {
        let mut of = PerEntry([Record::new(&DEFAULT_BOUND, scale); ENTRIES]);
        for (e, record) in m.entries.iter().zip(&mut of.0) {
            if let Some(bound) = &e.restart_bound {
                *record = Record::new(bound, scale);
            }
            let liveness = u64::from(e.liveness_ms.unwrap_or(0));
            record.works = record.window.max(liveness * u64::from(scale.max(1)));
            if e.never_given_up {
                record.ends = Ends::Endless(Again::new());
            }
        }
        Supervisor { of, past: None }
    }

    /// The entry is past its bound.
    fn give_up(&mut self, end: &End, past: Past) -> Verdict {
        // Who starts it by hand lets it try anew. What it ended of within
        // the window still counts.
        let record = &mut self.of[end.run.entry];
        (record.failed, record.hung, record.ungranted) = (0, 0, 0);
        self.past = Some(past);
        lost(end)
    }
}

/// The verdict on an entry that can't be kept running.
fn lost(end: &End) -> Verdict {
    if end.critical {
        Verdict::Reboot
    } else {
        Verdict::GoOn
    }
}

impl Policy for Supervisor {
    fn on_end(&mut self, now: u64, end: &End) -> Verdict {
        self.past = None;
        let record = &mut self.of[end.run.entry];
        if end.was_up {
            record.failed = 0;
        }
        if end.worked_ms.is_some_and(|ms| ms >= record.works) {
            record.hung = 0;
        }
        if (end.asked != AskedFor::Nothing || end.with_manager)
            && let Ends::Endless(again) = &mut record.ends
        {
            *again = Again::new();
        }
        match end.asked {
            AskedFor::Stop => return Verdict::GoOn,
            AskedFor::Restart => return Verdict::Restart { after_ms: 0 },
            AskedFor::Nothing if end.with_manager => return Verdict::Restart { after_ms: 0 },
            AskedFor::Nothing => {}
        }
        if let How::NotStarted(Why::Manager(_) | Why::Condition(_) | Why::TooFewCores(_)) = end.how
        {
            return Verdict::GoOn;
        }
        if end.spared && !end.was_up && end.how == How::Exit(NOTHING_TO_DO) {
            return Verdict::GoOn;
        }
        if end.unanswered {
            return match record.fail() {
                Some(past) if !record.is_endless() => self.give_up(end, past),
                _ => Verdict::GoOn,
            };
        }
        if let How::Ungranted(_) = end.how {
            let times = record.ungranted;
            return self.give_up(end, Past::NotGranted { times });
        }
        match end.class {
            Class::Once if end.is_success() => return Verdict::GoOn,
            Class::Once => return lost(end),
            Class::Reboot => return Verdict::Reboot,
            Class::Restart if end.run.run >= MAX_RUN => return lost(end),
            Class::Restart if end.restored && end.how == How::Exit(RESTORED) => {
                return Verdict::Restart { after_ms: 0 };
            }
            Class::Restart => {}
        }
        if let Ends::Endless(again) = &mut record.ends {
            let worked = end.worked_ms.unwrap_or(0);
            let after_ms = match end.how {
                How::Exit(0) if end.was_up => again.done(now, worked),
                _ => again.failed(worked),
            };
            return Verdict::Restart { after_ms };
        }
        let ends = record.ends.count(now, record.window);
        let row = match end.how {
            _ if !end.was_up => record.fail(),
            How::Unanswering if end.worked_ms.is_some() => record.hang(),
            _ => None,
        };
        let past = (ends > record.restarts.into()).then_some(Past::Ended {
            times: ends,
            within_ms: record.window,
        });
        match past.or(row) {
            None => Verdict::Restart {
                after_ms: record.wait(ends),
            },
            Some(past) => self.give_up(end, past),
        }
    }

    fn on_grants(&mut self, client: usize, answered: bool) -> bool {
        let record = &mut self.of[client];
        record.ungranted = match answered {
            true => 0,
            false => record.ungranted.saturating_add(1),
        };
        // The check lets no entry that is never given up get here (rule 45).
        !record.is_endless() && record.ungranted > record.restarts.into()
    }

    fn past(&self) -> Option<Past> {
        self.past
    }
}
