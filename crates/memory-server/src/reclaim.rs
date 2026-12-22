// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How memory is reclaimed: the parts of a pass, and what is known of each
//! pager (ADR 0058, rule 7; ADR 0074, rules 7 to 10).
//!
//! **A pass** has a scope: the node, or the subtree of a registered job
//! whose limit binds. One pass is open for a scope, and every job that waits
//! for memory there shares it. A piece that no original is left for has a
//! scope of its own, whose pass evicts nothing: evicted pages make no
//! original whole. So its failure says nothing of the node's pages.
//! [`crate::server`] takes one step of each open pass in a round:
//!
//! | Step | What S does | Leaves when |
//! |---|---|---|
//! | 0 | waits for a whole original on its way to the store (node only) | none is |
//! | 1 | takes back free borrowed pages, and has W take empty pieces | every job was looked at once |
//! | 2 | asks pagers for clean pages | all have answered, or half of the pass's time ran out |
//! | 3 | advances the pressure eventcount, waits, and does step 1 again | that is done |
//! | 4 | asks pagers for dirty pages | all have answered, or the pass's time ran out |
//!
//! Steps 1 to 4 share one deadline. A pass ends as soon as enough is free,
//! whatever its step. Step 5, a job's own pages ([`Own`]), and step 6, the
//! refusal, are each job's own.
//!
//! **Pagers** are asked with a one-way message that goes only to a pager
//! that is receiving, so S never waits for one ([`Asks`]). One request is out
//! for each registration. One that gets no answer in its time is a *strike*,
//! unless the job's accounts show that something was evicted. After three
//! strikes in a row, steps 2 and 4 leave that pager out for a while. Step 5
//! never does. A pager that answers has no strike, whatever its answer says:
//! a busy job may fault in as much as its pager evicts.
//!
//! **Strikes are the job's, for each of its two places.** A pager that
//! registers inherits those of the one before it there. So a job whose pager
//! is silent gains nothing by registering it again.

pub use crate::account::Ms;
use crate::rows::PAGERS;
use crate::settings::{ASKS_IN_ROUND, FAIR_ASK_MS, MAX_BATCH_PAGES, ROWS, SKIP_MS, STRIKES};

/// Which pages a pager is to evict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Only those that needn't be written back.
    Clean,
    /// Dirty ones too, each written back first.
    Dirty,
}

/// Each job's part of the pages to evict: in proportion to its excess, what
/// it holds above its reservation (ADR 0074, rule 9). Rounded up, never more
/// than the excess, and at most [`MAX_BATCH_PAGES`].
pub fn quotas(pages: u64, excess: &[u64; ROWS]) -> [u32; ROWS] {
    let total: u128 = excess.iter().map(|&e| u128::from(e)).sum();
    excess.map(|e| {
        let part = (u128::from(pages) * u128::from(e))
            .checked_div(total)
            .map(|down| down + u128::from(down * total < u128::from(pages) * u128::from(e)));
        let part = part.unwrap_or(0).min(e.into());
        part.min(MAX_BATCH_PAGES.into()) as u32
    })
}

/// The places that pagers are registered in, over all rows.
pub const PLACES: usize = ROWS * PAGERS;

/// A set of places, a bit for each.
pub type Places = u64;
const _: () = assert!(PLACES == Places::BITS as usize);

/// The bit of a row's place.
pub fn place(row: usize, place: usize) -> Places {
    1u64.checked_shl((row * PAGERS + place) as u32).unwrap_or(0)
}

/// Both places of a row.
pub fn places_of(row: usize) -> Places {
    (0..PAGERS).map(|p| place(row, p)).sum()
}

/// The row and the place of a bit's number.
pub fn row_of(at: usize) -> (usize, usize) {
    (at / PAGERS, at % PAGERS)
}

/// A request that a pager received and hasn't answered.
#[derive(Clone, Copy, Debug)]
struct Ask {
    id: u64,
    until: Ms,
    given: Ms,
    /// How many pages the job used when it was sent.
    used: u64,
}

/// What is known of a place's pager, and of those before it.
#[derive(Clone, Copy, Debug)]
struct Line {
    out: Option<Ask>,
    /// Since when it isn't receiving, though S has something for it.
    deaf: Option<Ms>,
    strikes: u8,
    skip_until: Ms,
}

const IDLE: Line = Line {
    out: None,
    deaf: None,
    strikes: 0,
    skip_until: 0,
};

/// The requests to pagers (module docs).
#[derive(Clone, Debug)]
pub struct Asks {
    lines: [Line; PLACES],
    last: u64,
    /// Where the next search for a pager to ask begins, so that each has its
    /// turn.
    turn: usize,
    /// Tried in this round already.
    tried: Places,
    left: usize,
}

impl Default for Asks {
    fn default() -> Asks {
        Asks::new()
    }
}

impl Asks {
    pub const fn new() -> Asks {
        Asks {
            lines: [IDLE; PLACES],
            last: 0,
            turn: 0,
            tried: 0,
            left: 0,
        }
    }

    /// A round begins: each pager may be tried once, [`ASKS_IN_ROUND`] in
    /// all.
    pub fn begin_round(&mut self) {
        (self.tried, self.left) = (0, ASKS_IN_ROUND);
    }

    /// The pager at these places is gone. A request that it left unanswered
    /// is over, and is a strike as if its time were ([`Asks::expire`],
    /// [`Asks::unreached`]).
    pub fn left(&mut self, places: Places, now: Ms, used: u64) {
        self.unreached(places, now);
        for (at, line) in self.lines.iter_mut().enumerate() {
            if places & 1 << at == 0 {
                continue;
            }
            if let Some(ask) = line.out.take() {
                let sent = ask.until.saturating_sub(ask.given);
                over(line, ask, now.saturating_sub(sent), now, used);
            }
        }
    }

    /// Another job has these places.
    pub fn clear(&mut self, places: Places) {
        for (at, line) in self.lines.iter_mut().enumerate() {
            if places & 1 << at != 0 {
                *line = IDLE;
            }
        }
    }

    fn with(&self, which: impl Fn(&Line) -> bool) -> Places {
        let all = self.lines.iter().enumerate();
        all.filter(|(_, l)| which(l))
            .map(|(at, _)| 1u64 << at)
            .sum()
    }

    /// The pagers that have a request.
    pub fn out(&self) -> Places {
        self.with(|l| l.out.is_some())
    }

    /// The pagers that steps 2 and 4 leave out.
    pub fn skipped(&self, now: Ms) -> Places {
        self.with(|l| now < l.skip_until)
    }

    /// The next of these to send a request to, and the request's number. It
    /// has none out, and wasn't tried in this round. None once only `keep`
    /// tries are left.
    pub fn next(&mut self, of: Places, keep: usize) -> Option<(usize, u64)> {
        let free = of & !self.out() & !self.tried;
        if free == 0 || self.left <= keep {
            return None;
        }
        let ahead = free.rotate_right(self.turn as u32).trailing_zeros() as usize;
        let at = (self.turn + ahead) % PLACES;
        self.turn = (at + 1) % PLACES;
        self.tried |= 1 << at;
        self.left -= 1;
        self.last += 1;
        Some((at, self.last))
    }

    /// The pager at this place received the request of this number, or
    /// wasn't receiving. The job used `used` pages then.
    pub fn sent(&mut self, at: usize, id: u64, received: bool, now: Ms, until: Ms, used: u64) {
        let Some(line) = self.lines.get_mut(at) else {
            return;
        };
        if received {
            line.deaf = None;
            line.out = Some(Ask {
                id,
                until,
                given: until.saturating_sub(now),
                used,
            });
        } else {
            line.deaf.get_or_insert(now);
        }
    }

    /// A pager of this row's job says that it is done with this request.
    /// Says whether it had it. If not, the request is over, or another's.
    pub fn done(&mut self, row: usize, id: u64) -> bool {
        for line in self.lines.iter_mut().skip(row * PAGERS).take(PAGERS) {
            if line.out.is_some_and(|a| a.id == id) {
                *line = IDLE;
                return true;
            }
        }
        false
    }

    /// Ends the requests whose time is over. `used` says how many pages a
    /// row's job uses now.
    pub fn expire(&mut self, now: Ms, used: impl Fn(usize) -> u64) {
        for (at, line) in self.lines.iter_mut().enumerate() {
            let Some(ask) = line.out.filter(|a| a.until <= now) else {
                continue;
            };
            line.out = None;
            over(line, ask, ask.given, now, used(row_of(at).0));
        }
    }

    /// The time to send these a request is over. One that never received in
    /// all that time was silent too.
    pub fn unreached(&mut self, of: Places, now: Ms) {
        for (at, line) in self.lines.iter_mut().enumerate() {
            if of & 1 << at == 0 {
                continue;
            }
            let deaf = line.deaf.take();
            if deaf.is_some_and(|since| now.saturating_sub(since) >= FAIR_ASK_MS.into()) {
                strike(line, now);
            }
        }
    }
}

/// A request is over with no answer, after its pager had it for `had`.
fn over(line: &mut Line, ask: Ask, had: Ms, now: Ms, used: u64) {
    if used < ask.used {
        line.strikes = 0;
    } else if had >= FAIR_ASK_MS.into() {
        strike(line, now);
    }
}

fn strike(line: &mut Line, now: Ms) {
    line.strikes = line.strikes.saturating_add(1);
    if line.strikes >= STRIKES {
        // One more after that is enough, until it answers.
        line.skip_until = now.saturating_add(SKIP_MS.into());
    }
}

/// Where a pass is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// 0.
    Give,
    /// 1, and once more after 3.
    TakeBack { again: bool },
    /// 2 and 4.
    Evict(Phase),
    /// 3, until this time.
    Pressure(Ms),
}

/// The pagers that a phase of evicting is about.
#[derive(Clone, Copy, Debug)]
pub struct Round {
    pub phase: Phase,
    pub until: Ms,
    /// Those to ask still.
    pub to_ask: Places,
    /// Those asked.
    pub asked: Places,
}

impl Round {
    pub fn new(phase: Phase, until: Ms, to_ask: Places) -> Round {
        Round {
            phase,
            until,
            to_ask,
            asked: 0,
        }
    }

    /// Whether every pager has answered, or the time is over.
    pub fn is_over(&self, asks: &Asks, now: Ms) -> bool {
        now >= self.until || self.to_ask == 0 && self.asked & asks.out() == 0
    }

    /// This one received its request.
    pub fn reached(&mut self, at: usize) {
        self.to_ask &= !(1 << at);
        self.asked |= 1 << at;
    }
}

/// An open pass (module docs).
#[derive(Clone, Copy, Debug)]
pub struct Pass {
    pub step: Step,
    /// When steps 1 to 4 are over.
    pub until: Ms,
    /// Until when it waits for an original, once it has begun to.
    pub give_until: Option<Ms>,
    /// S's last step of it.
    pub seen: Ms,
    /// The rows to look at still, in step 1.
    pub looks: u32,
    /// The row whose pieces are looked at, and from which address on.
    pub list: Option<(usize, u64)>,
    /// Step 2's or 4's pagers.
    pub round: Round,
    /// How many pages each row's pagers are to evict.
    pub quota: [u32; ROWS],
    /// How many pages were missing when the phase began.
    pub short: u64,
    /// It waits for an original in this round.
    pub paused: bool,
}

impl Pass {
    pub fn new(now: Ms) -> Pass {
        Pass {
            step: Step::Give,
            until: Ms::MAX,
            give_until: None,
            seen: now,
            looks: 0,
            list: None,
            round: Round::new(Phase::Clean, 0, 0),
            quota: [0; ROWS],
            short: 0,
            paused: false,
        }
    }

    /// Time that it waited doesn't count.
    pub fn put_off(&mut self, by: Ms) {
        self.until = self.until.saturating_add(by);
        self.round.until = self.round.until.saturating_add(by);
        if let Step::Pressure(until) = &mut self.step {
            *until = until.saturating_add(by);
        }
    }
}

/// Step 5: a job's own pages, clean, then dirty.
#[derive(Clone, Copy, Debug)]
pub struct Own {
    pub until: Ms,
    pub round: Round,
}

impl Own {
    /// Clean pages have half of the time at most. No pager is left out.
    pub fn new(now: Ms, within: u32, pagers: Places) -> Own {
        Own {
            until: now + Ms::from(within),
            round: Round::new(Phase::Clean, now + Ms::from(within / 2), pagers),
        }
    }
}
