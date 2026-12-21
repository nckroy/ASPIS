// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Making a program's calls, and judging each one's result as far as EL0
//! can.
//!
//! [`run`] makes one actor's records, in order, through a [`Machine`]: in
//! the guest the kernel interface library, in the tests a host's stand-in.
//! The kernel checks itself as it goes (ADR 0068, rule 11). This module
//! adds what only the caller sees. A call is a [`Finding`] when:
//!
//! - the runtime or the library refused to make it, or the library
//!   returned `aspis.rpc`'s `internal`, or a word that isn't a return word;
//! - it failed with an error its method doesn't declare, or ended as a wait
//!   does when the method has no deadline;
//! - it succeeded, and a word of the result isn't a value of its type
//!   ([`Method::misfit`]), or isn't what the request says ([`wrong`], for
//!   the methods that are the library's own code).
//!
//! It also counts, for each method, the calls made and how they ended. The
//! kernel can't: several methods share one of its call numbers.

use aspis_kil_format::word::{Space, decode, rpc};

use crate::fill::fill;
use crate::program::{Env, Op, Program, Record};
use crate::table::{MAX_WORDS, METHODS, Method, Type, kind};

/// The most words of any method's result.
pub const MAX_OUTS: usize = {
    let (mut most, mut i) = (0, 0);
    while i < METHODS.len() {
        if METHODS[i].outs.len() > most {
            most = METHODS[i].outs.len();
        }
        i += 1;
    }
    most
};

/// What makes the calls, and what surrounds them.
pub trait Machine {
    /// Calls `m`, and returns the library function's return word, or `None`
    /// if the runtime finds no such function.
    fn call(
        &mut self,
        m: &'static Method,
        target: u64,
        words: &[u64; MAX_WORDS],
        outs: &mut [u64; MAX_OUTS],
    ) -> Option<u64>;

    /// Puts `word` at `offset` in the caller's IPC buffer.
    fn put(&mut self, offset: usize, word: u64);

    /// Has the kernel audit itself when the caller's next calls stop, or no
    /// longer.
    fn audit(&mut self, on: bool);

    /// The caller is about to make record `place` of the program.
    fn begin(&mut self, place: usize);

    /// The virtual count now, read without a call.
    fn count(&mut self) -> u64;

    /// How often it counts in a second.
    fn frequency(&mut self) -> u64;

    /// Raises the interrupt of a record that is no call
    /// ([`crate::program::Op::RaiseSpi`], [`crate::program::Op::RaiseMsi`]),
    /// in its place among the actor's records. Only the supervisor has such
    /// records, so a worker needn't.
    fn raise(&mut self, _op: Op) {}
}

/// Which of an actor's calls the kernel audits itself after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Audit {
    /// Every how many calls: 1 for every call, 0 for none.
    pub spacing: u64,
    /// How many calls count as made before the first. It varies with the
    /// program, so the audited calls aren't always the same few places.
    pub offset: u64,
}

/// Why a call is a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// The runtime found no such function in the library.
    NoFunction = 1,
    /// The library returned `internal`: the kernel's answer made no sense
    /// to it.
    Internal,
    /// The return word isn't one.
    BadWord,
    /// The method doesn't declare the error.
    Undeclared,
    /// The result's word isn't a value of its type.
    Misfit,
    /// The result isn't what the request asks for ([`wrong`]).
    Wrong,
}

impl Why {
    const ALL: [Why; 6] = [
        Why::NoFunction,
        Why::Internal,
        Why::BadWord,
        Why::Undeclared,
        Why::Misfit,
        Why::Wrong,
    ];

    /// What it says in a report, before the method's name.
    pub const fn text(self) -> &'static str {
        match self {
            Why::NoFunction => "the library has no function for",
            Why::Internal => "the library returned internal for",
            Why::BadWord => "a malformed return word from",
            Why::Undeclared => "an undeclared error from",
            Why::Misfit => "a result of the wrong type from",
            Why::Wrong => "a wrong result from",
        }
    }

    /// The reason numbered `n`.
    pub fn of(n: u64) -> Option<Why> {
        Why::ALL.into_iter().find(|w| *w as u64 == n)
    }
}

/// A call whose result can't be right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub why: Why,
    /// The record's place in the program.
    pub place: usize,
    /// The return word, or the result's word that is wrong.
    pub detail: u64,
}

/// How often one method was called, and how its calls ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    pub made: u16,
    pub ok: u16,
    /// Calls refused: one of the interface's own errors.
    pub refused: u16,
}

impl Count {
    /// Both directions of one word of [`crate::area::word::COUNTS`].
    pub const fn word(self) -> u64 {
        self.made as u64 | (self.ok as u64) << 16 | (self.refused as u64) << 32
    }

    pub const fn from_word(w: u64) -> Count {
        Count {
            made: w as u16,
            ok: (w >> 16) as u16,
            refused: (w >> 32) as u16,
        }
    }
}

/// How many error codes [`Tally::errors`] counts: an interface's own
/// errors are numbered below this (`aspis.kernel`'s end at 23).
pub const ERROR_CODES: usize = 32;

/// A [`Count`] for each method, by its place in [`METHODS`], and the
/// refusals by their error's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tally {
    pub methods: [Count; METHODS.len()],
    /// Refusals with each of the interfaces' own error codes, whatever the
    /// method: so a run's share of `invalid_capability` (4) and
    /// `job_dying` (19) shows how much of it a program spent on a pool it
    /// had already destroyed.
    pub errors: [u32; ERROR_CODES],
}

impl Tally {
    /// Adds `other`'s counts to these.
    pub fn add(&mut self, other: &Tally) {
        for (c, o) in self.methods.iter_mut().zip(&other.methods) {
            c.made = c.made.saturating_add(o.made);
            c.ok = c.ok.saturating_add(o.ok);
            c.refused = c.refused.saturating_add(o.refused);
        }
        for (e, o) in self.errors.iter_mut().zip(&other.errors) {
            *e = e.saturating_add(*o);
        }
    }
}

impl Default for Tally {
    fn default() -> Self {
        Tally {
            methods: [Count {
                made: 0,
                ok: 0,
                refused: 0,
            }; METHODS.len()],
            errors: [0; ERROR_CODES],
        }
    }
}

/// Makes `actor`'s calls in `p` (module docs), and stops at the first
/// finding. A record that raises an interrupt is no call: it goes to
/// [`Machine::raise`].
pub fn run(
    p: &Program,
    actor: u8,
    audit: Audit,
    env: &impl Env,
    m: &mut impl Machine,
    tally: &mut Tally,
) -> Result<(), Finding> {
    let mut made = match audit.spacing {
        0 | 1 => 0,
        n => audit.offset % n,
    };
    if audit.spacing == 1 {
        m.audit(true);
    }
    let mine = p.records().iter().enumerate();
    for (place, r) in mine.filter(|(_, r)| r.actor == actor) {
        let Some(method) = r.method() else {
            m.begin(place);
            m.raise(r.op);
            continue;
        };
        m.begin(place);
        made += 1;
        let audited = audit.spacing > 1 && made % audit.spacing == 0;
        if audited {
            m.audit(true);
        }
        let end = make(r, method, env, m);
        if audited {
            m.audit(false);
        }
        if let Some(c) = tally.methods.get_mut(method.place as usize) {
            c.made = c.made.saturating_add(1);
            match end {
                Ok(End::Ok) => c.ok = c.ok.saturating_add(1),
                Ok(End::Refused(_)) => c.refused = c.refused.saturating_add(1),
                Ok(End::Waited) | Err(_) => {}
            }
        }
        if let Ok(End::Refused(Some(code))) = end
            && let Some(e) = tally.errors.get_mut(usize::from(code))
        {
            *e = e.saturating_add(1);
        }
        if let Err((why, detail)) = end {
            return Err(Finding { why, place, detail });
        }
    }
    if audit.spacing == 1 {
        m.audit(false);
    }
    Ok(())
}

/// How a call that is no finding ended.
enum End {
    Ok,
    /// With the interface's own error code, or `None` for what the library
    /// makes of an endpoint that has gone.
    Refused(Option<u8>),
    /// Its wait ended without what it waited for.
    Waited,
}

/// Makes `r`'s call and judges it.
fn make(
    r: &Record,
    method: &'static Method,
    env: &impl Env,
    m: &mut impl Machine,
) -> Result<End, (Why, u64)> {
    fill(r, env, &mut |offset, word| m.put(offset, word));
    let before = m.count();
    let (target, words) = (r.target(env), r.words(env));
    let mut outs = [0; MAX_OUTS];
    let Some(word) = m.call(method, target, &words, &mut outs) else {
        return Err((Why::NoFunction, 0));
    };
    let after = m.count();
    let waits = method.words.iter().any(|w| w.ty == Type::Deadline);
    match decode(word) {
        Err(_) => Err((Why::BadWord, word)),
        Ok(None) => {
            if let Some(i) = misfit(method, &outs) {
                return Err((Why::Misfit, outs.get(i).copied().unwrap_or(0)));
            }
            match wrong(method, &words, &outs, (before, after, m.frequency())) {
                Some(detail) => Err((Why::Wrong, detail)),
                None => Ok(End::Ok),
            }
        }
        Ok(Some(e)) => match (e.space, e.code) {
            (Space::Own, c) if c < 64 && method.errors >> c & 1 == 1 => {
                Ok(End::Refused(u8::try_from(c).ok()))
            }
            (Space::Rpc, rpc::CANCELED | rpc::DEADLINE_PASSED) if waits => Ok(End::Waited),
            // What the library makes of a send to an endpoint that has gone.
            (Space::Rpc, rpc::INDETERMINATE | rpc::SESSION_ENDED)
                if method.interface == kind::ENDPOINT =>
            {
                Ok(End::Refused(None))
            }
            (Space::Rpc, rpc::INTERNAL) => Err((Why::Internal, word)),
            _ => Err((Why::Undeclared, word)),
        },
    }
}

/// The first word of the result that its type can't hold.
fn misfit(m: &Method, outs: &[u64]) -> Option<usize> {
    let name = m.misfit(outs)?;
    m.outs.iter().position(|w| w.name == name)
}

/// What the clock's methods and `cnode/copy_table` must return. They are
/// the library's own code, so no check in the kernel sees them. `(before,
/// after, frequency)` is the count read around the call, and its rate. The
/// word that is wrong, or `None` if the result fits the request.
fn wrong(
    m: &Method,
    words: &[u64; MAX_WORDS],
    outs: &[u64],
    (before, after, frequency): (u64, u64, u64),
) -> Option<u64> {
    const NANOS: u128 = 1_000_000_000;
    let out = *outs.first()?;
    let x = u128::from(words[0]);
    let f = u128::from(frequency);
    let capped = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
    let counts = capped((x * f).div_ceil(NANOS));
    let right = match (m.interface, m.name) {
        (kind::CLOCK, "now") => (before..=after).contains(&out),
        (kind::CLOCK, "frequency") => out == frequency,
        (kind::CLOCK, "to_counts") => out == counts,
        (kind::CLOCK, "to_nanos") => out == capped(x * NANOS / f.max(1)),
        (kind::CLOCK, "deadline_after") => {
            let from = |t: u64| t.saturating_add(counts).max(1);
            (from(before)..=from(after)).contains(&out)
        }
        (kind::CNODE, "copy_table") => {
            let word = |name: &str| {
                let i = m.words.iter().position(|w| w.name == name);
                i.and_then(|i| words.get(i)).copied().unwrap_or(0)
            };
            let &[copied, skipped, first, ..] = outs else {
                return Some(0);
            };
            const REFUSE: u64 = 0;
            // The first slot skipped may be at address 0.
            copied + skipped <= word("limit")
                && (first == 0 || skipped != 0)
                && (skipped == 0 || word("mode") != REFUSE)
        }
        _ => true,
    };
    (!right).then_some(out)
}
