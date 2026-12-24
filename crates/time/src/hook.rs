// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time hook of test builds (ADR 0036, rule 7; ADR 0088, rule 10):
//! arguments of the kernel's command line that stand for a person, or make
//! the clock wrong.
//!
//! | Argument | Does |
//! |---|---|
//! | `root.time.trust=1` | The hardware clock counts as vouched for, as if it were right, unless the stored record or somebody in this run says something else. It takes effect when the first try at the record is over |
//! | `root.time.offset-ms=<n>` | Added to every date that `now` and `status` answer with, after everything else |
//! | `root.time.rate-ppm=<n>` | So many microseconds for each second of the node's count, added the same way |
//!
//! The last two may be negative. The service doesn't know that its clock is
//! wrong then: its state, its uncertainty and its floor are as without them.
//!
//! It is compiled only with the feature `hook`, and `check-production` refuses
//! a production image that holds [`MARKER`].

use crate::{
    Date,
    clock::Clock,
    record::{FIRST_HAND, MILLISECOND, Record, Trust},
};

use aspis_interfaces::aspis::time::control::v1::types::StoreState;

/// In every program that holds the hook.
pub static MARKER: [u8; 16] = *b"ASPIS-TIME-HOOK!";

/// The arguments' names, as the service's environment has them. A kernel
/// argument's key has no `_`.
pub const NAMES: [&str; 3] = ["trust", "offset-ms", "rate-ppm"];

/// The hook's arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hook {
    trust: bool,
    offset_ms: i64,
    rate_ppm: i64,
}

impl Hook {
    /// Reads the arguments, with `text` giving each one's value, or "" for
    /// one that isn't there. The error is the name of one whose value is
    /// none: a test that asks for a clock that is wrong must not get one
    /// that is right.
    pub fn parse<'t>(text: impl Fn(&'static str) -> &'t str) -> Result<Hook, &'static str> {
        core::hint::black_box(&MARKER);
        let [trust, offset, rate] = NAMES;
        let number = |name| match text(name) {
            "" => Ok(0),
            t => t.parse::<i64>().map_err(|_| name),
        };
        Ok(Hook {
            trust: match text(trust) {
                "" | "0" => false,
                "1" => true,
                _ => return Err(trust),
            },
            offset_ms: number(offset)?,
            rate_ppm: number(rate)?,
        })
    }

    /// Vouches for the hardware clock, if the hook is to, once the first try
    /// at the stored record is over.
    pub(crate) fn vouch(&self, clock: &mut Clock, now: u64) {
        let c = clock.clock(now);
        let nobody = c.confirmed == 0 && !c.trusted;
        if self.trust && nobody && c.store != StoreState::LOADING {
            let floor = clock.status(now).floor.seconds();
            clock.take_in(
                &Record {
                    floor,
                    trust: Some(Trust {
                        offset_ms: 0,
                        error_ms: 0,
                    }),
                    // It stands for a person.
                    hops: FIRST_HAND,
                },
                now,
            );
        }
    }

    /// The date as the service says it at this moment.
    pub(crate) fn skewed(&self, date: Date, now: u64) -> Date {
        let offset = i128::from(self.offset_ms).saturating_mul(MILLISECOND.into());
        let rate = i128::from(self.rate_ppm)
            .saturating_mul(now.into())
            .div_euclid(1_000_000);
        let nanos = date.as_nanos().saturating_add(offset).saturating_add(rate);
        let nearest = nanos.clamp(Date::MIN.as_nanos(), Date::MAX.as_nanos());
        Date::from_nanos(nearest).unwrap_or(date)
    }
}

impl<O> crate::service::TimeService<O> {
    /// Has the service obey these arguments, from its next look on.
    pub fn set_hook(&mut self, hook: Hook) {
        self.hook = hook;
    }
}
