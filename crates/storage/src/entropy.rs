// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Entropy`], the storage server's client of the entropy service (ADR
//! 0076, rules 7, 9 and 11). A shared reference to it is all three of what
//! the server asks of that service: [`Random`], [`Watch`] and [`SeedSink`].
//! So the start, the volume's [`Prefixes`] and the seed for the next start
//! share one session. The last run's seed is handed in on another, which
//! ends right after.
//!
//! - **Every call goes through [`apart`],** with a limit of its own, so no
//!   client's deadline cuts it short.
//! - **A session that is lost is no restore.** [`Watch`] reads two things that
//!   come with a session, and they go with it. When they are gone, the next
//!   look at them fetches them again, on a new session if need be. That takes
//!   [`ENTROPY_MS`] at the most, and happens once in a turn, whatever comes
//!   of it. Only then is the answer that there is none, and the volume stops.
//! - **A look costs no call to the service** as long as they are there: the
//!   count of restores is one call to the kernel, and the generation is one
//!   read of a mapped page.
//!
//! What was drawn is the caller's to clear. The service's last answer stays
//! in the session's buffer until the next one (`aspis_random`).
//!
//! [`Prefixes`]: crate::prefixes::Prefixes

use core::cell::{Cell, RefCell};

use aspis_random::{Error, Heard, KEYS, Page, PersistedSeed, Service, Waits as For};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};
use aspis_store::format::root::SEED_LEN;

use crate::{
    calls::{ENTROPY_MS, Limit, apart},
    disk::Line,
    prefixes::Watch,
    start::{Random, SeedSink, Unanswered, Waits},
};

/// How long [`Watch::await_reseed`] pauses if it can't wait.
const PAUSE_MS: u64 = 1_000;

/// The entropy service (module docs). `P` is where the page with the
/// generation is mapped.
pub struct Entropy<'a, 'l, K: Kernel, P: Page> {
    caller: Caller<'a, K>,
    grant: CSlot,
    label: &'a str,
    /// The one that the server says its turns on.
    line: &'l Line,
    /// It is there until this is dropped.
    service: RefCell<Option<Service<'a, K, P>>>,
    /// The turn in which the signs were fetched last.
    fetched: Cell<Option<u64>>,
}

fn why(e: Error) -> Unanswered {
    match e {
        Error::NotYet(For::Gate) => Unanswered::NotYet(Waits::Gate),
        Error::NotYet(For::Physical) => Unanswered::NotYet(Waits::Physical),
        Error::NotYet(For::Reseed) => Unanswered::NotYet(Waits::Reseed),
        Error::BadLength { .. } | Error::Late | Error::Gone => Unanswered::Gone,
    }
}

impl<'a, 'l, K: Kernel, P: Page> Entropy<'a, 'l, K, P> {
    /// A client through the grant in this slot, which stays the caller's. The
    /// grant has to allow the groups `draw` and `keys`, and the interface of
    /// the sources. `label` is the server's name in the service's log. It
    /// calls nobody yet.
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        label: &'a str,
        page: P,
        line: &'l Line,
    ) -> Self {
        let service = Service::new(caller, grant, KEYS, label, page);
        Self {
            caller: caller.clone(),
            grant,
            label,
            line,
            service: RefCell::new(Some(service)),
            fetched: Cell::new(None),
        }
    }

    fn limit(&self, ms: u64) -> Limit {
        Limit::after(&self.caller.kernel, &self.caller.timing, ms)
    }

    /// Has the client do something until the limit at the latest.
    fn ask<T>(
        &self,
        limit: Limit,
        ask: impl FnOnce(&mut Service<'a, K, P>, u64) -> Result<T, Error>,
    ) -> Result<T, Error> {
        // Nothing that the client does comes back to here.
        let mut service = self.service.try_borrow_mut().map_err(|_| Error::Gone)?;
        let service = service.as_mut().ok_or(Error::Gone)?;
        apart(&self.caller.kernel, limit, |_| ask(service, limit.count()))
    }

    /// Reads one of the signs, and fetches them all if it is gone.
    fn sign<T>(&self, read: impl Fn(&Service<'a, K, P>) -> Option<T>) -> Option<T> {
        let look = || self.service.try_borrow().ok()?.as_ref().and_then(&read);
        let there = look();
        let turn = Some(self.line.turns());
        if there.is_some() || self.fetched.replace(turn) == turn {
            return there;
        }
        // The restores last: a session that is bound for them takes the
        // others away, and these matter most.
        let _ = self.ask(self.limit(ENTROPY_MS), |service, by| {
            let _ = service.wait_points(by);
            service.watch_points(by)
        });
        look()
    }
}

impl<K: Kernel, P: Page> Random for &Entropy<'_, '_, K, P> {
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        self.ask(self.limit(within_ms), |s, by| s.generate_pr(out, by))
            .map_err(why)
    }

    fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
        self.ask(self.limit(within_ms), |s, by| s.generate(out, by))
            .map_err(why)
    }
}

impl<K: Kernel, P: Page> Watch for &Entropy<'_, '_, K, P> {
    /// Without one it is 0, as before the service's first seed.
    fn generation(&mut self) -> u64 {
        self.sign(|s| s.watch()?.generation()).unwrap_or(0)
    }

    fn restores(&mut self) -> Option<u64> {
        self.sign(|s| s.watch()?.restores())
    }

    /// Without a count nothing is past it, so the wait after it pauses and
    /// ends.
    fn reseeds(&mut self) -> u64 {
        self.sign(|s| s.count(For::Reseed)).unwrap_or(u64::MAX)
    }

    fn await_reseed(&mut self, past: u64, within_ms: u64) {
        let limit = self.limit(within_ms);
        let waited = self.ask(limit, |s, by| s.wait_past(For::Reseed, past, by));
        // Whoever waits asks again after this, and may do so only so often.
        if !matches!(waited, Ok(()) | Err(Error::NotYet(_))) {
            let pause = self.limit(PAUSE_MS).count().min(limit.count());
            self.caller.kernel.sleep_until(pause);
        }
    }
}

impl<K: Kernel, P: Page> SeedSink for &Entropy<'_, '_, K, P> {
    /// The service drops the seed of a server that is started again in one
    /// boot, since it has mixed one in already. That is an answer too.
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered> {
        let limit = self.limit(within_ms);
        // The session's end is in here too.
        let heard = apart(&self.caller.kernel, limit, |_| {
            let mut source = PersistedSeed::new(&self.caller, self.grant, self.label);
            source.submit(seed, limit.count())
        });
        heard.map_err(why)
    }
}

impl<K: Kernel, P: Page> Drop for Entropy<'_, '_, K, P> {
    fn drop(&mut self) {
        let service = self.service.take();
        apart(&self.caller.kernel, self.limit(0), |_| drop(service));
    }
}
