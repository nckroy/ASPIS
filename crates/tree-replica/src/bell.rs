// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Bell`], how an owner hears that there may be a newer root if it has no
//! thread that the service's eventcount can be bound to: it looks at the count,
//! five times a second.
//!
//! Two things are easy to miss, and either would leave a revocation unheard
//! until the replica asks by itself, up to 30 s later:
//!
//! - **An eventcount that is gone isn't one that stands at 0.** Each run of the
//!   service has its own, which begins at 0. So a run that ended before anything
//!   changed can't be told from one that lives by the number alone.
//! - **A new session's count says nothing of what came before it.** The session
//!   can be made for any call, and only the question for the newest root hears
//!   of an epoch that the new run began with. So that question follows each new
//!   session.

use core::cell::Cell;

use aspis_rt::slots::CSlot;
use aspis_session::Kernel;

use crate::{
    client::Client,
    pace::Next,
    replica::Replica,
    source::{Both, Clock, SECOND, Time},
};

/// How often the count is looked at, in nanoseconds.
pub const LOOK: u64 = SECOND / 5;

/// What was last seen of a session's eventcount.
#[derive(Clone, Copy, Debug)]
struct Seen {
    changed: CSlot,
    /// None if there was none any more.
    count: Option<u64>,
    /// The newest root wasn't asked for since the session was made.
    is_new: bool,
}

/// The eventcount of a [`Client`]'s session, looked at (module docs).
#[derive(Debug)]
pub struct Bell<K> {
    kernel: K,
    seen: Cell<Option<Seen>>,
}

impl<K: Kernel> Bell<K> {
    /// Of no session yet.
    pub const fn new(kernel: K) -> Self {
        Self {
            kernel,
            seen: Cell::new(None),
        }
    }

    /// There is a new session, with this eventcount. The client's `tell` calls
    /// it.
    pub fn tell(&self, changed: CSlot) {
        self.seen.set(Some(Seen {
            changed,
            count: self.kernel.count(changed),
            is_new: true,
        }));
    }

    /// When to call [`Self::step`] again, from what [`Replica::next`] says.
    pub fn next(&self, next: Next, now: Time) -> Next {
        match self.seen.get() {
            Some(seen) if self.kernel.count(seen.changed) != seen.count => Next::Now,
            Some(_) => next.min(Next::At(Time(now.0.saturating_add(LOOK)))),
            None => next,
        }
    }

    /// Looks at the count, and has the replica take one step.
    pub fn step<F: FnMut(CSlot), C: Clock>(
        &self,
        replica: &mut Replica<Both<Client<'_, K, F>, C>>,
        now: Time,
    ) {
        if let Some(seen) = self.seen.get() {
            let count = self.kernel.count(seen.changed);
            if count != seen.count {
                self.seen.set(Some(Seen { count, ..seen }));
                replica.changed();
            }
        }
        replica.step(now);
        let there = replica.roots_mut().world().source.changed();
        // Without a session the replica's own pace says when to try again. Its
        // slot may be somebody else's by now.
        let seen = self.seen.get().filter(|_| there.is_some());
        if seen.is_some_and(|seen| seen.is_new) {
            replica.changed();
        }
        let is_new = false;
        self.seen.set(seen.map(|seen| Seen { is_new, ..seen }));
    }
}
