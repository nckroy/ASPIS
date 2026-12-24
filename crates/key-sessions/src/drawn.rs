// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service, as the key service uses it.

use aspis_keys::world::{Entropy, EntropyError, Machine, Shortage, Time};
use aspis_random::{Error, KEYS, Page, Service, Waits};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};

use crate::link::count;

/// What [`Entropy::restores`] says when the restore eventcount can't be read:
/// before the first request, and after the entropy service has ended until
/// the next one. No eventcount gets there. So the key service takes the
/// machine for one that was resumed, and trusts no octets drawn meanwhile.
pub const NOT_KNOWN: u64 = u64::MAX;

/// The entropy service (module docs). It never waits for entropy: a refusal
/// goes on to the key service.
pub struct Drawn<'a, K: Kernel, P: Page> {
    caller: Caller<'a, K>,
    service: Service<'a, K, P>,
}

impl<K: Kernel, P: Page> core::fmt::Debug for Drawn<'_, K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Drawn").finish_non_exhaustive()
    }
}

fn why(e: Error) -> EntropyError {
    match e {
        Error::NotYet(Waits::Gate | Waits::Physical) => EntropyError::NotYet(Shortage::Physical),
        Error::NotYet(Waits::Reseed) => EntropyError::NotYet(Shortage::Reseed),
        Error::BadLength { .. } | Error::Late | Error::Gone => EntropyError::NoAnswer,
    }
}

impl<'a, K: Kernel, P: Page> Drawn<'a, K, P> {
    /// Through the grant in this slot, which stays the program's, and which
    /// allows [`KEYS`]. `page` is where the page with the generation is
    /// mapped, as for any client of the entropy service. It does nothing yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, page: P) -> Self {
        Drawn {
            caller: caller.clone(),
            service: Service::new(caller, grant, KEYS, "key-service", page),
        }
    }

    /// Makes a request apart from the one that the thread serves. Then it
    /// has the eventcount, also when the request bound a new session. If it
    /// can't have it, [`Entropy::restores`] says so.
    fn ask<T>(
        &mut self,
        until: Time,
        request: impl FnOnce(&mut Service<'a, K, P>, u64) -> Result<T, Error>,
    ) -> Result<T, EntropyError> {
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        let answer = request(&mut self.service, by);
        if self.service.watch().is_none() {
            let _ = self.service.watch_points(by);
        }
        answer.map_err(why)
    }
}

impl<K: Kernel, P: Page> Entropy for Drawn<'_, K, P> {
    fn restores(&mut self) -> u64 {
        let watch = self.service.watch();
        watch.and_then(|w| w.restores()).unwrap_or(NOT_KNOWN)
    }

    /// The status doesn't say which generation of a virtual machine this is
    /// ([`Machine::vm_generation`]).
    fn machine(&mut self, until: Time) -> Result<Machine, EntropyError> {
        let status = self.ask(until, |service, by| service.status(by))?;
        Ok(Machine {
            new_machines: u64::from(status.new_machines),
            vm_generation: None,
        })
    }

    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        self.ask(until, |service, by| service.generate(out, by))
    }

    fn generate_pr(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        self.ask(until, |service, by| service.generate_pr(out, by))
    }
}
