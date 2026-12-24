// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Unkept`], the keeper of a time service that has nowhere to keep its
//! record: its entry has no grant on storage.
//!
//! It is the same [`Keeper`], over a node that never has an identity. None
//! of its steps calls anybody, so the main thread takes them itself, and the
//! service needs no second thread. The `store` of `clock` is then
//! `no_identity` from the start, and somebody may confirm a time at once.

use aspis_object_id::Uuid;

use crate::{
    keeper::{Failure, Found, Identity, Keeper, Store, Wait},
    record::RECORD_MAX,
    service::{Outside, TimeService},
};

/// The most steps between two waits. A try takes four: it begins, asks for
/// the identity, sets the time of the next one, and waits.
const STEPS: u32 = 8;

/// A node without an identity, and so without a store.
struct Nowhere;

impl Identity for Nowhere {
    fn changes(&mut self) -> u64 {
        0
    }

    fn node(&mut self, _: u64) -> Result<Option<Uuid>, Failure> {
        Ok(None)
    }
}

/// The keeper asks for the identity first, and gets no further.
impl Store for Nowhere {
    fn read(&mut self, _: &Uuid, _: &mut [u8; RECORD_MAX], _: u64) -> Result<Found, Failure> {
        Err(Failure::Unavailable)
    }

    fn create(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Err(Failure::Unavailable)
    }

    fn write(&mut self, _: &Uuid, _: &[u8], _: u64) -> Result<(), Failure> {
        Err(Failure::Unavailable)
    }

    fn commit(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Err(Failure::Unavailable)
    }
}

/// The keeper without a store (module docs).
#[derive(Debug, Default)]
pub struct Unkept {
    keeper: Keeper,
}

impl Unkept {
    pub fn new() -> Unkept {
        Unkept::default()
    }

    /// Does what is due in the service and in the keeper, which waits after
    /// this. The answer is the count at which the next turn is due, if
    /// nothing comes before.
    pub fn turn<O: Outside>(&mut self, service: &mut TimeService<O>) -> Option<u64> {
        service.look();
        let now = service.moment();
        if self.keeper.idle()
            && let Some(job) = service.job()
        {
            self.keeper.give(job, now);
        }
        // If it isn't done in so many steps, it goes on at once.
        let mut wait = Some(now);
        for _ in 0..STEPS {
            if let Wait::For { until, .. } = self.keeper.step(now, &mut Nowhere, &mut Nowhere) {
                wait = until;
                break;
            }
        }
        service.report(&self.keeper.report());
        service.look();
        let wait = wait.map(|at| service.count_of(at));
        [service.due(), wait].into_iter().flatten().min()
    }
}
