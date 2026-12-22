// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pager's registrations with the memory server: one for each job whose
//! memory its objects use (`aspis.memory.pager/1`, `aspis.memory.reclaim/1`).
//!
//! **To register**, the pager reserves a place here ([`Registry::reserve`]),
//! and mints a copy of its endpoint with that place's [`Key`] as the badge.
//! It calls `register` with the copy, on the job's registration capability,
//! and notes the number that comes back ([`Registry::registered`]). So the
//! badge of a request says at once whose objects it is about, whatever the
//! request itself says.
//!
//! **To answer** a request, it calls [`Registry::evict`] and then `done`
//! with what that returns. It answers also when it found nothing: silence is
//! what the memory server counts against it.

use crate::clock::{Clock, Ms, Object, Wanted};

/// Names a registration: its place, and how many had the place before. It
/// is the badge of the pager's endpoint for it. None is 0, and none comes
/// twice, so a request that comes late finds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key(pub u64);

const PLACE_BITS: u32 = 8;

/// The answer to a request, for `done`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub ask: u64,
    pub evicted: u32,
}

#[derive(Debug)]
struct Place<O, const N: usize> {
    /// How many registrations it had, this one included.
    turn: u64,
    used: bool,
    /// The memory server's number for it.
    number: Option<u32>,
    clock: Clock<O, N>,
}

/// At most `R` registrations, of at most `N` objects each.
#[derive(Debug)]
pub struct Registry<O, const R: usize, const N: usize>([Place<O, N>; R]);

impl<O, const R: usize, const N: usize> Default for Registry<O, R, N> {
    fn default() -> Self {
        Registry::new()
    }
}

impl<O, const R: usize, const N: usize> Registry<O, R, N> {
    pub const fn new() -> Self {
        const { assert!(R <= 1 << PLACE_BITS) }
        Registry(
            [const {
                Place {
                    turn: 0,
                    used: false,
                    number: None,
                    clock: Clock::new(),
                }
            }; R],
        )
    }

    /// Takes a place for a registration. None if all are taken.
    pub fn reserve(&mut self) -> Option<Key> {
        let mut free = self.0.iter_mut().enumerate();
        let (at, place) = free.find(|(_, p)| !p.used)?;
        place.used = true;
        place.turn += 1;
        Some(Key(at as u64 | place.turn << PLACE_BITS))
    }

    fn find(&mut self, key: Key) -> Option<&mut Place<O, N>> {
        let at = key.0 & ((1 << PLACE_BITS) - 1);
        let place = self.0.get_mut(at as usize)?;
        (place.used && place.turn == key.0 >> PLACE_BITS).then_some(place)
    }

    /// The memory server registered it under this number. Says whether there
    /// is such a registration.
    pub fn registered(&mut self, key: Key, number: u32) -> bool {
        let place = self.find(key);
        place.map(|p| p.number = Some(number)).is_some()
    }

    /// The objects of a registration.
    pub fn objects(&mut self, key: Key) -> Option<&mut Clock<O, N>> {
        self.find(key).map(|p| &mut p.clock)
    }

    /// Ends a registration, or gives up a place that the memory server
    /// didn't register. Returns the number to unregister, if it did. The
    /// objects are dropped, so whoever needs one removes it before.
    pub fn end(&mut self, key: Key) -> Option<u32> {
        let place = self.find(key)?;
        place.used = false;
        place.clock = Clock::new();
        place.number.take()
    }
}

impl<O: Object, const R: usize, const N: usize> Registry<O, R, N> {
    /// Does what a request asks, which came on the badge `key`. None if that
    /// registration is over: then nobody waits for an answer.
    pub fn evict(
        &mut self,
        key: Key,
        ask: u64,
        wanted: &Wanted,
        now: impl FnMut() -> Ms,
    ) -> Option<Done> {
        let evicted = self.find(key)?.clock.sweep(wanted, now);
        Some(Done { ask, evicted })
    }
}
