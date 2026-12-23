// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pager's registrations with the memory server: one for each job whose
//! memory its objects use (`aspis.memory.pager/1`, `aspis.memory.reclaim/1`).
//!
//! **To register**, the pager reserves a place here ([`Registry::reserve`]),
//! and mints a copy of its endpoint whose badge carries that place's
//! [`Key`]. It calls `register` with the copy, on the job's registration
//! capability, and notes the number that comes back
//! ([`Registry::registered`]). So the badge of a request says at once whose
//! objects it is about, whatever the request itself says.
//!
//! **The badge** is `aspis_call`'s `Badge::kernel(key.value())`, never the
//! bare value: that has no kind, and the call runtime refuses such a badge as
//! an ended session. As `evict` is one-way, nobody would hear of it. When a
//! message comes, `Badge::kind` gives the value back, and
//! [`Key::from_value`] the key. A key's value always has bit 60 set
//! ([`Key::MARK`]). A server that mints other kernel badges on the same
//! endpoint, as for its page requests, keeps that bit clear in them, and so
//! tells the two apart.
//!
//! **To answer** a request, it calls [`Registry::evict`], or
//! [`Registry::begin`] and then [`Registry::step`] between its other work,
//! and then `done` with what that returns. It answers also when it found
//! nothing: silence is what the memory server counts against it.

use crate::clock::{Clock, Ms, Object, Sweep, Wanted};

/// Names a registration: its place, and how many had the place before. It
/// goes into the badge of the pager's endpoint for it (module docs). None
/// comes twice, so a request that comes late finds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key(u64);

const PLACE_BITS: u32 = 8;

impl Key {
    /// The bit that every key's value has: the highest of the 61 that a
    /// kernel badge carries.
    pub const MARK: u64 = 1 << 60;

    /// For `Badge::kernel`, which takes any value under 2^61.
    pub fn value(self) -> u64 {
        self.0
    }

    /// The key that a kernel badge's value names, or None for a value that
    /// is no key's.
    pub fn from_value(value: u64) -> Option<Key> {
        (value & !(Key::MARK - 1) == Key::MARK).then_some(Key(value))
    }

    fn new(at: usize, turn: u64) -> Key {
        Key(Key::MARK | at as u64 | turn << PLACE_BITS)
    }

    fn turn(self) -> u64 {
        (self.0 & (Key::MARK - 1)) >> PLACE_BITS
    }
}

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
    /// The request that is being served a step at a time.
    open: Option<(u64, Sweep)>,
}

/// At most `R` registrations, of at most `N` objects each.
#[derive(Debug)]
pub struct Registry<O, const R: usize, const N: usize> {
    places: [Place<O, N>; R],
    /// Where the search for a request to go on with begins, so that each
    /// has its turn.
    turn: usize,
}

impl<O, const R: usize, const N: usize> Default for Registry<O, R, N> {
    fn default() -> Self {
        Registry::new()
    }
}

impl<O, const R: usize, const N: usize> Registry<O, R, N> {
    pub const fn new() -> Self {
        const { assert!(R <= 1 << PLACE_BITS) }
        Registry {
            places: [const {
                Place {
                    turn: 0,
                    used: false,
                    number: None,
                    clock: Clock::new(),
                    open: None,
                }
            }; R],
            turn: 0,
        }
    }

    /// Takes a place for a registration. None if all are taken.
    pub fn reserve(&mut self) -> Option<Key> {
        let mut free = self.places.iter_mut().enumerate();
        // A place that had 2^52 registrations has no more.
        let more = |p: &Place<O, N>| !p.used && p.turn < (Key::MARK >> PLACE_BITS) - 1;
        let (at, place) = free.find(|(_, p)| more(p))?;
        place.used = true;
        place.turn += 1;
        Some(Key::new(at, place.turn))
    }

    fn find(&mut self, key: Key) -> Option<&mut Place<O, N>> {
        let at = key.0 & ((1 << PLACE_BITS) - 1);
        let place = self.places.get_mut(at as usize)?;
        (place.used && place.turn == key.turn()).then_some(place)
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
        place.open = None;
        place.number.take()
    }
}

impl<O: Object, const R: usize, const N: usize> Registry<O, R, N> {
    /// Does all that a request asks, which came for `key`. None if that
    /// registration is over: then nobody waits for an answer.
    pub fn evict(
        &mut self,
        key: Key,
        ask: u64,
        wanted: &Wanted,
        now: impl FnMut() -> Ms,
    ) -> Option<Done> {
        let place = self.find(key)?;
        place.open = None;
        let evicted = place.clock.sweep(wanted, now);
        Some(Done { ask, evicted })
    }

    /// Takes a request that came for `key`, to be served a step at a time.
    /// Says whether there is such a registration.
    ///
    /// The memory server has one request out for each registration. So a
    /// second one means that it has given up the first, whose time is over
    /// and whose answer would change nothing. The new one replaces it.
    pub fn begin(&mut self, key: Key, ask: u64, wanted: Wanted) -> bool {
        let place = self.find(key);
        place
            .map(|p| p.open = Some((ask, p.clock.begin(wanted))))
            .is_some()
    }

    /// Whether a request waits for a [`Registry::step`].
    pub fn has_work(&self) -> bool {
        self.places.iter().any(|p| p.open.is_some())
    }

    /// How many pages an open request of this registration has evicted so
    /// far. None if none is open.
    pub fn evicted(&mut self, key: Key) -> Option<u32> {
        let (_, sweep) = self.find(key)?.open.as_ref()?;
        Some(sweep.evicted())
    }

    /// Goes one step on with one of the open requests, each in its turn.
    /// Returns the registration and the answer of one that is over now.
    pub fn step(&mut self, now: impl FnMut() -> Ms) -> Option<(Key, Done)> {
        let open = |i: &usize| self.places.get(*i).is_some_and(|p| p.open.is_some());
        let at = (0..R).map(|i| (self.turn + i) % R).find(open)?;
        self.turn = at + 1;
        let place = self.places.get_mut(at)?;
        let (ask, sweep) = place.open.as_mut()?;
        let evicted = place.clock.step(sweep, now)?;
        let done = Done { ask: *ask, evicted };
        place.open = None;
        Some((Key::new(at, place.turn), done))
    }

    /// The memory server's number for a registration, once it has one: for
    /// `unregister`, and to say whose session `done` goes to.
    pub fn number(&mut self, key: Key) -> Option<u32> {
        self.find(key)?.number
    }
}
