// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which keys and buttons are down, for each source and for all together.
//!
//! A **source** is one device: a keyboard, a mouse, a tablet. A key is down
//! for clients while at least one source holds it, so a key that two
//! keyboards hold goes up with the last of them.
//!
//! **No key stays down:**
//!
//! 1. When a source ends or loses events, all that it held goes up. What a
//!    host repeats is still known then, but counts for nobody, as in rule 5:
//!    the host's next repeat is no press.
//! 2. An up of a key that isn't down does nothing.
//! 3. A second down of a key within [`HOST_REPEAT`] of its last sign is the
//!    host's own repeat, and nothing comes out. Later than that, its up was
//!    lost, and it is a new press. A modifier only stays down.
//! 4. A source that gives no sign for [`SILENCE`] holds nothing any more.
//! 5. After a change of focus, a key that is still held counts for nobody
//!    until it is pressed again. [`Keys::held`] still has its modifiers, for
//!    the system's own keys. Any other key is forgotten [`HOST_REPEAT`]
//!    after its last sign, when a down would be a new press anyway.
//! 6. An up goes where its down went.

use core::fmt;

use zeroize::Zeroize;

use crate::usage::{Modifiers, Usage};

/// The most sources at once.
pub const SOURCES: usize = 8;

/// The most keys and buttons, beside the modifiers, that one source holds.
/// Past it, the one whose last sign is the oldest goes up: a person has ten
/// fingers, so its up was most likely lost.
pub const HELD: usize = 16;

/// What one source holds at most: those and the eight modifiers.
const PLACES: usize = HELD + 8;

/// A down of a key that is down is the host's repeat up to this long after
/// the last one, in nanoseconds. A host's slowest repeat has to be faster.
pub const HOST_REPEAT: u64 = 2_000_000_000;

/// A source without a sign for this long holds nothing any more, in
/// nanoseconds.
pub const SILENCE: u64 = 30_000_000_000;

/// Where a key goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To {
    /// To the surface that has the focus.
    Focus,
    /// To dm, the display manager, whoever has the focus.
    Dm,
}

/// A key or button that a source holds.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    usage: Usage,
    /// Where its down went. It says nothing if the key isn't `live`.
    to: To,
    /// Whether it counts for clients.
    live: bool,
    /// The time of its last sign.
    sign: u64,
}

impl Held {
    const NONE: Held = Held {
        usage: Usage::NONE,
        to: To::Focus,
        live: false,
        sign: 0,
    };

    /// It counts for nobody from now on. The up for that.
    fn quiet(&mut self) -> Up {
        self.live = false;
        Up {
            usage: self.usage,
            to: self.to,
        }
    }

    fn wipe(&mut self) {
        self.usage.zeroize();
        self.to = To::Focus;
        self.live = false;
        self.sign.zeroize();
    }
}

/// One source's part.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Source {
    /// What it holds, in the order of the presses. The rest is blank.
    held: [Held; PLACES],
    len: usize,
    /// The time of its last sign.
    sign: u64,
}

impl Source {
    const NONE: Source = Source {
        held: [Held::NONE; PLACES],
        len: 0,
        sign: 0,
    };

    fn holds(&self) -> &[Held] {
        self.held.get(..self.len).unwrap_or(&[])
    }

    fn at(&self, usage: Usage) -> Option<usize> {
        self.holds().iter().position(|held| held.usage == usage)
    }

    /// Takes one out, and overwrites the place that gets free.
    fn take(&mut self, at: usize) -> Option<(Usage, Option<To>)> {
        let held = *self.holds().get(at)?;
        self.held.copy_within(at + 1..self.len, at);
        self.len -= 1;
        if let Some(last) = self.held.get_mut(self.len) {
            last.wipe();
        }
        Some((held.usage, held.live.then_some(held.to)))
    }
}

/// A key or button that went up for clients.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Up {
    /// Which.
    pub usage: Usage,
    /// Where its down went.
    pub to: To,
}

impl fmt::Debug for Up {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Up({:?})", self.to)
    }
}

/// What a down does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Down {
    /// What goes up first: the same key, if its up was lost, or the oldest
    /// one, if the source holds too many.
    pub lifted: Option<Up>,
    /// Whether it is a press. Then the caller says with [`Keys::press`] where
    /// it goes. If it isn't, nothing else happens.
    pub press: bool,
}

/// The keys and buttons of all sources. A source is a number below
/// [`SOURCES`]; the caller knows which of them are in use.
#[derive(Clone, PartialEq, Eq)]
pub struct Keys {
    sources: [Source; SOURCES],
}

impl Keys {
    /// Nothing is held.
    pub const fn new() -> Keys {
        Keys {
            sources: [Source::NONE; SOURCES],
        }
    }

    /// Any event of a source is a sign that it works.
    pub fn sign(&mut self, source: usize, now: u64) {
        if let Some(source) = self.sources.get_mut(source) {
            source.sign = now;
        }
    }

    /// A down (rule 3).
    pub fn down(&mut self, source: usize, usage: Usage, now: u64) -> Down {
        const NOTHING: Down = Down {
            lifted: None,
            press: false,
        };
        let Some(own) = self.sources.get_mut(source) else {
            return NOTHING;
        };
        let place = own.at(usage);
        if let Some(held) = place.and_then(|at| own.held.get_mut(at)) {
            let repeat = now.saturating_sub(held.sign) <= HOST_REPEAT;
            held.sign = now;
            if repeat || (usage.is_modifier() && held.live) {
                return NOTHING;
            }
        }
        let full = own
            .holds()
            .iter()
            .filter(|h| !h.usage.is_modifier())
            .count()
            >= HELD;
        // The oldest sign, and of those the first pressed.
        let oldest = own
            .holds()
            .iter()
            .enumerate()
            .filter(|(_, held)| !held.usage.is_modifier())
            .min_by_key(|(_, held)| held.sign)
            .map(|(at, _)| at);
        let goes = place.or(oldest.filter(|_| full && !usage.is_modifier()));
        Down {
            lifted: goes.and_then(|at| self.take(source, at)),
            press: true,
        }
    }

    /// The press after a [`Keys::down`]: it goes to `to`, or to nobody.
    /// Whether it comes out: not if another source holds the key. Then its up
    /// will go where that one's down went.
    pub fn press(&mut self, source: usize, usage: Usage, to: Option<To>, now: u64) -> bool {
        let other = self.goes_to(usage);
        let Some(own) = self.sources.get_mut(source) else {
            return false;
        };
        let Some(place) = own.held.get_mut(own.len) else {
            return false;
        };
        *place = Held {
            usage,
            to: other.or(to).unwrap_or(To::Focus),
            live: to.is_some(),
            sign: now,
        };
        own.len += 1;
        to.is_some() && other.is_none()
    }

    /// A sign that a key is still held.
    pub fn still(&mut self, source: usize, usage: Usage, now: u64) {
        if let Some(own) = self.sources.get_mut(source)
            && let Some(at) = own.at(usage)
            && let Some(held) = own.held.get_mut(at)
        {
            held.sign = now;
        }
    }

    /// An up (rule 2), if it comes out.
    pub fn up(&mut self, source: usize, usage: Usage) -> Option<Up> {
        let at = self.sources.get(source)?.at(usage)?;
        self.take(source, at)
    }

    /// Lets the next thing that a source holds go up (rules 1 and 4). What
    /// `keep` names counts for nobody from then on, and all else is taken
    /// away. The caller goes on until there is nothing left to do. The inner
    /// one is an up, if it comes out.
    pub fn lift_next(&mut self, source: usize, keep: impl Fn(Usage) -> bool) -> Option<Option<Up>> {
        let own = self.sources.get_mut(source)?;
        let at = own
            .holds()
            .iter()
            .position(|held| held.live || !keep(held.usage))?;
        let held = own.held.get_mut(at)?;
        if !keep(held.usage) {
            return Some(self.take(source, at));
        }
        let up = held.quiet();
        Some(self.goes_to(up.usage).is_none().then_some(up))
    }

    /// Forgets the keys that count for nobody and gave no sign for longer
    /// than [`HOST_REPEAT`], but no modifier (rule 5).
    pub fn forget_old(&mut self, now: u64) {
        for own in &mut self.sources {
            let mut at = 0;
            while let Some(held) = own.holds().get(at) {
                let old = now.saturating_sub(held.sign) > HOST_REPEAT;
                if old && !held.live && !held.usage.is_modifier() {
                    own.take(at);
                } else {
                    at += 1;
                }
            }
        }
    }

    /// Whether nothing is known of a source's keys.
    pub fn is_empty(&self, source: usize) -> bool {
        self.sources.get(source).is_none_or(|own| own.len == 0)
    }

    /// Forgets what a source holds, without an up.
    pub fn clear(&mut self, source: usize) {
        if let Some(own) = self.sources.get_mut(source) {
            while own.take(0).is_some() {}
        }
    }

    /// Makes the next key count for nobody (rule 5), of all sources. The
    /// caller goes on until there is nothing left.
    pub fn release_next(&mut self) -> Option<Option<Up>> {
        let held = self
            .sources
            .iter_mut()
            .flat_map(|source| source.held.iter_mut().take(source.len))
            .find(|held| held.live)?;
        let up = held.quiet();
        Some(self.goes_to(up.usage).is_none().then_some(up))
    }

    /// Whether a source has been silent for so long that it holds nothing any
    /// more (rule 4), and does hold something.
    pub fn is_stale(&self, source: usize, now: u64) -> bool {
        self.sources
            .get(source)
            .is_some_and(|own| own.len > 0 && now.saturating_sub(own.sign) >= SILENCE)
    }

    /// When the next source gets stale, if none gives a sign.
    pub fn next_stale(&self) -> Option<u64> {
        self.sources
            .iter()
            .filter(|own| own.len > 0)
            .map(|own| own.sign.saturating_add(SILENCE))
            .min()
    }

    /// Where the down of a key went that is down for clients.
    pub fn goes_to(&self, usage: Usage) -> Option<To> {
        self.all()
            .find(|held| held.live && held.usage == usage)
            .map(|held| held.to)
    }

    /// The modifiers that count for clients.
    pub fn modifiers(&self) -> Modifiers {
        modifiers(self.all().filter(|held| held.live))
    }

    /// The modifiers that are really held, also those that count for nobody.
    pub fn held(&self) -> Modifiers {
        modifiers(self.all())
    }

    /// Overwrites everything.
    pub fn wipe(&mut self) {
        for source in &mut self.sources {
            for held in &mut source.held {
                held.wipe();
            }
            source.len = 0;
            source.sign = 0;
        }
    }

    fn all(&self) -> impl Iterator<Item = &Held> {
        self.sources.iter().flat_map(Source::holds)
    }

    fn take(&mut self, source: usize, at: usize) -> Option<Up> {
        let (usage, to) = self.sources.get_mut(source)?.take(at)?;
        let to = to?;
        self.goes_to(usage).is_none().then_some(Up { usage, to })
    }
}

fn modifiers<'a>(held: impl Iterator<Item = &'a Held>) -> Modifiers {
    held.fold(Modifiers::NONE, |all, held| {
        all.with(Modifiers::of(held.usage))
    })
}

impl Default for Keys {
    fn default() -> Keys {
        Keys::new()
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::keys;

    /// What ended leaves nothing behind, in any place.
    #[test]
    fn a_key_that_ended_is_overwritten() {
        let mut keys = Keys::new();
        let typed = [keys::A, keys::LEFT_SHIFT, keys::B, keys::C];
        let press = |keys: &mut Keys, usage| {
            assert!(keys.down(3, usage, 0).press);
            assert!(keys.press(3, usage, Some(To::Dm), 0));
        };
        // Up in each order.
        for first in typed {
            for usage in typed {
                press(&mut keys, usage);
            }
            keys.up(3, first);
            for usage in typed {
                keys.up(3, usage);
            }
            assert!(keys == Keys::new());
        }
        for usage in typed {
            press(&mut keys, usage);
        }
        while keys.lift_next(3, |_| false).is_some() {}
        assert!(keys == Keys::new());
        for usage in typed {
            press(&mut keys, usage);
        }
        keys.wipe();
        assert!(keys == Keys::new());
    }
}
