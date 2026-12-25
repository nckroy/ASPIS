// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which keys a host hands over, for a person who tries them (`cargo xtask run
//! --window --show-keys`): a line for each press, and one when the key goes up,
//! which also says how fast the host repeated it meanwhile.
//!
//! It looks at the events as the driver brings them, before `aspis-input` drops
//! the repeats, and goes by the time at which the driver took each from the
//! device. The driver looks every few milliseconds, so the times are as rough as
//! that.

use aspis_input::keys::{HELD, HOST_REPEAT};
use aspis_input::usage::{DOWN, Modifiers, UP, Usage};

use crate::lines::Line;

const MILLISECOND: u64 = 1_000_000;

/// A repeat that takes longer than this is worth a word: from [`HOST_REPEAT`]
/// on, `aspis-input` takes a repeat for a new press.
const SLOW: u64 = HOST_REPEAT / 2;

/// The times between a key's downs, in nanoseconds.
#[derive(Clone, Copy)]
pub struct Repeats {
    /// How many downs came after the first.
    pub count: u32,
    /// From the press to the first of them, before the host repeats.
    first: u64,
    /// The times after that.
    shortest: u64,
    longest: u64,
    all: u64,
}

impl Repeats {
    const NONE: Repeats = Repeats {
        count: 0,
        first: 0,
        shortest: u64::MAX,
        longest: 0,
        all: 0,
    };

    fn add(&mut self, time: u64) {
        match self.count {
            0 => self.first = time,
            _ => {
                self.shortest = self.shortest.min(time);
                self.longest = self.longest.max(time);
                self.all = self.all.saturating_add(time);
            }
        }
        self.count = self.count.saturating_add(1);
    }

    /// The first time, and the shortest, the longest and the average one of
    /// the others, if there are any, in milliseconds.
    pub fn ms(&self) -> (u64, Option<[u64; 3]>) {
        let ms = |ns: u64| (ns + MILLISECOND / 2) / MILLISECOND;
        let others = u64::from(self.count).saturating_sub(1);
        let average = self.all.checked_div(others);
        let others = average.map(|a| [self.shortest, self.longest, a].map(ms));
        (ms(self.first), others)
    }

    /// The longest of all, if it is worth a word, in milliseconds.
    fn slow(&self) -> Option<u64> {
        let longest = self.longest.max(self.first);
        (longest > SLOW).then_some(longest / MILLISECOND)
    }
}

/// A key that is down.
#[derive(Clone, Copy)]
struct Key {
    usage: Usage,
    /// When its last down came.
    at: u64,
    repeats: Repeats,
}

/// The keys that one device holds.
pub struct Shown {
    keys: [Option<Key>; HELD],
    modifiers: Modifiers,
    /// The number of the last call that was looked at, in this session.
    last: u64,
}

impl Shown {
    pub const fn new() -> Shown {
        Shown {
            keys: [None; HELD],
            modifiers: Modifiers::NONE,
            last: 0,
        }
    }

    /// Whether a call of this number is a new one. The driver makes the same
    /// call again if no answer came.
    pub fn is_new(&mut self, number: u64) -> bool {
        let is = number > self.last;
        self.last = self.last.max(number);
        is
    }

    /// The device holds nothing any more: it lost events, or its session is
    /// over.
    pub fn clear(&mut self) {
        self.keys = [None; HELD];
        self.modifiers = Modifiers::NONE;
    }

    /// One event that the driver took at `at`, in nanoseconds.
    pub fn event(&mut self, key: Usage, value: i32, at: u64, mut say: impl FnMut(Line)) {
        if !key.is_key() {
            return;
        }
        let is = |k: &&mut Option<Key>| k.as_ref().is_some_and(|k| k.usage == key);
        let held = self.keys.iter_mut().find(is);
        match (value, held) {
            (DOWN, Some(place)) => {
                let Some(k) = place else { return };
                let time = at.saturating_sub(k.at);
                k.at = at;
                if time <= HOST_REPEAT || key.is_modifier() {
                    k.repeats.add(time);
                    return;
                }
                // `aspis-input` takes this for a new press too.
                k.repeats = Repeats::NONE;
                let with = self.modifiers;
                say(Line::NeverUp(key));
                say(Line::Pressed { key, with });
            }
            (DOWN, None) => {
                let with = self.modifiers;
                self.modifiers = with.with(Modifiers::of(key));
                // With more keys than a person has fingers, one isn't kept.
                if let Some(free) = self.keys.iter_mut().find(|k| k.is_none()) {
                    *free = Some(Key {
                        usage: key,
                        at,
                        repeats: Repeats::NONE,
                    });
                }
                say(Line::Pressed { key, with });
            }
            (UP, held) => {
                let one = Modifiers::of(key).bits();
                self.modifiers = Modifiers::from_bits(self.modifiers.bits() & !one);
                let Some(k) = held.and_then(Option::take) else {
                    return;
                };
                let repeats = k.repeats;
                say(Line::Released { key, repeats });
                if let Some(ms) = repeats.slow() {
                    say(Line::SlowRepeat { key, ms });
                }
            }
            _ => {}
        }
    }
}
