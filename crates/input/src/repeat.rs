// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A key that is held repeats, by the time that the caller gives.
//!
//! Only the last key pressed repeats. Another key's down ends it, and so
//! does its own up. A host's repeats never count: [`Keys`](crate::keys::Keys)
//! drops them.
//!
//! **At most one repeat waits.** The caller asks for what is due, and however
//! late it asks, it gets one repeat and no backlog. It gets the next one only
//! after it said that the client took the last. So a client that is slow gets
//! fewer.

use core::fmt;

use zeroize::Zeroize;

use crate::keys::To;
use crate::layout::Text;
use crate::usage::{Modifiers, Usage};

/// From a key's down to its first repeat, in nanoseconds.
pub const DELAY: u64 = 500_000_000;

/// From one repeat to the next, in nanoseconds: 30 a second.
pub const INTERVAL: u64 = 1_000_000_000 / 30;

/// A key's down, or its repeat.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Press {
    /// Which key.
    pub usage: Usage,
    /// The modifiers held with it. A modifier's own press has it already.
    pub modifiers: Modifiers,
    /// What it types.
    pub text: Text,
    /// Where it goes.
    pub to: To,
}

impl Press {
    const NONE: Press = Press {
        usage: Usage::NONE,
        modifiers: Modifiers::NONE,
        text: Text::NONE,
        to: To::Focus,
    };
}

impl fmt::Debug for Press {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Press({:?})", self.to)
    }
}

impl Zeroize for Press {
    fn zeroize(&mut self) {
        self.usage.zeroize();
        self.modifiers.zeroize();
        self.text.zeroize();
        self.to = To::Focus;
    }
}

/// The key that repeats, if one does.
pub struct Repeat {
    press: Press,
    /// When its next repeat is due. None if no key repeats.
    next: Option<u64>,
    /// Whether the caller has a repeat that no client took yet.
    waits: bool,
}

impl Repeat {
    /// No key repeats.
    pub const fn new() -> Repeat {
        Repeat {
            press: Press::NONE,
            next: None,
            waits: false,
        }
    }

    /// This key went down now. It repeats from here on, unless it is a
    /// modifier or a lock, and the one before doesn't.
    pub fn start(&mut self, press: &Press, now: u64) {
        self.stop();
        if press.usage.is_modifier() || press.usage.is_lock() {
            return;
        }
        self.press = Press {
            // An accent that was typed with it isn't repeated.
            text: press.text.last(),
            ..*press
        };
        self.next = Some(now.saturating_add(DELAY));
    }

    /// This key went up.
    pub fn up(&mut self, usage: Usage) {
        if self.next.is_some() && self.press.usage == usage {
            self.stop();
        }
    }

    /// No key repeats any more. The state is overwritten. A repeat that the
    /// caller already has still waits.
    pub fn stop(&mut self) {
        self.press.zeroize();
        self.next = None;
    }

    /// When to ask again. None if no key repeats, and while a repeat waits.
    pub fn next(&self) -> Option<u64> {
        self.next.filter(|_| !self.waits)
    }

    /// The repeat that is due, if one is. It waits until [`Repeat::taken`].
    pub fn due(&mut self, now: u64) -> Option<Press> {
        if self.next()? > now {
            return None;
        }
        self.next = Some(now.saturating_add(INTERVAL));
        self.waits = true;
        Some(self.press)
    }

    /// The last repeat doesn't wait any more: a client took it, or the caller
    /// threw it away.
    pub fn taken(&mut self) {
        self.waits = false;
    }
}

impl Default for Repeat {
    fn default() -> Repeat {
        Repeat::new()
    }
}

impl fmt::Debug for Repeat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Repeat(..)")
    }
}

impl Drop for Repeat {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::keys;

    #[test]
    fn a_key_that_stopped_is_overwritten() {
        let mut repeat = Repeat::new();
        let press = Press {
            usage: keys::A,
            modifiers: Modifiers::SHIFT,
            text: Text::one('A'),
            to: To::Dm,
        };
        repeat.start(&press, 0);
        assert!(repeat.press == press);
        repeat.up(keys::A);
        assert!(repeat.press == Press::NONE && repeat.next.is_none());
    }
}
