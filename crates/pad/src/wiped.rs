// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Text that a person typed. People type passphrases into the wrong line, so
//! it leaves no copy behind: not when it grows, not when it ends.

use alloc::string::String;
use core::{fmt, ops::Deref, ops::Range};

use zeroize::Zeroize;

use crate::{NoMemory, Refused, clean, clean::LineEnds, taste::MARK};

/// A text that is wiped when it is dropped. It can't be cloned or printed, and
/// its `Debug` says only how long it is.
///
/// What is removed from its middle is wiped later: when something is written
/// over it, when the text is cleared, or when it grows or ends.
#[derive(Default)]
pub struct Wiped(String);

impl Wiped {
    pub const fn new() -> Self {
        Self(String::new())
    }

    /// A copy of `text`.
    pub fn of(text: &str) -> Result<Self, NoMemory> {
        let mut all = Self::new();
        all.0.try_reserve_exact(text.len())?;
        all.0.push_str(text);
        Ok(all)
    }

    /// The clean text of any octets. More than `most` octets of it are
    /// refused, and no more are looked at.
    pub(crate) fn cleaned(text: &[u8], ends: LineEnds, most: usize) -> Result<Self, Refused> {
        let mut all = Self::new();
        // What is broken grows to a mark of three octets.
        let room = text.len().saturating_mul(MARK.len_utf8()).min(most);
        all.0.try_reserve_exact(room)?;
        for c in clean::cleaned(text, ends) {
            if all.0.len() + c.len_utf8() > most {
                return Err(Refused::TooLong);
            }
            all.0.push(c);
        }
        Ok(all)
    }

    /// How much memory the text has.
    pub fn memory(&self) -> usize {
        self.0.capacity()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Makes room for `more` octets. A text that has to move leaves nothing
    /// at its old place.
    pub(crate) fn reserve(&mut self, more: usize) -> Result<(), NoMemory> {
        if self.0.capacity() - self.0.len() < more {
            let mut all = String::new();
            let least = self.0.len().saturating_add(more);
            all.try_reserve_exact(least.max(self.0.capacity().saturating_mul(2)))?;
            all.push_str(&self.0);
            core::mem::swap(&mut self.0, &mut all);
            all.zeroize();
        }
        Ok(())
    }

    /// Puts `with` in the place of `range`, both ends of which are between two
    /// code points. There has to be room.
    pub(crate) fn splice(&mut self, range: Range<usize>, with: &str) {
        debug_assert!(self.0.capacity() >= self.0.len() - range.len() + with.len());
        if self.0.get(range.clone()).is_some() {
            self.0.replace_range(range, with);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl From<String> for Wiped {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl Deref for Wiped {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Wiped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wiped({} octets)", self.0.len())
    }
}
