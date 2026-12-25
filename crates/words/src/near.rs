// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Names that are near to one that there isn't. **They are only told.** Nothing
//! runs one of them by itself.

use crate::{limits::NAME, taste::NEAR};

/// The nearest names, none twice, and then empty ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Near(pub [&'static str; NEAR]);

impl Near {
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.0.into_iter().filter(|name| !name.is_empty())
    }

    fn add(&mut self, name: &'static str) {
        if self.names().all(|had| had != name)
            && let Some(free) = self.0.iter_mut().find(|name| name.is_empty())
        {
            *free = name;
        }
    }
}

/// Which of `names` are near to `typed`: those that begin so, and else those
/// with the fewest letters changed, up to one, or two for a longer word.
pub fn near(typed: &[u8], names: impl Iterator<Item = &'static str> + Clone) -> Near {
    let mut near = Near::default();
    if typed.is_empty() || typed.len() > NAME {
        return near;
    }
    for name in names.clone() {
        if name.as_bytes().starts_with(typed) {
            near.add(name);
        }
    }
    let far = if typed.len() < 4 { 1 } else { 2 };
    for wanted in 0..=far {
        if near.names().next().is_some() {
            break;
        }
        for name in names.clone() {
            if distance(typed, name.as_bytes()) == wanted {
                near.add(name);
            }
        }
    }
    near
}

/// How many letters have to be put in, taken out, changed or swapped with the
/// next one to make `b` of `a`. Both have at most [`NAME`] letters.
fn distance(a: &[u8], b: &[u8]) -> usize {
    // The last rows of the table of all beginnings of the two.
    let mut two_ago = [0; NAME + 1];
    let mut last: [usize; NAME + 1] = core::array::from_fn(|n| n);
    let mut before = None;
    for (n, x) in a.iter().enumerate() {
        let mut row = [n + 1; NAME + 1];
        let mut left = (n + 1, None);
        for (m, y) in b.iter().enumerate().take(NAME) {
            let at = |row: &[usize; NAME + 1], m: usize| row.get(m).copied().unwrap_or(usize::MAX);
            let changed = at(&last, m) + usize::from(x != y);
            let mut least = changed.min(at(&last, m + 1) + 1).min(left.0 + 1);
            if m > 0 && before == Some(*y) && left.1 == Some(*x) {
                least = least.min(at(&two_ago, m - 1) + 1);
            }
            if let Some(cell) = row.get_mut(m + 1) {
                *cell = least;
            }
            left = (least, Some(*y));
        }
        two_ago = last;
        last = row;
        before = Some(*x);
    }
    last.get(b.len()).copied().unwrap_or(usize::MAX)
}
