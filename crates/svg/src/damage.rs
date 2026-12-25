// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use aspis_raster::PixelRect;

use crate::limits::DAMAGE;

/// Pixels that changed or that have to be drawn again, as at most
/// [`DAMAGE`] rectangles. Two of them may share pixels.
#[derive(Clone, Copy, Debug)]
pub struct Damage {
    rects: [PixelRect; DAMAGE],
    /// How many of them there are.
    len: usize,
}

impl Damage {
    /// No pixels.
    pub const NONE: Self = Self {
        rects: [PixelRect::EMPTY; DAMAGE],
        len: 0,
    };

    /// None of them is empty.
    pub fn rects(&self) -> &[PixelRect] {
        self.rects.get(..self.len).unwrap_or(&[])
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn of(rect: PixelRect) -> Self {
        let mut all = Self::NONE;
        all.add(rect);
        all
    }

    /// Adds a rectangle. Two become one where that is no more pixels than both
    /// have, and when there are too many, those two do that waste least by it.
    /// Whatever comes, that takes a bounded time and no memory.
    pub fn add(&mut self, rect: PixelRect) {
        if rect.is_empty() || self.rects().iter().any(|other| other.contains(&rect)) {
            return;
        }
        let mut rect = rect;
        // The new one, while two of those that are there become one.
        let mut aside = PixelRect::EMPTY;
        // Each time around there is one less to put in.
        loop {
            let free = |other: &PixelRect| waste(&rect, other) <= 0;
            if let Some(i) = self.rects().iter().position(free) {
                rect = rect.union(&self.take(i));
            } else if let Some(place) = self.rects.get_mut(self.len) {
                *place = rect;
                self.len += 1;
                if aside.is_empty() {
                    return;
                }
                rect = core::mem::take(&mut aside);
            } else {
                match self.nearest(&rect) {
                    (i, None) => rect = rect.union(&self.take(i)),
                    (i, Some(k)) => {
                        // The later one first, so that the other stays where
                        // it is.
                        let both = self.take(k).union(&self.take(i));
                        aside = core::mem::replace(&mut rect, both);
                    }
                }
            }
        }
    }

    /// The two that waste least as one, of all that are there and `rect`,
    /// which is meant where only one is told.
    fn nearest(&self, rect: &PixelRect) -> (usize, Option<usize>) {
        let rects = self.rects().iter().enumerate();
        let mut best = (i64::MAX, 0, None);
        for (i, one) in rects.clone() {
            best = best.min((waste(rect, one), i, None));
            for (k, other) in rects.clone().skip(i + 1) {
                best = best.min((waste(one, other), i, Some(k)));
            }
        }
        (best.1, best.2)
    }

    fn take(&mut self, i: usize) -> PixelRect {
        let last = self.len.saturating_sub(1);
        if i < self.len {
            self.rects.swap(i, last);
            self.len = last;
        }
        self.rects.get(last).copied().unwrap_or_default()
    }

    pub fn add_all(&mut self, more: &Self) {
        for rect in more.rects() {
            self.add(*rect);
        }
    }

    /// Makes one of all from the one at `from` on.
    pub(crate) fn join_from(&mut self, from: usize) {
        let rest = self.rects().get(from..).unwrap_or(&[]);
        let all = rest.iter().fold(PixelRect::EMPTY, |all, r| all.union(r));
        if let Some(place) = self.rects.get_mut(from)
            && !all.is_empty()
        {
            *place = all;
            self.len = from + 1;
        }
    }
}

/// How many pixels more the two are as one. Below zero where they share some.
fn waste(a: &PixelRect, b: &PixelRect) -> i64 {
    // A side has at most 2^14 pixels.
    a.union(b).area() as i64 - (a.area() + b.area()) as i64
}

impl PartialEq for Damage {
    fn eq(&self, other: &Self) -> bool {
        self.rects() == other.rects()
    }
}

impl Eq for Damage {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const fn r(x0: i32, y0: i32, x1: i32, y1: i32) -> PixelRect {
        PixelRect::new(x0, y0, x1, y1)
    }

    fn sorted(damage: &Damage) -> Vec<PixelRect> {
        let mut all = damage.rects().to_vec();
        all.sort_by_key(|r| (r.y0, r.x0));
        all
    }

    #[test]
    fn what_is_in_another_or_beside_it_is_no_more() {
        let mut damage = Damage::of(r(10, 10, 20, 20));
        damage.add(r(12, 12, 20, 13));
        damage.add(PixelRect::EMPTY);
        assert_eq!(damage.rects(), [r(10, 10, 20, 20)]);
        // The next cell of a line, and one that is away.
        damage.add(r(20, 10, 27, 20));
        damage.add(r(40, 10, 47, 20));
        assert_eq!(sorted(&damage), [r(10, 10, 27, 20), r(40, 10, 47, 20)]);
        // The gap between them brings both together, and so does all.
        damage.add(r(27, 10, 40, 20));
        assert_eq!(damage.rects(), [r(10, 10, 47, 20)]);
        // A cross would waste its corners.
        damage.add(r(20, 0, 25, 40));
        assert_eq!(damage.rects().len(), 2);
        damage.add(r(0, 0, 100, 100));
        assert_eq!(damage.rects(), [r(0, 0, 100, 100)]);
    }

    #[test]
    fn too_many_become_fewer_where_it_wastes_least() {
        let mut damage = Damage::NONE;
        let at = |i: i32| r(100 * i, 0, 100 * i + 10, 10);
        for i in 0..DAMAGE as i32 {
            damage.add(at(i));
        }
        assert_eq!(damage.rects().len(), DAMAGE);
        // The new one is near one of them.
        damage.add(r(312, 0, 322, 10));
        assert_eq!(damage.rects().len(), DAMAGE);
        assert!(damage.rects().contains(&r(300, 0, 322, 10)));
        // It is far, and two of the others are the nearest.
        damage.add(r(330, 0, 340, 10));
        assert!(damage.rects().contains(&r(300, 0, 340, 10)));
        damage.add(r(0, 5_000, 10, 5_010));
        assert_eq!(damage.rects().len(), DAMAGE);
        assert!(damage.rects().contains(&r(0, 5_000, 10, 5_010)));
        assert!(damage.rects().contains(&r(300, 0, 410, 10)));
    }

    /// Whatever comes, no pixel is lost and there are never too many.
    #[test]
    fn no_pixel_is_lost() {
        let mut state = 7u64;
        let mut next = |n: u64| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            ((state >> 33) % n) as i32
        };
        for _ in 0..300 {
            let mut damage = Damage::NONE;
            let mut all = Vec::new();
            for _ in 0..next(80) {
                let (x, y) = (next(500), next(500));
                let rect = r(x, y, x + next(60), y + next(60));
                damage.add(rect);
                all.push(rect);
                assert!(damage.rects().len() <= DAMAGE);
                assert!(damage.rects().iter().all(|r| !r.is_empty()));
                for one in &all {
                    let within = |r: &PixelRect| r.contains(one);
                    assert!(damage.rects().iter().any(within) || one.is_empty());
                }
            }
            let hull = all.iter().fold(PixelRect::EMPTY, |a, b| a.union(b));
            let from = next(DAMAGE as u64) as usize;
            let before = damage;
            damage.join_from(from);
            assert_eq!(
                damage.rects().get(..from.min(before.len)),
                before.rects().get(..from.min(before.len))
            );
            let whole = damage
                .rects()
                .iter()
                .fold(PixelRect::EMPTY, |a, b| a.union(b));
            assert_eq!(whole, hull);
        }
    }
}
