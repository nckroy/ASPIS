// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use crate::{
    Error, Factor, Num, Point, Spot, angle,
    num::{FACTOR_BITS, NUM_BITS, SPOT_BITS, round_shift},
};

/// From products of a factor and a document's number to the screen's.
const TO_SPOT: u32 = FACTOR_BITS + NUM_BITS - SPOT_BITS;

/// SVG's six numbers: `x' = a x + c y + e` and `y' = b x + d y + f`.
///
/// The outermost transform of a document leads to the screen, where one unit
/// is one pixel. Moving a picture by whole pixels there moves its pixels and
/// changes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transform {
    pub a: Factor,
    pub b: Factor,
    pub c: Factor,
    pub d: Factor,
    pub e: Num,
    pub f: Num,
}

impl Default for Transform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Transform {
    pub const IDENTITY: Self = Self::scale(Factor::ONE, Factor::ONE);

    pub const fn translate(x: Num, y: Num) -> Self {
        Self {
            e: x,
            f: y,
            ..Self::IDENTITY
        }
    }

    pub const fn scale(x: Factor, y: Factor) -> Self {
        Self {
            a: x,
            b: Factor::ZERO,
            c: Factor::ZERO,
            d: y,
            e: Num::ZERO,
            f: Num::ZERO,
        }
    }

    /// SVG's `rotate(degrees)`: with `y` downward it turns clockwise.
    /// A quarter of a turn is exact.
    pub fn rotate(degrees: Num) -> Result<Self, Error> {
        let (sin, cos) = angle::sin_cos(degrees);
        Ok(Self {
            a: Factor::from_f64(cos)?,
            b: Factor::from_f64(sin)?,
            c: Factor::from_f64(-sin)?,
            d: Factor::from_f64(cos)?,
            ..Self::IDENTITY
        })
    }

    /// SVG's `rotate(degrees, x, y)`. The center stays where it is, to
    /// half a part of 4096.
    pub fn rotate_about(degrees: Num, center: Point) -> Result<Self, Error> {
        let t = Self::rotate(degrees)?;
        let (x, y) = (center.x.raw(), center.y.raw());
        let rest = |m: Factor, n: Factor, stays: i32| {
            narrow((i128::from(stays) << FACTOR_BITS) - products(m, x, n, y, 0)).map(Num::from_raw)
        };
        Ok(Self {
            e: rest(t.a, t.c, x)?,
            f: rest(t.b, t.d, y)?,
            ..t
        })
    }

    /// SVG's `skewX(degrees)`. Close to 90 degrees it is too much for a
    /// factor.
    pub fn skew_x(degrees: Num) -> Result<Self, Error> {
        Ok(Self {
            c: Factor::from_f64(angle::tan(degrees))?,
            ..Self::IDENTITY
        })
    }

    /// SVG's `skewY(degrees)`.
    pub fn skew_y(degrees: Num) -> Result<Self, Error> {
        Ok(Self {
            b: Factor::from_f64(angle::tan(degrees))?,
            ..Self::IDENTITY
        })
    }

    /// `outer · self`: first `self`, then `outer`. SVG's list
    /// `transform="A B"` is `B.then(A)`.
    pub fn then(&self, outer: &Self) -> Result<Self, Error> {
        let factor = |p: Factor, x: Factor, q: Factor, y: Factor| {
            narrow(products(p, x.raw(), q, y.raw(), 0)).map(Factor::from_raw)
        };
        let shift = |p: Factor, q: Factor, more: Num| {
            narrow(products(p, self.e.raw(), q, self.f.raw(), more.raw())).map(Num::from_raw)
        };
        Ok(Self {
            a: factor(outer.a, self.a, outer.c, self.b)?,
            b: factor(outer.b, self.a, outer.d, self.b)?,
            c: factor(outer.a, self.c, outer.c, self.d)?,
            d: factor(outer.b, self.c, outer.d, self.d)?,
            e: shift(outer.a, outer.c, outer.e)?,
            f: shift(outer.b, outer.d, outer.f)?,
        })
    }

    /// Where a point of the document lies on the screen, to the nearest
    /// 1/256 of a pixel.
    pub fn apply(&self, p: Point) -> Spot {
        if self.is_small() {
            self.apply_quick(p)
        } else {
            self.apply_wide(p)
        }
    }

    /// Whether each factor is under 2^30, a scale of 16,384. Then each
    /// product with a document's number is at most 2^61, and the sums in
    /// [`Self::apply_quick`] stay under 2^63.
    fn is_small(&self) -> bool {
        [self.a, self.b, self.c, self.d]
            .iter()
            .all(|v| v.raw().unsigned_abs() < 1 << 30)
    }

    fn apply_quick(&self, p: Point) -> Spot {
        let on = |m: Factor, n: Factor, more: Num| {
            let sum = i64::from(m.raw()) * i64::from(p.x.raw())
                + i64::from(n.raw()) * i64::from(p.y.raw())
                + (i64::from(more.raw()) << FACTOR_BITS);
            (sum + (1 << TO_SPOT >> 1)) >> TO_SPOT
        };
        Spot {
            x: on(self.a, self.c, self.e),
            y: on(self.b, self.d, self.f),
        }
    }

    /// The largest sum is 2^63 and a little, so the result is at most 2^43
    /// and a little.
    fn apply_wide(&self, p: Point) -> Spot {
        let on = |m: Factor, n: Factor, more: Num| {
            let sum = products(m, p.x.raw(), n, p.y.raw(), more.raw());
            round_shift(sum, TO_SPOT) as i64
        };
        Spot {
            x: on(self.a, self.c, self.e),
            y: on(self.b, self.d, self.f),
        }
    }
}

/// `p x + q y + more`, with `more` in the units of `x` and `y`.
fn products(p: Factor, x: i32, q: Factor, y: i32, more: i32) -> i128 {
    i128::from(p.raw()) * i128::from(x)
        + i128::from(q.raw()) * i128::from(y)
        + (i128::from(more) << FACTOR_BITS)
}

fn narrow(sum: i128) -> Result<i32, Error> {
    i32::try_from(round_shift(sum, FACTOR_BITS)).map_err(|_| Error::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A generator for tests: SplitMix64.
    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn quick_and_wide_agree_wherever_quick_is_taken() {
        let mut s = 1;
        let edge = (1 << 30) - 1;
        for round in 0..200_000 {
            let mut factor = || {
                let r = next(&mut s);
                Factor::from_raw(match r % 8 {
                    0 => edge,
                    1 => -edge,
                    _ => (r >> 32) as i32 >> 1 >> (r % 31),
                })
            };
            let (a, b, c, d) = (factor(), factor(), factor(), factor());
            let mut num = || {
                let r = next(&mut s);
                Num::from_raw(match r % 8 {
                    0 => i32::MAX,
                    1 => i32::MIN,
                    _ => (r >> 32) as i32 >> (r % 32),
                })
            };
            let t = Transform {
                a,
                b,
                c,
                d,
                e: num(),
                f: num(),
            };
            let p = Point::new(num(), num());
            if t.is_small() {
                assert_eq!(
                    t.apply_quick(p),
                    t.apply_wide(p),
                    "round {round}: {t:?} {p:?}"
                );
            } else {
                assert!([a, b, c, d].iter().any(|v| v.raw() == -(1 << 30)));
            }
        }
    }

    #[test]
    fn the_largest_numbers_take_the_wide_way() {
        let low = Factor::from_raw(i32::MIN);
        let t = Transform {
            a: low,
            b: low,
            c: low,
            d: low,
            e: Num::MAX,
            f: Num::MIN,
        };
        assert!(!t.is_small());
        let far = t.apply(Point::new(Num::MIN, Num::MIN));
        // 2^63 and (2^31 - 1) * 2^16, and 2^63 - 2^47, each over 2^20.
        assert_eq!(far.x, (1 << 43) + (1 << 27));
        assert_eq!(far.y, (1 << 43) - (1 << 27));
    }
}
