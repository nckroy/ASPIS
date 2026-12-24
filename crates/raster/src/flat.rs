// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A path on the screen, as straight lines.
//!
//! **A curve becomes 1, 2, 4 ... or 256 lines,** which end at places on it that
//! are an equal step of its parameter apart. How many depends on the curve
//! alone, never on the clip, so a part of a picture has the same lines as the
//! whole of it. A curve drawn backward has the same ones too.

use crate::{Path, Piece, Spot, Transform};

/// How far a line may lie from its curve, in 1/256 of a pixel: 1/64 of one.
/// Only curves so large that [`MOST_HALVINGS`] isn't enough are further off.
const FLATNESS: i64 = 4;

/// 2^8 lines at most. For a curve that bends by over some 1,365 pixels (a
/// quarter of a circle of 2,700 pixels, say) the lines are too few for
/// [`FLATNESS`], and off by as many times more as it is larger.
const MOST_HALVINGS: u32 = 8;

/// Most lines of one curve.
pub(crate) const MOST_LINES: u64 = 1 << MOST_HALVINGS;

/// Under this, each place on a curve is worked out in an `i64`: the weights
/// add up to at most 2^24, so the sums stay under 2^61.
const SMALL: u64 = 1 << 36;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    Line([Spot; 2]),
    Quad([Spot; 3]),
    Cubic([Spot; 4]),
}

/// A path's edges on the screen, each subpath closed, and none for a move.
pub(crate) struct Edges<'a> {
    pieces: crate::Pieces<'a>,
    transform: &'a Transform,
    start: Spot,
    at: Spot,
    /// A line to give after a subpath that was left open.
    ended: bool,
}

pub(crate) fn edges<'a>(path: &'a Path, transform: &'a Transform) -> Edges<'a> {
    Edges {
        pieces: path.pieces(),
        transform,
        start: Spot::default(),
        at: Spot::default(),
        ended: false,
    }
}

impl Iterator for Edges<'_> {
    type Item = Edge;

    fn next(&mut self) -> Option<Edge> {
        while !self.ended {
            let from = self.at;
            let on = |p| self.transform.apply(p);
            let (edge, to) = match self.pieces.next() {
                Some(Piece::Move(to)) => {
                    let (closing, to) = (Edge::Line([from, self.start]), on(to));
                    self.start = to;
                    (closing, to)
                }
                Some(Piece::Line(to)) => {
                    let to = on(to);
                    (Edge::Line([from, to]), to)
                }
                Some(Piece::Quad(a, to)) => {
                    let to = on(to);
                    (Edge::Quad([from, on(a), to]), to)
                }
                Some(Piece::Cubic(a, b, to)) => {
                    let to = on(to);
                    (Edge::Cubic([from, on(a), on(b), to]), to)
                }
                Some(Piece::Close) => (Edge::Line([from, self.start]), self.start),
                None => {
                    self.ended = true;
                    (Edge::Line([from, self.start]), self.start)
                }
            };
            self.at = to;
            if !matches!(edge, Edge::Line([a, b]) if a == b) {
                return Some(edge);
            }
        }
        None
    }
}

/// How far apart two places are, or a little more: up to an eighth.
fn length(x: i64, y: i64) -> i64 {
    let (x, y) = (x.abs(), y.abs());
    x.max(y) + x.min(y) / 2
}

/// How much a curve bends at `b`: the length of `a - 2b + c`.
fn bend(a: Spot, b: Spot, c: Spot) -> i64 {
    length(a.x - 2 * b.x + c.x, a.y - 2 * b.y + c.y)
}

/// The fewest halvings so that `bend / 4^halvings` is at most `most`.
fn halvings(bend: i64, most: i64) -> u32 {
    (0..MOST_HALVINGS)
        .find(|k| bend <= most << (2 * k))
        .unwrap_or(MOST_HALVINGS)
}

/// The sum of places times weights, over the weights' sum of `2^bits`, to the
/// nearest whole number.
fn mix<const N: usize>(places: [i64; N], weights: [i64; N], bits: u32) -> i64 {
    let small = places.iter().all(|p| p.unsigned_abs() < SMALL);
    if small {
        mix_quick(places, weights, bits)
    } else {
        mix_wide(places, weights, bits)
    }
}

fn mix_quick<const N: usize>(places: [i64; N], weights: [i64; N], bits: u32) -> i64 {
    let sum: i64 = places.iter().zip(weights).map(|(p, w)| p * w).sum();
    (sum + (1 << bits >> 1)) >> bits
}

/// At most 2^44 * 2^24 before the shift.
fn mix_wide<const N: usize>(places: [i64; N], weights: [i64; N], bits: u32) -> i64 {
    let sum: i128 = places
        .iter()
        .zip(weights)
        .map(|(&p, w)| i128::from(p) * i128::from(w))
        .sum();
    ((sum + (1 << bits >> 1)) >> bits) as i64
}

impl Edge {
    /// Its ends and control points, between which all of it lies.
    pub(crate) fn hull(&self) -> &[Spot] {
        match self {
            Self::Line(p) => p,
            Self::Quad(p) => p,
            Self::Cubic(p) => p,
        }
    }

    /// The base-2 logarithm of its number of lines. The bounds are the usual
    /// ones for the distance of a curve from its chord: a quarter of the bend
    /// for a quadratic curve, and three quarters of the larger one for a
    /// cubic one, over the square of the number of lines.
    pub(crate) fn halvings(&self) -> u32 {
        match *self {
            Self::Line(_) => 0,
            Self::Quad([a, b, c]) => halvings(bend(a, b, c), 4 * FLATNESS),
            Self::Cubic([a, b, c, d]) => {
                halvings(3 * bend(a, b, c).max(bend(b, c, d)), 4 * FLATNESS)
            }
        }
    }

    /// The place after `i` of its `2^k` lines.
    pub(crate) fn place(&self, i: i64, k: u32) -> Spot {
        let j = (1 << k) - i;
        match *self {
            Self::Line([a, b]) => {
                if i == 0 {
                    a
                } else {
                    b
                }
            }
            Self::Quad([a, b, c]) => {
                let weights = [j * j, 2 * i * j, i * i];
                Spot {
                    x: mix([a.x, b.x, c.x], weights, 2 * k),
                    y: mix([a.y, b.y, c.y], weights, 2 * k),
                }
            }
            Self::Cubic([a, b, c, d]) => {
                let weights = [j * j * j, 3 * i * j * j, 3 * i * i * j, i * i * i];
                Spot {
                    x: mix([a.x, b.x, c.x, d.x], weights, 3 * k),
                    y: mix([a.y, b.y, c.y, d.y], weights, 3 * k),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn spot(s: &mut u64, bits: u32) -> Spot {
        let mut one = || (next(s) as i64) >> (64 - bits);
        Spot { x: one(), y: one() }
    }

    fn curves(s: &mut u64, bits: u32) -> [Edge; 2] {
        let [a, b, c, d] = [(); 4].map(|()| spot(s, bits));
        [Edge::Quad([a, b, c]), Edge::Cubic([a, b, c, d])]
    }

    #[test]
    fn quick_and_wide_places_agree() {
        let mut s = 1;
        for round in 0..20_000 {
            // Up to the edge of the quick way.
            let edge = SMALL as i64 - 1;
            let places =
                [(); 4].map(|()| ((next(&mut s) as i64) >> (26 + round % 38)).clamp(-edge, edge));
            let k = (round % 9) as u32;
            let i = next(&mut s) as i64 & ((1 << k) - 1);
            let j = (1 << k) - i;
            let w = [j * j * j, 3 * i * j * j, 3 * i * i * j, i * i * i];
            assert_eq!(
                mix_quick(places, w, 3 * k),
                mix_wide(places, w, 3 * k),
                "round {round}: {places:?} {i} of 2^{k}"
            );
        }
    }

    #[test]
    fn a_curve_drawn_backward_has_the_same_places() {
        let mut s = 2;
        for round in 0..2_000 {
            for edge in curves(&mut s, 8 + round % 37) {
                let back = match edge {
                    Edge::Quad([a, b, c]) => Edge::Quad([c, b, a]),
                    Edge::Cubic([a, b, c, d]) => Edge::Cubic([d, c, b, a]),
                    Edge::Line([a, b]) => Edge::Line([b, a]),
                };
                let k = edge.halvings();
                assert_eq!(k, back.halvings());
                for i in 0..=1 << k {
                    assert_eq!(edge.place(i, k), back.place((1 << k) - i, k));
                }
            }
        }
    }

    /// Between two of its places, a curve is no further from their line than
    /// [`FLATNESS`], and half a part for each rounding.
    #[test]
    fn lines_lie_as_close_to_their_curve_as_promised() {
        let mut s = 3;
        let mut worst = 0.0f64;
        for round in 0..3_000 {
            for edge in curves(&mut s, 6 + round % 13) {
                let k = edge.halvings();
                if k == MOST_HALVINGS {
                    continue;
                }
                for i in 0..1 << k {
                    let (a, b) = (edge.place(i, k), edge.place(i + 1, k));
                    // The middle, where a quadratic curve is furthest away.
                    let on = edge.place(2 * i + 1, k + 1);
                    let off = |a: i64, b: i64, on: i64| (a + b) as f64 / 2.0 - on as f64;
                    let (x, y) = (off(a.x, b.x, on.x), off(a.y, b.y, on.y));
                    worst = worst.max(x * x + y * y);
                }
            }
        }
        let worst = worst.sqrt();
        let most = FLATNESS as f64 + 2f64.sqrt();
        assert!(worst < most && worst > 3.0, "{worst} of {most}");
    }

    #[test]
    fn the_number_of_lines_follows_the_bend() {
        let o = Spot::default();
        let at = |x: i64| Spot { x, y: 0 };
        // A bend of 16 is within reach of one line, for a quadratic curve.
        assert_eq!(Edge::Quad([o, at(8), o]).halvings(), 0);
        assert_eq!(Edge::Quad([o, at(9), o]).halvings(), 1);
        assert_eq!(Edge::Quad([o, at(32), o]).halvings(), 1);
        assert_eq!(Edge::Quad([o, at(33), o]).halvings(), 2);
        assert_eq!(Edge::Quad([o, at(8 << 14), o]).halvings(), 7);
        assert_eq!(Edge::Quad([o, at((8 << 14) + 1), o]).halvings(), 8);
        assert_eq!(Edge::Quad([o, at(1 << 44), o]).halvings(), 8);
        assert_eq!(Edge::Line([o, at(1 << 44)]).halvings(), 0);
    }
}
