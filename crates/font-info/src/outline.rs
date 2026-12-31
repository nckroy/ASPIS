// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A letter's outline in its font's units, and its sums.

/// A place in a font's units: `x` to the right, and `y` **up** from the line
/// that the letters stand on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Place {
    pub x: i16,
    pub y: i16,
}

/// One piece of an outline. A contour is closed where the next one begins, and
/// at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Piece {
    Move(Place),
    Line(Place),
    /// A quadratic curve: its control point, and its end.
    Quad(Place, Place),
    /// A cubic curve: its two control points, and its end.
    Cubic(Place, Place, Place),
}

impl Piece {
    /// Its places in order, of which the last is its end.
    pub fn places(&self) -> impl DoubleEndedIterator<Item = Place> + use<> {
        let all = match *self {
            Self::Move(a) | Self::Line(a) => [Some(a), None, None],
            Self::Quad(a, b) => [Some(a), Some(b), None],
            Self::Cubic(a, b, c) => [Some(a), Some(b), Some(c)],
        };
        all.into_iter().flatten()
    }

    pub fn end(&self) -> Place {
        match *self {
            Self::Move(p) | Self::Line(p) | Self::Quad(_, p) | Self::Cubic(_, _, p) => p,
        }
    }
}

/// How large a letter is, and how much there is to draw: the sums of its
/// outline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Extent {
    /// The box around all places, control points too. A letter without any is
    /// a box without a size at its own place.
    pub left: i16,
    pub bottom: i16,
    pub right: i16,
    pub top: i16,
    /// The places, and the lines and curves with those that close contours.
    pub points: u16,
    pub edges: u16,
    /// How many of the edges are curves.
    pub curves: u16,
    /// How far the outline goes on each axis, from place to place.
    pub across: u32,
    pub down: u32,
    /// How much the curves bend: the sum of 16 times the root of each one's bend,
    /// rounded up. That is how far a control point lies from the middle of its
    /// neighbors, twice, on both axes together, and of a cubic curve three times
    /// the larger one.
    pub bends: u32,
    /// Parts of it lie over each other ([`overlaps`]).
    pub overlaps: bool,
}

impl Extent {
    /// Of one letter. At most some 2^16 pieces are counted, and a letter has
    /// far fewer.
    pub fn of(pieces: impl Iterator<Item = Piece> + Clone) -> Self {
        let mut extent = Self::default();
        if let Some(first) = pieces.clone().find_map(|piece| piece.places().next()) {
            (extent.left, extent.right) = (first.x, first.x);
            (extent.bottom, extent.top) = (first.y, first.y);
        }
        let (mut start, mut at) = (Place::default(), Place::default());
        for piece in pieces.clone() {
            for place in piece.places() {
                extent.left = extent.left.min(place.x);
                extent.right = extent.right.max(place.x);
                extent.bottom = extent.bottom.min(place.y);
                extent.top = extent.top.max(place.y);
                extent.points = extent.points.saturating_add(1);
            }
            if let Piece::Move(to) = piece {
                extent.edge(at, start);
                (start, at) = (to, to);
                continue;
            }
            extent.edges = extent.edges.saturating_add(1);
            if !matches!(piece, Piece::Line(_)) {
                extent.curves = extent.curves.saturating_add(1);
            }
            let bend = match piece {
                Piece::Quad(a, b) => bend([at, a, b]),
                Piece::Cubic(a, b, c) => 3 * bend([at, a, b]).max(bend([a, b, c])),
                _ => 0,
            };
            // It is under 2^20.
            let root = (bend << 8).isqrt() + u32::from(bend > 0);
            extent.bends = extent.bends.saturating_add(root);
            for place in piece.places() {
                extent.way(at, place);
                at = place;
            }
        }
        extent.edge(at, start);
        extent.overlaps = overlaps(pieces);
        extent
    }

    fn edge(&mut self, from: Place, to: Place) {
        self.edges = self.edges.saturating_add(1);
        self.way(from, to);
    }

    fn way(&mut self, from: Place, to: Place) {
        let more = |sum: u32, a: i16, b: i16| sum.saturating_add(a.abs_diff(b).into());
        self.across = more(self.across, from.x, to.x);
        self.down = more(self.down, from.y, to.y);
    }
}

fn bend(places: [Place; 3]) -> u32 {
    let on = |of: fn(&Place) -> i16| {
        let [a, b, c] = places.each_ref().map(|p| i32::from(of(p)));
        (a - 2 * b + c).unsigned_abs()
    };
    on(|p| p.x) + on(|p| p.y)
}

/// Most contours that are held against each other. A letter with more counts as
/// one that overlaps.
const CONTOURS: usize = 64;

/// A contour's box, and whether it goes around to the left.
#[derive(Clone, Copy)]
struct Contour {
    low: Place,
    high: Place,
    /// Twice its area, of its places alone. Below 0 it goes to the right.
    area: i64,
}

/// Whether parts of an outline may lie over each other: two of its contours
/// that go around the same way have boxes that meet.
///
/// The drawing library makes the edges of such a letter too heavy, so it is
/// drawn another way. It says yes for some letters without need, which only
/// takes longer. It doesn't see a contour that crosses itself.
pub fn overlaps(pieces: impl Iterator<Item = Piece>) -> bool {
    let nothing = Contour {
        low: Place {
            x: i16::MAX,
            y: i16::MAX,
        },
        high: Place {
            x: i16::MIN,
            y: i16::MIN,
        },
        area: 0,
    };
    let mut all = [nothing; CONTOURS];
    let (mut count, mut at, mut start) = (0usize, Place::default(), Place::default());
    let cross =
        |a: Place, b: Place| i64::from(a.x) * i64::from(b.y) - i64::from(b.x) * i64::from(a.y);
    for piece in pieces {
        if let Piece::Move(to) = piece {
            if let Some(last) = all.get_mut(count.wrapping_sub(1)) {
                last.area += cross(at, start);
            }
            count += 1;
            (start, at) = (to, to);
        }
        let Some(contour) = all.get_mut(count.wrapping_sub(1)) else {
            // There are too many of them, or it doesn't begin with a move.
            return true;
        };
        for place in piece.places() {
            contour.area += cross(at, place);
            contour.low.x = contour.low.x.min(place.x);
            contour.low.y = contour.low.y.min(place.y);
            contour.high.x = contour.high.x.max(place.x);
            contour.high.y = contour.high.y.max(place.y);
            at = place;
        }
    }
    if let Some(last) = all.get_mut(count.wrapping_sub(1)) {
        last.area += cross(at, start);
    }
    let all = all.get(..count).unwrap_or(&[]);
    let meet = |a: &Contour, b: &Contour| {
        a.low.x < b.high.x && b.low.x < a.high.x && a.low.y < b.high.y && b.low.y < a.high.y
    };
    all.iter().enumerate().any(|(i, a)| {
        let others = all.get(i + 1..).unwrap_or(&[]);
        others
            .iter()
            .any(|b| (a.area < 0) == (b.area < 0) && meet(a, b))
    })
}
