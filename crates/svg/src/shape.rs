// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An element's shape: as a path, and what is kept of it so that its box and
//! its cost are found without a look at its pieces.

use aspis_raster::{Error, Num, Path, Piece, PixelRect, Point, Spot, Transform};

use crate::{
    Bound, Kind, List, Name, Problem, Segment, limits::PIECES_OF_ONE, octets::kept, props::Props,
    refused::Fault,
};

/// The sums of a path, in the document's numbers: enough to find its box and its
/// cost without a look at its pieces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// The box of its points and control points. The path lies in it.
    pub low: Point,
    pub high: Point,
    /// Its lines and curves, with those that close it, and one more for each
    /// contour.
    pub edges: u32,
    /// How many of them are curves.
    pub curves: u32,
    /// How far it goes on each axis, from control point to control point.
    pub across: u64,
    pub down: u64,
    /// How much its curves bend, which says how many lines they become: the sum
    /// of the root of each one's bend, rounded up ([`Shape::bend`]).
    pub bends: u32,
}

impl Shape {
    /// None for a path without a piece.
    pub fn of(pieces: impl Iterator<Item = Result<Piece, Error>>) -> Result<Option<Self>, Error> {
        let mut shape = Self {
            low: Point::new(Num::MAX, Num::MAX),
            high: Point::new(Num::MIN, Num::MIN),
            ..Self::default()
        };
        let (mut start, mut at) = (Point::default(), Point::default());
        for piece in pieces {
            match piece? {
                Piece::Move(to) => {
                    shape.go(at, start);
                    (start, at) = (to, to);
                    shape.reach(to);
                }
                Piece::Line(to) => {
                    shape.go(at, to);
                    shape.reach(to);
                    at = to;
                }
                Piece::Quad(a, to) => {
                    shape.curve(at, &[a, to]);
                    at = to;
                }
                Piece::Cubic(a, b, to) => {
                    shape.curve(at, &[a, b, to]);
                    at = to;
                }
                Piece::Close => {
                    shape.go(at, start);
                    at = start;
                }
            }
        }
        shape.go(at, start);
        Ok((shape.low.x <= shape.high.x).then_some(shape))
    }

    fn reach(&mut self, p: Point) {
        self.low = Point::new(self.low.x.min(p.x), self.low.y.min(p.y));
        self.high = Point::new(self.high.x.max(p.x), self.high.y.max(p.y));
    }

    fn way(&mut self, from: Point, to: Point) {
        self.across += u64::from(from.x.raw().abs_diff(to.x.raw()));
        self.down += u64::from(from.y.raw().abs_diff(to.y.raw()));
    }

    fn go(&mut self, from: Point, to: Point) {
        self.edges += 1;
        self.way(from, to);
    }

    /// The most that a curve bends: how far each control point lies from the
    /// middle of its neighbors, twice, on both axes together, and of a cubic
    /// curve three times the larger one.
    pub fn bend(points: [Point; 3]) -> u64 {
        let on = |of: fn(&Point) -> Num| {
            let [a, b, c] = points.each_ref().map(|p| i64::from(of(p).raw()));
            (a - 2 * b + c).unsigned_abs()
        };
        on(|p| p.x) + on(|p| p.y)
    }

    /// The most that [`Shape::bends`] can be for so many curves that go so far
    /// on both axes together. None bends by more than twice, or a cubic one six
    /// times, its way from point to point.
    pub fn most_bends(curves: u64, way: u64) -> u32 {
        let most = (u128::from(curves) * 6 * u128::from(way)).isqrt() + u128::from(curves);
        u32::try_from(most).unwrap_or(u32::MAX)
    }

    fn curve(&mut self, from: Point, points: &[Point]) {
        self.edges += 1;
        self.curves += 1;
        let bend = match *points {
            [a, to] => Self::bend([from, a, to]),
            [a, b, to] => 3 * Self::bend([from, a, b]).max(Self::bend([a, b, to])),
            _ => 0,
        };
        // It is under 2^36.
        let root = bend.isqrt() + u64::from(bend > 0);
        self.bends = self.bends.saturating_add(root as u32);
        let mut from = from;
        for to in points {
            self.way(from, *to);
            self.reach(*to);
            from = *to;
        }
    }

    /// The pixels that it may touch on the screen: the box around its box's
    /// corners. A place within the box lies within those corners, and rounding
    /// keeps that.
    pub fn covers(&self, place: &Transform) -> PixelRect {
        let corners = [
            self.low,
            Point::new(self.high.x, self.low.y),
            self.high,
            Point::new(self.low.x, self.high.y),
        ];
        pixels_around(corners.map(|p| place.apply(p)))
    }

    /// The whole pixels that it is on the screen, if it is a rectangle that is
    /// neither turned nor skewed and its edges lie between pixels. Only a
    /// shape that fills its box may ask.
    pub(crate) fn whole_pixels(&self, place: &Transform) -> Option<PixelRect> {
        if place.b.raw() != 0 || place.c.raw() != 0 {
            return None;
        }
        let (low, high) = (place.apply(self.low), place.apply(self.high));
        let whole = |v: i64| v & 255 == 0;
        let all = whole(low.x) && whole(low.y) && whole(high.x) && whole(high.y);
        all.then(|| pixels_around([low, high]))
    }

    /// A shape whose box holds both and that takes no less than either.
    pub(crate) fn with(&self, other: &Self) -> Self {
        Self {
            low: Point::new(self.low.x.min(other.low.x), self.low.y.min(other.low.y)),
            high: Point::new(self.high.x.max(other.high.x), self.high.y.max(other.high.y)),
            edges: self.edges.max(other.edges),
            curves: self.curves.max(other.curves),
            across: self.across.max(other.across),
            down: self.down.max(other.down),
            bends: self.bends.max(other.bends),
        }
    }

    /// The box grown on all sides.
    fn grown(&self, by: Num) -> Result<Self, Error> {
        Ok(Self {
            low: Point::new(self.low.x.minus(by)?, self.low.y.minus(by)?),
            high: Point::new(self.high.x.plus(by)?, self.high.y.plus(by)?),
            ..*self
        })
    }
}

/// The smallest rectangle of whole pixels around some places. Without a width
/// or a height nothing can be seen between them.
fn pixels_around(spots: impl IntoIterator<Item = Spot>) -> PixelRect {
    let (mut low, mut high) = ([i64::MAX; 2], [i64::MIN; 2]);
    for spot in spots {
        let [x, y] = low;
        low = [x.min(spot.x), y.min(spot.y)];
        let [x, y] = high;
        high = [x.max(spot.x), y.max(spot.y)];
    }
    let ([left, top], [right, bottom]) = (low, high);
    if left >= right || top >= bottom {
        return PixelRect::EMPTY;
    }
    let near = |v: i64| v.clamp(i32::MIN.into(), i32::MAX.into()) as i32;
    let down = |v: i64| near(v >> 8);
    let up = |v: i64| near((v + 255) >> 8);
    PixelRect::new(down(left), down(top), up(right), up(bottom))
}

/// A shape as its attributes have it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Geometry<'a> {
    Rect {
        at: Point,
        width: Num,
        height: Num,
        rx: Num,
        ry: Num,
    },
    Ellipse {
        center: Point,
        rx: Num,
        ry: Num,
    },
    Line {
        from: Point,
        to: Point,
    },
    /// Whether it is closed or not, it is filled as if it were.
    Points(List<'a, Point>),
    Path(List<'a, Segment>),
}

impl<'a> Geometry<'a> {
    /// None for a kind that has no shape.
    pub(crate) fn of(kind: Kind, props: &Props, content: &'a [u8]) -> Option<Self> {
        // SVG's `auto`: as long as the other one.
        let radii = || {
            let (rx, ry) = (props.num(Name::Rx), props.num(Name::Ry));
            let either = |a: Option<Num>, b: Option<Num>| a.or(b).unwrap_or(Num::ZERO);
            (either(rx, ry), either(ry, rx))
        };
        Some(match kind {
            Kind::Rect | Kind::Surface => {
                let (rx, ry) = radii();
                Self::Rect {
                    at: props.point(Name::X, Name::Y),
                    width: props.num_or_0(Name::Width),
                    height: props.num_or_0(Name::Height),
                    rx,
                    ry,
                }
            }
            Kind::Circle => {
                let r = props.num_or_0(Name::R);
                Self::Ellipse {
                    center: props.point(Name::Cx, Name::Cy),
                    rx: r,
                    ry: r,
                }
            }
            Kind::Ellipse => {
                let (rx, ry) = radii();
                Self::Ellipse {
                    center: props.point(Name::Cx, Name::Cy),
                    rx,
                    ry,
                }
            }
            Kind::Line => Self::Line {
                from: props.point(Name::X1, Name::Y1),
                to: props.point(Name::X2, Name::Y2),
            },
            Kind::Polyline | Kind::Polygon => Self::Points(kept(content)),
            Kind::Path => Self::Path(kept(content)),
            _ => return None,
        })
    }

    /// Whether it fills its box.
    pub(crate) fn is_box(&self) -> bool {
        matches!(self, Self::Rect { rx, ry, .. } if *rx == Num::ZERO || *ry == Num::ZERO)
    }

    /// What is kept of it. None for a shape without a size.
    pub(crate) fn shape(&self) -> Result<Option<Shape>, Error> {
        let made = |path: Path| Shape::of(path.pieces().map(Ok));
        match *self {
            Self::Rect {
                at,
                width,
                height,
                rx,
                ry,
            } => made(Path::rounded_rect(at.x, at.y, width, height, rx, ry)?),
            Self::Ellipse { center, rx, ry } => made(Path::ellipse(center, rx, ry)?),
            Self::Line { from, to } => {
                Shape::of([Piece::Move(from), Piece::Line(to)].into_iter().map(Ok))
            }
            Self::Points(points) => Shape::of(joined(points).map(Ok)),
            Self::Path(segments) => Shape::of(Drawn::new(segments)),
        }
    }

    /// Adds the path that its fill is drawn with.
    pub(crate) fn fill_into(&self, path: &mut Path) -> Result<(), Error> {
        match *self {
            Self::Rect {
                at,
                width,
                height,
                rx,
                ry,
            } => add(
                path,
                Path::rounded_rect(at.x, at.y, width, height, rx, ry)?.pieces(),
            ),
            Self::Ellipse { center, rx, ry } => add(path, Path::ellipse(center, rx, ry)?.pieces()),
            Self::Line { .. } => Ok(()),
            Self::Points(points) => add(path, joined(points)),
            Self::Path(segments) => Drawn::new(segments).try_for_each(|piece| put(path, piece?)),
        }
    }

    /// Adds the path that its stroke is drawn with.
    pub(crate) fn stroke_into(&self, stroke: Num, path: &mut Path) -> Result<(), Error> {
        let made = match *self {
            Self::Rect {
                at,
                width,
                height,
                rx,
                ry,
            } => Path::rect_stroke(at.x, at.y, width, height, rx, ry, stroke)?,
            Self::Line { from, to } => Path::line_stroke(from, to, stroke)?,
            _ => return Err(Error::Unsupported),
        };
        add(path, made.pieces())
    }

    /// The shape of its stroke, with sums that may be a little too large. None
    /// for one that isn't seen.
    pub(crate) fn stroke(&self, shape: &Shape, width: Num) -> Result<Option<Shape>, Error> {
        // Half of it, rounded up as the drawing library does it.
        let half = Num::from_raw(width.raw() / 2 + width.raw() % 2);
        if half == Num::ZERO {
            return Ok(None);
        }
        match *self {
            Self::Rect {
                width,
                height,
                rx,
                ry,
                ..
            } => {
                let cut = |r: Num, side: Num| r.raw().min(side.raw() / 2);
                let (rx, ry) = (cut(rx, width), cut(ry, height));
                let round = rx != 0 && ry != 0;
                if round && rx != ry {
                    return Err(Error::Unsupported);
                }
                let outer = shape.grown(half)?;
                // The drawing library needs this one too.
                Num::from_raw(rx).plus(half)?;
                // Around the outside and around the hole, whose corners may be
                // round or not.
                let curves = if round { 8 } else { 0 };
                let across = 4 * u64::from(outer.high.x.raw().abs_diff(outer.low.x.raw()));
                let down = 4 * u64::from(outer.high.y.raw().abs_diff(outer.low.y.raw()));
                Ok(Some(Shape {
                    edges: 14 + curves,
                    curves,
                    across,
                    down,
                    bends: Shape::most_bends(curves.into(), across + down),
                    ..outer
                }))
            }
            Self::Line { from, to } => {
                let bar = Path::line_stroke(from, to, width)?;
                Shape::of(bar.pieces().map(Ok))
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// The whole pixels of a stroke that is made of such alone, and those of
    /// the hole in it.
    pub(crate) fn frame(
        &self,
        shape: &Shape,
        stroke: &Shape,
        place: &Transform,
    ) -> Option<(PixelRect, PixelRect)> {
        let outer = stroke.whole_pixels(place);
        if matches!(self, Self::Line { .. }) {
            return outer.map(|outer| (outer, PixelRect::EMPTY));
        }
        if !self.is_box() {
            return None;
        }
        // The hole is as far inside the edge as the stroke is outside.
        let by = shape.low.x.raw() - stroke.low.x.raw();
        let hole = Shape {
            low: Point::new(shift(shape.low.x, by), shift(shape.low.y, by)),
            high: Point::new(shift(shape.high.x, -by), shift(shape.high.y, -by)),
            ..*shape
        };
        if hole.low.x >= hole.high.x || hole.low.y >= hole.high.y {
            return outer.map(|outer| (outer, PixelRect::EMPTY));
        }
        outer.zip(hole.whole_pixels(place))
    }
}

/// A place inside a shape, a little further in.
fn shift(from: Num, by: i32) -> Num {
    Num::from_raw(from.raw().saturating_add(by))
}

fn add(path: &mut Path, pieces: impl IntoIterator<Item = Piece>) -> Result<(), Error> {
    pieces.into_iter().try_for_each(|piece| put(path, piece))
}

fn put(path: &mut Path, piece: Piece) -> Result<(), Error> {
    match piece {
        Piece::Move(to) => path.move_to(to),
        Piece::Line(to) => path.line_to(to),
        Piece::Quad(a, to) => path.quad_to(a, to),
        Piece::Cubic(a, b, to) => path.cubic_to(a, b, to),
        Piece::Close => path.close(),
    }
}

/// Points as a path.
fn joined(points: List<'_, Point>) -> impl Iterator<Item = Piece> {
    points.iter().enumerate().map(|(i, p)| match i {
        0 => Piece::Move(p),
        _ => Piece::Line(p),
    })
}

/// A path's segments as the drawing library's pieces, with arcs as curves.
struct Drawn<'a> {
    segments: crate::Items<'a, Segment>,
    start: Point,
    at: Point,
    /// The curves of the arc at hand.
    arc: Path,
    given: usize,
}

impl<'a> Drawn<'a> {
    fn new(segments: List<'a, Segment>) -> Self {
        Self {
            segments: segments.iter(),
            start: Point::default(),
            at: Point::default(),
            arc: Path::new(),
            given: 0,
        }
    }
}

impl Iterator for Drawn<'_> {
    type Item = Result<Piece, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(piece) = self.arc.pieces().nth(self.given) {
                self.given += 1;
                return Some(Ok(piece));
            }
            let (piece, to) = match self.segments.next()? {
                Segment::Move(to) => {
                    self.start = to;
                    (Piece::Move(to), to)
                }
                Segment::Line(to) => (Piece::Line(to), to),
                Segment::Quad(a, to) => (Piece::Quad(a, to), to),
                Segment::Cubic(a, b, to) => (Piece::Cubic(a, b, to), to),
                Segment::Close => (Piece::Close, self.start),
                Segment::Arc {
                    rx,
                    ry,
                    turn,
                    large,
                    sweep,
                    end,
                } => {
                    self.arc.clear();
                    // The move that the arc starts with isn't given.
                    self.given = 1;
                    let done = self
                        .arc
                        .move_to(self.at)
                        .and_then(|()| self.arc.arc_to(rx, ry, turn, large, sweep, end));
                    if let Err(e) = done {
                        return Some(Err(e));
                    }
                    self.at = end;
                    continue;
                }
            };
            self.at = to;
            return Some(Ok(piece));
        }
    }
}

/// How many pieces a path may have at most, and whether it starts as one must.
pub(crate) fn count_path(segments: List<'_, Segment>) -> Result<usize, Fault> {
    let mut count = 0;
    for segment in segments {
        if count == 0 && !matches!(segment, Segment::Move(_)) {
            return Err(Problem::BadValue.into());
        }
        count += if matches!(segment, Segment::Arc { .. }) {
            4
        } else {
            1
        };
    }
    within(count)
}

pub(crate) fn count_points(points: List<'_, Point>) -> Result<usize, Fault> {
    match points.iter().count() {
        0 => Ok(0),
        count => within(count + 1),
    }
}

fn within(count: usize) -> Result<usize, Fault> {
    if count > PIECES_OF_ONE {
        return Err(Fault::Over(Bound::Pieces, PIECES_OF_ONE));
    }
    Ok(count)
}

/// How many pieces a kept path or list of points has.
pub(crate) fn count_kept(kind: Kind, content: &[u8]) -> usize {
    match kind {
        Kind::Path => count_path(kept(content)).unwrap_or(0),
        Kind::Polyline | Kind::Polygon => count_points(kept(content)).unwrap_or(0),
        _ => 0,
    }
}
