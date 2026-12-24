// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use alloc::vec::Vec;

use crate::{Error, Point};

/// Most pieces of one path: moves, lines, curves and closes. An arc counts as
/// up to four curves.
pub const MAX_PIECES: usize = 16_384;

/// One piece of a path. Each but a move starts where the one before it ended,
/// and after a close that is where the subpath began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece {
    Move(Point),
    Line(Point),
    /// A quadratic curve: its control point, and its end.
    Quad(Point, Point),
    /// A cubic curve: its two control points, and its end.
    Cubic(Point, Point, Point),
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    Move,
    Line,
    Quad,
    Cubic,
    Close,
}

/// A path, in a document's numbers. A fill closes each subpath that is open,
/// as SVG has it.
///
/// It holds at most [`MAX_PIECES`] pieces, counted before memory is taken,
/// and at most [`Path::MAX_OCTETS`] of memory. A call that answers an error
/// left it as it was.
#[derive(Clone, Debug, Default)]
pub struct Path {
    verbs: Vec<Verb>,
    points: Vec<Point>,
    /// Where the subpath began, and where the last piece ended.
    ends: Option<(Point, Point)>,
}

impl PartialEq for Path {
    fn eq(&self, other: &Self) -> bool {
        self.verbs == other.verbs && self.points == other.points
    }
}

impl Eq for Path {}

impl Path {
    /// The most memory that one path takes: an octet for each piece, and
    /// eight for each of a curve's three points. While a path is built, its
    /// memory grows in steps, and the old block goes after the new one is
    /// there.
    pub const MAX_OCTETS: usize = MAX_PIECES * (1 + 3 * size_of::<Point>());

    pub const fn new() -> Self {
        Self {
            verbs: Vec::new(),
            points: Vec::new(),
            ends: None,
        }
    }

    /// Empties it and keeps its memory, for the next path.
    pub fn clear(&mut self) {
        self.verbs.clear();
        self.points.clear();
        self.ends = None;
    }

    pub fn move_to(&mut self, to: Point) -> Result<(), Error> {
        self.push(Verb::Move, &[to])?;
        self.ends = Some((to, to));
        Ok(())
    }

    pub fn line_to(&mut self, to: Point) -> Result<(), Error> {
        self.go(Verb::Line, &[to], to)
    }

    pub fn quad_to(&mut self, control: Point, to: Point) -> Result<(), Error> {
        self.go(Verb::Quad, &[control, to], to)
    }

    pub fn cubic_to(&mut self, first: Point, second: Point, to: Point) -> Result<(), Error> {
        self.go(Verb::Cubic, &[first, second, to], to)
    }

    pub fn close(&mut self) -> Result<(), Error> {
        let (start, _) = self.ends.ok_or(Error::NoStart)?;
        self.go(Verb::Close, &[], start)
    }

    /// Where the last piece ended. None before the first move.
    pub fn current(&self) -> Option<Point> {
        self.ends.map(|(_, at)| at)
    }

    /// How many pieces it has.
    pub fn len(&self) -> usize {
        self.verbs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.verbs.is_empty()
    }

    /// The memory that it holds now, in octets.
    pub fn octets(&self) -> usize {
        self.verbs.capacity() * size_of::<Verb>() + self.points.capacity() * size_of::<Point>()
    }

    pub fn pieces(&self) -> Pieces<'_> {
        Pieces {
            verbs: self.verbs.iter(),
            points: self.points.iter(),
        }
    }

    /// Takes the memory for `pieces` more, with `points` more, or refuses.
    pub(crate) fn reserve(&mut self, pieces: usize, points: usize) -> Result<(), Error> {
        if pieces > MAX_PIECES - self.verbs.len() {
            return Err(Error::TooManyPieces);
        }
        grow(&mut self.verbs, pieces, MAX_PIECES)?;
        grow(&mut self.points, points, 3 * MAX_PIECES)
    }

    fn go(&mut self, verb: Verb, points: &[Point], to: Point) -> Result<(), Error> {
        let (start, _) = self.ends.ok_or(Error::NoStart)?;
        self.push(verb, points)?;
        self.ends = Some((start, to));
        Ok(())
    }

    fn push(&mut self, verb: Verb, points: &[Point]) -> Result<(), Error> {
        self.reserve(1, points.len())?;
        self.verbs.push(verb);
        self.points.extend_from_slice(points);
        Ok(())
    }
}

/// Makes room for `more`, by doubling but never past `most`.
fn grow<T>(v: &mut Vec<T>, more: usize, most: usize) -> Result<(), Error> {
    let need = v.len() + more;
    if need <= v.capacity() {
        return Ok(());
    }
    let to = need.max(2 * v.capacity()).max(8).min(most.max(need));
    v.try_reserve_exact(to - v.len())
        .map_err(|_| Error::NoMemory)
}

/// A path's pieces, in order.
#[derive(Clone, Debug)]
pub struct Pieces<'a> {
    verbs: core::slice::Iter<'a, Verb>,
    points: core::slice::Iter<'a, Point>,
}

impl Iterator for Pieces<'_> {
    type Item = Piece;

    fn next(&mut self) -> Option<Piece> {
        // Each verb was pushed with its points, so none is missing.
        let mut point = || self.points.next().copied();
        Some(match self.verbs.next()? {
            Verb::Move => Piece::Move(point()?),
            Verb::Line => Piece::Line(point()?),
            Verb::Quad => Piece::Quad(point()?, point()?),
            Verb::Cubic => Piece::Cubic(point()?, point()?, point()?),
            Verb::Close => Piece::Close,
        })
    }
}
