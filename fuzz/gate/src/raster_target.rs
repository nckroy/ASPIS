// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of the drawing library, `raster-path` (C44a; ADR 0010, rules 10
//! and 11; ADR 0068, rules 1, 4 and 5): any path with any transform, fill rule,
//! clip and paint, over `aspis-raster`.
//!
//! An input is a header of [`HEAD`] octets, whose places are in [`head`]; the
//! canvas's place on the screen if the header has it far off; up to three
//! transforms, which are joined as SVG joins a list, so the last one comes first
//! for the path; and then the path's steps ([`op`]). Octets
//! that are missing count as 0. A step's highest bit says how its numbers are
//! written: 4 octets in the document's own parts, or 2 octets in 1/256 of a
//! unit, which is near the picture.
//!
//! What is held:
//!
//! - **Nothing panics,** and each error is one that this input may have. An
//!   error leaves the path as it was. The heap has room for everything.
//! - **A picture has one right result.** Two renderers with bands of other
//!   heights draw the same, and what one drew before changes nothing.
//! - **A small picture is what a slow model says,** octet for octet: the one of
//!   `crates/raster/tests/common`, which is written after the library's rules
//!   and shares none of its code. The blending is worked out here again.
//! - **A cut picture is that part of the whole,** cut by a clip or drawn into a
//!   canvas of its own, and one that is moved by whole pixels is the same one,
//!   moved.
//! - **Nothing else changes:** no pixel outside of the clip or of the bounds
//!   that were said, and no octet between two rows.
//! - **The work is what was said.** A drawing takes no more steps than its cost,
//!   and the cost is within a bound that is worked out from the number of pieces
//!   and the size of the clip alone ([`most_steps`]). A clip that isn't cut to
//!   the canvas costs no less. A drawing of more than
//!   [`DEAR`] steps isn't done, so that a run stays short:
//!   `crates/raster/tests/hostile.rs` does the dear ones. Memory is bounded by
//!   the target's own limit.
//!
//! Whether a rounded corner, an arc or a frame has the right shape isn't judged
//! here, since the model starts from the path's pieces: that is done by
//! `crates/raster/tests`, by hand and against resvg.
//!
//! The judge takes any renderer behind the library's trait, so
//! `tests/oracles.rs` can hand it wrong ones and show that each is seen.

use std::collections::BTreeSet;

use aspis_raster::{
    Canvas, Color, Error, Factor, FillRule, Format, MAX_PIECES, MAX_SIDE, Mask, Num, Opacity,
    Paint, Path, Piece, PixelRect, Point, Raster, Renderer, Transform,
};

#[path = "../../../crates/raster/tests/common/lines.rs"]
pub(crate) mod lines;
#[path = "../../../crates/raster/tests/common/model.rs"]
pub(crate) mod model;

/// The longest input.
pub const RASTER_MAX: usize = 1_024;

/// The most heap at once, in MiB: two renderers of 1 MiB each, the longest
/// path three times, while a step copies it, and the pictures.
pub const HEAP_MIB: u32 = 8;

/// Where the header's octets are.
pub mod head {
    /// Bits: see [`super::setting`].
    pub const SETTING: usize = 0;
    /// The canvas's sides, modulo [`super::SIDES`].
    pub const WIDTH: usize = 1;
    pub const HEIGHT: usize = 2;
    /// Its place on the screen, each a signed octet.
    pub const X: usize = 3;
    pub const Y: usize = 4;
    /// Octets between two rows, modulo 9.
    pub const GAP: usize = 5;
    /// A canvas that has one thing wrong, modulo 4: none, a buffer that is an
    /// octet short, rows that are too close, a side that is too long.
    pub const WRONG: usize = 6;
    /// The clip's corners, from the canvas's own, modulo 64 and less 8.
    pub const CLIP: usize = 7;
    /// A part of the canvas: its corners, modulo a side and 1.
    pub const PART: usize = 11;
    /// How far the picture is moved, each a signed octet.
    pub const MOVE: usize = 15;
    /// The rows in a band of the second renderer, modulo 64, and 1.
    pub const ROWS: usize = 17;
    pub const COLOR: usize = 18;
    pub const OPACITY: usize = 22;
    /// How many transforms follow, modulo 4.
    pub const TRANSFORMS: usize = 24;
}
/// The header's length.
pub const HEAD: usize = 25;

/// The header's first octet.
pub mod setting {
    pub const EVEN_ODD: u8 = 1;
    pub const RGBX: u8 = 2;
    /// The canvas's place is two numbers of 4 octets after the header.
    pub const FAR: u8 = 4;
    pub const CLIP: u8 = 8;
    /// The color is opaque, whatever its octets say.
    pub const OPAQUE: u8 = 16;
}

/// The path's steps, each an octet's lower seven bits, modulo [`op::COUNT`].
/// Each takes the numbers that the library's function of that name takes, a
/// point as two.
pub mod op {
    pub const MOVE: u8 = 0;
    pub const LINE: u8 = 1;
    pub const QUAD: u8 = 2;
    pub const CUBIC: u8 = 3;
    /// Its two flags are in an octet before the numbers.
    pub const ARC: u8 = 4;
    pub const CLOSE: u8 = 5;
    pub const RECT: u8 = 6;
    pub const ROUNDED: u8 = 7;
    pub const ELLIPSE: u8 = 8;
    /// An octet for the number of points, modulo 9, comes before them.
    pub const POLYLINE: u8 = 9;
    pub const POLYGON: u8 = 10;
    pub const RECT_STROKE: u8 = 11;
    pub const LINE_STROKE: u8 = 12;
    /// All pieces so far once more. Takes nothing.
    pub const AGAIN: u8 = 13;
    pub const COUNT: u8 = 14;
    /// The numbers have 4 octets each.
    pub const WIDE: u8 = 0x80;
}

/// The transforms, each an octet modulo [`turn::COUNT`], with its highest bit
/// as a step has it, and its numbers. Factors are of the same length: 4 octets
/// in their own parts, or 2 in 1/4096.
pub mod turn {
    /// Four factors and two numbers.
    pub const ANY: u8 = 0;
    pub const TRANSLATE: u8 = 1;
    pub const SCALE: u8 = 2;
    pub const ROTATE: u8 = 3;
    pub const ROTATE_ABOUT: u8 = 4;
    pub const SKEW_X: u8 = 5;
    pub const SKEW_Y: u8 = 6;
    pub const COUNT: u8 = 7;
}

/// One more than the longest side of a canvas here.
pub const SIDES: i32 = 49;
/// The most steps of a path.
const STEPS: usize = 64;
/// The most steps of a drawing that is done.
pub const DEAR: u64 = 200_000;
/// The most pieces of a path that the model and the bounds are asked about.
const FEW: usize = 64;
/// The most lines times pixels that the model looks at.
const MODELED: usize = 100_000;

/// What `raster-path` reaches: each error of the library but the heap's, and
/// what became of the drawing.
pub const RASTER_KINDS: &[&str] = &[
    "overflow",
    "negative",
    "too-many-pieces",
    "no-start",
    "unsupported",
    "shape",
    "too-dear",
    "nothing",
    "painted",
    "clipped",
    "modeled",
    "part",
    "moved",
];

/// An error's name. The library's list may grow, so a new one is a finding
/// until it has a name here, and so is a heap without room: no input needs more
/// than the target has.
fn kind(e: Error) -> &'static str {
    match e {
        Error::Overflow => "overflow",
        Error::Negative => "negative",
        Error::TooManyPieces => "too-many-pieces",
        Error::NoStart => "no-start",
        Error::Unsupported => "unsupported",
        Error::Shape => "shape",
        e => panic!("no input should come to this: {e:?}"),
    }
}

/// A renderer that says how many steps it took so far.
pub trait Counted: Renderer {
    fn steps(&self) -> u64;
}

impl Counted for Raster {
    fn steps(&self) -> u64 {
        Raster::steps(self)
    }
}

/// The octets of an input, one after another. Past the end they are 0.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn octet(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn some<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.octet())
    }

    fn long(&mut self) -> i32 {
        i32::from_be_bytes(self.some())
    }

    /// A number of 4 octets, or one of 2 as 16 times as much.
    fn raw(&mut self, wide: bool) -> i32 {
        if wide {
            self.long()
        } else {
            i32::from(i16::from_be_bytes(self.some())) * 16
        }
    }

    fn num(&mut self, wide: bool) -> Num {
        Num::from_raw(self.raw(wide))
    }

    fn factor(&mut self, wide: bool) -> Factor {
        Factor::from_raw(self.raw(wide))
    }

    fn point(&mut self, wide: bool) -> Point {
        Point::new(self.num(wide), self.num(wide))
    }

    fn transform(&mut self) -> Result<Transform, Error> {
        let which = self.octet();
        let wide = which & op::WIDE != 0;
        Ok(match (which & !op::WIDE) % turn::COUNT {
            turn::ANY => Transform {
                a: self.factor(wide),
                b: self.factor(wide),
                c: self.factor(wide),
                d: self.factor(wide),
                e: self.num(wide),
                f: self.num(wide),
            },
            turn::TRANSLATE => Transform::translate(self.num(wide), self.num(wide)),
            turn::SCALE => Transform::scale(self.factor(wide), self.factor(wide)),
            turn::ROTATE => Transform::rotate(self.num(wide))?,
            turn::ROTATE_ABOUT => Transform::rotate_about(self.num(wide), self.point(wide))?,
            turn::SKEW_X => Transform::skew_x(self.num(wide))?,
            _ => Transform::skew_y(self.num(wide))?,
        })
    }
}

/// Adds pieces to a path, by the library's functions.
fn add(path: &mut Path, pieces: impl Iterator<Item = Piece>) -> Result<(), Error> {
    for piece in pieces {
        match piece {
            Piece::Move(to) => path.move_to(to),
            Piece::Line(to) => path.line_to(to),
            Piece::Quad(a, to) => path.quad_to(a, to),
            Piece::Cubic(a, b, to) => path.cubic_to(a, b, to),
            Piece::Close => path.close(),
        }?;
    }
    Ok(())
}

/// One step of a path. A step that is refused left the path as it was, but
/// for one that adds many pieces, which adds those that there is room for.
fn step(input: &mut Input<'_>, path: &mut Path) -> Result<(), Error> {
    let which = input.octet();
    let wide = which & op::WIDE != 0;
    let before = path.clone();
    let i = input;
    let points = |i: &mut Input<'_>| -> Vec<Point> {
        let count = i.octet() % 9;
        (0..count).map(|_| i.point(wide)).collect()
    };
    let shape = match (which & !op::WIDE) % op::COUNT {
        single @ (op::MOVE | op::LINE | op::QUAD | op::CUBIC | op::ARC | op::CLOSE) => {
            let (done, end) = match single {
                op::MOVE => {
                    let to = i.point(wide);
                    (path.move_to(to), Some(to))
                }
                op::LINE => {
                    let to = i.point(wide);
                    (path.line_to(to), Some(to))
                }
                op::QUAD => {
                    let (a, to) = (i.point(wide), i.point(wide));
                    (path.quad_to(a, to), Some(to))
                }
                op::CUBIC => {
                    let (a, b, to) = (i.point(wide), i.point(wide), i.point(wide));
                    (path.cubic_to(a, b, to), Some(to))
                }
                op::ARC => {
                    let flags = i.octet();
                    let (rx, ry, turn) = (i.num(wide), i.num(wide), i.num(wide));
                    let to = i.point(wide);
                    let (large, sweep) = (flags & 1 != 0, flags & 2 != 0);
                    (path.arc_to(rx, ry, turn, large, sweep, to), Some(to))
                }
                _ => (path.close(), None),
            };
            match done {
                Ok(()) if end.is_some() => assert_eq!(path.current(), end, "another end"),
                Ok(()) => assert!(path.current().is_some()),
                Err(_) => {
                    assert_eq!(*path, before, "a step that was refused");
                    assert_eq!(path.current(), before.current());
                }
            }
            return done;
        }
        op::RECT => Path::rect(i.num(wide), i.num(wide), i.num(wide), i.num(wide)),
        op::ROUNDED => {
            let at = i.point(wide);
            let (width, height) = (i.num(wide), i.num(wide));
            Path::rounded_rect(at.x, at.y, width, height, i.num(wide), i.num(wide))
        }
        op::ELLIPSE => Path::ellipse(i.point(wide), i.num(wide), i.num(wide)),
        op::POLYLINE => Path::polyline(&points(i)),
        op::POLYGON => Path::polygon(&points(i)),
        op::RECT_STROKE => {
            let at = i.point(wide);
            let (width, height) = (i.num(wide), i.num(wide));
            let (rx, ry) = (i.num(wide), i.num(wide));
            Path::rect_stroke(at.x, at.y, width, height, rx, ry, i.num(wide))
        }
        op::LINE_STROKE => Path::line_stroke(i.point(wide), i.point(wide), i.num(wide)),
        _ => Ok(before),
    }?;
    add(path, shape.pieces())
}

/// What the header says.
struct Plan {
    /// The canvas's pixels.
    at: PixelRect,
    gap: usize,
    clip: PixelRect,
    /// A part of `at`.
    part: PixelRect,
    moved: (i32, i32),
    rows: u32,
    format: Format,
    rule: FillRule,
    paint: Paint,
}

fn moved(r: PixelRect, (x, y): (i32, i32)) -> Option<PixelRect> {
    Some(PixelRect::new(
        r.x0.checked_add(x)?,
        r.y0.checked_add(y)?,
        r.x1.checked_add(x)?,
        r.y1.checked_add(y)?,
    ))
}

/// A picture with octets between its rows, and something on it before.
#[derive(Clone)]
struct Picture {
    octets: Vec<u8>,
    stride: usize,
    at: PixelRect,
    /// Where what was on it before begins.
    origin: (i32, i32),
}

/// What lies between two rows.
const GAP: u8 = 0xa5;

impl Picture {
    fn new(at: PixelRect, gap: usize, origin: (i32, i32)) -> Self {
        let (width, height) = (at.width() as usize, at.height() as usize);
        let stride = width * 4 + gap;
        let mut octets = vec![GAP; (stride * height).saturating_sub(gap)];
        for (row, y) in octets.chunks_mut(stride.max(1)).zip(at.y0..at.y1) {
            for (pixel, x) in row.chunks_mut(4).zip(at.x0..at.x1) {
                pixel.copy_from_slice(&Self::before(origin, x, y));
            }
        }
        Self {
            octets,
            stride,
            at,
            origin,
        }
    }

    fn before(origin: (i32, i32), x: i32, y: i32) -> [u8; 4] {
        let (x, y) = (x.wrapping_sub(origin.0), y.wrapping_sub(origin.1));
        let one = x.wrapping_mul(7).wrapping_add(y.wrapping_mul(13));
        std::array::from_fn(|i| one.wrapping_add(i as i32 * 91) as u8)
    }

    fn canvas(&mut self, plan: &Plan, clip: PixelRect) -> Canvas<'_> {
        let (width, height) = (self.at.width(), self.at.height());
        let canvas = Canvas::new(&mut self.octets, width, height, self.stride, plan.format)
            .and_then(|canvas| canvas.at(self.at.x0, self.at.y0));
        let mut canvas = canvas.expect("a canvas of the right shape");
        canvas.set_clip(clip);
        canvas
    }

    fn pixel(&self, x: i32, y: i32) -> [u8; 4] {
        let (right, down) = (x.abs_diff(self.at.x0), y.abs_diff(self.at.y0));
        let start = down as usize * self.stride + right as usize * 4;
        self.octets[start..start + 4].try_into().expect("four")
    }

    /// Holds each pixel to what it has to be, and each gap to what it was.
    fn check(&self, what: &str, want: impl Fn(i32, i32, [u8; 4]) -> [u8; 4]) {
        for y in self.at.y0..self.at.y1 {
            for x in self.at.x0..self.at.x1 {
                let want = want(x, y, Self::before(self.origin, x, y));
                assert_eq!(self.pixel(x, y), want, "{what}: the pixel {x} {y}");
            }
        }
        let wide = self.at.width() as usize * 4;
        for row in self.octets.chunks(self.stride.max(1)) {
            let gap = row.get(wide..).unwrap_or(&[]);
            assert!(gap.iter().all(|o| *o == GAP), "{what}: between the rows");
        }
    }
}

/// `a / b` to the nearest whole number, and up from halfway.
fn nearest(a: u64, b: u64) -> u64 {
    (2 * a + b) / (2 * b)
}

/// What becomes of a pixel by the library's rule, from a cover of up to
/// `full`.
fn blended(plan: &Plan, from: [u8; 4], cover: u64, full: u64) -> [u8; 4] {
    blend(&plan.paint, plan.format, from, cover, full)
}

/// The same for any paint.
pub(crate) fn blend(
    paint: &Paint,
    format: Format,
    from: [u8; 4],
    cover: u64,
    full: u64,
) -> [u8; 4] {
    let color = paint.color();
    let strength = u64::from(color.a) * u64::from(paint.opacity().0);
    let t = nearest(cover * strength, full * 65_535);
    if t == 0 {
        return from;
    }
    let to = match format {
        Format::Bgrx8888 => [color.b, color.g, color.r],
        Format::Rgbx8888 => [color.r, color.g, color.b],
    };
    let mix = |i: usize| ((u64::from(from[i]) * (255 - t) + u64::from(to[i]) * t) / 255) as u8;
    [mix(0), mix(1), mix(2), 0]
}

/// The most steps that filling any path of so many pieces into a clip of this
/// size may cost, by the way the library says it works. Its bands have as many
/// rows as there is room for, and `rows` at most. In each band it looks at each
/// edge, and at each of its up to 256 lines. A cubic curve goes up and down at
/// most three times, and to and fro too: so often it takes a step for each row,
/// and one for each border between two columns. A step more for each line, where
/// two meet in one row. Then each pixel is looked at.
pub fn most_steps(pieces: usize, clip: PixelRect, rows: u32) -> u64 {
    let (width, height) = (u64::from(clip.width()), u64::from(clip.height()));
    // Of 1 MiB, less what says which cells of 256 rows are used.
    let cells = ((1 << 20) - 256 * 8) / 8;
    let bands = height.div_ceil((cells / (width + 1)).min(u64::from(rows)));
    // One more, which closes the last subpath.
    let edges = pieces as u64 + 1;
    edges + width * height + edges * (bands * 257 + 3 * height + 256 + 3 * (width + 1))
}

/// The `raster-path` target's entry.
pub fn raster_path(data: &[u8]) {
    raster_kinds(data);
}

/// The kinds an input reaches.
pub fn raster_kinds(data: &[u8]) -> Vec<&'static str> {
    judge(
        |rows| Raster::with_rows(rows).expect("room for a renderer"),
        data,
    )
}

/// Whether a canvas of this shape is taken or refused as it should be.
fn check_shape(octets: &mut [u8], width: u32, height: u32, stride: usize) -> bool {
    let long = octets.len();
    let row = width as usize * 4;
    let need = if height == 0 {
        0
    } else {
        stride * (height as usize - 1) + row
    };
    let right = width <= MAX_SIDE && height <= MAX_SIDE && stride >= row && need <= long;
    match Canvas::new(octets, width, height, stride, Format::Bgrx8888) {
        Ok(_) => assert!(right, "{width} x {height}, {stride}, in {long} octets"),
        Err(e) => assert!(!right && e == Error::Shape, "{e:?}"),
    }
    right
}

fn plan(input: &mut Input<'_>, kinds: &mut BTreeSet<&'static str>) -> Plan {
    let head: [u8; HEAD] = input.some();
    let is = |bit: u8| head[head::SETTING] & bit != 0;
    let side = |at: usize| u32::from(head[at]) % SIDES as u32;
    let (width, height) = (side(head::WIDTH), side(head::HEIGHT));
    let near = |at: usize| i32::from(head[at] as i8);

    let gap = usize::from(head[head::GAP] % 9);
    let stride = width as usize * 4 + gap;
    let mut octets = vec![0; (stride * height as usize).saturating_sub(gap)];
    let right = match head[head::WRONG] % 4 {
        0 => check_shape(&mut octets, width, height, stride),
        1 => {
            let short = octets.len().saturating_sub(1);
            check_shape(&mut octets[..short], width, height, stride)
        }
        2 => check_shape(&mut octets, width, height, (stride - gap).saturating_sub(1)),
        _ => check_shape(&mut octets, MAX_SIDE + 1, height, stride),
    };
    if !right {
        kinds.insert("shape");
    }

    let (mut x, mut y) = (near(head::X), near(head::Y));
    if is(setting::FAR) {
        let far = (input.long(), input.long());
        let canvas = Canvas::new(&mut octets, width, height, stride, Format::Bgrx8888);
        // Past the end of the numbers there is no place for it.
        let fits = far.0.checked_add_unsigned(width).is_some()
            && far.1.checked_add_unsigned(height).is_some()
            // Without a width or a height it has no pixels, wherever it is.
            || width == 0
            || height == 0;
        match canvas.and_then(|canvas| canvas.at(far.0, far.1)) {
            Ok(canvas) => {
                assert!(fits, "a canvas past the numbers' end");
                if !canvas.area().is_empty() {
                    (x, y) = far;
                }
            }
            Err(e) => {
                assert!(!fits, "{e:?}");
                kinds.insert(kind(e));
            }
        }
    }
    let at = PixelRect::sized(x, y, width, height);

    let corner = |from: i32, at: usize| from.saturating_add(i32::from(head[at] % 64) - 8);
    let clip = if is(setting::CLIP) {
        PixelRect::new(
            corner(x, head::CLIP),
            corner(y, head::CLIP + 1),
            corner(x, head::CLIP + 2),
            corner(y, head::CLIP + 3),
        )
    } else {
        PixelRect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX)
    };
    let within = |from: i32, side: u32, a: usize, b: usize| {
        let one = |at: usize| (u32::from(head[at]) % (side + 1)) as i32;
        let (a, b) = (one(a), one(b));
        (from + a.min(b), from + a.max(b))
    };
    let (x0, x1) = within(at.x0, at.width(), head::PART, head::PART + 2);
    let (y0, y1) = within(at.y0, at.height(), head::PART + 1, head::PART + 3);

    let [r, g, b, a] = std::array::from_fn(|i| head[head::COLOR + i]);
    let opacity = u16::from_be_bytes([head[head::OPACITY], head[head::OPACITY + 1]]);
    let paint = if is(setting::OPAQUE) {
        Paint::new(Color::rgb(r, g, b))
    } else {
        Paint::with_opacity(Color::rgba(r, g, b, a), Opacity(opacity))
    };
    Plan {
        at,
        gap,
        clip,
        part: PixelRect::new(x0, y0, x1, y1),
        moved: (near(head::MOVE), near(head::MOVE + 1)),
        rows: u32::from(head[head::ROWS] % 64) + 1,
        format: if is(setting::RGBX) {
            Format::Rgbx8888
        } else {
            Format::Bgrx8888
        },
        rule: if is(setting::EVEN_ODD) {
            FillRule::EvenOdd
        } else {
            FillRule::NonZero
        },
        paint,
    }
}

/// Draws the path into `at`, cut to `clip`, and holds the renderer to what it
/// said that this costs.
fn draw<R: Counted>(
    raster: &mut R,
    plan: &Plan,
    (path, t): (&Path, &Transform),
    (at, clip): (PixelRect, PixelRect),
    origin: (i32, i32),
) -> Picture {
    let mut picture = Picture::new(at, plan.gap, origin);
    let mut canvas = picture.canvas(plan, clip);
    let (cost, before) = (raster.cost(path, t, canvas.clip()), raster.steps());
    let done = raster.fill_path(&mut canvas, path, t, plan.rule, &plan.paint);
    assert_eq!(done, Ok(()), "a path isn't drawn");
    let took = raster.steps() - before;
    assert!(took <= cost, "{took} steps, and {cost} were said");
    picture
}

/// Holds the renderers that `make` gives, with at most so many rows in a band,
/// to all of the above, and says which kinds the input reaches.
pub fn judge<R: Counted>(make: impl Fn(u32) -> R, data: &[u8]) -> Vec<&'static str> {
    let mut input = Input(data);
    let input = &mut input;
    let mut kinds = BTreeSet::new();
    let plan = plan(input, &mut kinds);

    let count = data.get(head::TRANSFORMS).map_or(0, |n| n % 4);
    let mut t = Transform::IDENTITY;
    for _ in 0..count {
        match input.transform().and_then(|more| more.then(&t)) {
            Ok(joined) => t = joined,
            Err(e) => {
                kinds.insert(kind(e));
            }
        }
    }
    let mut path = Path::new();
    for _ in 0..STEPS {
        if input.0.is_empty() {
            break;
        }
        if let Err(e) = step(input, &mut path) {
            kinds.insert(kind(e));
        }
    }
    assert!(path.len() <= MAX_PIECES && path.octets() <= Path::MAX_OCTETS);

    let mut raster = make(256);
    let seen = plan.at.intersect(&plan.clip);
    let cost = raster.cost(&path, &t, seen);
    let most = most_steps(path.len(), seen, 256);
    assert!(cost <= most, "a cost of {cost}, and {most} is the most");
    // The clip as the caller gave it, mostly all of the numbers' range.
    let uncut = raster.cost(&path, &t, plan.clip);
    assert!(uncut >= cost, "{uncut} uncut, and {cost} cut to the canvas");
    if cost > DEAR {
        kinds.insert("too-dear");
        return kinds.into_iter().collect();
    }

    let shape = (&path, &t);
    let origin = (plan.at.x0, plan.at.y0);
    let whole = draw(&mut raster, &plan, shape, (plan.at, plan.clip), origin);
    let drawn = |x: i32, y: i32| whole.pixel(x, y);

    // Nothing else changes.
    let few = path.len() <= FEW;
    let bounds = if few {
        raster.bounds(&path, &t)
    } else {
        plan.at
    };
    let may = seen.intersect(&bounds);
    let holds = |r: PixelRect, x, y| r.contains(&PixelRect::sized(x, y, 1, 1));
    whole.check("outside", |x, y, before| {
        if holds(may, x, y) {
            drawn(x, y)
        } else {
            before
        }
    });
    let changed = |x, y| drawn(x, y) != Picture::before(origin, x, y);
    let any = (may.y0..may.y1).any(|y| (may.x0..may.x1).any(|x| changed(x, y)));
    kinds.insert(if any { "painted" } else { "nothing" });
    if any && !seen.contains(&bounds) {
        kinds.insert("clipped");
    }

    // The path's cover alone, and the same through a mask.
    let mut cover = vec![0x5a; plan.at.area() as usize];
    let done = raster.cover_path(&path, &t, plan.rule, plan.at, &mut cover);
    assert_eq!(done, Ok(()), "a path's cover");
    let covered = |x: i32, y: i32| {
        let (right, down) = (x.abs_diff(plan.at.x0), y.abs_diff(plan.at.y0));
        cover[(down * plan.at.width() + right) as usize]
    };
    let mut through = Picture::new(plan.at, plan.gap, origin);
    let mask = Mask::new(&cover, plan.at.width(), plan.at.height()).expect("a mask");
    raster.draw_mask(
        &mut through.canvas(&plan, plan.clip),
        &mask,
        plan.at.x0,
        plan.at.y0,
        &plan.paint,
    );
    through.check("a mask", |x, y, before| {
        let part = u64::from(covered(x, y));
        assert!(part == 0 || holds(bounds, x, y), "a cover past the bounds");
        if holds(seen, x, y) {
            blended(&plan, before, part, 255)
        } else {
            before
        }
    });
    let strength = u32::from(plan.paint.color().a) * u32::from(plan.paint.opacity().0);
    if strength == 255 * 65_535 {
        whole.check("a path isn't its mask", |x, y, _| through.pixel(x, y));
    }

    // Whole pixels.
    let mut filled = Picture::new(plan.at, plan.gap, origin);
    raster.fill_rect(&mut filled.canvas(&plan, plan.clip), plan.part, &plan.paint);
    filled.check("whole pixels", |x, y, before| {
        if holds(plan.part.intersect(&seen), x, y) {
            blended(&plan, before, 1, 1)
        } else {
            before
        }
    });

    // The model.
    if few {
        let lines = lines::lines(&path, &t);
        if lines.len() * plan.at.area() as usize <= MODELED {
            let parts = model::parts(&lines, plan.rule, plan.at);
            for (&got, &part) in cover.iter().zip(&parts) {
                assert_eq!(got, model::octet(part), "the model has another cover");
            }
            let width = plan.at.width();
            whole.check("the model", |x, y, before| {
                if !holds(seen, x, y) {
                    return before;
                }
                let (right, down) = (x.abs_diff(plan.at.x0), y.abs_diff(plan.at.y0));
                let part = parts[(down * width + right) as usize];
                blended(&plan, before, part as u64, model::FULL as u64)
            });
            kinds.insert("modeled");
        }
    }

    // Bands of another height, in one that is used again and again.
    let mut other = make(plan.rows);
    let cost = other.cost(&path, &t, seen);
    let most = most_steps(path.len(), seen, plan.rows);
    assert!(cost <= most, "a cost of {cost}, and {most} is the most");
    let other = if cost <= DEAR {
        &mut other
    } else {
        &mut raster
    };
    let again = draw(other, &plan, shape, (plan.at, plan.clip), origin);
    assert!(again.octets == whole.octets, "another picture");

    // A part, in a canvas of its own and by the clip.
    let part = draw(other, &plan, shape, (plan.part, plan.clip), origin);
    part.check("a part", |x, y, _| drawn(x, y));
    let both = plan.part.intersect(&plan.clip);
    let clipped = draw(other, &plan, shape, (plan.at, both), origin);
    clipped.check("a clip", |x, y, before| {
        if holds(both, x, y) {
            drawn(x, y)
        } else {
            before
        }
    });
    if !both.is_empty() && both != seen {
        kinds.insert("part");
    }

    // The same on another place of the screen.
    let (dx, dy) = plan.moved;
    let far = |by: i32, from: Num| Num::whole(by).and_then(|by| from.plus(by));
    if let (Ok(e), Ok(f), Some(at)) = (far(dx, t.e), far(dy, t.f), moved(plan.at, plan.moved)) {
        // A clip that has no end on some side has none after it either.
        let clip = moved(seen, plan.moved).expect("a part of the canvas");
        let t = Transform { e, f, ..t };
        let there = draw(other, &plan, (&path, &t), (at, clip), (at.x0, at.y0));
        there.check("moved", |x, y, _| drawn(x - dx, y - dy));
        if any && plan.moved != (0, 0) {
            kinds.insert("moved");
        }
    }
    kinds.into_iter().collect()
}

/// An input in the making.
#[derive(Clone)]
pub struct Seed {
    pub head: [u8; HEAD],
    pub rest: Vec<u8>,
}

impl Default for Seed {
    /// A canvas of 24 x 20 with gaps, a part of it, a move, and a color that
    /// is half clear.
    fn default() -> Self {
        let mut head = [0; HEAD];
        head[head::WIDTH] = 24;
        head[head::HEIGHT] = 20;
        head[head::GAP] = 3;
        head[head::PART..head::PART + 4].copy_from_slice(&[5, 3, 17, 16]);
        head[head::MOVE..head::MOVE + 2].copy_from_slice(&[9, 0xf3]);
        head[head::ROWS] = 6;
        head[head::COLOR..head::COLOR + 4].copy_from_slice(&[200, 90, 20, 180]);
        head[head::OPACITY..head::OPACITY + 2].copy_from_slice(&[0xc0, 0]);
        Self {
            head,
            rest: Vec::new(),
        }
    }
}

impl Seed {
    fn set(mut self, at: usize, to: &[u8]) -> Self {
        self.head[at..at + to.len()].copy_from_slice(to);
        self
    }

    /// An octet, and numbers of a document's unit.
    fn near(mut self, first: &[u8], numbers: &[f32]) -> Self {
        self.rest.extend_from_slice(first);
        for v in numbers {
            self.rest
                .extend_from_slice(&((v * 256.0) as i16).to_be_bytes());
        }
        self
    }

    /// An octet, and numbers of 4 octets as they are.
    fn wide(mut self, first: &[u8], numbers: &[i32]) -> Self {
        self.rest.push(first[0] | op::WIDE);
        self.rest.extend_from_slice(&first[1..]);
        for v in numbers {
            self.rest.extend_from_slice(&v.to_be_bytes());
        }
        self
    }

    /// A transform, before any step.
    fn turned(mut self, first: u8, numbers: &[f32]) -> Self {
        self.head[head::TRANSFORMS] += 1;
        // Factors of 2 octets are in 1/4096.
        let factors = match first {
            turn::ANY => 4,
            turn::SCALE => 2,
            _ => 0,
        };
        self.rest.push(first);
        for (i, v) in numbers.iter().enumerate() {
            let parts = if i < factors { 4096.0 } else { 256.0 };
            self.rest
                .extend_from_slice(&((v * parts) as i16).to_be_bytes());
        }
        self
    }

    fn turned_wide(mut self, first: u8, numbers: &[i32]) -> Self {
        self.head[head::TRANSFORMS] += 1;
        self.wide(&[first], numbers)
    }

    fn octets(&self) -> Vec<u8> {
        [&self.head[..], &self.rest].concat()
    }
}

/// Some letters' worth of each piece.
fn curves(seed: Seed) -> Seed {
    seed.near(&[op::MOVE], &[2.0, 15.5])
        .near(&[op::QUAD], &[4.0, -8.0, 10.25, 12.0])
        .near(&[op::CUBIC], &[28.0, 28.0, -4.0, -10.0, 22.0, 4.0])
        .near(&[op::ARC, 1], &[6.0, 4.0, 30.0, 18.5, 17.0])
        .near(&[op::LINE], &[3.0, 19.0])
        .near(&[op::CLOSE], &[])
}

/// The generated seeds.
pub fn raster_seeds() -> Vec<(String, Vec<u8>)> {
    let new = Seed::default;
    let set = |bits: u8| new().set(head::SETTING, &[bits]);
    let square = |seed: Seed| seed.near(&[op::RECT], &[4.5, 3.25, 12.0, 11.5]);
    let doubled = |mut seed: Seed, times: usize| {
        seed.rest.extend(vec![op::AGAIN; times]);
        seed
    };
    let (low, high) = (i32::MIN, i32::MAX);
    let one = 1 << 16;
    let mut out: Vec<(&str, Seed)> = vec![
        ("empty", new()),
        ("curves", curves(new())),
        ("curves-even-odd", curves(set(setting::EVEN_ODD))),
        (
            "curves-opaque",
            curves(set(setting::OPAQUE | setting::RGBX)),
        ),
        (
            "curves-clipped",
            curves(set(setting::CLIP).set(head::CLIP, &[15, 13, 23, 60])),
        ),
        (
            "clip-beside",
            curves(set(setting::CLIP).set(head::CLIP, &[40, 40, 60, 60])),
        ),
        (
            "clip-inside-out",
            curves(set(setting::CLIP).set(head::CLIP, &[30, 30, 12, 12])),
        ),
        ("one-row-in-a-band", curves(new().set(head::ROWS, &[0]))),
        ("left-and-above", curves(new().set(head::X, &[0xfb, 0xf9]))),
        ("no-width", square(new().set(head::WIDTH, &[0]))),
        ("no-height", square(new().set(head::HEIGHT, &[0]))),
        ("clear", square(new().set(head::COLOR, &[1, 2, 3, 0]))),
        ("short-buffer", square(new().set(head::WRONG, &[1]))),
        ("close-rows", square(new().set(head::WRONG, &[2]))),
        ("long-side", square(new().set(head::WRONG, &[3]))),
        ("rect", square(new())),
        // Where a path goes around twice.
        ("rect-twice", doubled(square(new()), 1)),
        (
            "rect-twice-even-odd",
            doubled(square(set(setting::EVEN_ODD)), 1),
        ),
        (
            "rect-below-zero",
            new().near(&[op::RECT], &[1.0, 1.0, -1.0, 5.0]),
        ),
        (
            "rect-past-the-numbers",
            new().wide(&[op::RECT], &[high, 0, 4096, 4096]),
        ),
        (
            "rounded",
            new().near(&[op::ROUNDED], &[2.0, 2.0, 18.0, 15.0, 5.0, 3.5]),
        ),
        (
            "ellipse",
            new().near(&[op::ELLIPSE], &[12.0, 9.5, 10.0, 7.25]),
        ),
        (
            "polyline",
            new().near(&[op::POLYLINE, 3], &[1.0, 1.0, 20.0, 6.0, 7.0, 18.0]),
        ),
        (
            "star",
            set(setting::EVEN_ODD).near(
                &[op::POLYGON, 5],
                &[12.0, 1.0, 18.0, 18.0, 2.0, 7.0, 22.0, 7.0, 6.0, 18.0],
            ),
        ),
        (
            "frame",
            new().near(&[op::RECT_STROKE], &[3.0, 3.0, 17.0, 13.0, 4.0, 4.0, 2.5]),
        ),
        (
            "frame-with-oval-corners",
            new().near(&[op::RECT_STROKE], &[3.0, 3.0, 17.0, 13.0, 4.0, 2.0, 2.5]),
        ),
        (
            "bar",
            new().near(&[op::LINE_STROKE], &[3.0, 8.0, 19.0, 8.0, 1.5]),
        ),
        (
            "slanted-bar",
            new().near(&[op::LINE_STROKE], &[3.0, 8.0, 19.0, 9.0, 1.5]),
        ),
        ("line-without-a-start", new().near(&[op::LINE], &[1.0, 1.0])),
        ("close-without-a-start", new().near(&[op::CLOSE], &[])),
        (
            "arc-of-no-radius",
            new()
                .near(&[op::MOVE], &[1.0, 1.0])
                .near(&[op::ARC, 3], &[0.0, 4.0, 0.0, 15.0, 12.0]),
        ),
        (
            "arc-past-the-numbers",
            new()
                .wide(&[op::MOVE], &[low, low])
                .wide(&[op::ARC, 1], &[1, high, 0, high, high]),
        ),
        ("thousands-of-pieces", doubled(square(new()), 11)),
        ("too-many-pieces", doubled(square(new()), 14)),
        (
            "too-dear",
            doubled(
                new()
                    .wide(&[op::MOVE], &[low, low])
                    .wide(&[op::CUBIC], &[high, high, low, high, high, low]),
                14,
            ),
        ),
        (
            "all-the-numbers",
            new()
                .wide(&[op::MOVE], &[low, low])
                .wide(&[op::CUBIC], &[high, high, low, high, high, low])
                .wide(&[op::QUAD], &[low, high, high, high]),
        ),
        (
            "moved",
            curves(new().turned(turn::TRANSLATE, &[3.5, -2.25])),
        ),
        ("larger", curves(new().turned(turn::SCALE, &[2.5, 1.5]))),
        (
            "mirrored",
            curves(
                new()
                    .turned(turn::TRANSLATE, &[24.0, 0.0])
                    .turned(turn::SCALE, &[-1.0, 1.0]),
            ),
        ),
        ("turned", curves(new().turned(turn::ROTATE, &[7.0]))),
        (
            "turned-about",
            curves(new().turned(turn::ROTATE_ABOUT, &[33.0, 12.0, 10.0])),
        ),
        (
            "leaning",
            curves(
                new()
                    .turned(turn::SKEW_X, &[-20.0])
                    .turned(turn::SKEW_Y, &[10.0]),
            ),
        ),
        (
            "leaning-too-far",
            curves(new().turned(turn::SKEW_X, &[90.0])),
        ),
        (
            "any-transform",
            curves(new().turned(turn::ANY, &[0.75, 0.5, -0.5, 1.25, 6.0, -3.0])),
        ),
        (
            "transforms-past-the-numbers",
            curves(
                new()
                    .turned_wide(turn::SCALE, &[high, high])
                    .turned_wide(turn::SCALE, &[high, high]),
            ),
        ),
        (
            "the-largest-transform",
            curves(new().turned_wide(turn::ANY, &[low, low, low, low, high, low])),
        ),
        // Over every pixel that has a number: its uncut cost is past the end.
        (
            "all-the-pixels",
            new()
                .turned_wide(turn::SCALE, &[low, low])
                .wide(&[op::MOVE], &[low, low])
                .wide(&[op::CUBIC], &[high, low, high, high, low, high]),
        ),
        ("no-size", curves(new().turned_wide(turn::SCALE, &[0, one]))),
        (
            "half-way-through-far-points",
            new()
                .turned_wide(
                    turn::ANY,
                    &[one * 700, 0, 0, one * 700, 12 * 4096, 9 * 4096],
                )
                .wide(&[op::MOVE], &[-900_000_000, -500_000_000])
                .wide(&[op::LINE], &[900_000_000, 500_000_123])
                .wide(&[op::LINE], &[-900_000_000, 700_000_000]),
        ),
        ("cut-short", {
            let mut seed = curves(new());
            seed.rest.truncate(9);
            seed
        }),
    ];
    // On the edge of the screen's numbers, and past it.
    for (name, x, y) in [
        ("canvas-past-the-numbers", high, 0),
        ("canvas-at-the-lowest-numbers", low, low),
    ] {
        let mut seed = set(setting::FAR);
        seed.rest.extend_from_slice(&i32::to_be_bytes(x));
        seed.rest.extend_from_slice(&i32::to_be_bytes(y));
        out.push((name, square(seed)));
    }
    // And where a document's numbers still reach.
    let mut far = set(setting::FAR);
    for at in [500_000_i32, -500_000] {
        far.rest.extend_from_slice(&at.to_be_bytes());
    }
    let (x, y) = (500_000 * 4096 + 18_000, -500_000 * 4096 + 13_000);
    let far = far.wide(&[op::ROUNDED], &[x, y, 50_000, 45_000, 9_000, 12_000]);
    out.push(("far-canvas", far));
    out.into_iter()
        .map(|(name, seed)| (name.to_owned(), seed.octets()))
        .collect()
}
