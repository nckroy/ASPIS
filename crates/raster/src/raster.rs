// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use alloc::vec::Vec;

use crate::{
    Canvas, Error, FillRule, MAX_SIDE, Paint, Path, PixelRect, Renderer, Spot, Transform,
    band::{Band, Touched, UNTOUCHED},
    flat::{Edge, MOST_LINES, edges},
    num::{PIXEL, SPOT_BITS},
    paint::{FULL, blend, octet_of},
};

/// Most rows of one band.
const MOST_ROWS: usize = 256;
/// The memory that a [`Raster`] takes, in octets.
const MEMORY: usize = 1 << 20;
/// What is left of it for cells.
const CELLS: usize = (MEMORY - MOST_ROWS * size_of::<Touched>()) / size_of::<i64>();

// The widest canvas has room for several rows, and one cell more in each.
const _: () = assert!(CELLS >= 2 * (MAX_SIDE as usize + 1));

/// ASPIS's own renderer: exact cover by area, in whole numbers.
///
/// It works in bands of rows, as many as its memory holds, and goes through
/// the path once for each. So it keeps no list of a path's lines, sorts
/// nothing, and takes [`Raster::OCTETS`] of memory once, whatever it draws.
///
/// **What a fill rule sees** is the sum of area times winding number in each
/// pixel. Where one strand of a path passes through a pixel, that is the exact
/// area. **Where more than one does, it needn't be,** whether they cross, lie
/// on each other or only share the pixel:
///
/// - Parts that are wound the same way add up. With
///   [`NonZero`](FillRule::NonZero) the pixel gets too much: the edge of a
///   shape that is in the path twice has twice its cover. With
///   [`EvenOdd`](FillRule::EvenOdd) such a shape should vanish, and its edge
///   stays as an outline.
/// - Parts that are wound opposite ways cancel out, and the pixel gets too
///   little.
///
/// Pixels that lie wholly inside or outside of each part are right in any
/// case. Most renderers that work by area do the same. So contours that
/// overlap, as in some fonts' glyphs, and the parts of a stroke are better
/// joined into one outline first.
#[derive(Debug)]
pub struct Raster {
    /// All 0 between two drawings.
    cells: Vec<i64>,
    /// All [`UNTOUCHED`] between two drawings. Its length is the most rows of
    /// a band.
    touched: Vec<Touched>,
    steps: u64,
    /// Those of `steps` that are pixels.
    pixels: u64,
}

impl Raster {
    /// All the memory that it ever takes.
    pub const OCTETS: usize = CELLS * size_of::<i64>() + MOST_ROWS * size_of::<Touched>();

    pub fn new() -> Result<Self, Error> {
        Self::with_rows(MOST_ROWS as u32)
    }

    /// With at most `rows` rows in a band, from 1 to 256. What it draws is the
    /// same with every number; this is for tests of that.
    pub fn with_rows(rows: u32) -> Result<Self, Error> {
        let rows = (rows as usize).clamp(1, MOST_ROWS);
        Ok(Self {
            cells: filled(CELLS, 0)?,
            touched: filled(rows, UNTOUCHED)?,
            steps: 0,
            pixels: 0,
        })
    }

    /// How many steps all its drawings took so far. A step is a line looked
    /// at, one of its rows, one of the columns that it crosses there, or a
    /// pixel of a row that a line touched: each takes a bounded time. One
    /// drawing takes at most what [`Renderer::cost`] says before it.
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// How many of [`Raster::steps`] were pixels, which take far less time
    /// than the others.
    pub const fn pixels(&self) -> u64 {
        self.pixels
    }

    /// Works out the cover of the pixels in `region`, and hands each run of
    /// pixels in a row that are covered alike to `run`: the row, the first and
    /// the last but one, and the cover of up to [`FULL`]. Pixels without any
    /// cover are left out.
    fn draw(
        &mut self,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        region: PixelRect,
        mut run: impl FnMut(i32, i32, i32, u32),
    ) {
        self.steps += path.len() as u64 + 1;
        let region = region.intersect(&hull(path, transform));
        if region.is_empty() {
            return;
        }
        // `region` is at most as wide as a canvas or a mask.
        let width = region.width() as usize;
        let most = (self.cells.len() / (width + 1)).min(self.touched.len());
        let mut y0 = region.y0;
        while y0 < region.y1 {
            let y1 = region.y1.min(y0.saturating_add(most as i32));
            let mut band = Band {
                cells: &mut self.cells,
                touched: &mut self.touched,
                left: i64::from(region.x0) * PIXEL,
                top: i64::from(y0) * PIXEL,
                right: i64::from(region.x1) * PIXEL,
                bottom: i64::from(y1) * PIXEL,
                width,
                steps: &mut self.steps,
            };
            for edge in edges(path, transform) {
                band.edge(&edge);
            }
            let rows = self.cells.chunks_exact_mut(width + 1);
            for ((cells, touched), y) in rows.zip(&mut self.touched).zip(y0..y1) {
                let (first, until) = core::mem::replace(touched, UNTOUCHED);
                if first < until {
                    let pixels = (width - first as usize) as u64;
                    self.steps += pixels;
                    self.pixels += pixels;
                    let on = |x: usize| region.x0 + x as i32;
                    sum(
                        cells,
                        first as usize,
                        until as usize,
                        rule,
                        |a, b, cover| {
                            run(y, on(a), on(b), cover);
                        },
                    );
                }
            }
            y0 = y1;
        }
    }
}

fn filled<T: Clone>(len: usize, with: T) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::NoMemory)?;
    v.resize(len, with);
    Ok(v)
}

/// Adds up a row's cells from `first`, where `until` is past the last that
/// isn't 0, and clears them. The last cell is no pixel's.
fn sum(
    cells: &mut [i64],
    first: usize,
    until: usize,
    rule: FillRule,
    mut run: impl FnMut(usize, usize, u32),
) {
    let width = cells.len() - 1;
    let mut total = 0;
    let mut x = first;
    while x < width {
        total += cells.get_mut(x).map_or(0, core::mem::take);
        // Up to the next cell that changes the sum.
        let rest = cells.get(x + 1..until.min(width)).unwrap_or(&[]);
        let next = rest
            .iter()
            .position(|&c| c != 0)
            .map_or(width, |more| x + 1 + more);
        let cover = rule.cover(total);
        if cover != 0 {
            run(x, next, cover);
        }
        x = next;
    }
    if let Some(last) = cells.last_mut() {
        *last = 0;
    }
}

impl FillRule {
    /// How much of a pixel is filled, up to [`FULL`], from the sum of its area
    /// times the winding number.
    fn cover(self, sum: i64) -> u32 {
        let sum = sum.unsigned_abs();
        let full = u64::from(FULL);
        let cover = match self {
            Self::NonZero => sum.min(full),
            // Up and down again, as the winding number goes from even to odd
            // and back.
            Self::EvenOdd => {
                let part = sum % (2 * full);
                part.min(2 * full - part)
            }
        };
        cover as u32
    }
}

impl Band<'_> {
    fn edge(&mut self, edge: &Edge) {
        *self.steps += 1;
        let hull = edge.hull();
        let all = |out: &dyn Fn(&Spot) -> bool| hull.iter().all(out);
        if all(&|p| p.y <= self.top) || all(&|p| p.y >= self.bottom) || all(&|p| p.x >= self.right)
        {
            return;
        }
        let k = if all(&|p| p.x <= self.left) {
            // Only its height counts, and in each row that is its ends'.
            0
        } else {
            edge.halvings()
        };
        let mut from = edge.place(0, k);
        for i in 1..=1 << k {
            let to = edge.place(i, k);
            self.line(from, to);
            from = to;
        }
    }
}

/// The smallest and the largest place of some, from corner to corner.
struct Extent {
    low: Spot,
    high: Spot,
}

impl Extent {
    const NONE: Self = Self {
        low: Spot {
            x: i64::MAX,
            y: i64::MAX,
        },
        high: Spot {
            x: i64::MIN,
            y: i64::MIN,
        },
    };

    fn add(&mut self, p: Spot) {
        self.low = Spot {
            x: self.low.x.min(p.x),
            y: self.low.y.min(p.y),
        };
        self.high = Spot {
            x: self.high.x.max(p.x),
            y: self.high.y.max(p.y),
        };
    }

    /// The pixels that something between them can touch. Without a width or a
    /// height it covers nothing.
    fn pixels(&self) -> PixelRect {
        if self.low.x >= self.high.x || self.low.y >= self.high.y {
            return PixelRect::EMPTY;
        }
        let near = |v: i64| v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        let down = |v: i64| near(v >> SPOT_BITS);
        let up = |v: i64| near((v + PIXEL - 1) >> SPOT_BITS);
        PixelRect::new(
            down(self.low.x),
            down(self.low.y),
            up(self.high.x),
            up(self.high.y),
        )
    }
}

/// The pixels around a path's points and control points. All that it covers
/// lies there.
fn hull(path: &Path, transform: &Transform) -> PixelRect {
    let mut extent = Extent::NONE;
    for edge in edges(path, transform) {
        for &p in edge.hull() {
            extent.add(p);
        }
    }
    extent.pixels()
}

impl Renderer for Raster {
    fn fill_path(
        &mut self,
        canvas: &mut Canvas<'_>,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        paint: &Paint,
    ) -> Result<(), Error> {
        let to = canvas.format().pixel(paint.color());
        self.draw(path, transform, rule, canvas.clip(), |y, x0, x1, cover| {
            blend(canvas.row(y, x0, x1), to, paint.t_of(cover));
        });
        Ok(())
    }

    fn cover_path(
        &mut self,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        area: PixelRect,
        cover: &mut [u8],
    ) -> Result<(), Error> {
        let (width, height) = (area.width(), area.height());
        if width > MAX_SIDE || height > MAX_SIDE || cover.len() != width as usize * height as usize
        {
            return Err(Error::Shape);
        }
        cover.fill(0);
        self.draw(path, transform, rule, area, |y, x0, x1, part| {
            let start = y.abs_diff(area.y0) as usize * width as usize;
            let on = |x: i32| start + x.abs_diff(area.x0) as usize;
            if let Some(octets) = cover.get_mut(on(x0)..on(x1)) {
                octets.fill(octet_of(part));
            }
        });
        Ok(())
    }

    /// The smallest rectangle around the path's lines.
    fn bounds(&self, path: &Path, transform: &Transform) -> PixelRect {
        let mut extent = Extent::NONE;
        for edge in edges(path, transform) {
            let k = edge.halvings();
            for i in 0..=1 << k {
                extent.add(edge.place(i, k));
            }
        }
        extent.pixels()
    }

    /// In [`Raster::steps`]: never less than the drawing takes. It looks at
    /// each piece once. A cost past the numbers' end is [`u64::MAX`], which
    /// only a clip far larger than any canvas can lead to.
    fn cost(&self, path: &Path, transform: &Transform, clip: PixelRect) -> u64 {
        let region = clip.intersect(&hull(path, transform));
        let looked = path.len() as u64 + 1;
        if region.is_empty() {
            return looked;
        }
        let (width, height) = (u64::from(region.width()), u64::from(region.height()));
        let rows = (self.cells.len() as u64 / (width + 1)).clamp(1, self.touched.len() as u64);
        let bands = height.div_ceil(rows);
        let mut steps = region.area();
        for edge in edges(path, transform) {
            let lines = 1u64 << edge.halvings();
            let hull = edge.hull();
            // An edge turns around on an axis no more often than its degree
            // less one, so it consists of so many runs that only go one way.
            // Its places keep that when they are rounded.
            let runs = (hull.len() as u64 - 1).min(lines);
            // How far it goes on an axis, in whole pixels: no further than
            // from control point to control point.
            let far = |on: fn(&Spot) -> i64| {
                let sides = hull.iter().zip(hull.iter().skip(1));
                let far: u64 = sides.map(|(a, b)| on(a).abs_diff(on(b))).sum();
                far >> SPOT_BITS
            };
            // One step to look at the edge in each band, and one for each
            // line. A run takes a step in each of its rows, and one more where
            // one line follows another in the same row; and a step for each
            // border between two columns that it crosses.
            let down = (far(|p| p.y) + 2 * lines).min(runs * height + lines);
            let across = (far(|p| p.x) + lines).min(runs * (width + 1));
            // One edge's steps are under 2^41. The pixels alone can be nearly
            // 2^64.
            steps = steps.saturating_add(bands * (1 + lines) + down + across);
        }
        looked.saturating_add(steps)
    }
}

const _: () = assert!(MOST_LINES == 256);
