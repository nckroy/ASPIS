// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Pictures for tests, and the model's own way to draw: each element on the
//! whole screen, one after another, with nothing left out.

use aspis_raster::{
    Canvas, FillRule, Format, Mask, Num, Opacity, Paint, Path, PixelRect, Raster, Renderer,
    Transform,
};
use aspis_svg::{
    Ask, Attribute, Face, GROUND, Glyph, Glyphs, Ink, Kind, Letter, Letters, Line, Pen, Placed,
    Size, Surfaces, Visibility,
};

use super::{change::Value, letters::Uneven, model::Model};

#[derive(Clone, PartialEq)]
pub struct Picture {
    pub size: Size,
    pub octets: Vec<u8>,
}

impl Picture {
    /// Full of what nobody drew.
    pub fn new(size: Size) -> Self {
        Self {
            size,
            octets: vec![0x5a; size.width as usize * size.height as usize * 4],
        }
    }

    pub fn canvas(&mut self) -> Canvas<'_> {
        let Size { width, height } = self.size;
        let stride = width as usize * 4;
        Canvas::new(&mut self.octets, width, height, stride, Format::Bgrx8888).unwrap()
    }

    pub fn all(&self) -> PixelRect {
        PixelRect::sized(0, 0, self.size.width, self.size.height)
    }

    pub fn row(&self, pixels: PixelRect, y: i32) -> &[u8] {
        let at = |x: i32| (y as usize * self.size.width as usize + x as usize) * 4;
        &self.octets[at(pixels.x0)..at(pixels.x1)]
    }

    /// Red, green and blue.
    pub fn pixel(&self, x: i32, y: i32) -> [u8; 3] {
        let row = self.row(PixelRect::new(x, y, x + 1, y + 1), y);
        [row[2], row[1], row[0]]
    }

    /// Copies pixels, as whoever shows a picture does with what was drawn.
    pub fn copy(&mut self, from: &Self, pixels: &[PixelRect]) {
        for part in pixels {
            assert!(self.all().contains(part), "{part:?} isn't on the screen");
            for y in part.y0..part.y1 {
                let start = (y as usize * self.size.width as usize + part.x0 as usize) * 4;
                let row = from.row(*part, y);
                self.octets[start..start + row.len()].copy_from_slice(row);
            }
        }
    }

    /// The first pixel that differs.
    pub fn differs(&self, other: &Self) -> Option<(usize, usize)> {
        let at = (self.octets.iter().zip(&other.octets)).position(|(a, b)| a != b)? / 4;
        let width = self.size.width as usize;
        Some((at % width, at / width))
    }
}

/// [`Uneven`]'s letters with pictures, each of another size within its face
/// and in another place there.
#[derive(Default)]
pub struct Inked(Vec<u8>);

impl Letters for Inked {
    fn face(&self, ask: &Ask<'_>) -> Face {
        Uneven.face(ask)
    }

    fn line(&self, face: Face) -> Line {
        Uneven.line(face)
    }

    fn letter(&self, face: Face, letter: char) -> Letter {
        Uneven.letter(face, letter)
    }
}

impl Glyphs for Inked {
    fn glyph(&mut self, face: Face, letter: char, _: &mut Pen<'_>) -> Option<Glyph<'_>> {
        let n = letter as usize;
        if letter == ' ' {
            return None;
        }
        let [left, above, right, below] = Uneven::reach(face);
        let (width, height) = ((left + right) as usize, (above + below) as usize);
        // Some fill their face, and others leave some of it free.
        let (free_x, free_y) = (n % 4 * width / 9, n % 3 * height / 7);
        let (w, h) = (width - free_x, height - free_y);
        self.0.clear();
        self.0.extend((0..w * h).map(|i| (i * 37 + n * 11) as u8));
        Some(Glyph {
            mask: Mask::new(&self.0, w as u32, h as u32).unwrap(),
            left: left - (free_x / 2) as i32,
            above: above - (free_y / 2) as i32,
        })
    }
}

/// Surfaces whose pixels tell where they are. One in four has no picture.
pub struct Pads;

impl Surfaces for Pads {
    fn draw(&mut self, shown: &Placed, canvas: &mut Canvas<'_>) {
        if shown.surface.is_multiple_of(4) {
            return;
        }
        let part = canvas.clip().intersect(&shown.covers);
        for y in part.y0..part.y1 {
            let row = canvas.row(y, part.x0, part.x1);
            assert_eq!(row.len(), part.width() as usize);
            for (pixel, x) in row.iter_mut().zip(part.x0..) {
                let (x, y) = (x - shown.covers.x0, y - shown.covers.y0);
                *pixel = [shown.surface as u8, x as u8, y as u8, 0];
            }
        }
    }
}

/// The number in a `surface` attribute.
pub fn surface_of(surface: &Value) -> u64 {
    match surface.attribute() {
        Attribute::Surface(number) => number,
        _ => 0,
    }
}

/// Draws all of a model anew.
pub fn draw(model: &Model, letters: &mut dyn Glyphs, raster: &mut dyn Renderer) -> Picture {
    let mut picture = Picture::new(model.size);
    let all = picture.all();
    let mut canvas = picture.canvas();
    canvas.fill_rect(all, &Paint::new(GROUND));
    let (seen, written) = model.seen_and_written(letters);
    for handle in model.order() {
        let (element, Some(one)) = (&model.elements[&handle], seen.get(&handle)) else {
            continue;
        };
        let (style, Some(place)) = (&one.style, &one.place) else {
            continue;
        };
        if style.visibility != Visibility::Visible {
            continue;
        }
        let paint = |ink: Ink, opacity: Opacity| {
            let color = match ink {
                Ink::None => return None,
                Ink::Color(color) => color,
                Ink::CurrentColor => style.color,
            };
            Some(Paint::with_opacity(color, opacity))
        };
        if element.kind == Kind::Surface {
            let surface = element.set.get(&aspis_svg::Name::Surface);
            let shown = Placed {
                element: handle,
                surface: surface.map_or(0, surface_of),
                covers: one.covers,
            };
            Pads.draw(&shown, &mut canvas);
            continue;
        }
        let fill = paint(style.fill, style.fill_opacity);
        for one in written.iter().filter(|one| one.whose == handle) {
            let face = letters.face(&model.ask(style, Some(place)));
            let Some(fill) = &fill else {
                continue;
            };
            let (mut one_raster, mut path) = (Raster::new().unwrap(), Path::new());
            if face.pixels == Num::ZERO {
                // One that is past all numbers on the screen isn't there.
                let place = Transform::translate(one.at.x, one.at.y).then(place);
                if letters.outline(face, one.letter, &mut path)
                    && let Ok(place) = place
                {
                    let rule = FillRule::NonZero;
                    (raster.fill_path(&mut canvas, &path, &place, rule, fill)).unwrap();
                }
                continue;
            }
            let mut pen = Pen::new(&mut one_raster, &mut path);
            if let Some(glyph) = letters.glyph(face, one.letter, &mut pen) {
                let (x, y) = (
                    one.x.saturating_sub(glyph.left),
                    one.y.saturating_sub(glyph.above),
                );
                canvas.draw_mask(&glyph.mask, x, y, fill);
            }
        }
        let [inside, edge] = model.outlines(element, style).unwrap();
        let layers = [
            (inside, fill, style.fill_rule),
            (
                edge,
                paint(style.stroke, style.stroke_opacity),
                FillRule::NonZero,
            ),
        ];
        for (path, paint, rule) in layers {
            if let (Some(path), Some(paint)) = (path, paint) {
                raster
                    .fill_path(&mut canvas, &path, place, rule, &paint)
                    .unwrap();
            }
        }
    }
    picture
}
