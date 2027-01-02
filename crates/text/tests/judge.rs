// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every letter of the shipped faces, held to other readers' and drawers' of
//! fonts.
//!
//! `ttf-parser` reads the outline, this file works out in floating point where it
//! should lie, and resvg's drawing library fills it 8 times as large on each
//! axis. The mean of 64 of its pixels is the cover that a pixel should have. It
//! knows no more of [`Text`] than what the letter is asked with. Contours that
//! lie over each other are right there too.

mod common;

use aspis_fonts::info::{Piece, Place, overlaps};
use aspis_raster::Factor;
use aspis_svg::{Ask, Generic, Letters};
use common::{Maker, SHIPPED, bring, file, n, shipped, told};
use resvg::tiny_skia::{Color, FillRule, Paint, PathBuilder, Pixmap, Transform};
use ttf_parser::{Face as Judge, OutlineBuilder};

/// How much finer the judge draws on each axis.
const FINER: usize = 8;
/// The most that a pixel may be off, of 255: in a letter whose contours lie
/// apart, and in one where some lie over each other, which is covered at 4 by 4
/// places for each pixel.
const MOST: [i32; 2] = [12, 40];
/// The same for the first of the two at 64 pixels, where a curve becomes a few
/// lines that are longer.
const MOST_AT_64: i32 = 20;
/// The most that all pixels of a letter may be off on average, in 1/100 of those
/// steps. Letters of few pixels, all at an edge, have the most.
const MEAN: i32 = 700;

/// A letter's outline from left to right and up, in the font's units.
#[derive(Default)]
struct Outline {
    steps: Vec<(u8, [f64; 6])>,
}

impl OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        self.add(0, &[x, y]);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.add(1, &[x, y]);
    }
    fn quad_to(&mut self, a: f32, b: f32, x: f32, y: f32) {
        self.add(2, &[a, b, x, y]);
    }
    fn curve_to(&mut self, a: f32, b: f32, c: f32, d: f32, x: f32, y: f32) {
        self.add(3, &[a, b, c, d, x, y]);
    }
    fn close(&mut self) {
        self.add(4, &[]);
    }
}

impl Outline {
    fn add(&mut self, kind: u8, at: &[f32]) {
        let mut places = [0.0; 6];
        for (place, v) in places.iter_mut().zip(at) {
            *place = f64::from(*v);
        }
        self.steps.push((kind, places));
    }

    fn places(&self) -> impl Iterator<Item = (f64, f64)> {
        self.steps.iter().flat_map(|(kind, at)| {
            let count = [1, 1, 2, 3, 0][usize::from(*kind)];
            (0..count).map(move |i| (at[2 * i], at[2 * i + 1]))
        })
    }

    /// Left, bottom, right and top of all its places.
    fn around(&self) -> [f64; 4] {
        let start = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
        self.places().fold(start, |[l, b, r, t], (x, y)| {
            [l.min(x), b.min(y), r.max(x), t.max(y)]
        })
    }

    /// The cover of so many pixels, of which the first lies `left` and `above`
    /// of the letter's place. `to` leads from units to pixels to the right and
    /// up.
    fn cover(
        &self,
        to: &dyn Fn(f64, f64) -> (f64, f64),
        [left, above, width, height]: [i32; 4],
    ) -> Vec<i32> {
        let mut path = PathBuilder::new();
        for (kind, at) in &self.steps {
            let at = |i: usize| {
                let (x, y) = to(at[2 * i], at[2 * i + 1]);
                let place = |v: f64| (v * FINER as f64) as f32;
                (place(x + f64::from(left)), place(f64::from(above) - y))
            };
            match kind {
                0 => path.move_to(at(0).0, at(0).1),
                1 => path.line_to(at(0).0, at(0).1),
                2 => path.quad_to(at(0).0, at(0).1, at(1).0, at(1).1),
                3 => {
                    let [a, b, c] = [at(0), at(1), at(2)];
                    path.cubic_to(a.0, a.1, b.0, b.1, c.0, c.1);
                }
                _ => path.close(),
            }
        }
        let (width, height) = (width as usize, height as usize);
        let wide = width * FINER;
        let mut pixmap = Pixmap::new(wide as u32, (height * FINER) as u32).unwrap();
        let mut paint = Paint::default();
        paint.set_color(Color::BLACK);
        paint.anti_alias = true;
        if let Some(path) = path.finish() {
            let upright = Transform::identity();
            pixmap.fill_path(&path, &paint, FillRule::Winding, upright, None);
        }
        let mut sums = vec![0; width * height];
        for (i, pixel) in pixmap.data().as_chunks::<4>().0.iter().enumerate() {
            let (x, y) = (i % wide / FINER, i / wide / FINER);
            sums[y * width + x] += i32::from(pixel[3]);
        }
        let all = (FINER * FINER) as i32;
        sums.into_iter().map(|sum| (sum + all / 2) / all).collect()
    }
}

/// Where the letters of a font go at a size.
struct Rules {
    size: f64,
    units: f64,
    /// Of a monospaced font: its letters' width, and the box of U+2588.
    cell: Option<(f64, [f64; 4])>,
}

impl Rules {
    fn of(font: &Judge<'_>, size: f64) -> Self {
        let outline = |letter| {
            let mut outline = Outline::default();
            font.outline_glyph(font.glyph_index(letter)?, &mut outline)?;
            Some(outline)
        };
        let wide = |c| {
            f64::from(
                font.glyph_hor_advance(font.glyph_index(c).unwrap())
                    .unwrap(),
            )
        };
        let same = font.glyph_index('i').is_some() && wide('i') == wide('M');
        Self {
            size,
            units: font.units_per_em().into(),
            cell: same.then(|| (wide('0'), outline('\u{2588}').unwrap().around())),
        }
    }

    /// The place of a letter of its own font.
    fn place(
        &self,
        letter: char,
        wide: f64,
        outline: &Outline,
    ) -> Box<dyn Fn(f64, f64) -> (f64, f64)> {
        let k = self.size / self.units;
        let Some((own, block)) = self.cell else {
            return Box::new(move |x, y| (x * k, y * k));
        };
        let width = (own * k).round().max(1.0);
        let height = (self.size * 19.0 / 15.0).round();
        let above = self.size.round();
        if ('\u{2500}'..='\u{259f}').contains(&letter) {
            let [l, b, r, t] = block;
            return Box::new(move |x, y| {
                let x = (x.clamp(l, r) - l) / (r - l) * width;
                let y = (y.clamp(b, t) - b) / (t - b) * height;
                (x, y - (height - above))
            });
        }
        if wide == own {
            let aside = (width - own * k) / 2.0;
            return Box::new(move |x, y| (x * k + aside, y * k));
        }
        let [l, b, r, t] = outline.around();
        let k = k.min((width - 1.0) / (r - l)).min(height / (t - b));
        let aside = (width - (l + r) * k) / 2.0;
        let up = (above - t * k).min(0.0).max(above - height - b * k);
        Box::new(move |x, y| (x * k + aside, y * k + up))
    }
}

/// Whether [`Text`] is told that contours of this letter may.
fn lie_over_each_other(outline: &Outline) -> bool {
    let place = |at: &[f64; 6], i: usize| Place {
        x: at[2 * i] as i16,
        y: at[2 * i + 1] as i16,
    };
    let pieces = outline.steps.iter().filter_map(|(kind, at)| match kind {
        0 => Some(Piece::Move(place(at, 0))),
        1 => Some(Piece::Line(place(at, 0))),
        2 => Some(Piece::Quad(place(at, 0), place(at, 1))),
        3 => Some(Piece::Cubic(place(at, 0), place(at, 1), place(at, 2))),
        _ => None,
    });
    overlaps(pieces)
}

/// All letters of a shipped font in the pictures of one size.
fn judged(name: &str, size: f64) {
    let octets = file(name);
    let font = Judge::parse(&octets, 0).unwrap();
    let files = shipped();
    let mut text = told(&files);
    let (family, weight) = match name {
        "NotoSansMono-Regular" => ("Noto Sans Mono", 400),
        "NotoSansMono-Bold" => ("Noto Sans Mono", 700),
        "NotoSansMath-Regular" => ("Noto Sans Math", 400),
        _ => ("Noto Sans Symbols", 400),
    };
    let face = text.face(&Ask {
        names: family,
        generic: Generic::Sans,
        weight,
        size: n(size),
        scale: Some(Factor::ONE),
    });
    let rules = Rules::of(&font, size);
    let mut maker = Maker::new();
    let (mut letters, mut worst, mut worst_mean) = (0, [(0, ' '); 2], (0, ' '));
    // Letter 0 stands for all that a font hasn't.
    let has = |c: &char| font.glyph_index(*c).is_some_and(|glyph| glyph.0 != 0);
    for letter in ('\0'..=char::MAX).filter(has) {
        bring(&mut text, &files, face, letter);
        let mut outline = Outline::default();
        let glyph = font.glyph_index(letter).unwrap();
        if font.outline_glyph(glyph, &mut outline).is_none() {
            assert!(
                maker.picture(&mut text, face, letter).is_none(),
                "{letter:?}"
            );
            continue;
        }
        let wide = font.glyph_hor_advance(glyph).unwrap();
        let Some(is) = maker.picture(&mut text, face, letter) else {
            panic!("{letter:?} isn't there");
        };
        let (w, h) = (is.mask.width() as i32, is.mask.height() as i32);
        let place = rules.place(letter, wide.into(), &outline);
        // One pixel more on each side, where nothing may be.
        let sides = [is.left + 1, is.above + 1, w + 2, h + 2];
        let want = outline.cover(&*place, sides);
        let (mut off, mut sum) = (0, 0);
        for (i, want) in want.iter().enumerate() {
            let (x, y) = (i as i32 % (w + 2) - 1, i as i32 / (w + 2) - 1);
            let inside = (0..w).contains(&x) && (0..h).contains(&y);
            let is = if inside {
                i32::from(is.mask.row(y as u32)[x as usize])
            } else {
                0
            };
            off = off.max((is - want).abs());
            sum += (is - want).abs();
        }
        let mean = sum * 100 / (w * h);
        let kind = usize::from(lie_over_each_other(&outline));
        worst[kind] = worst[kind].max((off, letter));
        worst_mean = worst_mean.max((mean, letter));
        letters += 1;
    }
    let [(apart, a), (over, b)] = worst.map(|(off, letter)| (off, letter as u32));
    println!(
        "{name} at {size}: {letters} letters, at most {apart} of 255 off (U+{a:04X}), and {over} where \
         contours lie over each other (U+{b:04X}), {}/100 on average (U+{:04X}), {}% of the price",
        worst_mean.0, worst_mean.1 as u32, maker.most
    );
    assert!(letters > 700);
    let apart = if size > 30.0 { MOST_AT_64 } else { MOST[0] };
    for (worst, most) in worst.iter().zip([apart, MOST[1]]) {
        assert!(worst.0 <= most, "{worst:?}");
    }
    assert!(worst_mean.0 <= MEAN, "{worst_mean:?}");
}

fn all(name: &str) {
    assert!(SHIPPED.contains(&name));
    for size in [10.0, 15.0, 20.0, 30.0, 64.0] {
        judged(name, size);
    }
}

#[test]
fn letters_of_noto_sans_mono() {
    all("NotoSansMono-Regular");
}

#[test]
fn letters_of_noto_sans_mono_bold() {
    all("NotoSansMono-Bold");
}

#[test]
fn letters_of_noto_sans_math() {
    all("NotoSansMath-Regular");
}

#[test]
fn letters_of_noto_sans_symbols() {
    all("NotoSansSymbols-Regular");
}
