// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's console, drawn through the tree: pixel for pixel what
//! `kernel/src/console.rs` draws. So whoever takes the screen over from the
//! kernel can show the same text with a document.

mod common;

use aspis_raster::Color;
use aspis_svg::{Attribute, Document, Ink, Kind, Op, ROOT, Size, Tools, WhiteSpace};
use common::{
    ANY, create,
    draw::{Pads, Picture},
    insert,
    letters::{atlases, real},
    n, rect, set, text, try_keep,
};
use glyph_atlas::Atlas;

const BACKGROUND: Color = Color::rgb(0x14, 0x18, 0x1f);
const TEXT: Color = Color::rgb(0xd8, 0xde, 0xe9);
const ACCENT: Color = Color::rgb(0x3b, 0x6e, 0xa8);

/// The console as the kernel has it: its loops and its sums, over a list of
/// pixels in place of the framebuffer.
struct Kernel {
    atlas: Atlas<'static>,
    size: Size,
    pixels: Vec<[u8; 3]>,
}

impl Kernel {
    fn pixel(&mut self, x: u32, y: u32, v: [u8; 3]) {
        if x < self.size.width && y < self.size.height {
            self.pixels[(y * self.size.width + x) as usize] = v;
        }
    }

    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, c: Color) {
        for yy in y..(y + h).min(self.size.height) {
            for xx in x..(x + w).min(self.size.width) {
                self.pixel(xx, yy, [c.r, c.g, c.b]);
            }
        }
    }

    fn cell(&self) -> (u32, u32) {
        let (width, height) = (self.atlas.cell_width(), self.atlas.cell_height());
        (width.into(), height.into())
    }

    /// `t` parts in 255 of the letter's color, and the rest of the ground's.
    fn glyph(&mut self, (x, y): (u32, u32), letter: char, fg: Color, bg: Color) {
        let atlas = self.atlas;
        let cover = atlas.glyph_or_replacement(letter);
        let (cw, ch) = self.cell();
        for yy in 0..ch {
            for xx in 0..cw {
                let t = u32::from(cover[(yy * cw + xx) as usize]);
                let mix = |from: u8, to: u8| {
                    ((u32::from(from) * (255 - t) + u32::from(to) * t) / 255) as u8
                };
                let v = [mix(bg.r, fg.r), mix(bg.g, fg.g), mix(bg.b, fg.b)];
                self.pixel(x + xx, y + yy, v);
            }
        }
    }

    fn draw(&mut self, title: &str, rows: &[String]) {
        let (cw, ch) = self.cell();
        let Size { width, height } = self.size;
        self.fill_rect(0, 0, width, height, BACKGROUND);
        self.fill_rect(0, 0, width, ch + ch / 2, ACCENT);
        for (i, letter) in title.chars().enumerate() {
            self.glyph((cw + i as u32 * cw, ch / 4), letter, TEXT, ACCENT);
        }
        for (row, text) in (2..).zip(rows) {
            for (col, letter) in text.chars().enumerate() {
                self.glyph((col as u32 * cw, row * ch), letter, TEXT, BACKGROUND);
            }
        }
    }
}

/// What the first messages look like, with all of ASCII, letters and signs
/// that only the fallback fonts have, and some that nobody has.
fn rows() -> Vec<String> {
    let mut rows: Vec<String> = [
        "[    0.000000] ASPIS on a machine",
        "\u{250c}\u{2500}\u{2500}\u{2510} \u{263a} \u{221e} \u{2264} \u{e9}\u{fc}\u{df} \u{3b1}\u{3c9}",
        "   three spaces   and more   ",
        "nobody has \u{1f600} or \u{4e2d}, and \u{202e}nobody turns around",
        "",
    ]
    .map(String::from)
    .to_vec();
    rows.extend((0..3).map(|i| {
        let from = 32 + i * 32;
        (from..from + 32)
            .filter_map(|c| char::from_u32(c).filter(|c| !c.is_control()))
            .collect()
    }));
    // Longer than the screen is wide.
    rows.push("0123456789".repeat(40));
    rows
}

/// Every row is a text, as high as the console's cells.
fn document(size: Size, atlas: &Atlas<'_>, title: &str, rows: &[String]) -> Document {
    let mut document = Document::new(size, true);
    let (cw, ch) = (
        f64::from(atlas.cell_width()),
        f64::from(atlas.cell_height()),
    );
    let base = f64::from(atlas.baseline());
    let (width, height) = (f64::from(size.width), f64::from(size.height));
    let mut batch: Vec<Op<'_>> = vec![
        set(ROOT, Attribute::WhiteSpace(WhiteSpace::Pre)),
        set(ROOT, Attribute::FontSize(n(ch))),
    ];
    batch.extend(rect(1, ROOT, 0.0, 0.0, width, height));
    batch.push(set(1, Attribute::Fill(Ink::Color(BACKGROUND))));
    let bar = (atlas.cell_height() + atlas.cell_height() / 2).into();
    batch.extend(rect(2, ROOT, 0.0, 0.0, width, bar));
    batch.push(set(2, Attribute::Fill(Ink::Color(ACCENT))));
    let mut line = |element, x, y, words| {
        batch.extend([
            create(element, Kind::Text),
            set(element, Attribute::X(n(x))),
            set(element, Attribute::Y(n(y))),
            set(element, Attribute::Fill(Ink::Color(TEXT))),
            text(element, words),
            insert(element, ROOT),
        ]);
    };
    line(3, cw, f64::from(atlas.cell_height() / 4) + base, title);
    for (row, words) in (2u32..).zip(rows) {
        line(10 + row, 0.0, f64::from(row) * ch + base, words);
    }
    try_keep(&mut document, &batch[..], ANY, &real()).unwrap();
    document
}

#[test]
fn the_consoles_text_is_the_kernels() {
    let sizes = [(16, 800, 600), (24, 1280, 800), (32, 2560, 1440)];
    let mut tools = Tools::new(real()).unwrap();
    for ((height, atlas), (is, w, h)) in atlases().into_iter().zip(sizes) {
        assert_eq!(height, is);
        let size = Size {
            width: w,
            height: h,
        };
        let mut rows = rows();
        let title = "ASPIS";
        let mut document = document(size, &atlas, title, &rows);
        let mut picture = Picture::new(size);
        let mut kernel = Kernel {
            atlas,
            size,
            pixels: vec![[0; 3]; (w * h) as usize],
        };
        // The first picture, and then what a scrolled line changes: each row
        // has the text of the one below it.
        for round in 0..3 {
            if round > 0 {
                rows.rotate_left(1);
                let batch: Vec<_> = (12..).zip(&rows).map(|(e, s)| text(e, s)).collect();
                try_keep(&mut document, &batch[..], ANY, &real()).unwrap();
            }
            kernel.draw(title, &rows);
            let budget = [1, 50, u32::MAX][round];
            let mut calls = document.work() * 5 / 2;
            while !(document.paint(&mut tools, &mut Pads, &mut picture.canvas(), budget)).done {
                calls = calls.checked_sub(1).expect("it never ends");
            }
            for y in 0..h {
                for x in 0..w {
                    let is = kernel.pixels[(y * w + x) as usize];
                    // A bidirectional control is a letter that nobody has.
                    let here = picture.pixel(x as i32, y as i32);
                    assert_eq!(here, is, "{height} pixels, round {round}, {x}, {y}");
                }
            }
        }
    }
}
