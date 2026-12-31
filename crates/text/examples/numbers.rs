// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Outlines or pictures: how many octets a font service would tell, and how long
//! a picture takes to make and to copy.
//!
//! ```text
//! cargo run --release -p aspis-text --example numbers
//! ```

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::Instant;

use aspis_fonts::info::{BLOCK, Block};
use aspis_raster::{Canvas, Color, Format, Paint, Path, Raster, Renderer};
use aspis_svg::{Glyphs, Letters, Looks, Pen, work};
use aspis_text::Text;
use common::{SHIPPED, bring, console, mono, serve, shipped, told};

fn main() {
    let files = shipped();
    let fonts = files.fonts();
    println!("| Font | Letters | Octets of all outlines | A letter of ASCII | ASCII, 3 blocks |");
    for (font, name) in fonts.list.iter().zip(SHIPPED) {
        let (mut letters, mut octets, mut ascii) = (0, 0, 0);
        for block in 0..0x11_0000 / BLOCK {
            let is = files.block(font.serial, block).unwrap();
            let len = is.len();
            let is = Block::open(is, &font.about).unwrap();
            let count = (0..BLOCK as usize)
                .filter(|at| is.letter(*at).is_some())
                .count();
            letters += count;
            octets += if count > 0 { len } else { 0 };
            ascii += if (1..4).contains(&block) { len } else { 0 };
        }
        println!(
            "| {name} | {letters} | {octets} | {} | {ascii} |",
            ascii / 95
        );
    }

    let mut text = told(&files);
    let mut raster = Raster::new().unwrap();
    let mut path = Path::new();
    println!(
        "| Size | Cell | Its octets | A picture's own octets | To make, ns | Its price | To find and copy, ns |"
    );
    for size in [10, 15, 20, 30, 60] {
        let face = text.face(&mono(size.into()));
        let letters: Vec<char> = ('!'..='~').collect();
        for &letter in &letters {
            bring(&mut text, &files, face, letter);
        }
        let line = text.line(face);
        let wide = (text.letter(face, 'x').advance.raw() >> 12) as u32;
        let high = ((line.ascent.raw() + line.descent.raw()) >> 12) as u32;
        let (mut octets, mut price) = (0, 0);
        for &letter in &letters {
            if let Looks::Mask { reach, making } = text.letter(face, letter).looks {
                octets += reach.area();
                price += making;
            }
        }
        // Each time with nothing kept.
        let mut texts: Vec<Text<'_>> = (0..200)
            .map(|_| {
                let mut text = Text::new(console());
                assert!(text.set_fonts(files.fonts()));
                serve(&mut text, &files);
                text
            })
            .collect();
        let start = Instant::now();
        for text in &mut texts {
            for &letter in &letters {
                let mut pen = Pen::new(&mut raster, &mut path);
                assert!(text.glyph(face, letter, &mut pen).is_some());
            }
        }
        let count = (texts.len() * letters.len()) as u128;
        let making = start.elapsed().as_nanos() / count;
        let text = &mut texts[0];
        let mut picture = vec![255; 1024 * 100 * 4];
        let mut canvas = Canvas::new(&mut picture, 1024, 100, 1024 * 4, Format::Bgrx8888).unwrap();
        let start = Instant::now();
        for _ in 0..200 {
            for (x, &letter) in (0..).zip(&letters) {
                let mut pen = Pen::new(&mut raster, &mut path);
                let glyph = text.glyph(face, letter, &mut pen).unwrap();
                let (mask, left, above) = (glyph.mask, glyph.left, glyph.above);
                let x = x * wide as i32 % 900;
                let ink = Paint::new(Color::rgb(0, 0, 0));
                raster.draw_mask(&mut canvas, &mask, x - left, 70 - above, &ink);
            }
        }
        let copying = start.elapsed().as_nanos() / count;
        let each = letters.len() as u64;
        println!(
            "| {size} | {wide} × {high} | {} | {} | {making} | {:.2} units | {copying} |",
            wide * high,
            octets / each,
            (price / each) as f64 / work::UNIT as f64,
        );
    }
}
