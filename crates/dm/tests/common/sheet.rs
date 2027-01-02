// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One document of dm's with its picture: what dm's scene leads to goes over as
//! octets, is read as Display SVG reads it, and is drawn by the real drawing
//! library.

#![allow(dead_code, reason = "not every test uses all of it")]

use aspis_display_svg::batch;
use aspis_dm::{
    limits::BATCH,
    scene::{self, Drawn, Scene},
};
use aspis_raster::{Canvas, Color, Format};
use aspis_svg::{Document, Size, Tools};
use aspis_text::Text;

use super::text::{self, Files};

/// What it takes to get from one scene to the next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Took {
    pub batches: usize,
    pub operations: usize,
    pub octets: usize,
    /// The units of work to draw what changed.
    pub units: u32,
}

pub struct Sheet {
    pub size: (i32, i32),
    pub document: Document,
    /// Four octets for each: blue, green, red and one more.
    pub pixels: Vec<u8>,
    tools: Tools<Text<'static>>,
    files: Option<Files>,
    drawn: Drawn,
}

impl Sheet {
    /// With the letters of these fonts, or with the console's.
    pub fn new(size: (i32, i32), files: Option<Files>) -> Self {
        let letters = match &files {
            Some(files) => text::told(files),
            None => Text::new(text::console()),
        };
        let (width, height) = (size.0 as u32, size.1 as u32);
        Self {
            size,
            document: Document::new(Size { width, height }, false),
            pixels: vec![0; (width * height * 4) as usize],
            tools: Tools::new(letters).unwrap(),
            files,
            drawn: Drawn::new(),
        }
    }

    /// Does it as dm does it, and draws it.
    pub fn show(&mut self, scene: &Scene) -> Took {
        assert!(scene.is_whole());
        let mut took = Took::default();
        while let Some(way) = self.drawn.towards(scene, BATCH) {
            let octets = batch::write(&way.ops).unwrap();
            let thought: usize = way.ops.iter().map(scene::cost).sum();
            assert!(octets.len() <= thought, "{} > {thought}", octets.len());
            took.batches += 1;
            took.operations += way.ops.len();
            took.octets += octets.len();
            let read = batch::Sent(&octets);
            let done = self.document.prepare(&read, 8 << 20, self.tools.letters());
            done.unwrap().keep();
            let whole = way.whole;
            self.drawn = way.then;
            if whole {
                break;
            }
        }
        // The letters that it needs are there before it is drawn.
        while let Some(files) = &self.files
            && text::serve(self.tools.letters_mut(), files) > 0
        {
            self.document.refresh(self.tools.letters());
        }
        let (wide, high) = (self.size.0 as u32, self.size.1 as u32);
        let row = wide as usize * 4;
        let mut canvas = Canvas::new(&mut self.pixels, wide, high, row, Format::Bgrx8888).unwrap();
        let painted = self
            .document
            .paint(&mut self.tools, &mut (), &mut canvas, u32::MAX);
        assert!(painted.done);
        took.units = painted.work;
        took
    }

    pub fn at(&self, x: i32, y: i32) -> Color {
        let at = ((y * self.size.0 + x) * 4) as usize;
        let p = &self.pixels[at..at + 3];
        Color::rgb(p[2], p[1], p[0])
    }
}

/// Writes pixels as a PPM file, each as so many on each side.
pub fn write(path: &std::path::Path, pixels: &[u8], wide: i32, times: usize) {
    let wide = wide as usize;
    let high = pixels.len() / 4 / wide;
    let mut all = format!("P6 {} {} 255\n", wide * times, high * times).into_bytes();
    for y in 0..high * times {
        for x in 0..wide * times {
            let at = (y / times * wide + x / times) * 4;
            all.extend([pixels[at + 2], pixels[at + 1], pixels[at]]);
        }
    }
    std::fs::write(path, all).unwrap();
}
