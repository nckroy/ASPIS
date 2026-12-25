// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's log ring and its console, as a model: the loops and the sums of
//! `kernel/src/console.rs` and `kernel/src/log.rs`, over a list of pixels in
//! place of the framebuffer. The colors are written down once more, so one that
//! changes in `look` alone is found.

#![allow(dead_code, reason = "each test file uses some of it")]

use glyph_atlas::Atlas;
use klog::{
    Level, USER_TAG,
    screen::{Item, OnScreen, Put, RowStart, Screen},
};

type Rgb = [u8; 3];
const BACKGROUND: Rgb = [0x14, 0x18, 0x1f];
const TEXT: Rgb = [0xd8, 0xde, 0xe9];
const DIM: Rgb = [0x8a, 0x94, 0xa6];
const WARNING: Rgb = [0xe8, 0xa8, 0x38];
const ACCENT: Rgb = [0x3b, 0x6e, 0xa8];

#[derive(Clone, Debug)]
pub struct Record {
    pub level: Level,
    pub tag: String,
    pub text: String,
    start: u64,
    end: u64,
}

/// The log ring. A record takes as many octets as its text, and a head.
#[derive(Default)]
pub struct Ring {
    pub all: Vec<Record>,
    /// So many of the first are gone.
    pub dropped: usize,
}

impl Ring {
    pub fn head(&self) -> u64 {
        self.all.last().map_or(0, |r| r.end)
    }

    pub fn push(&mut self, level: Level, tag: &str, text: &str) -> &Record {
        let start = self.head();
        self.all.push(Record {
            level,
            tag: tag.into(),
            text: text.into(),
            start,
            end: start + 32 + text.len() as u64,
        });
        &self.all[self.all.len() - 1]
    }

    /// The record at a place, or the oldest that is left.
    pub fn next(&self, position: u64) -> Option<Item<String, String>> {
        let left = &self.all[self.dropped..];
        let r = left.iter().find(|r| r.start >= position)?;
        Some(Item {
            level: r.level,
            tag: r.tag.clone(),
            text: r.text.clone(),
            position: r.end,
            lost: r.start != position,
        })
    }
}

/// The console.
pub struct Kernel {
    atlas: Atlas<'static>,
    screen: Screen<'static>,
    level: Level,
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<Rgb>,
}

impl Kernel {
    /// With a title over the first rows.
    pub fn new(atlas: Atlas<'static>, width: u32, height: u32, top: u32, level: Level) -> Self {
        let (cw, ch): (u32, u32) = (atlas.cell_width().into(), atlas.cell_height().into());
        let (columns, rows) = (width / cw, (height / ch).min(512));
        let starts = vec![RowStart::UNUSED; 512].leak();
        let mut it = Self {
            atlas,
            screen: Screen::new(columns, rows, top, starts),
            level,
            width,
            height,
            pixels: vec![BACKGROUND; (width * height) as usize],
        };
        it.fill(0, top * ch / 2, ACCENT);
        it
    }

    pub fn cell(&self) -> (u32, u32) {
        let (width, height) = (self.atlas.cell_width(), self.atlas.cell_height());
        (width.into(), height.into())
    }

    /// Where the first text row begins.
    pub fn top(&self) -> u32 {
        self.screen.layout.top * self.cell().1
    }

    fn fill(&mut self, y0: u32, y1: u32, color: Rgb) {
        let at = |y: u32| (y * self.width) as usize;
        self.pixels[at(y0)..at(y1)].fill(color);
    }

    fn put(&mut self, put: Put, letter: char, color: Rgb) {
        let (cw, ch) = self.cell();
        if put.scroll {
            let row = |r: u32| (r * ch * self.width) as usize;
            let (top, rows) = (self.screen.layout.top, self.screen.layout.rows);
            self.pixels.copy_within(row(top + 1)..row(rows), row(top));
            self.fill((rows - 1) * ch, rows * ch, BACKGROUND);
        }
        let Some((column, row)) = put.at else { return };
        let cover = self.atlas.glyph_or_replacement(letter);
        for y in 0..ch {
            for x in 0..cw {
                let t = u32::from(cover[(y * cw + x) as usize]);
                let at = (row * ch + y) * self.width + column * cw + x;
                self.pixels[at as usize] = std::array::from_fn(|i| {
                    let (from, to) = (u32::from(BACKGROUND[i]), u32::from(color[i]));
                    ((from * (255 - t) + to * t) / 255) as u8
                });
            }
        }
    }

    /// Draws a record as the kernel does with its own.
    pub fn record(&mut self, r: &Record) {
        if r.level < self.level || r.tag.starts_with(USER_TAG) {
            return;
        }
        let color = match r.level {
            Level::Warning | Level::Error | Level::Panic => WARNING,
            Level::Debug => DIM,
            _ => TEXT,
        };
        self.screen.record(r.start);
        for letter in r.text.chars().chain(['\n']) {
            let put = self.screen.put(letter);
            self.put(put, letter, color);
        }
    }

    /// What the display's claim says.
    pub fn on_screen(&self, ring: &Ring) -> OnScreen {
        self.screen.on_screen(ring.head())
    }

    /// The pixels of a row.
    pub fn row(&self, y: u32) -> &[Rgb] {
        let at = (y * self.width) as usize;
        &self.pixels[at..at + self.width as usize]
    }
}
