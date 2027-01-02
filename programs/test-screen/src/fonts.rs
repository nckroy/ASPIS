// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Three pages of text ([`look::PAGES`]), one below the other, while the boot test
//! stops the font service, starts it again and has it end (C44a). **This program
//! never learns of that:** what it sends is taken and shown as ever, and so is the
//! pad after the attention key.

use alloc::vec::Vec;

use aspis_driver::{Process, say, sleep_ms, stay};
use aspis_svg::Op;

use crate::look;
use crate::ops::text;
use crate::picture::{Picture, window};
use crate::surface::Told;
use crate::{ROOM, expected};

/// How long the script has for what it does between two pages. To stop the service
/// takes a moment, and 4 s later Display SVG gives up on it. To start one takes as
/// long as a check of all its files.
const PAUSE_MS: u64 = 12_000;

/// The first element that is a line.
const FIRST: u32 = 20;

/// Adds this page to the window, and waits for the frame with it.
fn shows(p: &Process<'_, '_>, picture: &mut Picture<'_, ROOM>, page: usize) {
    let before: usize = look::PAGES.iter().take(page).map(|page| page.len()).sum();
    let lines = look::PAGES.get(page).copied().unwrap_or_default();
    let mut ops: Vec<Op<'_>> = Vec::new();
    for (n, line) in (before as u32..).zip(lines) {
        let (x, y) = look::LINES_AT;
        text(&mut ops, FIRST + n, (x, y + n * look::LINE_STEP), line);
    }
    let drawn = expected(picture.a.draws(&ops));
    expected(
        picture
            .a
            .hears("a page", |t| matches!(t, Told::Shown(n) if n >= drawn)),
    );
    say!(p, "page {} is there", page + 1);
}

#[inline(never)]
pub fn fonts(p: &mut Process<'_, '_>) -> u64 {
    let made = Picture::<ROOM>::draw(p, |_, w| w.draws(&window(0)).map(|_| ()), |_| ());
    let mut picture = expected(made);
    shows(p, &mut picture, 0);
    p.ready();
    sleep_ms(PAUSE_MS);

    shows(p, &mut picture, 1);
    let took = expected(picture.attention());
    expected(picture.leaves());
    say!(
        p,
        "the attention key works: the pad was there after {took} us"
    );
    sleep_ms(PAUSE_MS);
    say!(p, "it has waited for the font service");
    sleep_ms(PAUSE_MS / 4);

    say!(p, "page 3 comes");
    shows(p, &mut picture, 2);
    sleep_ms(PAUSE_MS);
    say!(p, "all pages are there");
    stay()
}
