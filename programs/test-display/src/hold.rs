// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that draws for as long as it runs, while the boot monitor starts
//! the driver again, and then this. After each it must have the output again,
//! with no console, since the kernel stopped drawing at the first claim (ADR
//! 0042, rule 6; ADR 0080, rule 7).

use aspis_driver::{Process, now_ms, say, sleep_ms};
use aspis_session::{Binder, Rt};

use crate::display::{Display, Why};
use crate::screen::{Canvas, Glass};

/// How often it draws, and how many rows.
const EVERY_MS: u64 = 200;
const ROWS: u32 = 32;
/// After so many frames of a session it says that it draws.
const SOME: u64 = 3;
/// The most time without a driver.
const WAIT_MS: u64 = 60_000;

/// The color of its `n`th frame. No two that follow each other are the same.
fn color(n: u64) -> [u8; 4] {
    let [low, high, ..] = n.to_le_bytes();
    [low, high, 0x80, 0xa5]
}

/// A session that has the output, once the driver gives one. The driver never
/// refuses it for this entry's last run, whose session is the older one.
fn claimed<'c>(p: &Process<'c, '_>, binder: &mut Binder<'c, Rt>) -> (Display<'c>, bool) {
    let until = now_ms() + WAIT_MS;
    loop {
        let got = Display::bind(binder, None).and_then(|mut d| {
            let console = d.claim()?;
            Ok((d, console.is_some()))
        });
        match got {
            Ok(there) => return there,
            // The driver's run ended; or the next one is ready and the root
            // server hasn't minted this entry's grant there again (ADR 0082,
            // rule 4).
            Err(Why::Gone | Why::NotGranted) => {}
            Err(e) => panic!("run {}: no output: {e:?}", p.run),
        }
        assert!(now_ms() < until, "no driver for {WAIT_MS} ms");
        sleep_ms(EVERY_MS);
    }
}

/// Draws until the session ends. `n` counts the frames of all of them.
fn draw(
    p: &Process<'_, '_>,
    display: &mut Display<'_>,
    (canvas, glass): (&Canvas, &Glass),
    n: &mut u64,
    is_first: bool,
) -> Result<(), Why> {
    let size = canvas.size;
    let buffer = display.import(&canvas.memory, size.format, canvas.shape())?;
    // It paints everything first.
    canvas.draw(size.height, |_, _| color(*n));
    let first = display.present(buffer, &[size.whole()])?;
    // A new run of the driver counts anew, and no other one does.
    let anew = !is_first || p.run == 1;
    assert_eq!(first == 1, anew, "frame {first}");
    glass.shows("everything", 1, |_, _| color(*n));
    for drawn in 1.. {
        *n += 1;
        canvas.draw(ROWS, |_, _| color(*n));
        display.present(buffer, &[size.top(ROWS)])?;
        for y in 0..=ROWS {
            let want = color(if y < ROWS { *n } else { *n - drawn });
            assert_eq!(glass.first(y), want, "row {y} of its frame {n}");
        }
        if drawn == SOME {
            say!(p, "run {} draws, from the frame {first} on", p.run);
            if is_first {
                p.ready();
            }
        }
        sleep_ms(EVERY_MS);
    }
    Ok(())
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let canvas = Canvas::make(p, glass.size);
    let mut binder = Binder::new(p.caller, p.named("display"));
    let (mut n, mut is_first) = (0, true);
    loop {
        let (mut display, console) = claimed(p, &mut binder);
        let with = if console { "with" } else { "without" };
        say!(p, "run {} has the output, {with} a console", p.run);
        match draw(p, &mut display, (&canvas, &glass), &mut n, is_first) {
            // Its own run's end needs no word, so this is the driver's.
            Err(Why::Gone) => say!(p, "run {} lost the driver", p.run),
            other => panic!("run {}: it can't draw: {other:?}", p.run),
        }
        (n, is_first) = (n + 1, false);
    }
}
