// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that presents whole frames without a pause, until the boot
//! monitor stops it. So the driver copies nearly all the time, and what the
//! root server asks of it for another client ([`crate::visit`]) comes during
//! a copy.

use aspis_driver::{Process, say};
use aspis_session::Binder;

use crate::display::Display;
use crate::screen::{Canvas, Size};

/// It says how far it is after so many frames.
const SOME: u64 = 10;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let size = Size::of(p);
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    if let Err(e) = display.claim() {
        panic!("no output: {e:?}");
    }
    let canvas = Canvas::make(p, size);
    canvas.draw(size.height, |_, _| [0x40, 0x80, 0xc0, 0]);
    let buffer = canvas.import(&mut display, &canvas.memory);
    say!(p, "presents whole frames without a pause");
    // The next entry starts now.
    p.ready();
    for frame in 1.. {
        // Nobody takes the output, and the driver stays.
        assert_eq!(display.present(buffer, &[size.whole()]), Ok(frame));
        if frame % SOME == 0 {
            say!(p, "has presented {frame} frames");
        }
    }
    0
}
