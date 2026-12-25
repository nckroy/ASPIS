// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Draws the test picture, and then each change of it, and copies only what
//! changed to the screen. After each step:
//!
//! - every pixel on the screen is the picture's;
//! - the picture's checksum is the one that the host's tests have;
//! - the whole document, drawn anew, has the same one.
//!
//! The boot test then has QEMU's picture of the screen, whose checksum must be
//! the last one too. What the drawing takes is logged for information
//! ([`crate::meter`]).

use alloc::vec::Vec;

use aspis_driver::{Process, now_ms, say};
use aspis_session::Binder;
use aspis_svg::testing::{self, CHECKSUMS, SCENES, Scene};
use aspis_svg::{Console, Damage, Document, Size, Tools};
use glyph_atlas::Atlas;

use crate::display::{Display, PixelFormat, Rect};
use crate::frame::{Frame, rect};
use crate::meter;
use crate::screen::{Canvas, Glass};

/// The most memory that the document may take while a batch is prepared.
const ROOM: usize = 1 << 20;
/// What one call may draw: a display server has other clients too.
const TURN: u32 = 50;

/// `cargo xtask` makes the atlases from the fonts, and says where they are.
macro_rules! atlas {
    ($height:literal) => {
        include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-", $height, ".bin"))
    };
}

fn letters() -> Console<'static> {
    let files: [&[u8]; 3] = [atlas!("16"), atlas!("24"), atlas!("32")];
    let atlases = files.map(|octets| match Atlas::parse(octets) {
        Ok(a) => a,
        Err(e) => panic!("an atlas: {e:?}"),
    });
    match Console::new(atlases) {
        Some(c) => c,
        None => panic!("the console's cells are too large"),
    }
}

/// The document and all that it is drawn with.
pub struct Drawing {
    pub document: Document,
    pub tools: Tools<Console<'static>>,
    pub frame: Frame,
}

impl Drawing {
    fn new(size: Size) -> Drawing {
        let tools = match Tools::new(letters()) {
            Ok(t) => t,
            Err(e) => panic!("no memory to draw with: {e:?}"),
        };
        Drawing {
            document: Document::new(size, true),
            tools,
            frame: Frame::new(size),
        }
    }

    /// Changes the document by one batch.
    pub fn change(&mut self, scene: Scene) {
        let size = self.document.size();
        let batch = testing::Picture { size, scene };
        match self.document.prepare(&batch, ROOM, self.tools.letters()) {
            Ok(prepared) => prepared.keep(),
            Err(e) => panic!("{scene:?}: {e:?}"),
        }
    }

    /// Draws what has changed, `budget` units at a time, and says which pixels
    /// were drawn, and how much work it was.
    pub fn paint(&mut self, budget: u32) -> (Damage, u32) {
        let mut work = 0;
        let mut canvas = self.frame.canvas();
        // The most that the library promises, with a unit for each call.
        let turns = self.document.work() * 5 / 2 / u64::from(budget) + 2;
        for _ in 0..turns {
            let tools = &mut self.tools;
            let painted = self.document.paint(tools, &mut (), &mut canvas, budget);
            work += painted.work;
            if painted.done {
                return (painted.drawn, work);
            }
        }
        panic!("the drawing never ends");
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let size = Size {
        width: glass.size.width,
        height: glass.size.height,
    };
    // The checksums are of this order of the colors.
    assert_eq!(glass.size.format, PixelFormat::BGRX8888);
    let Some((_, sums)) = CHECKSUMS
        .iter()
        .find(|(s, _)| *s == (size.width, size.height))
    else {
        panic!("no checksums for {size:?}");
    };

    let canvas = Canvas::make(p, glass.size);
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    if let Err(e) = display.claim() {
        panic!("no output: {e:?}");
    }
    let buffer = canvas.import(&mut display, &canvas.memory);
    let mut drawing = Drawing::new(size);
    say!(p, "has the output, {}x{}", size.width, size.height);

    for (frame, ((name, scene), sum)) in (1..).zip(SCENES.iter().zip(sums)) {
        drawing.change(*scene);
        let (drawn, work) = drawing.paint(TURN);
        let damage: Vec<Rect> = drawn.rects().iter().map(rect).collect();
        for part in &damage {
            drawing.frame.copy(part, &canvas);
        }
        let from = now_ms();
        assert_eq!(display.present(buffer, &damage), Ok(frame));
        let shown = now_ms() - from;
        let is = drawing.frame.checksum();
        glass.shows(name, 1, |x, y| drawing.frame.pixel(x, y));
        assert_eq!(is, *sum, "{name}: another picture than the host's");

        drawing.frame.spoil();
        drawing.document.redraw(drawing.frame.all());
        drawing.paint(u32::MAX);
        let anew = drawing.frame.checksum();
        assert_eq!(anew, *sum, "{name}: another picture when drawn anew");
        let parts = damage.len();
        say!(
            p,
            "{name}: {parts} parts, {work} units, {is:#018x} as on the host, and on the \
             screen after {shown} ms"
        );
    }
    assert!(display.close());
    say!(p, "each picture is the host's, and on the screen");

    meter::report(p, &mut drawing, &canvas);
    0
}
