// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pixels: a client's buffer, and the screen as it is.
//!
//! **A test client reads the screen itself.** It has the framebuffer's memory
//! by a route of its own, which no client has in production, and maps it to
//! read. So no check here depends on when QEMU takes a picture.

use aspis_driver::Process;
use aspis_rt::interfaces::boot_framebuffer::v1 as boot_framebuffer;
use aspis_rt::kernel::{BootFramebuffer, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Rows, Rw, Shared};
use idl_rt::kernel::Slot;

use boot_framebuffer::types::PixelFormat as Format;

use crate::display::{Display, OUTPUT, PixelFormat, Rect};

const PAGE: u64 = 4096;
/// A pixel's octets.
pub const PIXEL: u32 = 4;
/// The widest screen that a row here has room for, in pixels.
const WIDEST: usize = 2_048;
type Row = [[u8; PIXEL as usize]; WIDEST];

/// What the kernel's tests fill the screen with, `#20d060`, which the kernel
/// itself draws nothing in: `TEST_COLOR` in `kernel/src/framebuffer.rs` and
/// in `xtask/src/main.rs`.
pub const TEST_COLOR: [u8; 3] = [0x20, 0xd0, 0x60];

/// A color as a pixel's octets in memory.
pub fn pixel(format: PixelFormat, [r, g, b]: [u8; 3]) -> [u8; 4] {
    match format {
        PixelFormat::RGBX8888 => [r, g, b, 0],
        _ => [b, g, r, 0],
    }
}

/// The pattern `seed`'s pixel at this place. No two seeds have the same one
/// anywhere, nor has a pixel its neighbors'.
pub fn pattern(seed: u8, x: u32, y: u32) -> [u8; 4] {
    [x as u8, y as u8, (x >> 8) as u8 ^ (y >> 4) as u8, seed]
}

/// The size of the screen, in pixels, and where its rows lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    /// The octets from a row of the screen to the next.
    pub stride: u64,
    /// Where the first one is in the framebuffer's memory.
    pub offset: u64,
    pages: u64,
}

impl Size {
    /// What the kernel says of the framebuffer.
    pub fn of(p: &Process<'_, '_>) -> Size {
        let object = BootFramebuffer::from(Slot(p.named("boot_framebuffer").address));
        let i = match boot_framebuffer::Calls::info(&object) {
            Ok(i) => i,
            Err(e) => panic!("the framebuffer's shape: {e:?}"),
        };
        assert!(i.width as usize <= WIDEST, "{} pixels wide", i.width);
        Size {
            width: i.width,
            height: i.height,
            format: match i.format {
                Format::BGRX8888 => PixelFormat::BGRX8888,
                Format::RGBX8888 => PixelFormat::RGBX8888,
                other => panic!("the framebuffer's format: {other:?}"),
            },
            stride: u64::from(i.stride) * u64::from(PIXEL),
            offset: i.offset,
            pages: i.octets.div_ceil(PAGE),
        }
    }

    /// The framebuffer's pages.
    pub fn pages(&self) -> u64 {
        self.pages
    }

    pub fn whole(&self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        }
    }

    /// The screen's first `height` rows.
    pub fn top(&self, height: u32) -> Rect {
        Rect {
            height,
            ..self.whole()
        }
    }
}

/// The screen, mapped to read.
pub struct Glass {
    pub size: Size,
    pixels: Shared,
}

impl Glass {
    pub fn open(p: &mut Process<'_, '_>) -> Glass {
        let size = Size::of(p);
        let memory = Memory::from(Slot(p.named("framebuffer").address));
        match Shared::map_in(p.addresses(size.pages), memory, 0) {
            Ok(pixels) => Glass { size, pixels },
            Err((_, e)) => panic!("can't map the screen: {e:?}"),
        }
    }

    fn row(&self, y: u32, row: &mut [[u8; 4]]) {
        let at = self.size.offset + u64::from(y) * self.size.stride;
        assert!(self.pixels.read(at, row.as_flattened_mut()), "row {y}");
    }

    /// The first pixel of row `y`.
    pub fn first(&self, y: u32) -> [u8; 4] {
        let mut one = [[0; 4]];
        self.row(y, &mut one);
        one[0]
    }

    /// The first pixel, of those in every `step`th row, that isn't as `want`
    /// says: its place, and what is there.
    pub fn wrong(
        &self,
        step: usize,
        want: impl Fn(u32, u32) -> [u8; 4],
    ) -> Option<(u32, u32, [u8; 4])> {
        let mut row: Row = [[0; 4]; WIDEST];
        let row = &mut row[..self.size.width as usize];
        for y in (0..self.size.height).step_by(step) {
            self.row(y, row);
            for (x, there) in (0..).zip(row.iter()) {
                if *there != want(x, y) {
                    return Some((x, y, *there));
                }
            }
        }
        None
    }

    /// Every pixel of every `step`th row must be as `want` says.
    pub fn shows(&self, what: &str, step: usize, want: impl Fn(u32, u32) -> [u8; 4]) {
        if let Some((x, y, there)) = self.wrong(step, want) {
            panic!("{what}: the pixel at {x}, {y} is {there:02x?}");
        }
    }
}

/// Memory for a buffer as large as the screen, mapped to draw in.
pub struct Canvas {
    pub size: Size,
    pub memory: CSlot,
    pixels: Rw,
}

impl Canvas {
    pub fn make(p: &mut Process<'_, '_>, size: Size) -> Canvas {
        let pages = Canvas::pages(&size);
        let memory = p.slot();
        if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
            panic!("no memory for a buffer: {e:?}");
        }
        let object = Memory::from(Slot(memory.address));
        match Rw::map_in(p.addresses(pages), object, 0) {
            Ok(pixels) => Canvas {
                size,
                memory,
                pixels,
            },
            Err((_, e)) => panic!("can't map a buffer: {e:?}"),
        }
    }

    /// A buffer's pages. Its rows have nothing between them.
    pub fn pages(size: &Size) -> u64 {
        let octets = u64::from(size.width) * u64::from(PIXEL) * u64::from(size.height);
        octets.div_ceil(PAGE)
    }

    /// Its size as `import_buffer` takes it.
    pub fn shape(&self) -> (u32, u32, u32) {
        let s = &self.size;
        (s.width, s.height, s.width * PIXEL)
    }

    /// Where it is mapped.
    pub fn address(&self) -> u64 {
        self.pixels.address()
    }

    /// Copies rows of it to another window. Whether they lay inside both.
    pub fn copy_to(&self, to: &Rw, rows: &Rows) -> bool {
        to.write_rows(&self.pixels, rows)
    }

    /// Draws the first `rows` rows.
    pub fn draw(&self, rows: u32, color: impl Fn(u32, u32) -> [u8; 4]) {
        let mut row: Row = [[0; 4]; WIDEST];
        let row = &mut row[..self.size.width as usize];
        for y in 0..rows {
            for (x, to) in (0..).zip(row.iter_mut()) {
                *to = color(x, y);
            }
            self.write(0, y, row.as_flattened());
        }
    }

    /// Writes the pixels of a row, or some of them, from `x` on.
    pub fn write(&self, x: u32, y: u32, pixels: &[u8]) {
        let at = (u64::from(y) * u64::from(self.size.width) + u64::from(x)) * u64::from(PIXEL);
        assert!(self.pixels.write(at, pixels), "row {y}");
    }

    /// Has the driver take it, through the capability in `memory`.
    pub fn import(&self, display: &mut Display<'_>, memory: &CSlot) -> u32 {
        match display.import(memory, self.size.format, self.shape()) {
            Ok(buffer) => buffer,
            Err(e) => panic!("output {OUTPUT} takes no buffer: {e:?}"),
        }
    }
}
