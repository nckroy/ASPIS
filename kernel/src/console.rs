// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's early console: text drawn as graphics on the boot
//! framebuffer, from the first message (ADR 0009, rules 1 to 3).
//!
//! The kernel draws text, filled rectangles and bitmaps. Glyphs come from
//! atlases rasterized at build time from Noto Sans Mono, with Noto Sans
//! Math and Noto Sans Symbols for the WGL4 symbols it lacks, at 16, 24 and
//! 32 pixels (ADR 0034, ADR 0046). The kernel holds no rasterizer and no
//! SVG code.
//!
//! Where each character goes is `klog::screen`'s, tested on the host (C24).
//! It also remembers which log record each text row came from, so that
//! whoever draws after the kernel can lay the same text out again. Whether
//! the kernel draws at all is `crate::framebuffer`'s.

use bootinfo::{Framebuffer, pixel_format};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use glyph_atlas::Atlas;
use klog::screen::{OnScreen, RowStart, Screen};

static ATLAS_16: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-16.bin"));
static ATLAS_24: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-24.bin"));
static ATLAS_32: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-32.bin"));

/// The boot logo, rasterized at build time four rows high for each atlas
/// (ADR 0009, rule 3: the kernel holds no SVG code).
static LOGO_16: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/logo-16.bin"));
static LOGO_24: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/logo-24.bin"));
static LOGO_32: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/logo-32.bin"));

/// The logo's ink: white, as drawn.
pub const LOGO_INK: Rgb = Rgb(0xff, 0xff, 0xff);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

pub const BACKGROUND: Rgb = Rgb(0x14, 0x18, 0x1f);
pub const TEXT: Rgb = Rgb(0xd8, 0xde, 0xe9);
pub const DIM: Rgb = Rgb(0x8a, 0x94, 0xa6);
pub const ACCENT: Rgb = Rgb(0x3b, 0x6e, 0xa8);
pub const WARNING: Rgb = Rgb(0xe8, 0xa8, 0x38);
pub const PANIC_BG: Rgb = Rgb(0x7a, 0x1c, 0x1c);

/// The most rows a console has: enough for a screen 8,192 pixels high with
/// the smallest font.
const MAX_ROWS: usize = 512;

/// The console's row table (`klog::screen`), 8 KiB: a static of its own, so
/// that nothing large crosses the kernel's stack.
struct RowStarts(UnsafeCell<[RowStart; MAX_ROWS]>);
// SAFETY: only `row_starts` reads the cell, once.
unsafe impl Sync for RowStarts {}
static ROW_STARTS: RowStarts = RowStarts(UnsafeCell::new([RowStart::UNUSED; MAX_ROWS]));
static ROW_STARTS_TAKEN: AtomicBool = AtomicBool::new(false);

/// The row table, for the one console there is: none the second time.
fn row_starts() -> Option<&'static mut [RowStart]> {
    if ROW_STARTS_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: the flag was clear, so this is the only reference there ever
    // is.
    Some(unsafe { &mut *ROW_STARTS.0.get() })
}

pub struct Console {
    fb: Framebuffer,
    atlas: Atlas<'static>,
    /// The size in characters, the cursor, and the first text row; the rows
    /// above that one hold the title bar and the logo.
    screen: Screen<'static>,
    pub fg: Rgb,
    bg: Rgb,
    shift: [u32; 3],
}

/// How many line ends, wraps included, the console has drawn.
#[cfg(aspis_test_build)]
pub static LINE_ENDS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

impl Console {
    /// Picks the atlas by framebuffer width (ADR 0034, rule 4): 16 pixels
    /// below 1280, 24 below 2560, 32 from there, falling back to smaller
    /// ones until the console has at least 80 columns and 25 rows.
    pub fn new(fb: Framebuffer, cell: Option<u16>) -> Option<Self> {
        // The framebuffer must hold every pixel the console may touch.
        let needed = (fb.stride as u64)
            .checked_mul(fb.height as u64)
            .and_then(|p| p.checked_mul(4));
        if fb.width == 0
            || fb.height == 0
            || fb.stride < fb.width
            || needed.is_none_or(|n| n > fb.size)
        {
            return None;
        }
        let atlases = [(16u16, ATLAS_16), (24, ATLAS_24), (32, ATLAS_32)];
        let wanted = cell.unwrap_or(match fb.width {
            0..1280 => 16,
            1280..2560 => 24,
            _ => 32,
        });
        let mut chosen = None;
        for &(h, bytes) in atlases.iter().rev() {
            if h > wanted {
                continue;
            }
            let Ok(a) = Atlas::parse(bytes) else { continue };
            let (cw, ch) = (a.cell_width() as u32, a.cell_height() as u32);
            let fits = cw > 0 && fb.width / cw >= 80 && fb.height / ch >= 25;
            if fits || cell.is_some() || h == 16 {
                chosen = Some(a);
                break;
            }
        }
        let atlas = chosen?;
        let shift = shifts_of(&fb)?;
        let (cols, rows) = grid_of(&fb, &atlas);
        // A title row and at least one text row, or no console.
        if rows < 3 {
            return None;
        }
        Some(Self {
            screen: Screen::new(cols, rows, 0, row_starts()?),
            fb,
            atlas,
            fg: TEXT,
            bg: BACKGROUND,
            shift,
        })
    }

    pub fn cell(&self) -> (u32, u32) {
        (
            self.atlas.cell_width() as u32,
            self.atlas.cell_height() as u32,
        )
    }

    pub fn grid(&self) -> (u32, u32) {
        (self.screen.layout.columns, self.screen.layout.rows)
    }

    /// Text rows below the cursor's: how many more lines fit before the
    /// console scrolls. The panic path writes only the lines that fit.
    pub fn rows_left(&self) -> u32 {
        self.screen.rows_left()
    }

    fn pack(&self, c: Rgb) -> u32 {
        (c.0 as u32) << self.shift[0]
            | (c.1 as u32) << self.shift[1]
            | (c.2 as u32) << self.shift[2]
    }

    fn pixel(&self, x: u32, y: u32, v: u32) {
        if x < self.fb.width && y < self.fb.height {
            let at = (y as u64 * self.fb.stride as u64 + x as u64) * 4;
            if at + 4 <= self.fb.size {
                // SAFETY: inside the framebuffer the stub described, which
                // the kernel's tables map in the device window.
                unsafe { core::ptr::write_volatile((self.fb.base + at) as *mut u32, v) };
            }
        }
    }

    /// A filled rectangle.
    pub fn fill_rect(&self, x: u32, y: u32, w: u32, h: u32, color: Rgb) {
        let v = self.pack(color);
        for yy in y..y.saturating_add(h).min(self.fb.height) {
            for xx in x..x.saturating_add(w).min(self.fb.width) {
                self.pixel(xx, yy, v);
            }
        }
    }

    /// A coverage bitmap (8 bits per pixel), blended from `bg` to `fg`.
    pub fn bitmap(
        &self,
        (x, y): (u32, u32),
        (w, h): (u32, u32),
        coverage: &[u8],
        fg: Rgb,
        bg: Rgb,
    ) {
        for yy in 0..h {
            for xx in 0..w {
                let t = coverage.get((yy * w + xx) as usize).copied().unwrap_or(0);
                self.pixel(x + xx, y + yy, self.pack(blend(bg, fg, t)));
            }
        }
    }

    /// Draws one character at a cell position.
    pub fn glyph_at(&self, col: u32, row: u32, ch: char, fg: Rgb, bg: Rgb) {
        let (cw, chh) = self.cell();
        let g = self.atlas.glyph_or_replacement(ch);
        self.bitmap((col * cw, row * chh), (cw, chh), g, fg, bg);
    }

    /// Draws the boot logo below the title bar, left-aligned with the text,
    /// and moves the text area below it. Does nothing if the logo wouldn't
    /// leave room for text.
    pub fn logo(&mut self) {
        let (cw, ch) = self.cell();
        let bytes = match ch {
            0..=19 => LOGO_16,
            20..=27 => LOGO_24,
            _ => LOGO_32,
        };
        let Ok(logo) = glyph_atlas::bitmap::Bitmap::parse(bytes) else {
            return;
        };
        let (w, h) = (logo.width() as u32, logo.height() as u32);
        let rows = h.div_ceil(ch) + 1;
        let top = self.screen.layout.top;
        if cw + w > self.fb.width || top + rows + 3 > self.screen.layout.rows {
            return;
        }
        self.bitmap(
            (cw, top * ch),
            (w, h),
            logo.coverage(),
            LOGO_INK,
            BACKGROUND,
        );
        self.start_text_at(top + rows);
    }

    /// Empties the text area, which starts at row `top` from now on. No text
    /// has been drawn yet, or the panic path is about to draw over it.
    fn start_text_at(&mut self, top: u32) {
        let (cols, rows) = grid_of(&self.fb, &self.atlas);
        self.screen.reset(cols, rows, top);
    }

    /// The whole screen in one color.
    pub fn fill(&self, color: Rgb) {
        self.fill_rect(0, 0, self.fb.width, self.fb.height, color);
    }

    /// Clears the whole screen to the console's background.
    pub fn clear(&self) {
        self.fill(BACKGROUND);
    }

    /// A title bar across the top row, which text never scrolls over.
    pub fn title(&mut self, left: &str, right: &str) {
        let (cw, ch) = self.cell();
        self.fill_rect(0, 0, self.fb.width, ch + ch / 2, ACCENT);
        for (i, c) in left.chars().enumerate() {
            self.bitmap(
                (cw + i as u32 * cw, ch / 4),
                (cw, ch),
                self.atlas.glyph_or_replacement(c),
                TEXT,
                ACCENT,
            );
        }
        let start = self
            .grid()
            .0
            .saturating_sub(right.chars().count() as u32 + 1);
        for (i, c) in right.chars().enumerate() {
            self.bitmap(
                ((start + i as u32) * cw, ch / 4),
                (cw, ch),
                self.atlas.glyph_or_replacement(c),
                TEXT,
                ACCENT,
            );
        }
        self.start_text_at(2);
    }

    /// Scrolls the text rows up by one, and clears the last.
    fn scroll(&self) {
        let (_, ch) = self.cell();
        let (top, rows) = (self.screen.layout.top, self.screen.layout.rows);
        let line = self.fb.stride as usize * 4 * ch as usize;
        let first = (top * ch) as usize * self.fb.stride as usize * 4;
        let count = rows.saturating_sub(top + 1) as usize * line;
        // SAFETY: both ranges lie inside the framebuffer, which is normal
        // non-cacheable memory, so unaligned copies are allowed.
        unsafe {
            core::ptr::copy(
                (self.fb.base as usize + first + line) as *const u8,
                (self.fb.base as usize + first) as *mut u8,
                count,
            );
        }
        self.fill_rect(0, rows.saturating_sub(1) * ch, self.fb.width, ch, self.bg);
    }

    /// What is on the screen, between two records (`klog::screen`). `head` is
    /// the log ring's.
    pub fn on_screen(&self, head: u64) -> OnScreen {
        self.screen.on_screen(head)
    }

    /// The text from here on is that of the log record at ring position
    /// `at`, and ends with a line end (`klog::screen`).
    pub fn record(&mut self, at: u64) {
        self.screen.record(at);
    }

    pub fn write_str(&mut self, s: &str) {
        for c in s.chars() {
            let put = self.screen.put(c);
            #[cfg(aspis_test_build)]
            LINE_ENDS.fetch_add(u64::from(put.line_end), Ordering::Relaxed);
            if put.scroll {
                self.scroll();
            }
            if let Some((col, row)) = put.at {
                self.glyph_at(col, row, c, self.fg, self.bg);
            }
        }
    }

    /// Clears the screen to `bg` from the first text row down and moves
    /// there: used by the panic path, which draws on a background of its
    /// own. With `whole` it takes the title's and the logo's rows too, since
    /// after a claim they are someone else's pixels. The panic may have
    /// interrupted a draw, so the layout is made again whole, but for the
    /// first text row, which only the boot changes.
    pub fn clear_for_panic(&mut self, bg: Rgb, whole: bool) {
        self.start_text_at(if whole { 0 } else { self.screen.layout.top });
        let y = self.screen.layout.top * self.cell().1;
        self.bg = bg;
        self.fill_rect(0, y, self.fb.width, self.fb.height.saturating_sub(y), bg);
    }
}

/// What the tests read back from the screen.
#[cfg(aspis_test_build)]
impl Console {
    /// The pixel as it is in the framebuffer, without the bits that aren't
    /// shown. The point must be on the screen.
    fn read(&self, x: u32, y: u32) -> u32 {
        let at = (y as u64 * self.fb.stride as u64 + x as u64) * 4;
        assert!(x < self.fb.width && y < self.fb.height && at + 4 <= self.fb.size);
        // SAFETY: inside the framebuffer, as in `pixel`.
        let v = unsafe { core::ptr::read_volatile((self.fb.base + at) as *const u32) };
        v & self.pack(Rgb(0xff, 0xff, 0xff))
    }

    /// A number that changes when a pixel of the screen does (FNV-1a over
    /// all of them).
    pub fn picture(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for y in 0..self.fb.height {
            for x in 0..self.fb.width {
                h = (h ^ u64::from(self.read(x, y))).wrapping_mul(0x100_0000_01b3);
            }
        }
        h
    }

    /// Whether the cell shows `ch` in `fg` on the console's background, pixel
    /// for pixel.
    pub fn shows(&self, (col, row): (u32, u32), ch: char, fg: Rgb) -> bool {
        let (cw, chh) = self.cell();
        let g = self.atlas.glyph_or_replacement(ch);
        (0..chh).all(|y| {
            (0..cw).all(|x| {
                let t = g.get((y * cw + x) as usize).copied().unwrap_or(0);
                self.read(col * cw + x, row * chh + y) == self.pack(blend(BACKGROUND, fg, t))
            })
        })
    }
}

/// `t` parts in 255 of `to`, and the rest of `from`.
fn blend(from: Rgb, to: Rgb, t: u8) -> Rgb {
    let mix = |a: u8, b: u8| ((a as u32 * (255 - t as u32) + b as u32 * t as u32) / 255) as u8;
    Rgb(mix(from.0, to.0), mix(from.1, to.1), mix(from.2, to.2))
}

/// Where red, green and blue lie in a pixel of four octets. None for a
/// format that the console doesn't know, and for masks whose highest bit
/// isn't in the fourth octet: UEFI gives no pixel size, and such a pixel is
/// smaller.
pub fn shifts_of(fb: &Framebuffer) -> Option<[u32; 3]> {
    let colors = [fb.red_mask, fb.green_mask, fb.blue_mask];
    match fb.format {
        pixel_format::BGRX8888 => Some([16, 8, 0]),
        pixel_format::RGBX8888 => Some([0, 8, 16]),
        pixel_format::BITMASK => {
            let all = colors.iter().fold(fb.reserved_mask, |a, m| a | m);
            (all >= 1 << 24).then(|| colors.map(u32::trailing_zeros))
        }
        _ => None,
    }
}

/// A framebuffer's size in characters of `atlas`.
fn grid_of(fb: &Framebuffer, atlas: &Atlas<'_>) -> (u32, u32) {
    let (cw, ch) = (atlas.cell_width() as u32, atlas.cell_height() as u32);
    (fb.width / cw, (fb.height / ch).min(MAX_ROWS as u32))
}
