// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of a display driver that copies, as `bootfb` does, tested on
//! the host (C24; ADR 0080, rules 1 to 7): who has the one [`Output`], the
//! buffers that it imported, which damage is taken, and the copy.
//!
//! Everything that needs the kernel is behind one trait, [`Port`]: the
//! framebuffer object's calls, a buffer's mapping, the copy of some rows of it
//! to the framebuffer, and the eventcounts.
//!
//! **A client is not trusted.** What it says is checked, with arithmetic
//! that can't wrap, before anything is kept or drawn. Its memory may go away
//! at any moment, so each copy from it can fail, and a frame that could not be
//! copied whole is [`Refusal::BufferLost`]: part of its damage may be on the
//! screen, and it isn't counted. A client that writes a buffer during the
//! copy tears its own picture; the driver reads pixels there, never lengths.
//!
//! **A claim belongs to a session.** It ends with the session
//! ([`Output::settle`]), and a newer session of the same grant takes it
//! over, so that a client that starts again isn't locked out by its own dead
//! session. An older one can't take it back. No buffer outlives its claim.
//!
//! **Another driver may retire the framebuffer at any moment**, a copy
//! included. [`Output::present`] asks before each [`Band`], so at most
//! [`BAND`] rows are written after the retire, and once more before it counts
//! the frame.
//!
//! **Work is bounded.** One [`Output::present`] draws at most one screen's
//! worth of pixels, in at most a band for each [`BAND`] rows of a rectangle
//! and one more. Before that it asks at most once for each page of the buffer
//! whether it is there, however many rectangles lie on it. A buffer has no
//! more pages than a picture of the output needs whose rows begin a page each
//! ([`Shape::most`]), so a client can't have more of them asked for, or more
//! of the driver's addresses used.
//!
//! Nothing here calls the kernel, allocates, or panics on what a client
//! says.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod refusal;
mod shape;

pub use aspis_interfaces::aspis::display::v1::types::{PixelFormat, Rect};
pub use refusal::Refusal;
pub use shape::{MAX_FRAMEBUFFER, Shape};

use aspis_interfaces::aspis::display::v1::consts::MAX_DAMAGE;

/// The number of the one output, in `aspis.display`'s methods.
pub const OUTPUT: u32 = 0;
/// Most buffers of an output.
pub const BUFFERS: usize = 4;
/// Most octets of one buffer's rows, whatever the output's size
/// ([`Shape::most`]).
pub const MAX_BUFFER: u64 = 128 * 1024 * 1024;
/// The octets of a pixel, in every format there is.
pub const PIXEL: u32 = 4;
/// Most rows of one copy, between two questions whether the framebuffer is
/// retired. The question is a call to the kernel, which takes as long as a few
/// rows' pixels do.
pub const BAND: u32 = 64;
/// The octets of a page.
pub const PAGE: u64 = 4096;

/// The boot framebuffer has been retired: another driver has changed what is
/// scanned out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retired;

/// Why a buffer isn't mapped. Nothing is kept of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotMapped {
    /// The driver's own memory for the mapping's records ran out.
    NoMemory,
    /// The client's memory can't be mapped, or has just gone away.
    Memory,
}

/// A buffer's mapping couldn't be taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StillMapped;

/// Rows of pixels to copy, at most [`BAND`] of them. All of it is in octets,
/// and there is always at least one pixel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Band {
    /// Where the first row begins in the buffer, and how far it is from there
    /// to the next one's beginning.
    pub from: u64,
    pub from_stride: u64,
    /// The same in the framebuffer's memory.
    pub to: u64,
    pub to_stride: u64,
    /// A row's length.
    pub octets: u64,
    /// How many rows.
    pub rows: u64,
}

/// The octets of a buffer couldn't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// What the logic needs of the driver around it. A place is a number below
/// [`BUFFERS`], with a range of the driver's addresses of its own.
pub trait Port {
    /// A client's memory, as its request gave it.
    type Memory;
    /// The kernel console's state, as the kernel's claim returns it.
    type Console;

    /// The framebuffer object's `claim`: the kernel stops drawing. Returns
    /// the console's state if it drew until this call.
    fn claim(&mut self) -> Result<Option<Self::Console>, Retired>;

    /// Whether the framebuffer object is retired.
    fn is_retired(&mut self) -> bool;

    /// The pages of `memory`, if it is what a buffer may be made of: an
    /// anonymous memory object that isn't destroyed.
    fn pages(&mut self, memory: &Self::Memory) -> Option<u64>;

    /// Keeps `memory`, and maps its first `pages` pages at `place` to read.
    fn map(&mut self, place: usize, memory: Self::Memory, pages: u64) -> Result<(), NotMapped>;

    /// Takes the mapping at `place` away, and gives up the memory. One that
    /// fails is never tried again, so the port logs why.
    fn unmap(&mut self, place: usize) -> Result<(), StillMapped>;

    /// Whether no page of the memory at `place` is missing, as one question.
    /// A no may be about a page that isn't mapped.
    fn all_there(&mut self, place: usize) -> bool;

    /// Whether page `page` of the mapping at `place` is there.
    fn is_there(&mut self, place: usize, page: u64) -> bool;

    /// Copies rows of the mapping at `place` to the framebuffer. They are
    /// inside the pages that were mapped, and inside [`Shape`]. It never waits
    /// for a client, whatever that did with its memory. One that fails may
    /// have copied a part, and copies nothing more once it has returned.
    fn copy(&mut self, place: usize, band: &Band) -> Result<(), Unreadable>;

    /// Frame `frame` is on the screen, and its buffer free again: both
    /// eventcounts, `presented` first, now stand at this number.
    fn presented(&mut self, frame: u64);
}

/// The session that has the output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner<G> {
    /// The session's badge.
    pub badge: u64,
    /// The session's number. The driver counts its sessions as they begin, so
    /// a newer one's is larger. The badge gives no order: a badge is used
    /// again.
    pub session: u64,
    /// What stands for its grant.
    pub grant: G,
}

/// An imported buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffer {
    /// Its ID, which no other buffer gets while the driver runs.
    pub id: u32,
    pub width: u32,
    pub height: u32,
    /// The octets from a row to the next.
    pub stride: u32,
}

/// What a place holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Free,
    Held(Buffer),
    /// A mapping that couldn't be taken away: never used again.
    Lost,
}

/// One output, and all that its clients have there (module docs).
#[derive(Debug)]
pub struct Output<G> {
    /// None for a framebuffer that the driver can't use: then there is no
    /// output.
    shape: Option<Shape>,
    owner: Option<Owner<G>>,
    places: [Place; BUFFERS],
    /// The next buffer's ID; None once they have run out.
    next_id: Option<u32>,
    /// The last frame's number, 0 before the first.
    frame: u64,
}

impl<G: Copy + Eq> Output<G> {
    /// The output of a framebuffer, which nobody has claimed.
    pub fn new(shape: Option<Shape>) -> Self {
        Output {
            shape,
            owner: None,
            places: [Place::Free; BUFFERS],
            next_id: Some(1),
            frame: 0,
        }
    }

    pub fn shape(&self) -> Option<&Shape> {
        self.shape.as_ref()
    }

    pub fn owner(&self) -> Option<Owner<G>> {
        self.owner
    }

    /// The last frame's number, 0 before the first.
    pub fn frame(&self) -> u64 {
        self.frame
    }

    /// The buffers, each with its place.
    pub fn buffers(&self) -> impl Iterator<Item = (usize, Buffer)> {
        self.places.iter().enumerate().filter_map(|(i, p)| match p {
            Place::Held(b) => Some((i, *b)),
            _ => None,
        })
    }

    /// The output that a method names.
    fn named(&self, output: u32) -> Result<Shape, Refusal> {
        match self.shape {
            Some(s) if output == OUTPUT => Ok(s),
            _ => Err(Refusal::NoSuchOutput),
        }
    }

    /// Whether the session with this badge has the claim.
    fn claimed_by(&self, badge: u64) -> Result<(), Refusal> {
        match self.owner {
            Some(o) if o.badge == badge => Ok(()),
            _ => Err(Refusal::NotClaimed),
        }
    }

    /// The buffer `id`, and its place.
    fn buffer(&self, id: u32) -> Result<(usize, Buffer), Refusal> {
        self.buffers()
            .find(|(_, b)| b.id == id)
            .ok_or(Refusal::NoSuchBuffer)
    }

    /// Empties a place that holds a buffer.
    fn free<P: Port>(&mut self, port: &mut P, place: usize) {
        if let Some(p) = self.places.get_mut(place)
            && let Place::Held(_) = p
        {
            *p = match port.unmap(place) {
                Ok(()) => Place::Free,
                Err(StillMapped) => Place::Lost,
            };
        }
    }

    /// Ends the claim, and with it every buffer. The screen keeps its
    /// picture.
    fn end_claim<P: Port>(&mut self, port: &mut P) {
        self.owner = None;
        for place in 0..BUFFERS {
            self.free(port, place);
        }
    }

    /// `points`: refused for an output that there isn't.
    pub fn points(&self, output: u32) -> Result<(), Refusal> {
        self.named(output).map(|_| ())
    }

    /// `claim`. The console is there only if the kernel drew it until this
    /// call: a driver or a client that starts again finds none, and the
    /// client paints everything.
    pub fn claim<P: Port>(
        &mut self,
        port: &mut P,
        by: Owner<G>,
        output: u32,
    ) -> Result<Option<P::Console>, Refusal> {
        self.named(output)?;
        match self.owner {
            Some(o) if o.badge == by.badge => {}
            Some(o) if o.grant != by.grant => return Err(Refusal::AlreadyClaimed),
            // An older session, which has lost the output to this owner or
            // comes too late, doesn't take it from a newer one.
            Some(o) if o.session >= by.session => return Err(Refusal::AlreadyClaimed),
            // A newer session of the grant: the older one is done with.
            Some(_) => self.end_claim(port),
            None => {}
        }
        self.owner = Some(by);
        port.claim().map_err(|Retired| {
            self.end_claim(port);
            Refusal::OutputGone
        })
    }

    /// `import_buffer`: `memory` has `height` rows of `width` pixels, a row
    /// every `stride` octets. Returns the buffer's ID.
    pub fn import<P: Port>(
        &mut self,
        port: &mut P,
        badge: u64,
        memory: P::Memory,
        format: PixelFormat,
        (width, height, stride): (u32, u32, u32),
    ) -> Result<u32, Refusal> {
        self.claimed_by(badge)?;
        let shape = self.shape.ok_or(Refusal::BadBuffer)?;
        let usable = || self.places.iter().filter(|p| **p != Place::Lost);
        let full = Refusal::TooManyBuffers {
            maximum: usable().count() as u32,
        };
        let place = self.places.iter().position(|p| *p == Place::Free);
        let (Some(place), Some(id)) = (place, self.next_id) else {
            return Err(full);
        };
        let row = width.checked_mul(PIXEL).ok_or(Refusal::BadBuffer)?;
        // Below 2^64, whatever they are.
        let octets = u64::from(stride) * u64::from(height);
        if format != shape.format()
            || width == 0
            || height == 0
            || stride < row
            || !stride.is_multiple_of(PIXEL)
            || octets > shape.most()
        {
            return Err(Refusal::BadBuffer);
        }
        let pages = octets.div_ceil(PAGE);
        if port.pages(&memory).is_none_or(|have| have < pages) {
            return Err(Refusal::BadBuffer);
        }
        port.map(place, memory, pages).map_err(|e| match e {
            NotMapped::NoMemory => Refusal::NoMemory,
            NotMapped::Memory => Refusal::BadBuffer,
        })?;
        if let Some(p) = self.places.get_mut(place) {
            *p = Place::Held(Buffer {
                id,
                width,
                height,
                stride,
            });
        }
        self.next_id = id.checked_add(1);
        Ok(id)
    }

    /// `drop_buffer`. A session without the claim has no buffer.
    pub fn drop_buffer<P: Port>(
        &mut self,
        port: &mut P,
        badge: u64,
        buffer: u32,
    ) -> Result<(), Refusal> {
        self.claimed_by(badge).map_err(|_| Refusal::NoSuchBuffer)?;
        let (place, _) = self.buffer(buffer)?;
        self.free(port, place);
        Ok(())
    }

    /// `present`: copies the damage to the screen, and returns the frame's
    /// number. A retire during the copy ends it at the next band, and the
    /// frame doesn't count. With a page missing under the damage, nothing is
    /// drawn.
    pub fn present<P: Port>(
        &mut self,
        port: &mut P,
        badge: u64,
        output: u32,
        buffer: u32,
        damage: impl IntoIterator<Item = Rect>,
    ) -> Result<u64, Refusal> {
        let shape = self.named(output)?;
        self.claimed_by(badge)?;
        let (place, buffer) = self.buffer(buffer)?;
        if port.is_retired() {
            return Err(Refusal::OutputGone);
        }
        if (buffer.width, buffer.height) != (shape.width(), shape.height()) {
            return Err(Refusal::BadDamage);
        }
        // Every rectangle is checked before the first pixel is drawn.
        let mut rects = [const { None }; MAX_DAMAGE as usize];
        let mut left = rects.iter_mut();
        let mut area = 0u64;
        for r in damage {
            let slot = left.next().ok_or(Refusal::BadDamage)?;
            area = area.saturating_add(shape.area(&r).ok_or(Refusal::BadDamage)?);
            *slot = Some(r);
        }
        if area > u64::from(shape.width()) * u64::from(shape.height()) {
            return Err(Refusal::BadDamage);
        }
        if !port.all_there(place) && !pages_there(port, place, &buffer, &mut rects) {
            return Err(Refusal::BufferLost);
        }
        for r in rects.iter().flatten().filter(|r| r.width > 0) {
            let end = r.y.saturating_add(r.height);
            for y in (r.y..end).step_by(BAND as usize) {
                if port.is_retired() {
                    return Err(Refusal::OutputGone);
                }
                let band = band(&shape, &buffer, r, y, BAND.min(end - y));
                port.copy(place, &band)
                    .map_err(|Unreadable| Refusal::BufferLost)?;
            }
        }
        // Retired by now, the last band may not have reached the screen.
        if port.is_retired() {
            return Err(Refusal::OutputGone);
        }
        self.frame = self.frame.saturating_add(1);
        port.presented(self.frame);
        Ok(self.frame)
    }

    /// `set_mode`, which the firmware's framebuffer can't do (ADR 0080,
    /// rule 4): why it is refused.
    pub fn set_mode(&self, badge: u64, output: u32) -> Refusal {
        let allowed = self.named(output).and_then(|_| self.claimed_by(badge));
        allowed.err().unwrap_or(Refusal::NotSupported)
    }

    /// `flip`, which it can't do either.
    pub fn flip(&self, badge: u64, output: u32, buffer: u32) -> Refusal {
        let allowed = self.named(output).and_then(|_| self.claimed_by(badge));
        allowed
            .and_then(|()| self.buffer(buffer))
            .err()
            .unwrap_or(Refusal::NotSupported)
    }

    /// Ends the claim of a session that has ended. The driver calls it after
    /// each request that it serves, before the next: a session's end is a
    /// request too, and its badge may be another session's later.
    pub fn settle<P: Port>(&mut self, port: &mut P, lives: impl FnOnce(u64) -> bool) {
        if let Some(o) = self.owner
            && !lives(o.badge)
        {
            self.end_claim(port);
        }
    }
}

/// Whether every page under the damage is there. Each is asked for once: they
/// come in the order in which they lie in the buffer, row by row, and from the
/// left in each. That sorts the rectangles.
fn pages_there<P: Port>(
    port: &mut P,
    place: usize,
    buffer: &Buffer,
    rects: &mut [Option<Rect>],
) -> bool {
    rects.sort_unstable_by_key(|r| r.as_ref().map(|r| r.x));
    // The first page that nobody has asked for.
    let mut next = 0;
    for y in 0..buffer.height {
        let on = |r: &&Rect| r.width > 0 && r.y <= y && y - r.y < r.height;
        for r in rects.iter().flatten().filter(on) {
            let from = u64::from(y) * u64::from(buffer.stride) + u64::from(r.x) * u64::from(PIXEL);
            let last = (from + u64::from(r.width) * u64::from(PIXEL) - 1) / PAGE;
            for page in next.max(from / PAGE)..=last {
                if !port.is_there(place, page) {
                    return false;
                }
            }
            next = next.max(last + 1);
        }
    }
    true
}

/// So many rows of a rectangle from row `y` of the output on. They are inside
/// the output and the buffer.
fn band(shape: &Shape, buffer: &Buffer, r: &Rect, y: u32, rows: u32) -> Band {
    let x = u64::from(r.x) * u64::from(PIXEL);
    Band {
        from: u64::from(y) * u64::from(buffer.stride) + x,
        from_stride: buffer.stride.into(),
        to: shape.at(r.x, y),
        to_stride: shape.stride(),
        octets: u64::from(r.width) * u64::from(PIXEL),
        rows: rows.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A port on which nothing goes wrong.
    struct Fine;

    impl Port for Fine {
        type Memory = ();
        type Console = ();

        fn claim(&mut self) -> Result<Option<()>, Retired> {
            Ok(None)
        }

        fn is_retired(&mut self) -> bool {
            false
        }

        fn pages(&mut self, (): &()) -> Option<u64> {
            Some(1)
        }

        fn map(&mut self, _: usize, (): (), _: u64) -> Result<(), NotMapped> {
            Ok(())
        }

        fn unmap(&mut self, _: usize) -> Result<(), StillMapped> {
            Ok(())
        }

        fn all_there(&mut self, _: usize) -> bool {
            true
        }

        fn is_there(&mut self, _: usize, _: u64) -> bool {
            true
        }

        fn copy(&mut self, _: usize, _: &Band) -> Result<(), Unreadable> {
            Ok(())
        }

        fn presented(&mut self, _: u64) {}
    }

    /// No test can import 2^32 buffers, so this one starts near the end.
    #[test]
    fn an_id_is_never_used_again_even_when_they_run_out() {
        let bgrx = PixelFormat::BGRX8888;
        let mut out = Output::new(Shape::new((1, 1, 1), bgrx, 0, 4));
        out.next_id = Some(u32::MAX - 1);
        let by = Owner {
            badge: 1,
            session: 1,
            grant: 1,
        };
        assert_eq!(out.claim(&mut Fine, by, OUTPUT), Ok(None));
        let mut import = || {
            let id = out.import(&mut Fine, 1, (), bgrx, (1, 1, 4))?;
            out.drop_buffer(&mut Fine, 1, id).map(|()| id)
        };
        assert_eq!((import(), import()), (Ok(u32::MAX - 1), Ok(u32::MAX)));
        for _ in 0..2 {
            assert_eq!(import(), Err(Refusal::TooManyBuffers { maximum: 4 }));
        }
    }
}
