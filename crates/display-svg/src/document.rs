// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the drawing side needs of a document and of the pictures. The real ones
//! are [`Svg`](crate::Svg) and [`Pictures`](crate::Pictures), and `testing` has
//! small ones without pixels.

use aspis_raster::PixelRect;
pub use aspis_svg::{
    Bound, Damage, FontFamily, Handle, Painted, Placed, Price, Problem, Refused, Size,
};
use aspis_svg::{Face, Style};

/// A place or a length, in 1/4096 of a pixel.
pub type Fixed = i32;

/// How many [`Fixed`] a pixel has.
pub const PIXEL: Fixed = aspis_interfaces::aspis::surface::v1::consts::PIXEL as Fixed;

const _: () = assert!(PIXEL == aspis_raster::Num::ONE.raw());

/// What is at a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The topmost element there.
    pub element: Handle,
    /// If that shows a surface.
    pub shows: Option<Inside>,
}

/// A place in a surface that an element of the root document shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inside {
    pub surface: u64,
    pub x: Fixed,
    pub y: Fixed,
}

/// The text cursor: a block over the picture, which no document knows of. What
/// lies outside the surface isn't seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// Its corner at the top left, as a place in the surface.
    pub x: Fixed,
    pub y: Fixed,
    /// In 1/4096 of a pixel too.
    pub width: u32,
    pub height: u32,
}

/// The letters of a text to measure, as a document's attributes say it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Font {
    pub family: FontFamily,
    pub size: Fixed,
    pub weight: u16,
}

impl Font {
    /// What a document begins with, where nobody has said anything.
    pub const INITIAL: Self = Self {
        family: Style::INITIAL.font_family,
        size: Style::INITIAL.font_size.raw(),
        weight: Style::INITIAL.font_weight,
    };
}

/// How wide a text is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Width {
    pub width: Fixed,
    /// The octets before the gap between two letters that is nearest to the
    /// place that was asked for.
    pub letter: Option<u32>,
    /// All letters are as wide.
    pub monospaced: bool,
    /// How far a line reaches above the place that letters stand at, and below.
    pub ascent: Fixed,
    pub descent: Fixed,
}

/// The document of one surface.
///
/// **A client's batch is done as a whole or not at all.**
///
/// **What is half drawn is never shown.** A document is drawn into its
/// surface's canvas, which nobody sees, and that may stop after any piece, go
/// on after other work, or be dropped. Once it is done, the [`Studio`] has the
/// [`Easel`] show it.
///
/// [`Studio`]: crate::Studio
pub trait Document {
    /// Everybody's pictures, and what they are drawn with.
    type Easel: Easel;

    /// An empty document, which has never been drawn. It takes less than
    /// [`SET_ASIDE`](crate::limits::SET_ASIDE). Only the `root` may have
    /// elements that show surfaces.
    fn new(size: Size, root: bool) -> Self;

    /// Gives it another size. All of it is to be drawn again, and what was
    /// begun is dropped.
    fn resize(&mut self, size: Size, easel: &Self::Easel);

    /// The easel's letters may be others now. Says whether it looks different
    /// because of that. A drawing in progress is dropped then.
    fn refresh(&mut self, easel: &Self::Easel) -> bool;

    /// Which letters' outlines its pictures were made from
    /// ([`aspis_svg::Document::letters_used`]).
    fn letters_used(&self, tell: &mut dyn FnMut(Face, u32));

    /// Does what a batch says if `keep` says yes to what that costs, and
    /// nothing otherwise. The drawing isn't in progress.
    ///
    /// It takes at most `room` octets at any moment, with what it needs to
    /// take the batch back.
    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        easel: &Self::Easel,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused>;

    /// All that it keeps, in octets, as [`Price`] has it. It must be at least
    /// what it takes of the heap.
    fn octets(&self) -> usize;

    /// The steps that all batches took so far, with those that weren't kept.
    fn steps(&self) -> u64;

    /// Whether anything is to be drawn, or the drawing is in progress.
    fn damaged(&self) -> bool;

    /// Whether a drawing has begun and isn't done.
    fn drawing(&self) -> bool;

    /// These pixels are to be drawn again, though the document is the same. A
    /// drawing in progress is dropped.
    fn redraw(&mut self, pixels: PixelRect);

    /// Begins to draw what has changed, or goes on, for some `budget` units of
    /// work ([`aspis_svg::work`]). It always gets on, and one piece of work may
    /// take it past the budget, by [`aspis_svg::work::LARGEST`] at most.
    ///
    /// The root document is drawn into the screen's back picture, with the
    /// shown pictures of those surfaces that it names and that are in `seen`.
    /// Every other one is drawn into its own `surface`'s canvas.
    ///
    /// Nothing changes the document until the drawing is done or dropped.
    fn paint(
        &mut self,
        surface: u64,
        seen: &[u64],
        easel: &mut Self::Easel,
        budget: u32,
    ) -> Painted;

    /// Drops a drawing in progress. What was to be drawn still is.
    fn drop_paint(&mut self);

    /// The topmost element at a place, of what the document is now.
    fn hit(&self, x: Fixed, y: Fixed, easel: &mut Self::Easel) -> Option<Hit>;

    /// Tells each surface that it shows, in the order of drawing, and perhaps
    /// twice. They are the root document's own words: a number may be no
    /// surface's.
    fn placed(&self, tell: &mut dyn FnMut(Placed));

    /// How wide a text is in the letters nearest to a font, and which letter is
    /// at a place. It takes no more steps than the text has octets.
    fn measure(&self, font: Font, text: &str, at: Option<Fixed>, easel: &Self::Easel) -> Width;
}

/// The text cursor's block, while it is on: all that its rectangle covers of a
/// surface, wherever the root document shows that, and nothing beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    /// The surface that it is over. None for the root document itself. There it
    /// is over all that the document draws, and never over a surface.
    pub surface: Option<u64>,
    /// In the surface's pixels.
    pub at: PixelRect,
}

/// The pictures: two of each surface, and two of the screen.
///
/// | Picture | Holds |
/// |---|---|
/// | A surface's canvas | What its document is drawn into. Nobody sees it |
/// | Its shown picture | The last one that was whole. The root document's drawing has it from there |
/// | The screen's back | What the root document is drawn into, with the surfaces |
/// | The screen's front | The last whole frame |
///
/// The root document has no pictures but the screen's.
///
/// **The [`Studio`] calls [`show`](Easel::show), [`resize`](Easel::resize) and
/// [`end`](Easel::end) only while the root document isn't being drawn.** So a
/// frame never has parts of two pictures of a surface.
///
/// [`Studio`]: crate::Studio
pub trait Easel {
    /// The block of the text cursor from the next drawing of the root document
    /// on, or that there is none. The [`Studio`] calls it only while that isn't
    /// being drawn, and has it draw the old place and the new one again.
    ///
    /// [`Studio`]: crate::Studio
    fn set_block(&mut self, block: Option<Block>);

    /// The screen has this size now. Both of its pictures are the ground's
    /// everywhere, until a frame is drawn.
    fn set_screen(&mut self, size: Size);

    /// A surface gets its pictures, which are the ground's everywhere. It isn't
    /// seen before it was drawn once.
    fn make(&mut self, surface: u64, size: Size);

    /// The surface's pictures have another size at once. What fits of the shown
    /// one stays, and the rest is the ground's.
    fn resize(&mut self, surface: u64, size: Size);

    /// Its pictures are gone, and nothing of them is left in the memory.
    fn end(&mut self, surface: u64);

    /// The drawing of the surface's canvas is done, with these pixels, and
    /// those of the shown picture are the same from now on.
    fn show(&mut self, surface: u64, drawn: &Damage);

    /// There is another root document, or none, or it has another size. So the
    /// back is the ground's everywhere, and all of it is new in the next frame.
    fn clear(&mut self);

    /// The drawing of the back is done, with these pixels, and those of the
    /// front are the same from now on. Says whether there are any.
    fn frame(&mut self, drawn: &Damage) -> bool;
}
