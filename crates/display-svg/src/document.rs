// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the drawing side needs of a document. Step S2 of C44a builds the real
//! one, `crates/svg`. Until then `testing` has a small one.

/// A place or a length, in 1/4096 of a pixel.
pub type Fixed = i32;

/// How many [`Fixed`] a pixel has.
pub const PIXEL: Fixed = aspis_interfaces::aspis::surface::v1::consts::PIXEL as Fixed;

/// An element's number, which the client chose. It means something in its own
/// document alone.
pub type Handle = u32;

/// A size in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

/// What a batch would cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Price {
    /// The whole document's octets once it is applied, as
    /// [`Document::octets`] then says.
    pub octets: usize,
}

/// A limit of one document's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Elements,
    /// How deep elements lie in each other.
    Levels,
    /// Octets of text.
    Text,
    /// The work to draw the document once.
    Work,
}

/// What is wrong with a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    Malformed,
    NoSuchElement,
    ElementExists,
    /// Such as an element that shows a surface, outside the root document.
    NotAllowed,
}

/// Why a document doesn't take a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Over {
        bound: Bound,
        maximum: u64,
    },
    Bad {
        problem: Problem,
        /// Where in the batch, in octets.
        at: u32,
    },
}

/// What [`Document::paint`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Painted {
    /// The work that it took, at most its budget.
    pub work: u32,
    /// The picture is whole. Otherwise there is more to do.
    pub done: bool,
}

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

/// How wide a text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Width {
    pub width: Fixed,
    /// The octets before the gap between two letters that is nearest to the
    /// place that was asked for.
    pub letter: Option<u32>,
}

/// The document of one surface.
///
/// **A client's octets are checked in full before anything is changed,** and
/// applying them then can't fail. Neither does more work than the batch's
/// length asks for.
///
/// **What is half drawn is never shown.** Drawing may stop after any piece, go
/// on after other work, or be dropped. Until it is done, whoever shows the
/// surface still finds the picture before in the canvas. So the canvas needs
/// two pictures, or a way back.
pub trait Document {
    /// What it draws on: one for each surface.
    type Canvas: ?Sized;

    /// An empty document, which has never been drawn. It takes less than
    /// [`SET_ASIDE`](crate::limits::SET_ASIDE). Only the `root` may have
    /// elements that show surfaces.
    fn new(size: Size, root: bool) -> Self;

    /// Gives it another size. All of it is to be drawn again, and what was
    /// begun is dropped. [`octets`](Document::octets) stays as it was.
    fn resize(&mut self, size: Size);

    /// Reads a whole batch, and changes nothing. It takes no memory that grows
    /// with the batch.
    fn check(&self, batch: &[u8]) -> Result<Price, Refused>;

    /// Does what a batch says. It is one that [`check`](Document::check) has
    /// just taken, with nothing in between, and the drawing isn't in progress.
    fn apply(&mut self, batch: &[u8]);

    /// All that it keeps, in octets, as [`check`](Document::check) prices it.
    /// It must be at least what it takes of the heap.
    fn octets(&self) -> usize;

    /// Whether anything is to be drawn, or the drawing is in progress.
    fn damaged(&self) -> bool;

    /// Begins to draw what has changed, or goes on, for at most `budget` units
    /// of work, which is at least [`PIECE`](crate::limits::PIECE) or what is
    /// left of a surface's budget. No step is larger than one unit, so it
    /// always gets on.
    ///
    /// Nothing changes the document until the drawing is done or dropped.
    fn paint(&mut self, canvas: &mut Self::Canvas, budget: u32) -> Painted;

    /// Drops a drawing in progress. What was to be drawn still is.
    fn drop_paint(&mut self);

    /// The topmost element at a place, of what the document is now.
    fn hit(&self, x: Fixed, y: Fixed) -> Option<Hit>;

    /// Tells the number of each surface that it shows, in any order, and
    /// perhaps twice. They are the root document's own words: a number may be
    /// no surface's.
    fn placed(&self, tell: &mut dyn FnMut(u64));

    /// How wide a text is in a style, and which letter is at a place. An
    /// unknown style is the console's letters.
    fn measure(&self, style: u32, text: &str, at: Option<Fixed>) -> Width;
}
