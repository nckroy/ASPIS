// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a document asks.

use alloc::{boxed::Box, collections::BTreeSet, vec::Vec};

use aspis_font_info::{self as info, About, Extent, Fonts, Piece, Want, block_of};
use aspis_raster::{Factor, Num, Path, PixelRect, Transform};
use aspis_svg::{
    Ask, Came, Console, Face, Generic, Glyph, Glyphs, Letter, Letters, Line, Looks, Making, Pen,
    Shape, Stand, work,
};

use crate::{
    blocks::{Blocks, Found, Opened, Wish},
    fit::{Cell, Fit, hollow},
    known::Lately,
    limits::{FINE, HEAVIER, PIXELS},
    pictures::{Picture, Pictures},
};

/// The first two numbers of a face without a font: whose letters it has, and
/// which of the console's sizes. A font's number begins at [`FIRST`].
const CONSOLE: u16 = 0;
/// The console's too, in the cells of the font that is still to come.
const TO_COME: u16 = 1;
const FIRST: u16 = 2;

const REPLACEMENT: char = char::REPLACEMENT_CHARACTER;
/// U+2500 to U+259F: lines, corners and blocks that meet from cell to cell.
const BOXES: core::ops::RangeInclusive<char> = '\u{2500}'..='\u{259f}';
/// Printable ASCII, in blocks.
const ASCII: core::ops::Range<u32> = 1..4;
/// The weights whose ASCII is wished for as soon as there is a font.
const AT_ONCE: [u16; 2] = info::OF_WINDOWS;

/// The most that one letter's picture may take, in parts of a unit: three
/// quarters of a piece of work, since the letter is drawn in the same one. That
/// takes 272 units at the most, for a picture of 512 by 512 pixels.
const MOST: u64 = work::LARGEST * work::UNIT / 4 * 3;

const UPRIGHT: Transform = Transform::IDENTITY;
/// Four places for each pixel on both axes.
const FOUR: Transform = {
    let four = Factor::from_raw(4 * Factor::ONE.raw());
    Transform::scale(four, four)
};

/// A font that is there, and its number in faces.
#[derive(Clone, Copy, Debug)]
struct Slot {
    number: u16,
    serial: u32,
    about: About,
}

/// The fonts and their letters' outlines.
#[derive(Debug, Default)]
struct Case {
    fonts: Option<Fonts>,
    /// Those of `fonts`, in its order.
    slots: Vec<Slot>,
    /// The number that was given last. **A font gets another one when its letters
    /// may look different than before,** so whoever has a face sees by its number
    /// whether to ask again.
    given: u16,
    blocks: Blocks,
    stand: Stand,
    /// Somebody was told a width that isn't the letter's own yet.
    guessed: core::cell::Cell<bool>,
}

/// A letter's outline, and where it goes.
struct Outline<'a> {
    source: Source<'a>,
    extent: Extent,
    fit: Fit,
    /// How far it is to the next letter, in 1/4096 of a pixel or of the
    /// document's numbers.
    advance: i64,
}

enum Source<'a> {
    Font(&'a Blocks, Wish, usize),
    Hollow([Piece; 8]),
}

/// What stands for a letter.
enum Stands<'a> {
    Known(&'a Slot, char, crate::blocks::Known),
    /// No font has it, and none has U+FFFD.
    Hollow,
    Waits,
}

impl Case {
    /// A number that no font has. After the last there is comes the first again,
    /// some hundred changes later at the least, when no document has it any more.
    fn number(&mut self, others: &[Slot]) -> u16 {
        loop {
            self.given = match self.given.checked_add(1) {
                Some(next) => next.max(FIRST),
                None => FIRST,
            };
            let given = self.given;
            // There are at most some dozens of both.
            if !(self.slots.iter().chain(others)).any(|slot| slot.number == given) {
                return given;
            }
        }
    }

    /// The fonts of a face, the first one first.
    fn slots(&self, face: &Face) -> impl Iterator<Item = &Slot> {
        let numbers = face
            .number
            .into_iter()
            .take_while(|number| *number >= FIRST);
        numbers.filter_map(|number| self.slots.iter().find(|slot| slot.number == number))
    }

    /// The first font that has a letter, or the first that has U+FFFD.
    fn find(&self, face: &Face, letter: char, wants: bool) -> Stands<'_> {
        for letter in [letter, REPLACEMENT] {
            let (block, at) = block_of(letter);
            for slot in self.slots(face) {
                match self.blocks.find(slot.serial, block, at, wants) {
                    Found::Known(known) => return Stands::Known(slot, letter, known),
                    Found::Missing => {}
                    Found::Refused => break,
                    Found::Waits => return Stands::Waits,
                }
            }
        }
        Stands::Hollow
    }

    /// The font that a face's lines and cells come from, its cell if it is
    /// monospaced, and how long an em is.
    fn first(&self, face: &Face) -> Option<(&Slot, Option<Cell>, i64)> {
        let slot = self.slots(face).next()?;
        let (em, whole) = em(face);
        let about = &slot.about;
        let cell = (about.monospaced)
            .then(|| Cell::new(em, about.advance.into(), about.units.into(), whole));
        Some((slot, cell, em))
    }

    /// How a letter is drawn. None if it isn't there yet.
    fn outline(&self, face: &Face, letter: char, wants: bool) -> Option<Outline<'_>> {
        let (first, cell, em) = self.first(face)?;
        let outline = match self.find(face, letter, wants) {
            Stands::Waits => return None,
            Stands::Hollow => return Some(hollow_box(first, cell.as_ref(), em, face)),
            Stands::Known(slot, letter, known) => {
                let (about, extent) = (&slot.about, known.extent);
                let whole = face.pixels != Num::ZERO;
                let own = slot.number == first.number && known.advance == about.advance;
                let fit = match (&cell, &about.cell) {
                    (None, _) => Fit::plain(em, about.units),
                    (Some(cell), Some(own)) if BOXES.contains(&letter) => Fit::stretched(own, cell),
                    (Some(cell), _) if own => Fit::centered(em, about.units, about.advance, cell),
                    (Some(cell), _) => Fit::within(em, about.units, &extent, cell, whole),
                };
                let (block, at) = block_of(letter);
                let wish = Wish {
                    font: slot.serial,
                    block,
                };
                Outline {
                    source: Source::Font(&self.blocks, wish, at),
                    extent,
                    fit,
                    advance: cell.map_or_else(
                        || advance(em, about, known.advance, whole),
                        |cell| cell.width,
                    ),
                }
            }
        };
        // One that takes too long is an empty box too.
        let dear =
            face.pixels != Num::ZERO && Sums::of(&outline).is_some_and(|sums| sums.making > MOST);
        Some(match dear {
            true => hollow_box(first, cell.as_ref(), em, face),
            false => outline,
        })
    }

    fn line(&self, face: &Face) -> Line {
        let Some((first, cell, em)) = self.first(face) else {
            return Line::default();
        };
        let about = &first.about;
        let (above, below) = match cell {
            Some(cell) => (cell.above, cell.below),
            None => {
                let of = |units| advance(em, about, units, face.pixels != Num::ZERO);
                (of(about.ascent), of(about.descent))
            }
        };
        Line {
            monospaced: about.monospaced,
            ascent: told(face, above),
            descent: told(face, below),
        }
    }

    fn letter(&self, face: &Face, letter: char, wants: bool) -> Letter {
        let Some((first, cell, em)) = self.first(face) else {
            return Letter::default();
        };
        let Some(outline) = self.outline(face, letter, wants) else {
            let about = &first.about;
            let whole = face.pixels != Num::ZERO;
            // Until it is known, as wide as most.
            if cell.is_none() && wants {
                self.guessed.set(true);
            }
            let width = cell.map_or_else(
                || advance(em, about, about.advance, whole),
                |cell| cell.width,
            );
            return Letter {
                advance: told(face, width),
                looks: Looks::Nothing,
                waits: true,
            };
        };
        let looks = match face.pixels {
            Num::ZERO => {
                let shape = outline.fit.shape(&outline.extent);
                shape.map_or(Looks::Nothing, Looks::Path)
            }
            _ => Sums::of(&outline).map_or(Looks::Nothing, |sums| Looks::Mask {
                reach: sums.reach,
                making: sums.making,
            }),
        };
        Letter {
            advance: told(face, outline.advance),
            looks,
            waits: false,
        }
    }
}

impl Outline<'_> {
    fn draw(&self, path: &mut Path) -> bool {
        let done = match &self.source {
            Source::Font(blocks, wish, at) => {
                let Some(pieces) = blocks.pieces(wish.font, wish.block, *at) else {
                    return false;
                };
                self.fit.draw(pieces, path)
            }
            Source::Hollow(pieces) => self.fit.draw(pieces.iter().copied(), path),
        };
        if done.is_err() {
            path.clear();
        }
        done.is_ok()
    }

    /// The picture of a letter.
    fn picture(&self, pen: &mut Pen<'_>, places: &mut [u8]) -> Option<Picture> {
        let sums = Sums::of(self)?;
        let reach = sums.reach;
        if !self.draw(pen.path()) {
            return None;
        }
        let mut cover = alloc::vec![0; usize::try_from(reach.area()).ok()?];
        if sums.fine {
            let area = four_times(&reach);
            let places = places.get_mut(..usize::try_from(area.area()).ok()?)?;
            places.fill(0);
            pen.cover(&FOUR, area, places).ok()?;
            let width = area.width() as usize;
            let rows = cover.chunks_exact_mut(reach.width() as usize);
            for (rows, four) in rows.zip(places.chunks_exact(4 * width)) {
                average(rows, four, width);
            }
            pen.went_over(area.area() + reach.area());
        } else {
            pen.cover(&UPRIGHT, reach, &mut cover).ok()?;
        }
        if HEAVIER != 0 {
            cover.iter_mut().for_each(|c| *c = heavier(*c));
            pen.went_over(reach.area());
        }
        Some(Picture {
            cover,
            width: reach.width(),
            height: reach.height(),
            left: -reach.x0,
            above: -reach.y0,
        })
    }
}

/// The means of 4 by 4 places each, for one row of pixels.
fn average(pixels: &mut [u8], four_rows: &[u8], width: usize) {
    for (x, pixel) in pixels.iter_mut().enumerate() {
        let sum: u32 = (four_rows.chunks_exact(width))
            .filter_map(|row| row.get(4 * x..4 * x + 4))
            .flatten()
            .map(|cover| u32::from(*cover))
            .sum();
        // At most 255 again.
        *pixel = ((sum + 8) / 16) as u8;
    }
}

/// See [`HEAVIER`].
fn heavier(cover: u8) -> u8 {
    let c = u32::from(cover);
    (c + c * (255 - c) * HEAVIER / (255 * 255)).min(255) as u8
}

/// What is known of a picture before it is made.
struct Sums {
    reach: PixelRect,
    making: u64,
    /// Each pixel is covered at 4 by 4 places.
    fine: bool,
}

impl Sums {
    /// None if there is nothing to see.
    fn of(outline: &Outline<'_>) -> Option<Self> {
        let shape: Shape = outline.fit.shape(&outline.extent)?;
        let reach = shape.covers(&UPRIGHT);
        if reach.is_empty() {
            return None;
        }
        let with_places = || {
            let area = four_times(&reach);
            work::making(&shape, &FOUR, &area) + work::going_over(area.area() + reach.area())
        };
        let fine = (outline.extent.overlaps && reach.area() * 16 <= FINE as u64)
            .then(with_places)
            .filter(|making| *making <= MOST);
        let mut making = fine.unwrap_or_else(|| work::making(&shape, &UPRIGHT, &reach));
        if HEAVIER != 0 {
            making += work::going_over(reach.area());
        }
        Some(Self {
            reach,
            making,
            fine: fine.is_some(),
        })
    }
}

/// Of a letter that reaches at most 4 ems of 64 pixels.
fn four_times(reach: &PixelRect) -> PixelRect {
    PixelRect::new(4 * reach.x0, 4 * reach.y0, 4 * reach.x1, 4 * reach.y1)
}

fn hollow_box<'a>(first: &Slot, cell: Option<&Cell>, em: i64, face: &Face) -> Outline<'a> {
    let about = &first.about;
    let pieces = hollow(about);
    let whole = face.pixels != Num::ZERO;
    Outline {
        extent: Extent::of(pieces.iter().copied()),
        source: Source::Hollow(pieces),
        fit: cell.map_or_else(
            || Fit::plain(em, about.units),
            |cell| Fit::centered(em, about.units, about.advance, cell),
        ),
        advance: cell.map_or_else(
            || advance(em, about, about.advance, whole),
            |cell| cell.width,
        ),
    }
}

/// How long an em is: in pixels for a face with pictures, whose letters stand on
/// whole pixels, and else in the document's numbers.
fn em(face: &Face) -> (i64, bool) {
    match face.pixels {
        Num::ZERO => (face.size.raw().max(0).into(), false),
        pixels => (pixels.raw().max(0).into(), true),
    }
}

/// So many units of a font.
fn advance(em: i64, about: &About, units: u16, whole: bool) -> i64 {
    let exact = em * i64::from(units) / i64::from(about.units).max(1);
    match whole {
        true => (exact + 2_048) & !4_095,
        false => exact,
    }
}

/// A length of [`em`]'s kind in the document's numbers.
fn told(face: &Face, length: i64) -> Num {
    let length = match i64::from(face.pixels.raw()) {
        // At most four times 64 pixels, times 2^31.
        pixels @ 1.. => (length * i64::from(face.size.raw()) + pixels / 2) / pixels,
        _ => length,
    };
    Num::from_raw(i32::try_from(length).unwrap_or(i32::MAX))
}

/// The letters of the fonts that there are, and before the first one those of
/// the console.
#[derive(Debug)]
pub struct Text<'a> {
    console: Console<'a>,
    case: Case,
    lately: Lately,
    pictures: Pictures,
    /// Room for the places of one letter ([`FINE`]).
    places: Box<[u8]>,
}

impl<'a> Text<'a> {
    /// Without a font.
    pub fn new(console: Console<'a>) -> Self {
        Self {
            console,
            case: Case::default(),
            lately: Lately::default(),
            pictures: Pictures::default(),
            places: alloc::vec![0; FINE].into(),
        }
    }

    /// These are the fonts from now on. The outlines of those that were there
    /// before stay: **a font's number has to mean the same one** for as long as
    /// this lives. False, and nothing changes, if they aren't within the limits.
    ///
    /// Documents have to look again ([`Letters::now`]).
    pub fn set_fonts(&mut self, fonts: Fonts) -> bool {
        let case = &mut self.case;
        if !fonts.is_sound() {
            return false;
        }
        if case.fonts.as_ref() == Some(&fonts) {
            return true;
        }
        let mut slots = Vec::with_capacity(fonts.list.len());
        let given = case.given;
        for font in &fonts.list {
            let same = |slot: &&Slot| slot.serial == font.serial && slot.about == font.about;
            let number = case.slots.iter().find(same).map(|slot| slot.number);
            let number = number.unwrap_or_else(|| case.number(&slots));
            slots.push(Slot {
                number,
                serial: font.serial,
                about: font.about,
            });
        }
        let stays = |font: u32| {
            let old = case.slots.iter().find(|slot| slot.serial == font);
            old.is_some_and(|old| slots.iter().any(|slot| slot.number == old.number))
        };
        case.blocks.forget_fonts(stays);
        if case.given < given {
            // Pictures of fonts that had the first numbers may still be there.
            self.pictures.clear();
        }
        case.slots = slots;
        case.blocks.set_first(at_once(&fonts));
        case.fonts = Some(fonts);
        case.stand.fonts += 1;
        for wish in case.blocks.first() {
            case.want(*wish);
        }
        true
    }

    /// The next block of letters that is needed and wasn't asked for yet.
    pub fn wish(&mut self) -> Option<Wish> {
        self.case.blocks.next_wish()
    }

    /// The outlines that were wished for, as
    /// [`Block::open`](info::Block::open) reads them, or None if whoever has them
    /// can't be reached. Then the letters are shown as U+FFFD, until
    /// [`Text::try_again`]. Those that aren't sound are too, for good.
    ///
    /// Says whether documents have to look again.
    pub fn answer(&mut self, wish: Wish, octets: Option<Box<[u8]>>) -> bool {
        let mut slots = self.case.slots.iter();
        let Some(slot) = slots.find(|slot| slot.serial == wish.font) else {
            return false;
        };
        let opened = octets.map(|octets| Opened::new(octets, &slot.about));
        self.answer_opened(wish, opened)
    }

    /// The same with outlines that were looked at already, by what the wish's font
    /// says of itself.
    pub fn answer_opened(&mut self, wish: Wish, opened: Option<Opened>) -> bool {
        self.case.has(wish) && self.case.blocks.fulfill(wish) && self.put(wish, opened)
    }

    /// Takes outlines that nobody had to wish for, such as those that come with a
    /// font. Says whether documents have to look again.
    pub fn bring(&mut self, wish: Wish, opened: Opened) -> bool {
        self.case.blocks.fulfill(wish);
        self.case.has(wish) && self.put(wish, Some(opened))
    }

    /// Something is known of a block.
    fn put(&mut self, wish: Wish, opened: Option<Opened>) -> bool {
        let gives_way = |opened| self.case.blocks.has_to_give_way(wish, opened);
        if opened.as_ref().is_some_and(gives_way) {
            // The login and the lock can't be read without these. All others are
            // asked for again.
            let first = self.case.blocks.first().to_vec();
            self.forget(|wish| first.contains(&wish));
        }
        let case = &mut self.case;
        case.blocks.put(wish, opened);
        case.stand.letters += 1;
        case.blocks.arrived(case.stand.letters, wish.block);
        true
    }

    /// Whether somebody asked for letters that aren't here yet, and will be answered.
    pub fn waits(&mut self) -> bool {
        !self.case.blocks.has_all()
    }

    /// Whether widths that were told before may be others now, since letters came
    /// that they were guessed for. It says so once, when nothing is wished for any
    /// more. A monospaced font's never change.
    pub fn widths_came(&mut self) -> bool {
        self.case.blocks.has_all() && self.case.guessed.replace(false)
    }

    /// Whoever has the outlines started anew, and answers nothing that it was
    /// asked before. All wishes come again.
    pub fn ask_again(&mut self) {
        self.case.blocks.ask_again();
    }

    /// Nobody answers: letters that are wished for are shown as U+FFFD until
    /// [`Text::try_again`]. Says whether documents have to look again.
    pub fn give_up(&mut self) -> bool {
        let case = &mut self.case;
        let some = case.blocks.give_up();
        if some {
            case.stand.letters += 1;
            case.blocks.forget_arrivals(case.stand.letters);
        }
        some
    }

    /// Letters that weren't answered or had no room are wished for again. Says
    /// whether documents have to look again.
    pub fn try_again(&mut self) -> bool {
        self.forget(|_| true)
    }

    /// Some letters were refused since there is no room for more outlines.
    pub const fn is_full(&self) -> bool {
        self.case.blocks.is_full()
    }

    /// Forgets the outlines of all letters but these, which
    /// [`Document::letters_used`](aspis_svg::Document::letters_used) tells of
    /// every document. Says whether documents have to look again. **They then ask
    /// for what they still lack, all at once,** so this isn't to be called again
    /// and again in a short time, however full it is.
    pub fn make_room(&mut self, used: &[(Face, u32)]) -> bool {
        let case = &self.case;
        let (replacement, _) = block_of(REPLACEMENT);
        let mut keep: BTreeSet<Wish> = case.blocks.first().iter().copied().collect();
        for (face, block) in used {
            keep.extend(case.slots(face).flat_map(|slot| {
                [*block, replacement].map(|block| Wish {
                    font: slot.serial,
                    block,
                })
            }));
        }
        self.forget(|wish| keep.contains(&wish))
    }

    fn forget(&mut self, keep: impl FnMut(Wish) -> bool) -> bool {
        let some = self.case.blocks.retain(keep);
        if some {
            // A letter that was a U+FFFD may be itself now, or not there.
            self.pictures.clear();
            let case = &mut self.case;
            let mut slots: Vec<Slot> = Vec::with_capacity(case.slots.len());
            for slot in case.slots.clone() {
                let number = case.number(&slots);
                slots.push(Slot { number, ..slot });
            }
            case.slots = slots;
            case.stand.fonts += 1;
        }
        some
    }

    /// About how much of the heap its outlines take, and its pictures.
    pub const fn octets(&self) -> (usize, usize) {
        (self.case.blocks.octets(), self.pictures.octets())
    }

    /// How many pictures it made.
    pub const fn made(&self) -> u64 {
        self.pictures.made
    }
}

impl Case {
    /// Whether the font of these letters is there.
    fn has(&self, wish: Wish) -> bool {
        self.slots.iter().any(|slot| slot.serial == wish.font)
    }

    fn want(&self, wish: Wish) {
        // To look for a letter is to wish for it.
        self.blocks.find(wish.font, wish.block, 0, true);
    }
}

/// Printable ASCII and U+FFFD of `monospace`, regular and bold: what everybody
/// needs. If one font has both weights it comes twice.
pub(crate) fn at_once(fonts: &Fonts) -> impl Iterator<Item = Wish> {
    let first = AT_ONCE.map(|weight| {
        let chain = fonts.chain(Want {
            names: core::iter::empty(),
            generic: info::Generic::Mono,
            weight,
        });
        let font = chain.fonts().next()?;
        fonts.list.get(font).map(|font| font.serial)
    });
    let blocks = || ASCII.chain([block_of(REPLACEMENT).0]);
    (first.into_iter().flatten())
        .flat_map(move |font| blocks().map(move |block| Wish { font, block }))
}

/// The console's face that a face of ours has its letters from.
fn consoles(face: &Face) -> Face {
    let [_, size, ..] = face.number;
    Face {
        number: [size, 0, 0, 0, 0, 0, 0, 0],
        ..*face
    }
}

impl Text<'_> {
    /// Before the first font: the console's letters in the cells that it will
    /// have. The size is the largest whose cell fits, or the smallest.
    fn to_come(&self, size: Num, pixels: Num) -> Face {
        let face = |n: u16| Face {
            number: [TO_COME, n, 0, 0, 0, 0, 0, 0],
            size,
            pixels,
        };
        let cell = Cell::to_come(pixels.raw().into());
        let fits = |n: &u16| {
            let (its, wide) = self.console_cell(&face(*n));
            let high = i64::from(its.ascent.raw()) + i64::from(its.descent.raw());
            wide <= cell.width && high <= cell.above + cell.below
        };
        let high = |n: &u16| self.console_cell(&face(*n)).0.ascent;
        let largest = (0..3).filter(fits).max_by_key(high);
        face(largest.or_else(|| (0..3).min_by_key(high)).unwrap_or(0))
    }

    fn console_cell(&self, face: &Face) -> (Line, i64) {
        let face = consoles(face);
        let letter = self.console.letter(face, ' ');
        (self.console.line(face), letter.advance.raw().into())
    }

    /// How far the console's cell is moved to lie in the middle of the one to
    /// come, in pixels to the right and down.
    fn moved(&self, face: &Face) -> (i32, i32) {
        let cell = Cell::to_come(face.pixels.raw().into());
        let (its, wide) = self.console_cell(face);
        let (above, below) = (i64::from(its.ascent.raw()), i64::from(its.descent.raw()));
        let pixels = |v: i64| (v >> 12) as i32;
        let down = (cell.above + cell.below - above - below) >> 1;
        (
            pixels((cell.width - wide) >> 1),
            pixels(down + above - cell.above),
        )
    }
}

impl Letters for Text<'_> {
    fn now(&self) -> Stand {
        self.case.stand
    }

    fn came(&self, since: Stand) -> Came {
        self.case.blocks.came(since)
    }

    fn face(&self, ask: &Ask<'_>) -> Face {
        let generic = match ask.generic {
            Generic::Mono => info::Generic::Mono,
            Generic::Sans => info::Generic::Sans,
            Generic::Console => {
                let mut face = self.console.face(ask);
                let [size, ..] = face.number;
                face.number = [CONSOLE, size, 0, 0, 0, 0, 0, 0];
                return face;
            }
        };
        let size = Num::from_raw(ask.size.raw().max(0));
        let pixels = |scale: Factor| {
            let pixels = (i64::from(size.raw()) * i64::from(scale.raw()) + (1 << 15)) >> 16;
            i32::try_from(pixels).unwrap_or(i32::MAX)
        };
        let chain = self.case.fonts.as_ref().map(|fonts| {
            fonts.chain(Want {
                names: ask.names(),
                generic,
                weight: ask.weight,
            })
        });
        let mut number = [0; 8];
        let fonts = chain.iter().flat_map(info::Chain::fonts);
        let slots = fonts.filter_map(|place| self.case.slots.get(place));
        for (place, slot) in number.iter_mut().zip(slots) {
            *place = slot.number;
        }
        if number == [0; 8] {
            // Without a size there is nothing to see, and it needs no pictures.
            let pixels = ask.scale.map_or(size.raw(), pixels);
            return self.to_come(size, Num::from_raw(pixels));
        }
        let pictures = |pixels: &i32| {
            (PIXELS.start() * Num::ONE.raw()..=PIXELS.end() * Num::ONE.raw()).contains(pixels)
        };
        Face {
            number,
            size,
            pixels: Num::from_raw(ask.scale.map(pixels).filter(pictures).unwrap_or(0)),
        }
    }

    fn line(&self, face: Face) -> Line {
        match face.number {
            [CONSOLE, ..] => self.console.line(consoles(&face)),
            [TO_COME, ..] => {
                let cell = Cell::to_come(face.pixels.raw().into());
                Line {
                    monospaced: true,
                    ascent: told(&face, cell.above),
                    descent: told(&face, cell.below),
                }
            }
            _ => self.case.line(&face),
        }
    }

    fn letter(&self, face: Face, letter: char) -> Letter {
        match face.number {
            [CONSOLE, ..] => self.console.letter(consoles(&face), letter),
            [TO_COME, ..] => {
                if face.pixels == Num::ZERO || face.size == Num::ZERO {
                    return Letter::default();
                }
                let mut its = self.console.letter(consoles(&face), letter);
                let cell = Cell::to_come(face.pixels.raw().into());
                its.advance = told(&face, cell.width);
                if let Looks::Mask { reach, .. } = &mut its.looks {
                    let (x, y) = self.moved(&face);
                    *reach = PixelRect::new(reach.x0 + x, reach.y0 + y, reach.x1 + x, reach.y1 + y);
                }
                its
            }
            _ => self.lately.get(&face, letter, self.case.stand, || {
                self.case.letter(&face, letter, true)
            }),
        }
    }

    fn making(&self, face: Face, block: u32) -> Making {
        let mut all = Making::default();
        let [first, ..] = face.number;
        if first < FIRST {
            return all;
        }
        let letters = block * info::BLOCK..(block + 1) * info::BLOCK;
        for letter in letters.filter_map(char::from_u32) {
            if let Looks::Mask { reach, making } = self.case.letter(&face, letter, false).looks {
                all.work = all.work.saturating_add(making);
                let octets = u32::try_from(reach.area()).unwrap_or(u32::MAX);
                all.octets = all.octets.saturating_add(octets);
            }
        }
        all
    }
}

impl Glyphs for Text<'_> {
    fn glyph(&mut self, face: Face, letter: char, pen: &mut Pen<'_>) -> Option<Glyph<'_>> {
        match face.number {
            [CONSOLE, ..] => return self.console.glyph(consoles(&face), letter, pen),
            [TO_COME, ..] => {
                if face.pixels == Num::ZERO || face.size == Num::ZERO {
                    return None;
                }
                let (x, y) = self.moved(&face);
                let mut glyph = self.console.glyph(consoles(&face), letter, pen)?;
                glyph.left -= x;
                glyph.above -= y;
                return Some(glyph);
            }
            _ => {}
        }
        if face.pixels == Num::ZERO {
            return None;
        }
        let (case, places) = (&self.case, &mut self.places);
        let picture = self.pictures.get(&face, letter, || {
            (case.outline(&face, letter, false)?).picture(pen, places)
        });
        picture?.glyph()
    }

    fn outline(&mut self, face: Face, letter: char, path: &mut Path) -> bool {
        let [first, ..] = face.number;
        if first < FIRST || face.pixels != Num::ZERO {
            return false;
        }
        let outline = self.case.outline(&face, letter, false);
        outline.is_some_and(|outline| {
            outline.fit.shape(&outline.extent).is_some() && outline.draw(path)
        })
    }
}
