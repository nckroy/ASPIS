// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The document, and how a batch changes it: as a whole or not at all.

use alloc::{boxed::Box, vec::Vec};

use aspis_raster::{Num, PixelRect, Transform};

use crate::{
    Attribute, Batch, Bound, FontFamily, Handle, Kind, Letters, Name, Op, Problem, ROOT, Refused,
    Style, Width,
    damage::Damage,
    faces::{Faces, Lists, scale_of},
    limits::{ELEMENTS, FACES, LEVELS, MOVED, PIECES, STYLED, TEXT, TEXT_OF_ONE, WORK},
    memory::{Meter, block},
    octets::packed,
    paint::Repaint,
    props::{Props, Value, classes},
    refused::Fault,
    scroll::{Moved, TALLIES, Tally},
    shape::{count_kept, count_path, count_points},
    style::{Sheet, classes_octets},
    table::{NONE, Node, Own, SAME, Slot, Table, dirty},
    text::{Ask, Face, Letter, Line},
    work,
};

/// A size in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

impl Size {
    /// The largest side, as the drawing library has it.
    const MOST: u32 = aspis_raster::MAX_SIDE;

    fn within(self) -> Self {
        Self {
            width: self.width.min(Self::MOST),
            height: self.height.min(Self::MOST),
        }
    }

    pub(crate) fn pixels(self) -> PixelRect {
        PixelRect::sized(0, 0, self.width, self.height)
    }
}

/// What a batch costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Price {
    /// The whole document's octets once the batch is kept, as
    /// [`Document::octets`] then says.
    pub octets: usize,
    /// The work to draw the whole document then, in units
    /// ([`work`](crate::work)).
    pub work: u64,
    /// The steps that it took to come this far: a look at an element, at a
    /// rule, at some letters. Each takes a bounded time.
    pub steps: u64,
}

/// How much there is of what has a limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    elements: usize,
    text: usize,
    pieces: usize,
}

/// The parts of an element that a batch replaces.
#[derive(Clone, Copy)]
enum Part {
    Props,
    Content,
    Classes,
}

/// One step of the way back from a batch.
pub(crate) enum Back {
    Created(Slot),
    /// Where an element was: in whom, and before whom.
    Moved(Slot, Slot, Slot),
    /// The same for one that was taken away. It is out of the index, with all
    /// below, and still in the table.
    Removed(Slot, Slot, Slot),
    // What an element had before the batch changed it first.
    Props(Slot, Props),
    Content(Slot, Box<[u8]>),
    Classes(Slot, Box<[u32]>),
    /// The style sheet before the batch.
    Sheet(Sheet),
    /// The lists of families before it.
    Families(Lists),
}

/// One SVG document: a tree of elements, and what is worked out of it.
///
/// **A batch is done as a whole or not at all.** [`Document::prepare`] does it
/// and says what it costs. Then it is kept, or everything is as it was.
///
/// **No client can make it slow or large.** Its memory is counted before it is
/// taken. The time that a batch takes grows with the batch and with the
/// document, never with one times the other: styles, places, boxes and costs
/// are worked out once, when all operations are done, and only for what they
/// touched. [`limits`](crate::limits) has the numbers.
///
/// **What a batch takes doesn't follow from its length.** One operation on the
/// root may have all styles worked out again, or all letters counted again, up
/// to some 4 ms on the development machine, and nothing stops it on the way. So
/// whoever serves clients charges them for [`Price::steps`], and for those of
/// refused batches by [`Document::steps`].
pub struct Document {
    pub(crate) size: Size,
    /// It may have elements that show surfaces.
    shows: bool,
    pub(crate) table: Table,
    pub(crate) root: Slot,
    pub(crate) sheet: Sheet,
    pub(crate) faces: Box<Faces>,
    meter: Meter,
    counts: Counts,
    /// The way back from the batch in progress. Empty between two.
    back: Vec<Back>,
    sheet_saved: bool,
    families_saved: bool,
    /// The lists of families are others since all was worked out.
    other_lists: bool,
    /// Elements that moves of this batch took along.
    moved: usize,
    /// What is to be drawn again, all of it on the screen.
    damage: Damage,
    /// The drawing in progress, until something changes.
    pub(crate) repaint: Option<Repaint>,
    /// What the batch in progress changes there.
    pub(crate) fresh: Damage,
    /// Another way to the same picture, if there is one that is less work
    /// ([`scroll`](crate::scroll)).
    pub(crate) scroll: Option<Moved>,
    /// Counts what was worked out, so that an element's fate is known to be from
    /// now. It begins with 1.
    pub(crate) batch: u64,
    /// What the batch in progress did: how far elements went, how many got only
    /// another text, and the pixels of those that went from their place in the
    /// tree.
    pub(crate) tallies: [Tally; TALLIES],
    pub(crate) rewritten: u32,
    pub(crate) gone: Damage,
    /// It takes more work than a document may, as after a new size.
    pub(crate) dear: bool,
}

impl Document {
    /// An empty document. Only the `root` document of a screen may have
    /// elements that show surfaces. A side over 16,384 pixels is cut to that.
    pub fn new(size: Size, root: bool) -> Self {
        let mut meter = Meter::new(size_of::<Self>() + Table::OCTETS + block(size_of::<Faces>()));
        let mut table = Table::new();
        // Nothing is over a limit yet, and there is room without an end.
        let slot = table.make(ROOT, Kind::Svg, &mut meter).unwrap_or(NONE);
        table.at(slot).dirty = dirty::ALL;
        let mut document = Self {
            size: size.within(),
            shows: root,
            table,
            root: slot,
            sheet: Sheet::default(),
            faces: Box::new(Faces::new()),
            meter,
            counts: Counts::default(),
            back: Vec::new(),
            sheet_saved: false,
            families_saved: false,
            other_lists: false,
            moved: 0,
            damage: Damage::NONE,
            repaint: None,
            fresh: Damage::NONE,
            scroll: None,
            batch: 0,
            tallies: [Tally::default(); TALLIES],
            rewritten: 0,
            gone: Damage::NONE,
            dear: false,
        };
        document.settle(&Nobody);
        document.all_again();
        document
    }

    pub const fn size(&self) -> Size {
        self.size
    }

    /// Gives it another size. That may take its work past the limit. Then it
    /// is drawn all the same, and only a batch that makes it dearer is
    /// refused. All of it is to be drawn again.
    ///
    /// A text that had no place, since a number was too large, may get one now.
    /// So the letters are needed here too.
    pub fn resize(&mut self, size: Size, letters: &dyn Letters) {
        self.refresh(letters);
        self.size = size.within();
        self.table.mark(self.root, dirty::PLACES);
        self.settle(letters);
        self.hold();
        self.all_again();
    }

    /// The letters may be others than those that the document was worked out
    /// with. Measures and prices all text again that has other ones now, and
    /// answers whether anything is to be drawn again because of that. A drawing
    /// in progress is dropped then.
    ///
    /// **Whoever draws calls it before each drawing and before it goes on with
    /// one,** and whoever has the letters changes them in between. It costs
    /// nothing if nothing is different, and little if what came isn't in it. A batch and a new size do it by
    /// themselves.
    ///
    /// The document may take more work than its limit then ([`Document::resize`]).
    /// Its picture is the one that it had if the letters had been there from the
    /// start.
    pub fn refresh(&mut self, letters: &dyn Letters) -> bool {
        let now = letters.now();
        if now == self.faces.stand {
            return false;
        }
        let fonts = now.fonts != self.faces.stand.fonts;
        let looks = self.faces.again(fonts, letters);
        let faces = &self.faces;
        let mut stays = false;
        let found = looks
            && self.table.texts_again(self.root, |node| {
                let Own::Run(run) = &node.own else {
                    return false;
                };
                let Some(place) = &node.place else {
                    stays |= run.waits;
                    return false;
                };
                let face = || faces.look(&node.style, scale_of(place), letters).face;
                let other = run.waits || fonts && face() != run.face;
                if other {
                    (node.recount, node.whole) = (true, true);
                }
                other
            });
        if looks && !stays {
            self.faces.wait_anew();
        }
        if found {
            self.settle(letters);
            self.hold();
        }
        self.dear = self.work() > WORK;
        let fresh = core::mem::replace(&mut self.fresh, Damage::NONE);
        if fresh.is_empty() {
            return false;
        }
        self.repaint = None;
        self.damage.add_all(&fresh);
        if let Some(waits) = &mut self.scroll {
            waits.rest.add_all(&fresh);
        }
        true
    }

    /// What was worked out is kept.
    pub(crate) fn hold(&mut self) {
        let used = self.table.get(self.root).cost_all.used;
        self.faces.hold(used);
    }

    fn all_again(&mut self) {
        self.fresh = Damage::NONE;
        self.gone = Damage::NONE;
        self.repaint = None;
        self.scroll = None;
        self.dear = self.work() > WORK;
        self.damage = Damage::of(self.size.pixels());
    }

    /// Nothing is to be drawn any more.
    pub(crate) const fn all_drawn(&mut self) {
        self.damage = Damage::NONE;
        self.scroll = None;
    }

    /// The pixels that are to be drawn again. Those of a new document are all.
    /// Where some of them only moved, [`Document::begin`] says so.
    pub const fn damage(&self) -> &Damage {
        &self.damage
    }

    /// The batch in progress changes some pixels.
    pub(crate) fn changes(&mut self, pixels: PixelRect) {
        self.fresh.add(pixels.intersect(&self.size.pixels()));
    }

    /// Says that pixels have to be drawn again though the document is the
    /// same, such as those of a surface that has another picture now. Like any
    /// change it drops a drawing in progress.
    pub fn redraw(&mut self, pixels: PixelRect) {
        self.repaint = None;
        let pixels = pixels.intersect(&self.size.pixels());
        self.damage.add(pixels);
        if let Some(moved) = &mut self.scroll {
            moved.lacks(&pixels);
        }
    }

    /// All that it holds, in octets: at least what it has of the heap.
    pub const fn octets(&self) -> usize {
        self.meter.held()
    }

    /// The work to draw it from nothing, in units ([`work`](crate::work)).
    pub fn work(&self) -> u64 {
        let ground = work::rows(&self.size.pixels(), work::PLAIN);
        let cost = &self.table.get(self.root).cost_all;
        let letters = self.faces.making(cost);
        work::units(ground.saturating_add(cost.work).saturating_add(letters))
    }

    /// Every step that it took so far, as [`Price::steps`] counts them.
    pub const fn steps(&self) -> u64 {
        self.table.steps
    }

    /// How many different families, sizes, weights and scales its text has.
    fn faces_used(&self) -> usize {
        self.table.get(self.root).cost_all.used.faces()
    }

    /// Which blocks of 32 letters its pictures are of, for whoever keeps
    /// outlines and needs room. It doesn't tell all of a document that has very
    /// many, nor letters without pictures.
    pub fn letters_used(&self, tell: &mut dyn FnMut(Face, u32)) {
        self.faces.tell(tell);
    }

    /// How many elements it has, those that lie nowhere too, without the
    /// root.
    pub const fn elements(&self) -> usize {
        self.counts.elements
    }

    /// Does what a batch says, and tells what that costs. Until the answer is
    /// kept nothing is decided: [`Prepared::keep`] is the end of it, and
    /// dropping it takes all of it back.
    ///
    /// The document takes at most `room` octets at any moment, with what it
    /// needs for the way back. While a batch is prepared both what it replaces
    /// and what it brings are there. So a caller who has a limit for what a
    /// document may keep gives some more here, and then looks at the price. If
    /// the document takes more than `room` already, a batch that asks for no
    /// memory is still done.
    pub fn prepare<'d, B: Batch + ?Sized>(
        &'d mut self,
        batch: &B,
        room: usize,
        letters: &'d dyn Letters,
    ) -> Result<Prepared<'d>, Refused> {
        let mut prepared = Prepared {
            counts: self.counts,
            octets: self.octets(),
            document: self,
            letters,
            price: Price {
                octets: 0,
                work: 0,
                steps: 0,
            },
            kept: false,
        };
        // When it is refused, dropping it takes all back.
        prepared.go(batch, room)?;
        Ok(prepared)
    }

    // ---- One operation ---------------------------------------------------

    fn apply(&mut self, op: Op<'_>) -> Result<(), Fault> {
        match op {
            Op::Create { element, kind } => self.create(element, kind),
            Op::Set { element, value } => self.set(element, value),
            Op::Unset { element, name } => self.unset(element, name),
            Op::Text { element, text } => self.text(element, text),
            Op::Insert {
                element,
                into,
                before,
            } => self.insert(element, into, before),
            Op::Remove { element } => self.remove(element),
            Op::Sheet(rules) => {
                self.room_to_note()?;
                let meter = &mut self.meter;
                let sheet = Sheet::new(rules, |octets| meter.take(octets))?;
                let old = core::mem::replace(&mut self.sheet, sheet);
                if core::mem::replace(&mut self.sheet_saved, true) {
                    self.meter.give(old.octets());
                } else {
                    self.back.push(Back::Sheet(old));
                }
                self.table.steps += self.sheet.len() as u64;
                self.table.mark(self.root, dirty::STYLES);
                Ok(())
            }
            Op::Families(lists) => {
                self.room_to_note()?;
                let meter = &mut self.meter;
                let lists = Lists::new(lists, |octets| meter.take(octets))?;
                let old = self.faces.set_lists(lists);
                if core::mem::replace(&mut self.families_saved, true) {
                    self.meter.give(old.octets());
                } else {
                    self.back.push(Back::Families(old));
                }
                self.other_lists = true;
                Ok(())
            }
        }
    }

    /// Texts in families from a list may have other letters now, if there are
    /// other lists.
    pub(crate) fn other_families(&mut self) {
        if !core::mem::take(&mut self.other_lists) {
            return;
        }
        self.table.texts_again(self.root, |node| {
            // One whose style changes too is counted again because of that.
            let list = matches!(node.style.font_family, FontFamily::List(_));
            if list {
                (node.recount, node.whole) = (true, true);
            }
            list
        });
    }

    fn create(&mut self, handle: Handle, kind: Kind) -> Result<(), Fault> {
        if self.table.find(handle).is_some() {
            return Err(Problem::ElementExists.into());
        }
        if kind == Kind::Svg || kind == Kind::Surface && !self.shows {
            return Err(Problem::NotAllowed.into());
        }
        if self.counts.elements >= ELEMENTS {
            return Err(Fault::Over(Bound::Elements, ELEMENTS));
        }
        self.room_to_note()?;
        let slot = self.table.make(handle, kind, &mut self.meter)?;
        let node = self.table.at(slot);
        node.new = true;
        node.dirty = dirty::ALL;
        self.counts.elements += 1;
        self.back.push(Back::Created(slot));
        Ok(())
    }

    fn found(&mut self, handle: Handle) -> Result<Slot, Fault> {
        self.table.find(handle).ok_or(Problem::NoSuchElement.into())
    }

    fn set(&mut self, handle: Handle, to: Attribute<'_>) -> Result<(), Fault> {
        let slot = self.found(handle)?;
        let name = to.name();
        if !self.table.get(slot).kind.has(name) {
            return Err(Problem::NotAllowed.into());
        }
        match to {
            Attribute::Points(points) => {
                let pieces = count_points(points)?;
                self.set_content(slot, pieces, |room| packed(points, room))
            }
            Attribute::Path(segments) => {
                let pieces = count_path(segments)?;
                self.set_content(slot, pieces, |room| packed(segments, room))
            }
            Attribute::Class(all) => self.set_classes(slot, classes_octets(all)?, || classes(all)),
            _ => {
                let value = Value::of(&to)?;
                self.room_to_note()?;
                let props = &self.table.get(slot).props;
                self.meter.take(block(props.octets_with(name, &value)))?;
                let props = props.with(name, &value);
                self.replace_props(slot, props);
                self.table.mark(slot, touches(name));
                Ok(())
            }
        }
    }

    fn unset(&mut self, handle: Handle, name: Name) -> Result<(), Fault> {
        let slot = self.found(handle)?;
        let node = self.table.get(slot);
        if !node.kind.has(name) {
            return Err(Problem::NotAllowed.into());
        }
        match name {
            Name::Points | Name::Path => self.set_content(slot, 0, |_| Ok(Box::default())),
            Name::Class => self.set_classes(slot, 0, Box::default),
            _ if node.props.get(name).is_none() => Ok(()),
            _ => {
                self.room_to_note()?;
                let props = &self.table.get(slot).props;
                // Less than there is, but for a moment both are there.
                self.meter.take(block(props.octets()))?;
                let without = props.without(name);
                let less = block(props.octets()) - block(without.octets());
                self.meter.give(less);
                self.replace_props(slot, without);
                self.table.mark(slot, touches(name));
                Ok(())
            }
        }
    }

    fn text(&mut self, handle: Handle, text: &str) -> Result<(), Fault> {
        let slot = self.found(handle)?;
        let node = self.table.get(slot);
        if !node.kind.has_text() {
            return Err(Problem::NotAllowed.into());
        }
        if text.len() > TEXT_OF_ONE {
            return Err(Fault::Over(Bound::Text, TEXT_OF_ONE));
        }
        let sum = self.counts.text - node.content.len() + text.len();
        if sum > TEXT {
            return Err(Fault::Over(Bound::Text, TEXT));
        }
        self.room_to_note()?;
        self.meter.take(block(text.len()))?;
        let same = common_start(&self.table.get(slot).content, text);
        self.replace_content(slot, text.as_bytes().into());
        self.counts.text = sum;
        let node = self.table.at(slot);
        node.recount = true;
        node.same = node.same.min(same);
        self.table.mark(slot, dirty::SHAPE);
        Ok(())
    }

    fn insert(
        &mut self,
        handle: Handle,
        into: Handle,
        before: Option<Handle>,
    ) -> Result<(), Fault> {
        let (slot, parent) = (self.found(handle)?, self.found(into)?);
        let after = before.map_or(Ok(NONE), |before| self.found(before))?;
        let node = self.table.get(slot);
        if slot == self.root
            || !self.table.get(parent).kind.takes(node.kind)
            || after != NONE && (after == slot || self.table.get(after).parent != parent)
        {
            return Err(Problem::NotAllowed.into());
        }
        let has_children = node.first != NONE;
        let level = self.level(parent, slot)? + 1;
        if level > LEVELS {
            return Err(Fault::Over(Bound::Levels, LEVELS));
        }
        // What lies in it fits where it was, and so anywhere that is no
        // deeper.
        if has_children && level > self.level(slot, NONE)? {
            self.fits_from(slot, level)?;
        }
        self.room_to_note()?;
        let (was_in, was_before) = self.detach(slot);
        self.table.attach(slot, parent, after);
        self.back.push(Back::Moved(slot, was_in, was_before));
        if was_in != NONE {
            self.table.mark(was_in, dirty::SUM);
        }
        self.table.mark(slot, dirty::ALL | dirty::MOVED);
        Ok(())
    }

    /// Takes an element out of its parent. Its pixels are to be drawn again,
    /// with those of all that lies in it. (One that lay nowhere has none, or
    /// those that it had when it was seen last.)
    fn detach(&mut self, slot: Slot) -> (Slot, Slot) {
        let covers = self.table.get(slot).covers_all;
        self.changes(covers);
        self.gone.add(covers.intersect(&self.size.pixels()));
        self.table.detach(slot)
    }

    /// At which level an element lies: the root at 0, what lies in it at 1,
    /// and what lies nowhere at 1 too. It mustn't lie in `other`, nor be it.
    fn level(&mut self, slot: Slot, other: Slot) -> Result<usize, Fault> {
        let (mut at, mut level) = (slot, 1);
        loop {
            self.table.steps += 1;
            if at == other {
                return Err(Problem::Loop.into());
            }
            if at == self.root {
                return Ok(level - 1);
            }
            at = self.table.get(at).parent;
            if at == NONE {
                return Ok(level);
            }
            level += 1;
        }
    }

    /// Whether all that lies in an element has room below, when that is at
    /// `level`.
    fn fits_from(&mut self, slot: Slot, level: usize) -> Result<(), Fault> {
        // Levels may be over the limit by one before that is seen.
        let mut at_level = level as i32;
        let mut at = slot;
        loop {
            let (next, by) = self.table.next(slot, at, true);
            if next == NONE {
                return Ok(());
            }
            self.moved += 1;
            self.table.steps += 1;
            if self.moved > MOVED {
                return Err(Fault::Over(Bound::Moved, MOVED));
            }
            at_level += by;
            if at_level > LEVELS as i32 {
                return Err(Fault::Over(Bound::Levels, LEVELS));
            }
            at = next;
        }
    }

    fn remove(&mut self, handle: Handle) -> Result<(), Fault> {
        let slot = self.found(handle)?;
        if slot == self.root {
            return Err(Problem::NotAllowed.into());
        }
        self.room_to_note()?;
        let (was_in, was_before) = self.detach(slot);
        let mut at = slot;
        while at != NONE {
            self.table.steps += 1;
            self.table.unindex(at);
            let node = self.table.get(at);
            self.counts.elements -= 1;
            if node.kind.has_text() {
                self.counts.text -= node.content.len();
            } else {
                self.counts.pieces -= count_kept(node.kind, &node.content);
            }
            (at, _) = self.table.next(slot, at, true);
        }
        self.back.push(Back::Removed(slot, was_in, was_before));
        if was_in != NONE {
            self.table.mark(was_in, dirty::SUM);
        }
        Ok(())
    }

    // ---- Parts of an element ---------------------------------------------

    fn set_content(
        &mut self,
        slot: Slot,
        pieces: usize,
        make: impl FnOnce(&mut dyn FnMut(usize) -> Result<(), Fault>) -> Result<Box<[u8]>, Fault>,
    ) -> Result<(), Fault> {
        let node = self.table.get(slot);
        let sum = self.counts.pieces - count_kept(node.kind, &node.content) + pieces;
        if sum > PIECES {
            return Err(Fault::Over(Bound::Pieces, PIECES));
        }
        self.room_to_note()?;
        let meter = &mut self.meter;
        let content = make(&mut |octets| meter.take(block(octets)))?;
        self.replace_content(slot, content);
        self.counts.pieces = sum;
        self.table.mark(slot, dirty::SHAPE);
        Ok(())
    }

    fn set_classes(
        &mut self,
        slot: Slot,
        octets: usize,
        make: impl FnOnce() -> Box<[u32]>,
    ) -> Result<(), Fault> {
        self.room_to_note()?;
        self.meter.take(octets)?;
        let classes = make();
        // One that was there twice is kept once.
        self.meter
            .give(octets - block(size_of_val::<[u32]>(&classes)));
        let old = core::mem::replace(&mut self.table.at(slot).classes, classes);
        if self.is_saved(slot, Part::Classes) {
            self.meter.give(block(size_of_val::<[u32]>(&old)));
        } else {
            self.back.push(Back::Classes(slot, old));
        }
        self.table.mark(slot, dirty::STYLE);
        Ok(())
    }

    /// Whether the way back has a part already or doesn't need it. From now
    /// on it does.
    fn is_saved(&mut self, slot: Slot, part: Part) -> bool {
        let node = self.table.at(slot);
        let [props, content, classes] = &mut node.saved;
        let saved = match part {
            Part::Props => props,
            Part::Content => content,
            Part::Classes => classes,
        };
        core::mem::replace(saved, true) || node.new
    }

    /// The memory of the new ones is counted already.
    fn replace_props(&mut self, slot: Slot, props: Props) {
        let old = core::mem::replace(&mut self.table.at(slot).props, props);
        if self.is_saved(slot, Part::Props) {
            self.meter.give(block(old.octets()));
        } else {
            self.back.push(Back::Props(slot, old));
        }
    }

    fn replace_content(&mut self, slot: Slot, content: Box<[u8]>) {
        self.table.steps += (content.len() / 16) as u64;
        let old = core::mem::replace(&mut self.table.at(slot).content, content);
        if self.is_saved(slot, Part::Content) {
            self.meter.give(block(old.len()));
        } else {
            self.back.push(Back::Content(slot, old));
        }
    }

    /// Makes room for one more step of the way back, before anything changes.
    fn room_to_note(&mut self) -> Result<(), Fault> {
        let has = self.back.capacity();
        if self.back.len() == has {
            let more = has.max(8);
            self.meter.take(back_octets(has + more))?;
            self.back.reserve_exact(more);
            self.meter.give(back_octets(has));
        }
        Ok(())
    }

    // ---- The end of a batch ----------------------------------------------

    /// What will be given back when the batch is kept.
    fn leaving(&mut self) -> usize {
        let mut octets = back_octets(self.back.capacity());
        for back in &self.back {
            octets += match back {
                Back::Created(_) | Back::Moved(..) => 0,
                Back::Removed(slot, ..) => {
                    let (mut at, mut octets) = (*slot, 0);
                    while at != NONE {
                        self.table.steps += 1;
                        octets += self.table.leaves(at);
                        (at, _) = self.table.next(*slot, at, true);
                    }
                    octets
                }
                Back::Props(_, old) => block(old.octets()),
                Back::Content(_, old) => block(old.len()),
                Back::Classes(_, old) => block(size_of_val::<[u32]>(old)),
                Back::Sheet(old) => old.octets(),
                Back::Families(old) => old.octets(),
            };
        }
        octets
    }

    fn keep(&mut self) {
        let back = self.end();
        for back in &back {
            if let Back::Created(slot)
            | Back::Props(slot, _)
            | Back::Content(slot, _)
            | Back::Classes(slot, _) = back
            {
                let node = self.table.at(*slot);
                (node.new, node.saved) = (false, [false; 3]);
            }
        }
        self.hold();
        let fresh = core::mem::replace(&mut self.fresh, Damage::NONE);
        self.scrolls(&back, &fresh);
        self.gone = Damage::NONE;
        self.damage.add_all(&fresh);
        self.repaint = None;
        self.meter.give(back_octets(back.capacity()));
        for back in back {
            match back {
                Back::Created(_) | Back::Moved(..) => {}
                Back::Removed(slot, ..) => self.free_all(slot),
                Back::Props(_, old) => self.meter.give(block(old.octets())),
                Back::Content(_, old) => self.meter.give(block(old.len())),
                Back::Classes(_, old) => self.meter.give(block(size_of_val::<[u32]>(&old))),
                Back::Sheet(old) => self.meter.give(old.octets()),
                Back::Families(old) => self.meter.give(old.octets()),
            }
        }
    }

    /// Gives back the slots of an element and of all below, the lowest first.
    fn free_all(&mut self, slot: Slot) {
        let mut at = slot;
        loop {
            self.table.steps += 1;
            let node = self.table.get(at);
            if node.first != NONE {
                at = node.first;
                continue;
            }
            let (parent, after) = (node.parent, node.after);
            self.table.free(at, &mut self.meter);
            if at == slot {
                return;
            }
            if after == NONE {
                self.table.at(parent).first = NONE;
                at = parent;
            } else {
                at = after;
            }
        }
    }

    /// Takes a batch back, its last operation first.
    fn undo(&mut self, counts: Counts, octets: usize, letters: &dyn Letters) {
        let mut back = self.end();
        let has = back.capacity();
        self.table.nobody_leaves();
        const AGAIN: u8 = dirty::STYLE | dirty::PLACES | dirty::SHAPE;
        while let Some(back) = back.pop() {
            self.table.steps += 1;
            match back {
                Back::Created(slot) => {
                    self.table.unindex(slot);
                    self.table.free(slot, &mut self.meter);
                }
                Back::Moved(slot, parent, after) => {
                    let (from, _) = self.table.detach(slot);
                    self.table.mark(from, dirty::SUM);
                    self.back_into(slot, parent, after);
                }
                Back::Removed(slot, parent, after) => {
                    let mut at = slot;
                    while at != NONE {
                        self.table.index(at);
                        (at, _) = self.table.next(slot, at, true);
                    }
                    self.back_into(slot, parent, after);
                }
                Back::Props(slot, old) => {
                    let node = self.table.at(slot);
                    node.saved = [false; 3];
                    let new = core::mem::replace(&mut node.props, old);
                    self.meter.give(block(new.octets()));
                    self.table.mark(slot, AGAIN);
                }
                Back::Content(slot, old) => {
                    let node = self.table.at(slot);
                    node.saved = [false; 3];
                    node.recount = true;
                    let new = core::mem::replace(&mut node.content, old);
                    self.meter.give(block(new.len()));
                    self.table.mark(slot, AGAIN);
                }
                Back::Classes(slot, old) => {
                    let node = self.table.at(slot);
                    node.saved = [false; 3];
                    let new = core::mem::replace(&mut node.classes, old);
                    self.meter.give(block(size_of_val::<[u32]>(&new)));
                    self.table.mark(slot, AGAIN);
                }
                Back::Sheet(old) => {
                    let new = core::mem::replace(&mut self.sheet, old);
                    self.meter.give(new.octets());
                    self.table.mark(self.root, dirty::STYLES);
                }
                Back::Families(old) => {
                    let new = self.faces.lists_back(old);
                    self.meter.give(new.octets());
                    self.other_lists = true;
                }
            }
        }
        self.meter.give(back_octets(has));
        self.counts = counts;
        debug_assert_eq!(self.octets(), octets);
        // Everything here was fine before, and looks as it did.
        self.settle(letters);
        self.hold();
        self.fresh = Damage::NONE;
        self.gone = Damage::NONE;
    }

    fn back_into(&mut self, slot: Slot, parent: Slot, after: Slot) {
        if parent != NONE {
            self.table.attach(slot, parent, after);
        }
        // Its texts find their faces again.
        self.table.mark(slot, dirty::ALL | dirty::MOVED);
    }

    /// The batch is over: its way back, and nothing in progress.
    fn end(&mut self) -> Vec<Back> {
        self.meter.allow(usize::MAX);
        self.moved = 0;
        (self.sheet_saved, self.families_saved) = (false, false);
        core::mem::take(&mut self.back)
    }

    // ---- For those who look ----------------------------------------------

    /// How wide a text is in a style, and which gap between two letters is
    /// nearest to a place ([`measure`](crate::measure)). A family's list is the
    /// document's own.
    pub fn measure(
        &self,
        letters: &dyn Letters,
        style: &Style,
        text: &str,
        at: Option<Num>,
    ) -> Width {
        crate::measure(letters, &self.faces.asks(style), text, at)
    }

    /// Tells of each surface that it shows, in the order of drawing. One may
    /// be there twice.
    pub fn placed(&self, tell: &mut dyn FnMut(Placed)) {
        let mut at = self.root;
        while at != NONE {
            let node = self.table.get(at);
            let shown = !node.covers_all.is_empty();
            if node.kind == Kind::Surface && !node.covers.is_empty() {
                tell(Placed::of(node));
            }
            (at, _) = self.table.next(self.root, at, shown);
        }
    }

    /// What an element is and has.
    pub fn look(&self, handle: Handle) -> Option<Look<'_>> {
        let slot = self.table.look_up(handle).0?;
        let node = self.table.get(slot);
        let mut top = slot;
        while self.table.get(top).parent != NONE {
            top = self.table.get(top).parent;
        }
        let seen = top == self.root && !matches!(node.kind, Kind::Title | Kind::Desc);
        let text = if node.kind.has_text() {
            core::str::from_utf8(&node.content).unwrap_or("")
        } else {
            ""
        };
        Some(Look {
            kind: node.kind,
            parent: (node.parent != NONE).then(|| self.table.get(node.parent).handle),
            text,
            drawn: seen.then_some(Drawn {
                style: node.style,
                place: node.place,
                covers: node.covers,
                covers_all: node.covers_all,
            }),
        })
    }

    /// What lies in an element, in the order of drawing.
    pub fn children(&self, handle: Handle) -> impl Iterator<Item = Handle> {
        let slot = self.table.look_up(handle).0;
        let first = slot.map_or(NONE, |slot| self.table.get(slot).first);
        let some = |slot: Slot| (slot != NONE).then_some(slot);
        core::iter::successors(some(first), move |slot| some(self.table.get(*slot).after))
            .map(|slot| self.table.get(slot).handle)
    }
}

/// A surface that the document shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The element that shows it.
    pub element: Handle,
    /// The client's own word. It may be no surface's number.
    pub surface: u64,
    /// The whole pixels that it lies on. They may lie outside the document's
    /// size.
    pub covers: PixelRect,
}

impl Placed {
    pub(crate) fn of(node: &Node) -> Self {
        Self {
            element: node.handle,
            surface: node.props.surface(),
            covers: node.covers,
        }
    }
}

/// An element, as [`Document::look`] tells of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look<'a> {
    pub kind: Kind,
    /// None for the root and for one that lies nowhere.
    pub parent: Option<Handle>,
    /// Its own text.
    pub text: &'a str,
    /// None for one that doesn't lie in the root, and for `title` and `desc`.
    pub drawn: Option<Drawn>,
}

/// What is worked out for an element.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Drawn {
    pub style: Style,
    /// From its own numbers to the screen. None when nothing of it is shown,
    /// or when a number of it is too large.
    pub place: Option<Transform>,
    /// The pixels that it may touch by itself. They may lie outside the
    /// document's size.
    pub covers: PixelRect,
    /// The same with all that lies in it.
    pub covers_all: PixelRect,
}

/// A batch that is done, and may still be taken back: dropping this does so.
pub struct Prepared<'d> {
    document: &'d mut Document,
    letters: &'d dyn Letters,
    /// As they were before.
    counts: Counts,
    octets: usize,
    price: Price,
    kept: bool,
}

impl Prepared<'_> {
    fn go<B: Batch + ?Sized>(&mut self, batch: &B, room: usize) -> Result<(), Refused> {
        let document = &mut *self.document;
        let steps = document.steps();
        document.refresh(self.letters);
        let before = document.work();
        let faces = document.faces_used();
        document.meter.allow(room);
        batch.each(&mut |at, op| {
            document.table.steps += 1;
            document.apply(op).map_err(|fault| match fault {
                Fault::Over(bound, maximum) => Refused::Over {
                    bound,
                    maximum: maximum as u64,
                    at,
                },
                Fault::Bad(problem) => Refused::Bad {
                    problem,
                    at,
                    element: subject(&op),
                },
                Fault::Memory => Refused::Memory { room, at },
            })
        })?;
        let at = batch.end();
        // Before any style is worked out.
        if document.counts.elements * document.sheet.len() > STYLED {
            return Err(Refused::Over {
                bound: Bound::Styled,
                maximum: STYLED as u64,
                at,
            });
        }
        if let Some((problem, element)) = document.settle(self.letters) {
            return Err(Refused::Bad {
                problem,
                at,
                element: Some(element),
            });
        }
        let now = document.faces_used();
        if now > FACES && now > faces {
            return Err(Refused::Over {
                bound: Bound::Faces,
                maximum: FACES as u64,
                at,
            });
        }
        let work = document.work();
        if work > WORK && work > before {
            return Err(Refused::Over {
                bound: Bound::Work,
                maximum: WORK,
                at,
            });
        }
        self.price = Price {
            octets: document.octets() - document.leaving(),
            work,
            steps: document.steps() - steps,
        };
        Ok(())
    }

    pub const fn price(&self) -> Price {
        self.price
    }

    /// The document stays as it is now. This can't fail.
    pub fn keep(mut self) {
        self.kept = true;
        self.document.keep();
        debug_assert_eq!(self.document.octets(), self.price.octets);
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.document.undo(self.counts, self.octets, self.letters);
        }
    }
}

/// How many octets both texts begin with, in whole letters.
fn common_start(was: &[u8], is: &str) -> u32 {
    let same = was.iter().zip(is.as_bytes()).take_while(|(a, b)| a == b);
    let mut same = same.count();
    while !is.is_char_boundary(same) {
        same -= 1;
    }
    // A text has at most TEXT_OF_ONE octets.
    same.try_into().unwrap_or(SAME)
}

/// What a change of an attribute touches.
fn touches(name: Name) -> u8 {
    match name {
        Name::Transform | Name::ViewBox => dirty::PLACES,
        // The root's are its place, and the others' their shape.
        Name::Width | Name::Height => dirty::PLACES | dirty::SHAPE,
        Name::Id => dirty::STYLE,
        _ if name.is_style() => dirty::STYLE,
        _ => dirty::SHAPE,
    }
}

/// The element that an operation is about.
fn subject(op: &Op<'_>) -> Option<Handle> {
    match *op {
        Op::Create { element, .. }
        | Op::Set { element, .. }
        | Op::Unset { element, .. }
        | Op::Text { element, .. }
        | Op::Insert { element, .. }
        | Op::Remove { element } => Some(element),
        Op::Sheet(_) | Op::Families(_) => None,
    }
}

const fn back_octets(capacity: usize) -> usize {
    block(capacity * size_of::<Back>())
}

/// Whoever has no letters, where none are asked for.
struct Nobody;

impl Letters for Nobody {
    fn face(&self, _: &Ask<'_>) -> Face {
        Face::default()
    }

    fn line(&self, _: Face) -> Line {
        Line::default()
    }

    fn letter(&self, _: Face, _: char) -> Letter {
        Letter::default()
    }
}
