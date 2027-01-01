// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Pixels that a change only moved, such as those of text that scrolls: found
//! from the document's own changes, never from pixels.
//!
//! **A move is another way to the same picture.** A document always has the
//! damage that draws all of what changed. Beside it there may be one
//! [`Scroll`]: a rectangle whose pixels are what was some whole pixels away in
//! the picture that was drawn last, and what is to be drawn after that. Whoever
//! has that picture takes the move ([`Document::begin`]), and everybody else
//! draws as before. **All that is in doubt is drawn,** so a move that isn't
//! found costs time and never a pixel.
//!
//! # What has moved
//!
//! There are two ways to scroll, and a batch is looked at for the one that has
//! more:
//!
//! - **An element is somewhere else** ([`Fate::Shifted`]): only its place on the
//!   screen changed, by whole pixels, as when a group around it is moved.
//! - **A text is in another element now** ([`Fate::Rewritten`]): each element
//!   stayed and has the text of one that is so many elements further, in the
//!   same style, some whole pixels away. The letters are compared, all of them.
//!
//! # What is drawn all the same
//!
//! The rectangle is the hull of what moved, as far as the screen had it. In it
//! this is drawn, where it was, moved along, and where it is now:
//!
//! - whatever changed in another way, came, or went;
//! - whatever stays where it is, such as a frame over the text. **Only a plain
//!   ground that covers both places of the rectangle isn't drawn,** since each
//!   of its pixels is as the others.
//!
//! What moved keeps its order: elements never change it, and texts all go the
//! same number of elements, past no such ground.
//!
//! Outside of the rectangle the damage is as it was.
//!
//! # What it takes
//!
//! At most three walks through the tree for elements and four for texts, and
//! [`SEARCH`] steps for the comparison of texts, a few times. All of it counts
//! as steps of the batch, and nothing is looked for if the pixels that changed
//! can't win that back. The search takes no memory. What it needs is in each
//! element: 32 octets for what became of its pixels ([`Node`]).

use aspis_raster::{Factor, Num, PixelRect, Transform};

use crate::{
    Document, Kind,
    damage::Damage,
    document::Back,
    layer::Form,
    limits::WORK,
    table::{NONE, Node, Own, Slot},
    text::Run,
    work,
};

/// Pixels that are what others were in the picture that was drawn last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scroll {
    /// Where they are now. They lie on the screen, and so do those that they
    /// come from.
    pub to: PixelRect,
    /// How far they went, to the right and down.
    pub by: (i32, i32),
}

impl Scroll {
    /// Where they come from.
    pub const fn from(&self) -> PixelRect {
        shifted(&self.to, (-self.by.0, -self.by.1))
    }

    /// Whatever was in these pixels, where it is now.
    fn along(&self, was: &PixelRect) -> PixelRect {
        shifted(&was.intersect(&self.from()), self.by)
    }
}

/// How an element's pixels changed in the batch that was settled last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Fate {
    /// In a way that isn't one of the others, or it is new.
    #[default]
    Changed,
    /// It looks as before, some whole pixels away.
    Shifted,
    /// Only its text is another one, and that begins at the same place.
    Rewritten,
}

/// How far a batch moved how much, in pixels.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Tally {
    by: (i32, i32),
    area: u64,
}

/// So many ways that a batch moved things are counted. The others are never
/// taken.
pub(crate) const TALLIES: usize = 4;

/// A move is taken if all of it is less work than to draw all: at most so many
/// parts of so many. So what the search took is won back, and a few letters in a
/// wide empty space aren't moved with all of that. A copied pixel weighs more in
/// these units than it takes, so what a move wins is more than this says.
const PAYS: (u64, u64) = (2, 3);

/// Texts that are looked for among those that were there, to learn how far they
/// went, and different answers that are counted.
const SAMPLES: usize = 8;
const ANSWERS: usize = 8;
/// Most steps for that, and then for each of two comparisons of all of them. A
/// step is a look at an element, or at 16 octets of its text.
pub const SEARCH: u64 = 16_384;

/// Coordinates up to here are far from the numbers' ends, where pixels stop
/// following an element.
const NEAR: i32 = 1 << 24;

impl Fate {
    /// What becomes of an element with this style before and after, whose shape
    /// is the same.
    pub(crate) fn of(was: Option<&Transform>, is: Option<&Transform>) -> Self {
        match (was, is) {
            (Some(was), Some(is)) if shift(was, is).is_some() => Self::Shifted,
            _ => Self::Changed,
        }
    }
}

/// How many whole pixels lie between two places, if nothing else does.
fn shift(was: &Transform, is: &Transform) -> Option<(i32, i32)> {
    let factors = |t: &Transform| [t.a, t.b, t.c, t.d];
    // With larger ones a point is rounded in another way.
    let small = |f: &Factor| f.raw().unsigned_abs() < 1 << 30;
    if factors(was) != factors(is) || !factors(is).iter().all(small) {
        return None;
    }
    let whole = |was: Num, is: Num| {
        let by = i64::from(is.raw()) - i64::from(was.raw());
        let one = i64::from(Num::ONE.raw());
        (by % one == 0).then_some((by / one) as i32)
    };
    let by = (whole(was.e, is.e)?, whole(was.f, is.f)?);
    (by != (0, 0)).then_some(by)
}

/// Whether nothing there is cut to the numbers' ends.
fn is_near(r: &PixelRect) -> bool {
    [r.x0, r.y0, r.x1, r.y1]
        .iter()
        .all(|v| (-NEAR..=NEAR).contains(v))
}

/// The same pixels so far away. Each of them lies on a screen or [`is_near`].
const fn shifted(r: &PixelRect, by: (i32, i32)) -> PixelRect {
    PixelRect::new(
        r.x0.saturating_add(by.0),
        r.y0.saturating_add(by.1),
        r.x1.saturating_add(by.0),
        r.y1.saturating_add(by.1),
    )
}

/// A move and what is to be drawn after it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Moved {
    pub(crate) scroll: Scroll,
    pub(crate) rest: Damage,
}

impl Moved {
    /// Adds what is to be drawn, as far as the move doesn't bring it.
    fn beside(&mut self, r: &PixelRect) {
        for part in r.without(&self.scroll.to) {
            self.rest.add(part);
        }
    }

    /// What is different in these pixels, before the move or after it.
    fn differs(&mut self, was: &PixelRect, is: &PixelRect) {
        self.rest.add(self.scroll.along(was));
        self.rest.add(is.intersect(&self.scroll.to));
    }
}

impl Moved {
    /// These pixels of the picture drawn last aren't to be used: neither there
    /// nor where the move brings them.
    pub(crate) fn lacks(&mut self, pixels: &PixelRect) {
        self.rest.add(self.scroll.along(pixels));
        self.rest.add(*pixels);
    }
}

/// How the texts of a batch went: by so many pixels, to an element so many texts
/// further.
#[derive(Clone, Copy, Debug)]
struct Texts {
    by: (i32, i32),
    from: i64,
}

/// A walk past all texts, in the order of drawing.
#[derive(Clone, Copy)]
struct Walk {
    at: Slot,
    /// Grounds that it came past, which stay as they are.
    grounds: u32,
}

impl Document {
    /// A batch begins to be worked out, or something else that isn't one.
    pub(crate) fn no_fates(&mut self) {
        self.batch = self.batch.wrapping_add(1);
        self.tallies = [Tally::default(); TALLIES];
        self.rewritten = 0;
    }

    /// Notes what became of an element that the batch touched, and which pixels
    /// it had.
    pub(crate) fn has_fate(&mut self, slot: Slot, fate: Fate, was: PixelRect) {
        let (batch, screen) = (self.batch, self.size.pixels());
        let node = self.table.at(slot);
        let is = node.covers;
        let mut fate = fate;
        // An empty text is one like others, but an element that comes from nowhere
        // or goes there went by no known way.
        let nowhere = was.is_empty() || is.is_empty();
        if nowhere && fate == Fate::Shifted || !is_near(&was.union(&is)) {
            fate = Fate::Changed;
        }
        (node.fate, node.fated, node.was) = (fate, batch, was);
        match fate {
            Fate::Changed => {}
            Fate::Rewritten => self.rewritten += 1,
            Fate::Shifted => {
                let by = (is.x0 - was.x0, is.y0 - was.y0);
                let area = is.intersect(&screen).area();
                let mut all = self.tallies.iter_mut();
                if let Some(t) = all.find(|t| t.area == 0 || t.by == by) {
                    t.by = by;
                    t.area += area;
                }
            }
        }
    }

    /// The batch in progress is kept, and `fresh` is what it changes. Finds what
    /// it only moved, and brings the move that waits up to date. It comes before
    /// that goes into the damage.
    pub(crate) fn scrolls(&mut self, back: &[Back], fresh: &Damage) {
        // A path that is too much work is left out, and that may be another
        // answer at another place.
        let dear = self.work() > WORK;
        let was_dear = core::mem::replace(&mut self.dear, dear);
        let found = (!was_dear && !dear && self.is_worth_it(fresh))
            .then(|| self.find(back, fresh))
            .flatten();
        let Some(new) = found else {
            if let Some(waits) = &mut self.scroll {
                waits.rest.add_all(fresh);
            }
            return;
        };
        let mut all = *self.damage();
        all.add_all(fresh);
        // Both moves as one, or the new one alone, or the older one.
        let one = match &self.scroll {
            Some(first) => first.then(&new),
            None => Some(new.after(self.damage())),
        };
        let pays = |m: &Moved| self.pays(m, &all);
        let best = one.filter(pays).or_else(|| {
            let first = self.scroll?;
            let new = new.after(self.damage());
            let older = || {
                let mut older = first;
                older.rest.add_all(fresh);
                older
            };
            if pays(&new) {
                return Some(new);
            }
            Some(older()).filter(pays)
        });
        self.scroll = best;
    }

    /// Whether to move is clearly less work than to draw `all`.
    fn pays(&self, m: &Moved, all: &Damage) -> bool {
        let each = self.pixels_weight();
        let moves = work::rows(&m.scroll.to, work::COPIED) + area(&m.rest) * each;
        moves.saturating_mul(PAYS.1) <= area(all).saturating_mul(each * PAYS.0)
    }

    /// What a pixel of this document weighs in the middle.
    fn pixels_weight(&self) -> u64 {
        let screen = self.size.pixels().area().max(1);
        work::PLAIN + self.table.get(self.root).cost_all.work / screen
    }

    /// Whether something moved, and to draw all that changed is more work than
    /// the walks through the tree. So a cursor that goes on by a letter is only
    /// drawn, however much text there is.
    fn is_worth_it(&self, fresh: &Damage) -> bool {
        let moved = self.rewritten > 1 || self.tallies.iter().any(|t| t.area > 0);
        let walks = 3 * work::LOOK * self.elements() as u64;
        moved && area(fresh).saturating_mul(self.pixels_weight()) > walks * PAYS.1
    }

    /// The move of this batch alone.
    fn find(&mut self, back: &[Back], fresh: &Damage) -> Option<Moved> {
        let shifted = self.tallies.iter().max_by_key(|t| t.area).copied();
        if let Some(t) = shifted.filter(|t| t.area > 0)
            && let Some(moved) = self.one_way(back, fresh, t.by, None)
            && self.pays(&moved, fresh)
        {
            return Some(moved);
        }
        let texts = self.texts(back)?;
        self.one_way(back, fresh, texts.by, Some(texts))
    }

    /// The move by so much, of elements or of texts.
    fn one_way(
        &mut self,
        back: &[Back],
        fresh: &Damage,
        by: (i32, i32),
        texts: Option<Texts>,
    ) -> Option<Moved> {
        let screen = self.size.pixels();
        let hull = match &texts {
            None => self.hull(by),
            Some(texts) => self.hull_of_texts(back, texts)?,
        };
        let there = screen.intersect(&shifted(&screen, by));
        let to = hull.intersect(&there);
        if to.is_empty() {
            return None;
        }
        let scroll = Scroll { to, by };
        let mut moved = Moved {
            scroll,
            rest: Damage::NONE,
        };
        // It never gets less, so there is no need to look on.
        if !self.pays(&moved, fresh) {
            return None;
        }
        for part in fresh.rects() {
            moved.beside(part);
        }
        // What went from the tree is in no walk.
        for part in self.gone.rects() {
            moved.rest.add(scroll.along(part));
        }
        match &texts {
            None => self.others(&mut moved),
            Some(texts) => self.others_than_texts(back, texts, &mut moved)?,
        }
        Some(moved)
    }

    /// What became of an element. None for one that is as it was.
    fn fate(&self, node: &Node) -> Option<Fate> {
        (node.fated == self.batch).then_some(node.fate)
    }

    fn is_shifted(&self, node: &Node, by: (i32, i32)) -> bool {
        self.fate(node) == Some(Fate::Shifted) && shifted(&node.was, by) == node.covers
    }

    fn next(&mut self, at: Slot) -> Slot {
        self.table.steps += 1;
        self.table.next(self.root, at, true).0
    }

    /// The pixels of all elements that moved so far.
    fn hull(&mut self, by: (i32, i32)) -> PixelRect {
        let mut hull = PixelRect::EMPTY;
        let mut at = self.root;
        while at != NONE {
            let node = self.table.get(at);
            if self.is_shifted(node, by) {
                hull = hull.union(&node.covers);
            }
            at = self.next(at);
        }
        hull
    }

    /// Adds what is to be drawn within the rectangle.
    fn others(&mut self, moved: &mut Moved) {
        let mut at = self.root;
        while at != NONE {
            let node = self.table.get(at);
            if !self.is_shifted(node, moved.scroll.by) {
                match self.fate(node) {
                    Some(_) => moved.differs(&node.was, &node.covers),
                    None => {
                        self.stays(node, moved);
                    }
                }
            }
            at = self.next(at);
        }
    }

    /// An element is as it was. Answers whether it is a ground for both places
    /// of the rectangle.
    fn stays(&self, node: &Node, moved: &mut Moved) -> bool {
        let both = moved.scroll.to.union(&moved.scroll.from());
        if node.covers.intersect(&both).is_empty() {
            return false;
        }
        if !matches!(node.own, Own::Shape(_)) || node.kind == Kind::Surface {
            moved.differs(&node.covers, &node.covers);
            return false;
        }
        let mut ground = false;
        for layer in self.layers(node).iter().flatten() {
            if let Form::Plain { hole } = layer.form {
                if hole.contains(&both) {
                    continue;
                }
                if layer.covers.contains(&both) && hole.intersect(&both).is_empty() {
                    ground = true;
                    continue;
                }
            }
            moved.differs(&layer.covers, &layer.covers);
        }
        ground
    }

    // ---- Texts that go from element to element -----------------------------

    /// How most texts went, by a few of them.
    fn texts(&mut self, back: &[Back]) -> Option<Texts> {
        if self.rewritten < 2 {
            return None;
        }
        let mut count = 0;
        for (n, back) in (0u32..).zip(back) {
            self.table.steps += 1;
            if let Back::Content(slot, _) = back
                && self.fate(self.table.get(*slot)) == Some(Fate::Rewritten)
            {
                self.table.at(*slot).text_was = n;
                count += 1;
            }
        }
        // Votes for a way to go, with two elements that it goes by.
        let mut votes = [((0, 0), 0u32, (NONE, NONE)); ANSWERS];
        let every = (count / SAMPLES).max(1);
        let end = self.table.steps + SEARCH;
        let is_one = |document: &Self, slot: Slot| {
            let node = document.table.get(slot);
            document.fate(node) == Some(Fate::Rewritten)
        };
        let mut nth = 0;
        for one in back {
            let Back::Content(new, _) = one else { continue };
            if !is_one(self, *new) {
                continue;
            }
            nth += 1;
            let text = &self.table.get(*new).content;
            // Many places have an empty one.
            if nth % every != 0 || text.iter().all(|c| c.is_ascii_whitespace()) {
                continue;
            }
            for other in back {
                let Back::Content(old, was) = other else {
                    continue;
                };
                if self.table.steps >= end {
                    break;
                }
                self.table.steps += 1;
                if old == new || !is_one(self, *old) {
                    continue;
                }
                let (to, from) = (self.table.get(*new), self.table.get(*old));
                let by = apart(from, to);
                if to.content.len() != was.len() || by.is_none() {
                    continue;
                }
                let same = to.content == *was;
                self.table.steps += (was.len() / 16) as u64;
                let Some(by) = by.filter(|_| same) else {
                    continue;
                };
                if let Some(vote) = votes.iter_mut().find(|v| v.1 == 0 || v.0 == by) {
                    if vote.1 == 0 {
                        (vote.0, vote.2) = (by, (*new, *old));
                    }
                    vote.1 += 1;
                }
            }
        }
        // Of two with as many votes the first, which is the nearer to the start.
        let best = votes.iter().rev().max_by_key(|v| v.1)?;
        let (by, _, (new, old)) = *best;
        if new == NONE {
            return None;
        }
        let (mut at, mut texts) = (self.root, 0i64);
        let (mut to, mut from) = (None, None);
        while at != NONE && (to.is_none() || from.is_none()) {
            if at == new {
                to = Some(texts);
            }
            if at == old {
                from = Some(texts);
            }
            texts += i64::from(self.table.get(at).kind.is_text());
            at = self.next(at);
        }
        let from = from? - to?;
        Some(Texts { by, from })
    }

    /// A walk that stands at the text number `n`, or at the first.
    fn walk(&mut self, n: i64, both: &PixelRect) -> Walk {
        let mut walk = Walk {
            at: self.root,
            grounds: 0,
        };
        self.next_text(&mut walk, both);
        for _ in 0..n {
            self.step(&mut walk, both);
        }
        walk
    }

    /// Goes on to the next text, if this isn't one.
    fn next_text(&mut self, walk: &mut Walk, both: &PixelRect) {
        while walk.at != NONE && !self.table.get(walk.at).kind.is_text() {
            let node = self.table.get(walk.at);
            let ground =
                !both.is_empty() && self.fate(node).is_none() && self.is_ground(node, both);
            walk.grounds += u32::from(ground);
            walk.at = self.next(walk.at);
        }
    }

    fn step(&mut self, walk: &mut Walk, both: &PixelRect) {
        if walk.at != NONE {
            walk.at = self.next(walk.at);
            self.next_text(walk, both);
        }
    }

    fn is_ground(&self, node: &Node, both: &PixelRect) -> bool {
        let mut none = Moved {
            scroll: Scroll {
                to: *both,
                by: (0, 0),
            },
            rest: Damage::NONE,
        };
        node.covers.contains(both) && self.stays(node, &mut none)
    }

    /// The text that an element had before the batch, if it drew that where it
    /// draws the new one.
    fn had<'b>(&'b self, node: &'b Node, back: &'b [Back]) -> Option<&'b [u8]> {
        match self.fate(node) {
            None => Some(&node.content),
            Some(Fate::Rewritten) => match back.get(node.text_was as usize) {
                Some(Back::Content(_, was)) => Some(was),
                _ => None,
            },
            Some(_) => None,
        }
    }

    /// Whether the element at `to` draws what the one at `from` drew, so far
    /// away.
    fn went(&mut self, back: &[Back], from: &Walk, to: &Walk, by: (i32, i32)) -> bool {
        if from.at == NONE || to.at == NONE || from.grounds != to.grounds {
            return false;
        }
        let (old, new) = (self.table.get(from.at), self.table.get(to.at));
        if apart(old, new) != Some(by) || self.had(new, back).is_none() {
            return false;
        }
        let same = self.had(old, back) == Some(&new.content);
        self.table.steps += (new.content.len() / 16) as u64;
        same
    }

    /// The pixels of all texts that went so.
    fn hull_of_texts(&mut self, back: &[Back], texts: &Texts) -> Option<PixelRect> {
        // The rectangle isn't known yet, and so no ground is.
        let none = PixelRect::EMPTY;
        let mut hull = PixelRect::EMPTY;
        let end = self.table.steps + SEARCH;
        let mut from = self.walk(texts.from, &none);
        let mut to = self.walk(-texts.from, &none);
        while from.at != NONE && to.at != NONE {
            if self.went(back, &from, &to, texts.by) {
                hull = hull.union(&self.table.get(to.at).covers);
            }
            self.step(&mut from, &none);
            self.step(&mut to, &none);
            if self.table.steps > end {
                return None;
            }
        }
        Some(hull)
    }

    /// Adds what is to be drawn within the rectangle.
    fn others_than_texts(&mut self, back: &[Back], texts: &Texts, moved: &mut Moved) -> Option<()> {
        let both = moved.scroll.to.union(&moved.scroll.from());
        let mut at = self.root;
        while at != NONE {
            let node = self.table.get(at);
            if !node.kind.is_text() {
                match self.fate(node) {
                    Some(_) => moved.differs(&node.was, &node.covers),
                    None => {
                        self.stays(node, moved);
                    }
                }
            }
            at = self.next(at);
        }
        // Each text went from here, and came to here. The other two walks are
        // where that is, and before or after the texts nothing is.
        let end = self.table.steps + 2 * SEARCH;
        let mut here = self.walk(0, &both);
        let ahead = texts.from.abs();
        let mut later = self.walk(ahead, &both);
        let mut earlier = Walk {
            at: NONE,
            grounds: 0,
        };
        let mut nth = 0;
        while here.at != NONE {
            if nth == ahead {
                earlier = self.walk(0, &both);
            }
            let (from, to) = if texts.from > 0 {
                (later, earlier)
            } else {
                (earlier, later)
            };
            let came = self.went(back, &from, &here, texts.by);
            let went = self.went(back, &here, &to, texts.by);
            let node = self.table.get(here.at);
            let was = match self.fate(node) {
                None => node.covers,
                Some(_) => node.was,
            };
            let is = node.covers;
            if !came {
                moved.differs(&PixelRect::EMPTY, &is);
            }
            if !went {
                moved.differs(&was, &PixelRect::EMPTY);
            }
            self.step(&mut here, &both);
            self.step(&mut later, &both);
            self.step(&mut earlier, &both);
            nth += 1;
            if self.table.steps > end {
                return None;
            }
        }
        Some(())
    }
}

impl Moved {
    /// This move, with what was to be drawn before it.
    fn after(&self, older: &Damage) -> Self {
        let mut all = *self;
        for part in older.rects() {
            all.beside(part);
            all.rest.add(all.scroll.along(part));
        }
        all
    }

    /// This move and a later one as one, or None if nothing is left of it. Where
    /// only one of them was, all is drawn.
    fn then(&self, later: &Self) -> Option<Self> {
        let (one, two) = (&self.scroll, &later.scroll);
        let by = (
            one.by.0.saturating_add(two.by.0),
            one.by.1.saturating_add(two.by.1),
        );
        let to = two.to.intersect(&shifted(&one.to, two.by));
        if to.is_empty() {
            return None;
        }
        let mut both = Self {
            scroll: Scroll { to, by },
            rest: Damage::NONE,
        };
        for part in two.to.without(&to) {
            both.rest.add(part);
        }
        for part in one.to.without(&two.to) {
            both.rest.add(part);
        }
        // What was to be drawn after the first goes along with the second.
        for part in self.rest.rects() {
            for part in part.without(&two.to) {
                both.rest.add(part);
            }
            both.rest.add(two.along(part));
        }
        both.rest.add_all(&later.rest);
        Some(both)
    }
}

/// The pixels in all rectangles together.
fn area(d: &Damage) -> u64 {
    d.rects().iter().map(PixelRect::area).sum()
}

/// How many whole pixels lie between the first letters of two texts that are
/// drawn alike.
fn apart(from: &Node, to: &Node) -> Option<(i32, i32)> {
    let (Own::Run(a), Own::Run(b)) = (&from.own, &to.own) else {
        return None;
    };
    let (Some(p), Some(q)) = (&from.place, &to.place) else {
        return None;
    };
    let factors = |t: &Transform| [t.a, t.b, t.c, t.d];
    let small = |f: &Factor| f.raw().unsigned_abs() < 1 << 30;
    // The last letters of a text at the numbers' end aren't drawn.
    let inside = |r: &Run| r.stands().is_some() && r.x + b.width < i64::from(i32::MAX);
    let alike = from.style == to.style
        && factors(p) == factors(q)
        && factors(q).iter().all(small)
        && (a.face, a.after_space) == (b.face, b.after_space)
        && inside(a)
        && inside(b)
        && is_near(&from.covers.union(&to.covers));
    if !alike {
        return None;
    }
    // In parts of a factor's part: exact.
    let whole = |m: Factor, n: Factor, was: Num, is: Num| {
        let one = i64::from(Factor::ONE.raw());
        let on = |m: Factor, way: i64| i128::from(m.raw()) * i128::from(way);
        let way = on(m, b.x - a.x)
            + on(n, b.y - a.y)
            + i128::from(one) * (i128::from(is.raw()) - i128::from(was.raw()));
        let pixel = i128::from(one) * i128::from(Num::ONE.raw());
        (way % pixel == 0).then_some(way / pixel)
    };
    let x = i32::try_from(whole(q.a, q.c, p.e, q.e)?).ok()?;
    let y = i32::try_from(whole(q.b, q.d, p.f, q.f)?).ok()?;
    ((x, y) != (0, 0)).then_some((x, y))
}
