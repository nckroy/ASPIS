// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Working out styles, places, boxes and costs, once at the end of a batch and
//! only for what it touched.
//!
//! One walk goes down from the root to each element that is marked, and past
//! all others. On the way down an element gets its style and its place from
//! those of its parent, and on the way up its parent gets its box and its
//! cost. A `text` is laid out when the walk leaves it, since where a letter
//! stands depends on all before it.

use alloc::boxed::Box;

use aspis_raster::{Factor, Num, PixelRect, Transform};

use crate::{
    Display, Document, Handle, Ink, Kind, Letters, Name, Problem, Style, TextAnchor, Visibility,
    damage::Damage,
    faces::{Cost, Used, scale_of},
    layer::Layer,
    limits::LEVELS,
    scroll::Fate,
    style::Whom,
    table::{NONE, Node, Own, SAME, Slot, dirty},
    text::{Run, Shown},
    work,
};

/// An element that the walk is in.
#[derive(Clone, Copy)]
struct Open {
    slot: Slot,
    /// What its children have to work out again because of it.
    carry: u8,
    /// It has come here, and all of it is drawn anew.
    moved: bool,
    /// The same for it or for one that it lies in.
    anew: bool,
    covers: PixelRect,
    cost: Cost,
}

impl Open {
    fn add(&mut self, covers: PixelRect, cost: &Cost) {
        self.covers = self.covers.union(&covers);
        self.cost.add(cost);
    }
}

/// The elements that the walk is in, the root first.
struct Way {
    open: [Open; LEVELS + 1],
    len: usize,
}

impl Way {
    fn last(&mut self) -> Option<&mut Open> {
        self.open.get_mut(self.len.checked_sub(1)?)
    }

    fn push(&mut self, open: Open) {
        // No element lies deeper than LEVELS, so there is always room.
        if let Some(place) = self.open.get_mut(self.len) {
            *place = open;
            self.len += 1;
        }
    }

    fn pop_if(&mut self, slot: Slot) -> Option<Open> {
        let last = *self.last()?;
        if last.slot != slot {
            return None;
        }
        self.len -= 1;
        Some(last)
    }
}

/// The first thing that is wrong with an element.
type Wrong = Option<(Problem, Handle)>;

impl Document {
    /// Brings all that is worked out up to date, and answers the first element
    /// that can't be drawn. The others are done all the same.
    pub(crate) fn settle(&mut self, letters: &dyn Letters) -> Wrong {
        self.no_fates();
        self.faces.begin();
        self.other_families();
        let wrong = self.go_through(letters);
        if self.faces.is_full() {
            // What was and what is don't fit together. So all is counted again
            // for what is alone.
            self.faces.count_again();
            self.table.texts_again(self.root, |node| {
                node.recount = true;
                true
            });
            let _ = self.go_through(letters);
            self.faces.counted();
            self.hold();
        }
        wrong
    }

    fn go_through(&mut self, letters: &dyn Letters) -> Wrong {
        let nothing = Open {
            slot: NONE,
            carry: 0,
            moved: false,
            anew: false,
            covers: PixelRect::EMPTY,
            cost: Cost::default(),
        };
        let mut way = Way {
            open: [nothing; LEVELS + 1],
            len: 0,
        };
        let mut wrong = None;
        let (mut at, mut carry) = (self.root, 0);
        loop {
            self.table.steps += 1;
            let dirty = self.table.get(at).dirty;
            if dirty | carry != 0 {
                let anew = way.last().is_some_and(|open| open.anew);
                let anew = anew || dirty & dirty::MOVED != 0;
                let carry_on = self.work_out(at, carry, anew, &mut wrong);
                let node = self.table.at(at);
                way.push(Open {
                    slot: at,
                    carry: carry_on,
                    // A `tspan` is looked at with its text.
                    moved: dirty & dirty::MOVED != 0 && node.kind != Kind::Tspan,
                    anew,
                    covers: node.covers,
                    cost: Cost::of(node.work),
                });
                if node.first != NONE {
                    (at, carry) = (node.first, carry_on);
                    continue;
                }
            }
            // The walk leaves this one, and each that ends with it.
            loop {
                if let Some(open) = way.pop_if(at) {
                    let node = self.table.at(at);
                    (node.covers_all, node.cost_all) = (open.covers, open.cost);
                    if node.kind == Kind::Text {
                        self.lay_out(at, letters);
                    }
                    if open.moved {
                        self.changes(self.table.get(at).covers_all);
                    }
                }
                let node = self.table.get(at);
                let Some(parent) = way.last() else {
                    return wrong;
                };
                parent.add(node.covers_all, &node.cost_all);
                if node.after != NONE {
                    (at, carry) = (node.after, parent.carry);
                    break;
                }
                at = parent.slot;
            }
        }
    }

    /// Works out one element, and answers what has to be worked out again in
    /// those below it because of that.
    ///
    /// One whose shape can't be made stays marked for it. The batch is taken
    /// back, but the element may have been like that before, where it wasn't
    /// drawn, and a later batch may bring it here again.
    ///
    /// `anew` says that it has come here, or something that it lies in.
    fn work_out(&mut self, slot: Slot, carry: u8, anew: bool, wrong: &mut Wrong) -> u8 {
        let node = self.table.get(slot);
        let mut dirty = node.dirty | carry;
        if matches!(node.kind, Kind::Title | Kind::Desc) {
            // It is passed by.
            let node = self.table.at(slot);
            (node.work, node.dirty) = (work::ELEMENT, 0);
            return 0;
        }
        let (parent_style, parent_place) = if node.parent == NONE {
            (Style::INITIAL, self.ground())
        } else {
            let parent = self.table.get(node.parent);
            (parent.style, parent.place)
        };

        let mut style = node.style;
        let mut recount = node.recount;
        let mut steps = 0;
        if dirty & (dirty::STYLE | dirty::STYLES) != 0 {
            let whom = Whom {
                kind: node.kind,
                classes: &node.classes,
                props: &node.props,
            };
            style = self.sheet.style(&whom, &parent_style);
            steps += 1 + self.sheet.len() as u64;
            if style != node.style {
                dirty |= dirty::STYLE;
                recount |= !style.has_letters_of(&node.style);
                if style.display != node.style.display {
                    dirty |= dirty::PLACES;
                }
            } else {
                dirty &= !dirty::STYLE;
            }
        }

        let mut place = node.place;
        if dirty & dirty::PLACES != 0 {
            place = parent_place
                .filter(|_| style.display == Display::Inline)
                .and_then(|outer| node.props.transform().then(&outer).ok());
        }

        let geometry = node.geometry();
        let mut own = match node.own {
            Own::Shape(shape) => Some(shape),
            _ => None,
        };
        let mut problem = None;
        let mut stays = 0;
        if let Some(geometry) = &geometry
            && dirty & dirty::SHAPE != 0
        {
            steps += (node.content.len() / 16) as u64;
            own = None;
            match geometry.shape() {
                Ok(shape) => own = shape,
                Err(e) => {
                    problem = Some(e.into());
                    stays = dirty::SHAPE;
                }
            }
        }

        // Whether a stroke can be drawn doesn't depend on where or whether
        // the element is seen, so that no other size of the document brings a
        // problem to light.
        let mut stroke = None;
        if style.has_stroke() {
            if let (Some(geometry), Some(shape)) = (&geometry, &own)
                && node.kind != Kind::Surface
            {
                match geometry.stroke(shape, style.stroke_width) {
                    Ok(shape) => stroke = shape,
                    Err(e) => problem = Some(e.into()),
                }
            } else if node.kind.is_text() && !node.content.is_empty() {
                problem = Some(Problem::Unsupported);
            }
        }

        let screen = self.size.pixels();
        let (mut covers, mut cost) = (PixelRect::EMPTY, work::ELEMENT);
        if let (Some(geometry), Some(shape), Some(place)) = (&geometry, &own, &place)
            && style.visibility == Visibility::Visible
        {
            if node.kind == Kind::Surface {
                // Whoever has the surfaces draws it.
                covers = shape.covers(place);
                cost += work::rows(&covers.intersect(&screen), work::COPIED);
            } else {
                let layers = Layer::both(geometry, shape, stroke.as_ref(), &style, place);
                for layer in layers.iter().flatten() {
                    covers = covers.union(&layer.covers);
                    cost = cost.saturating_add(layer.work(place, &screen));
                }
            }
        }

        if let Some(problem) = problem {
            wrong.get_or_insert((problem, node.handle));
        }
        // The size of letters goes with that of their place, and whoever comes
        // from nowhere has no face.
        let scale = |place: &Option<Transform>| place.as_ref().map(|p| [p.a, p.b, p.c, p.d]);
        recount |= anew || place.is_some() && scale(&place) != scale(&node.place);
        let looks = style != node.style || place != node.place;
        // Whether only its place is another one, and how.
        let as_before = style == node.style && !anew && dirty & dirty::SHAPE == 0;
        let went = match Fate::of(node.place.as_ref(), place.as_ref()) {
            fate if as_before && node.kind != Kind::Surface => fate,
            _ => Fate::Changed,
        };
        self.table.steps += steps;
        let batch = self.batch;
        let node = self.table.at(slot);
        (node.style, node.place, node.recount) = (style, place, recount);
        node.dirty = stays;
        let mut carry = dirty & (dirty::STYLE | dirty::STYLES | dirty::PLACES);
        if node.kind.is_text() {
            // Its letters are looked at when the walk leaves the text.
            let shifted = went == Fate::Shifted;
            node.whole |= looks && !shifted || dirty & dirty::MOVED != 0;
            carry |= dirty & dirty::MOVED;
            if looks || anew {
                (node.fate, node.fated) = (went, batch);
            }
        } else {
            let was = core::mem::replace(&mut node.covers, covers);
            node.own = own.map_or(Own::Nothing, Own::Shape);
            node.work = cost;
            if looks || dirty & dirty::SHAPE != 0 {
                self.fresh.add(was.intersect(&screen));
                self.fresh.add(covers.intersect(&screen));
            }
            if looks || anew || dirty & dirty::SHAPE != 0 {
                self.has_fate(slot, went, was);
            }
        }
        carry
    }

    /// The transform from the root's own numbers to the screen: `viewBox` is
    /// made as large as it fits, and put in the middle, as SVG does it when
    /// nothing else is said. None when either has no size, or when the scale
    /// is past a factor's numbers.
    fn ground(&self) -> Option<Transform> {
        let props = &self.table.get(self.root).props;
        let Some(view) = props.view_box() else {
            return Some(Transform::IDENTITY);
        };
        let side = |name: Name, pixels: u32| {
            let set = props.num(name).map(|v| i64::from(v.raw()));
            set.unwrap_or(i64::from(pixels) * i64::from(Num::ONE.raw()))
        };
        let width = side(Name::Width, self.size.width);
        let height = side(Name::Height, self.size.height);
        let [across, down] = [view.width, view.height].map(|v| i64::from(v.raw()));
        if across == 0 || down == 0 || width == 0 || height == 0 {
            return None;
        }
        let one = i64::from(Factor::ONE.raw());
        // To the nearest, and up from halfway.
        let ratio = |to: i64, from: i64| (to * one + from / 2).div_euclid(from);
        let scale = ratio(width, across).min(ratio(height, down));
        let shift = |room: i64, start: Num, length: i64| {
            let half = (room * one - length * scale).div_euclid(2);
            let sum = i128::from(half) - i128::from(start.raw()) * i128::from(scale);
            let shift = (sum + i128::from(one / 2)).div_euclid(one.into());
            i32::try_from(shift).ok().map(Num::from_raw)
        };
        let scale_factor = Factor::from_raw(i32::try_from(scale).ok()?);
        Some(Transform {
            e: shift(width, view.x, across)?,
            f: shift(height, view.y, down)?,
            ..Transform::scale(scale_factor, scale_factor)
        })
    }

    // ---- Text ------------------------------------------------------------

    /// Puts the letters of a `text` and of all `tspan`s in it where they
    /// stand, as SVG says it, and works out what they cover.
    ///
    /// With a place given by `x` or `y` the next letter begins a new part of
    /// the text, and `text-anchor` moves each part as a whole. A space at the
    /// very end that isn't kept has no width.
    fn lay_out(&mut self, text: Slot, letters: &dyn Letters) {
        let (mut x, mut y) = (0i64, 0i64);
        let mut after_space = true;
        let mut part = Part::from(text);
        // A place was given since the last letter.
        let mut fresh = false;
        let mut at = text;
        while at != NONE {
            self.table.steps += 1;
            let node = self.table.at(at);
            let shown = node.kind.is_text() && node.place.is_some();
            if shown {
                let raw = |name| node.props.num(name).map(|v| i64::from(v.raw()));
                let (new_x, new_y) = (raw(Name::X), raw(Name::Y));
                fresh |= new_x.is_some() || new_y.is_some();
                x = new_x.unwrap_or(x) + i64::from(node.props.num_or_0(Name::Dx).raw());
                y = new_y.unwrap_or(y) + i64::from(node.props.num_or_0(Name::Dy).raw());
                let drawn = is_drawn(node);
                let mut run = match &node.own {
                    // One that wasn't drawn before has no face among the
                    // document's.
                    Own::Run(run)
                        if !node.recount
                            && run.after_space == after_space
                            && !(drawn && run.used.is_empty()) =>
                    {
                        **run
                    }
                    // The spaces before it swallow others now, or none.
                    own => {
                        node.whole |=
                            matches!(own, Own::Run(run) if run.after_space != after_space);
                        let content = core::str::from_utf8(&node.content).unwrap_or("");
                        let (style, scale) = (&node.style, node.place.as_ref());
                        let scale = scale.and_then(scale_of);
                        let found = match drawn && !content.is_empty() {
                            true => self.faces.find(style, scale, letters),
                            false => self.faces.look(style, scale, letters),
                        };
                        let run = Run::count(
                            content,
                            style.white_space,
                            after_space,
                            &found,
                            letters,
                            &mut self.faces,
                            drawn,
                        );
                        node.recount = false;
                        let looked = (node.content.len() / 16) as u64;
                        self.table.steps += looked + core::mem::take(&mut self.faces.steps);
                        run
                    }
                };
                (run.x, run.y) = (x, y);
                let node = self.table.at(at);
                if let Own::Run(was) = &mut node.own {
                    if let Some(stood) = was.stands() {
                        run.stood = stood;
                    } else {
                        node.whole = true;
                    }
                    // Without a picture there is nothing to be gained.
                    node.whole |= was.reaches_left().is_none();
                    run.reached = was.reaches_left().unwrap_or(0);
                    **was = run;
                } else {
                    node.whole = true;
                    node.own = Own::Run(Box::new(run));
                }
                let anchor = node.style.text_anchor;
                if run.letters > 0 {
                    if core::mem::take(&mut fresh) {
                        let done = core::mem::replace(&mut part, Part::from(at));
                        self.anchor(text, done, at);
                    }
                    part.add(x, &run, anchor);
                }
                x += run.width;
                after_space = run.ends_in_space;
            }
            (at, _) = self.table.next(text, at, shown);
        }
        part.trim();
        self.anchor(text, part, NONE);
        self.cover_text(text, letters);
    }

    /// Moves a part of a text to where its anchor wants it. It goes up to the
    /// element `end`.
    fn anchor(&mut self, text: Slot, part: Part, end: Slot) {
        let shift = part.shift();
        if shift == 0 {
            return;
        }
        let mut at = part.first;
        while at != end && at != NONE {
            self.table.steps += 1;
            let node = self.table.at(at);
            let shown = node.kind.is_text() && node.place.is_some();
            if shown && let Own::Run(run) = &mut node.own {
                run.x += shift;
            }
            (at, _) = self.table.next(text, at, shown);
        }
    }

    /// What each element of a text covers, by itself and with those in it.
    fn cover_text(&mut self, text: Slot, letters: &dyn Letters) {
        let (screen, batch) = (self.size.pixels(), self.batch);
        // Then what is different is known already.
        let known = self.faces.counts_again();
        let mut at = text;
        let mut last = text;
        while at != NONE {
            self.table.steps += 1;
            let node = self.table.at(at);
            let (mut covers, mut cost) = (PixelRect::EMPTY, Cost::of(work::ELEMENT));
            if let (Own::Run(run), Some(place)) = (&node.own, &node.place)
                && is_drawn(node)
            {
                covers = run.covers(place);
                let seen = covers.intersect(&screen);
                let work = run.work(place, seen, &screen, node.content.len());
                cost.work = cost.work.saturating_add(work);
                (cost.making, cost.used) = (run.making, run.used);
            } else if let Own::Run(run) = &mut node.own {
                // Others may have their places from now on.
                run.used = Used::default();
            }
            if known {
                node.cost_all = cost;
                node.covers_all = node.covers;
                last = at;
                (at, _) = self.table.next(text, at, true);
                continue;
            }
            let was = node.covers;
            let fate = fate_of_letters(node, batch);
            // All of them are somewhere else.
            node.whole |= fate == Some(Fate::Shifted);
            let steps = changed_letters(node, covers, letters, &screen, &mut self.fresh);
            self.table.steps += steps;
            let node = self.table.at(at);
            (node.whole, node.same) = (false, SAME);
            (node.covers, node.covers_all) = (covers, covers);
            node.cost_all = cost;
            if let Some(fate) = fate {
                self.has_fate(at, fate, was);
            }
            last = at;
            (at, _) = self.table.next(text, at, true);
        }
        // Back again: each comes after all that lies in it.
        let mut at = last;
        while at != text {
            self.table.steps += 1;
            let node = self.table.get(at);
            let (covers, cost) = (node.covers_all, node.cost_all);
            let (parent, mut before) = (node.parent, node.before);
            let above = self.table.at(parent);
            above.covers_all = above.covers_all.union(&covers);
            above.cost_all.add(&cost);
            if before == NONE {
                at = parent;
                continue;
            }
            while self.table.get(before).last != NONE {
                before = self.table.get(before).last;
            }
            at = before;
        }
    }
}

/// Whether the letters of an element that has a place are drawn, if there are
/// any.
fn is_drawn(node: &Node) -> bool {
    node.style.visibility == Visibility::Visible && node.style.fill != Ink::None
}

/// What became of the letters of one element, once they are laid out. None if
/// they are as they were.
fn fate_of_letters(node: &Node, batch: u64) -> Option<Fate> {
    let stay = match &node.own {
        Own::Run(run) => !node.whole && run.stands() == Some(run.stood),
        _ => false,
    };
    match (node.fated == batch).then_some(node.fate) {
        // Its place went, and nothing else is different.
        Some(Fate::Shifted) if stay && node.same == SAME => Some(Fate::Shifted),
        Some(_) => Some(Fate::Changed),
        None if !stay => Some(Fate::Changed),
        None => (node.same != SAME).then_some(Fate::Rewritten),
    }
}

/// Adds to the damage what is different in the letters of one element, which
/// cover `covers` now, and answers the steps that it took.
///
/// Where only the text is another one and its start stayed, the letters up to
/// the first that differs are as they were.
fn changed_letters(
    node: &Node,
    covers: PixelRect,
    letters: &dyn Letters,
    screen: &PixelRect,
    damage: &mut Damage,
) -> u64 {
    let (mut was, mut is, mut steps) = (node.covers, covers, 0);
    if !node.whole
        && let (Own::Run(run), Some(place)) = (&node.own, &node.place)
        && run.stands() == Some(run.stood)
    {
        if node.same == SAME {
            return 0;
        }
        let same = node.content.get(..node.same as usize).unwrap_or(&[]);
        let same = core::str::from_utf8(same).unwrap_or("");
        steps = (same.len() / 16) as u64;
        let shown = Shown::new(same, node.style.white_space, run.after_space);
        let width =
            shown.map(|(_, letter)| i64::from(letters.letter(run.face, letter).advance.raw()));
        let from = Run {
            x: run.x + width.sum::<i64>(),
            ..**run
        };
        // Where letters go to the right, none after that one is further left. The
        // others were as far to the left as they were then.
        let reach = run.reaches_left().map(|reach| reach.min(run.reached));
        if let Some(left) = reach.and_then(|reach| from.left_edge(place, reach)) {
            was.x0 = was.x0.max(left);
            is.x0 = is.x0.max(left);
        }
    }
    damage.add(was.intersect(screen));
    damage.add(is.intersect(screen));
    steps
}

/// A part of a text that `text-anchor` moves as a whole.
struct Part {
    first: Slot,
    /// Its first letter's place, and the anchor that goes with it.
    from: Option<(i64, TextAnchor)>,
    low: i64,
    high: i64,
    /// Its end without the last letters, and theirs without a space at the
    /// end.
    high_before: i64,
    last_trimmed: i64,
}

impl Part {
    const fn from(first: Slot) -> Self {
        Self {
            first,
            from: None,
            low: i64::MAX,
            high: i64::MIN,
            high_before: i64::MIN,
            last_trimmed: i64::MIN,
        }
    }

    fn add(&mut self, x: i64, run: &Run, anchor: TextAnchor) {
        self.from.get_or_insert((x, anchor));
        self.low = self.low.min(x);
        self.high_before = self.high;
        self.high = self.high.max(x + run.width);
        self.last_trimmed = x + run.trimmed();
    }

    /// The text ends here.
    fn trim(&mut self) {
        self.high = self.high_before.max(self.last_trimmed);
    }

    fn shift(&self) -> i64 {
        let Some((from, anchor)) = self.from else {
            return 0;
        };
        from - match anchor {
            TextAnchor::Start => self.low,
            TextAnchor::Middle => (self.low + self.high).div_euclid(2),
            TextAnchor::End => self.high,
        }
    }
}
