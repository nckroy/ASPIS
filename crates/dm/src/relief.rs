// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad for a login and for a lock, and dm's own after F12: one pad in relief,
//! with the logo, the boxes and the lines. **Where something is, only this module
//! says,** with the numbers of [`look`](crate::look). What there is, a
//! [`Picture`] says.
//!
//! Light falls from the upper left. So what is raised is light at its top and left
//! and dark at its bottom and right ([`raised`]), and what is sunk is the other way
//! round ([`sunk`]). The corners between the two are mitered.
//!
//! **A program can draw the same in its window.** What says that a pad is ASPIS's
//! own is F12 and the bar at the top, and nothing in here.

use alloc::rc::Rc;

use aspis_login::{
    picture::{Field, Look, Picture},
    texts,
};
use aspis_pad::wiped::Wiped;
use aspis_raster::{Color, Factor, FillRule, Num, Point, Transform};
use aspis_svg::{Handle, ROOT, Segment, Step};

use crate::{
    logo,
    look::{
        CHOICE_EDGE, CHOICE_GAP, CHOICE_HIGH, CHOICE_LEFT, CHOICE_MARK, CHOICE_STAND, FIELD_EDGE,
        FIELD_HIGH, FIELD_MARK, FIELD_RIGHT, FIELD_ROOM, FIELD_STAND, FIELD_TOPS, INK, LABEL_GAP,
        LABEL_LEFT, LABEL_WIDE, LOGO_AT, LOGO_GROOVE_EDGE, LOGO_LIFTS, LOGO_THIN, LOGO_WIDE,
        Letters, PAD_EDGE, PAD_HIGH, PAD_LOW_BY, PAD_WIDE, PAGE_TOPS, RELIEF, RULE, RULE_EDGE,
    },
    paint::cut,
    scene::{Fixed, Scene, px},
    windows::Area,
};

// ---- Edges ----------------------------------------------------------------

/// The two edges inside of an area: the first color at its top and left, the second
/// at its bottom and right. They take this number and the next one.
pub fn edges(scene: &mut Scene, number: Handle, at: Area, wide: i32, [first, second]: [Color; 2]) {
    if at.is_empty() {
        return;
    }
    let to: Fixed<Step> = Fixed::Made(Rc::new([Step::Translate(px(at.x), px(at.y))]));
    let point = |x, y| Point::new(px(x), px(y));
    // From the lower left corner to the upper right one, on the outside and back
    // on the inside. Both sides share the slanted corners.
    let side = |x, y, inner_x, inner_y| -> Fixed<Segment> {
        Fixed::Made(Rc::new([
            Segment::Move(point(x, y)),
            Segment::Line(point(at.wide, 0)),
            Segment::Line(point(at.wide - wide, wide)),
            Segment::Line(point(inner_x, inner_y)),
            Segment::Line(point(wide, at.high - wide)),
            Segment::Line(point(0, at.high)),
            Segment::Close,
        ]))
    };
    let top = side(0, 0, wide, wide);
    let below = side(at.wide, at.high, at.wide - wide, at.high - wide);
    scene.shape(number, ROOT, (to.clone(), top), FillRule::NonZero, first);
    scene.shape(number + 1, ROOT, (to, below), FillRule::NonZero, second);
}

/// Something that stands out from the pad. It takes three numbers.
pub fn raised(scene: &mut Scene, number: Handle, at: Area, edge: i32) {
    scene.rect(number, ROOT, at, RELIEF.ground);
    edges(scene, number + 1, at, edge, [RELIEF.light, RELIEF.dark]);
}

/// Something that lies deeper than the pad. It takes three numbers.
pub fn sunk(scene: &mut Scene, number: Handle, at: Area, edge: i32) {
    scene.rect(number, ROOT, at, RELIEF.well);
    edges(scene, number + 1, at, edge, [RELIEF.deep, RELIEF.light]);
}

/// A line that is cut into the pad. It takes two numbers.
pub fn groove(scene: &mut Scene, number: Handle, at: Area, edge: i32) {
    edges(scene, number, at, edge, [RELIEF.dark, RELIEF.light]);
}

// ---- The logo -------------------------------------------------------------

/// From the logo's own places to the pad's, and so much further to the right and
/// down, in 1/4096 of a pixel.
fn placed(by: i32) -> Step {
    let [left, top, wide, _] = logo::VIEW;
    let wide = i64::from(wide.max(1));
    let part = |v: i64, one: i64| (v * i64::from(LOGO_WIDE) * one + wide / 2).div_euclid(wide);
    // Every number here is small.
    let raw = |v: i64| i32::try_from(v).unwrap_or(0);
    let to = |at: i32, from: i32| {
        let from = raw(part(i64::from(from), 4096));
        Num::from_raw(at * 4096 - from + by)
    };
    let scale = Factor::from_raw(raw(part(1, 65_536)));
    Step::Matrix(Transform {
        e: to(LOGO_AT.0, left),
        f: to(LOGO_AT.1, top),
        ..Transform::scale(scale, scale)
    })
}

/// The logo's elements have the numbers from here on. A part has 100 of them, and
/// each of its copies 10.
const LOGO: Handle = 1_000;

/// How far the copies of a part are from its face, by its name.
pub type Lifts = fn(&str) -> &'static [i32];

/// As it is on the pad.
pub fn lifts(part: &str) -> &'static [i32] {
    match part == LOGO_THIN.0 {
        true => LOGO_THIN.1,
        false => LOGO_LIFTS,
    }
}

/// Each part is there several times, one over the other: dark further down to the
/// right, light further up to the left, and its face on top in the pad's color. A
/// part covers the edges of those behind it. `lifts` says how far away the copies of
/// a part are.
pub fn emblem(scene: &mut Scene, lifts: Lifts) {
    let mut number = LOGO;
    for part in &logo::PARTS {
        if part.name == logo::WORD {
            ring(scene, number);
            number += 100;
        }
        let far = lifts(part.name);
        let away = |sign: i32, color| far.iter().map(move |lift| (sign * lift * 4096, color));
        let copies = away(1, RELIEF.dark)
            .chain(away(-1, RELIEF.light))
            .chain([(0, RELIEF.ground)]);
        for ((by, color), group) in copies.zip((number..).step_by(10)) {
            scene.group_by(group, ROOT, placed(by));
            for (piece, own) in part.pieces.iter().zip(group + 1..) {
                let shape = (Fixed::Own(piece.steps), Fixed::Own(piece.path));
                scene.shape(own, group, shape, piece.rule, color);
            }
        }
        number += 100;
    }
}

/// The groove in the shield.
fn ring(scene: &mut Scene, number: Handle) {
    let copies = [
        (-LOGO_GROOVE_EDGE, RELIEF.dark, &logo::RING),
        (LOGO_GROOVE_EDGE, RELIEF.light, &logo::RING),
        (0, RELIEF.ground, &logo::RING_INSIDE),
    ];
    for ((by, color, path), group) in copies.into_iter().zip((number..).step_by(10)) {
        scene.group_by(group, ROOT, placed(by));
        let shape = (Fixed::Own(&logo::RING_STEPS), Fixed::Own(path));
        scene.shape(group + 1, group, shape, FillRule::NonZero, color);
    }
}

// ---- The page ---------------------------------------------------------------

/// The numbers of the elements that aren't the logo's.
const PAD: Handle = 1;
const RULE_FROM: Handle = 5;
/// A field has 10, a line 1 and a choice 10.
const FIELDS: Handle = 10;
const LINES: Handle = 40;
const KEYS: Handle = 60;
const CHOICES: Handle = 70;

/// The column where every box begins.
pub fn field_left(letters: &Letters) -> i32 {
    let labels = [
        texts::NAME,
        texts::PASSPHRASE,
        texts::NEW_ONE,
        texts::ONCE_MORE,
        texts::DATE,
    ];
    let longest = labels.iter().map(|label| label.len()).max();
    let longest = longest.and_then(|n| i32::try_from(n).ok()).unwrap_or(0);
    LABEL_LEFT + LABEL_WIDE.max((longest + LABEL_GAP) * letters.width)
}

/// How much further up everything is on a pad of this height: one that is lower than
/// [`PAD_HIGH`] has no logo.
fn up(high: i32) -> i32 {
    if high >= PAD_HIGH { 0 } else { PAD_LOW_BY }
}

/// The box whose upper edge is there. **What is drawn and what a click finds come
/// from here.**
fn field_area(letters: &Letters, top: i32) -> Area {
    let left = field_left(letters);
    Area::new(left, top, FIELD_RIGHT - left, FIELD_HIGH)
}

/// The field of a page whose box has this pixel of the pad, if anybody can type in
/// it: 0 or 1.
pub fn field_at(
    picture: &Picture,
    letters: &Letters,
    (_, high): (i32, i32),
    (x, y): (i32, i32),
) -> Option<usize> {
    let mut fields = picture.fields.iter().zip(FIELD_TOPS);
    fields.position(|(field, top)| field.is_typed && field_area(letters, top - up(high)).has(x, y))
}

/// A page that is being drawn.
struct Page<'a> {
    scene: Scene,
    letters: &'a Letters,
    cursor: Option<Area>,
}

/// How many cells there are.
fn cells(pixels: i32, letters: &Letters) -> usize {
    usize::try_from(pixels / letters.width.max(1)).unwrap_or(0)
}

/// The end of a text that is longer than this.
fn end_of(text: &str, most: usize) -> &str {
    let from = text.chars().count().saturating_sub(most);
    let from = text.char_indices().nth(from);
    from.and_then(|(at, _)| text.get(at..)).unwrap_or("")
}

impl Page<'_> {
    /// A text whose first cell has this corner. What has no room in front of `right`
    /// is cut.
    fn write(&mut self, number: Handle, (x, y): (i32, i32), right: i32, text: &str, bold: bool) {
        if text.is_empty() {
            return;
        }
        let text = cut(text, cells(right - x, self.letters));
        match Wiped::of(&text) {
            Ok(text) => {
                let at = (x, y + self.letters.stand);
                self.scene.text(number, ROOT, at, (INK, bold), text);
            }
            Err(_) => self.scene.lack(),
        }
    }

    fn field(&mut self, number: Handle, top: i32, field: &Field) {
        let left = field_left(self.letters);
        let row = top + FIELD_STAND - self.letters.stand;
        self.write(number, (LABEL_LEFT, row), left, field.label, false);
        if !field.is_typed {
            // Nobody can type there, so nothing looks as if.
            let at = (left + FIELD_ROOM, row);
            self.write(number + 1, at, FIELD_RIGHT, &field.shown, false);
            return;
        }
        let area = field_area(self.letters, top);
        sunk(&mut self.scene, number + 2, area, FIELD_EDGE);
        if field.is_here {
            let inside = Area::new(
                area.x + FIELD_EDGE,
                area.y + FIELD_EDGE,
                area.wide - 2 * FIELD_EDGE,
                area.high - 2 * FIELD_EDGE,
            );
            self.scene.frame(number + 5, ROOT, inside, FIELD_MARK);
        }
        // One cell is the cursor's, also behind the last letter that fits.
        let room = cells(area.wide - 2 * FIELD_ROOM, self.letters).saturating_sub(1);
        let shown = end_of(&field.shown, room);
        let first = area.x + FIELD_ROOM;
        self.write(number + 1, (first, row), FIELD_RIGHT, shown, false);
        if field.is_here {
            let many = i32::try_from(shown.chars().count()).unwrap_or(0);
            let x = first + many * self.letters.width;
            self.cursor = Some(Area::new(x, row, self.letters.width, self.letters.line));
        }
    }

    fn choice(&mut self, number: Handle, top: i32, text: &str, is_chosen: bool) {
        let row = top + CHOICE_STAND - self.letters.stand;
        if is_chosen {
            let wide = PAD_WIDE - 2 * CHOICE_LEFT;
            let plate = Area::new(CHOICE_LEFT, top, wide, CHOICE_HIGH);
            raised(&mut self.scene, number, plate, CHOICE_EDGE);
            self.line(number + 3, (LABEL_LEFT, row), CHOICE_MARK);
        }
        let behind = LABEL_LEFT + 2 * self.letters.width;
        self.line(number + 4, (behind, row), text);
    }

    fn line(&mut self, number: Handle, at: (i32, i32), text: &str) {
        self.write(number, at, PAD_WIDE - PAD_EDGE, text, false);
    }
}

/// The document of a pad of this size, and where its cursor is.
///
/// A pad that is lower than [`PAD_HIGH`] is the one without a logo.
pub fn page(
    picture: &Picture,
    letters: &Letters,
    (wide, high): (i32, i32),
) -> (Scene, Option<Area>) {
    let mut page = Page {
        scene: Scene::of(letters),
        letters,
        cursor: None,
    };
    raised(&mut page.scene, PAD, Area::new(0, 0, wide, high), PAD_EDGE);
    let up = up(high);
    if up == 0 {
        emblem(&mut page.scene, lifts);
        groove(&mut page.scene, RULE_FROM, RULE, RULE_EDGE);
    }

    let fields = picture.fields.iter().zip(FIELD_TOPS);
    for ((field, top), number) in fields.zip((FIELDS..).step_by(10)) {
        page.field(number, top - up, field);
    }
    let below = picture.fields.len().min(FIELD_TOPS.len());
    let mut top = PAGE_TOPS.get(below).map_or(0, |top| top - up);
    for (line, number) in picture.lines.iter().zip(LINES..KEYS) {
        let is_title = line.look == Look::Title;
        let right = PAD_WIDE - PAD_EDGE;
        page.write(number, (LABEL_LEFT, top), right, &line.text, is_title);
        top += letters.line;
    }
    if !picture.choices.is_empty() {
        top += CHOICE_GAP;
        for (choice, number) in picture.choices.iter().zip((CHOICES..).step_by(10)) {
            page.choice(number, top, choice.text, choice.is_chosen);
            top += CHOICE_HIGH;
        }
        top += CHOICE_GAP;
    }
    page.line(KEYS, (LABEL_LEFT, top), picture.keys);
    (page.scene, page.cursor)
}
