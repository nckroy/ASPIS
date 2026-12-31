// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TrueType's outlines: the tables `loca` and `glyf`.
//!
//! A letter is a list of places, or is put together from other letters, each
//! moved and perhaps scaled. **Those are counted before anything is worked out
//! of them,** in all of the letter together, since a few octets could else ask
//! for billions of places.

use alloc::vec::Vec;

use crate::{
    Flaw,
    font::{FINE, Fine, Pen, Steps},
    limits::{COMPONENTS, LEVELS, POINTS},
    octets::{Octets, Span, Stream},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Glyf {
    loca: Span,
    glyf: Span,
    /// Places in the file have four octets, and not two.
    long: bool,
    glyphs: u16,
}

/// A place of an outline as the table has it.
#[derive(Clone, Copy, Debug)]
struct Dot {
    x: Fine,
    y: Fine,
    /// The outline goes through it. Otherwise it is a control point.
    on: bool,
    /// The last one of its contour.
    last: bool,
}

/// A letter on its way.
struct Work<'a, 's> {
    file: &'a [u8],
    dots: Vec<Dot>,
    parts: usize,
    steps: &'s mut Steps,
}

/// How a part of a letter is moved, in 1/16384.
struct Turn {
    xx: i64,
    xy: i64,
    yx: i64,
    yy: i64,
}

const ONE: i64 = 1 << 14;

impl Glyf {
    pub(crate) fn open(loca: Span, glyf: Span, long: bool, glyphs: u16) -> Option<Self> {
        let each = if long { 4 } else { 2 };
        ((usize::from(glyphs) + 1) * each <= loca.len).then_some(Self {
            loca,
            glyf,
            long,
            glyphs,
        })
    }

    /// A letter's octets. None if there are none, as for a space.
    fn octets<'a>(&self, file: &'a [u8], glyph: u16) -> Result<Option<Octets<'a>>, Flaw> {
        let loca = self.loca.of(file);
        let place = |i: usize| {
            if self.long {
                loca.u32(4 * i).map(|v| v as usize)
            } else {
                loca.u16(2 * i).map(|v| 2 * usize::from(v))
            }
        };
        let glyph = usize::from(glyph);
        let from = place(glyph).ok_or(Flaw::Broken)?;
        let to = place(glyph + 1).ok_or(Flaw::Broken)?;
        if from == to {
            return Ok(None);
        }
        let len = to.checked_sub(from).ok_or(Flaw::Broken)?;
        let octets = self.glyf.of(file).part(from, len).ok_or(Flaw::Broken)?;
        Ok(Some(octets))
    }

    pub(crate) fn draw(
        &self,
        file: &[u8],
        glyph: u16,
        bearing: Option<i16>,
        pen: &mut Pen<'_>,
        steps: &mut Steps,
    ) -> Result<(), Flaw> {
        let mut work = Work {
            file,
            dots: Vec::new(),
            parts: 0,
            steps,
        };
        self.gather(glyph, 0, &mut work)?;
        // The outline stands where the table of widths says it begins.
        let head = self.octets(file, glyph)?.and_then(|octets| octets.i16(2));
        let shift = match (bearing, head) {
            (Some(bearing), Some(left)) => Fine::from(bearing) - Fine::from(left),
            _ => 0,
        };
        let mut rest = work.dots.as_mut_slice();
        while let Some(last) = rest.iter().position(|dot| dot.last) {
            let (contour, after) = rest.split_at_mut_checked(last + 1).unwrap_or_default();
            for dot in &mut *contour {
                dot.x += shift * FINE;
            }
            close(contour, pen)?;
            rest = after;
        }
        Ok(())
    }

    /// Adds a letter's places, and those of its parts, to the ones at hand. It
    /// calls itself for a part, at most [`LEVELS`] deep.
    fn gather(&self, glyph: u16, level: usize, work: &mut Work<'_, '_>) -> Result<(), Flaw> {
        work.steps.take(8)?;
        if glyph >= self.glyphs {
            return Err(Flaw::Parts);
        }
        let Some(octets) = self.octets(work.file, glyph)? else {
            return Ok(());
        };
        let contours = octets.i16(0).ok_or(Flaw::Broken)?;
        // Its box comes next, which only the letter as a whole needs.
        let body = octets.from(10).ok_or(Flaw::Broken)?;
        match usize::try_from(contours) {
            Ok(0) => Ok(()),
            Ok(contours) => simple(body, contours, work),
            Err(_) => self.parts(body, level, work),
        }
    }

    fn parts(&self, body: Octets<'_>, level: usize, work: &mut Work<'_, '_>) -> Result<(), Flaw> {
        if level == LEVELS {
            return Err(Flaw::TooLarge);
        }
        let mut r = Stream::new(body);
        let whole = work.dots.len();
        loop {
            work.parts += 1;
            if work.parts > COMPONENTS {
                return Err(Flaw::TooLarge);
            }
            let flags = r.u16().ok_or(Flaw::Broken)?;
            let has = |bit: u32| flags & 1 << bit != 0;
            let glyph = r.u16().ok_or(Flaw::Broken)?;
            let part = Part::read(&mut r, &has).ok_or(Flaw::Broken)?;
            let from = work.dots.len();
            self.gather(glyph, level + 1, work)?;
            let count = work.dots.len() - from;
            work.steps.take(count)?;
            let (before, own) = work.dots.split_at_mut_checked(from).ok_or(Flaw::Broken)?;
            for dot in &mut *own {
                (dot.x, dot.y) = part.turn.of(dot.x, dot.y);
            }
            let (x, y) = match part.goes {
                Goes::By(x, y) => (x, y),
                Goes::Onto(place, dot) => {
                    let place = whole.checked_add(place).and_then(|i| before.get(i));
                    let (place, dot) = place.zip(own.get(dot)).ok_or(Flaw::Parts)?;
                    (place.x - dot.x, place.y - dot.y)
                }
            };
            for dot in own {
                (dot.x, dot.y) = (dot.x + x, dot.y + y);
                // Parts in parts can't grow past what is worked out here.
                if dot.x.abs().max(dot.y.abs()) > 1 << 40 {
                    return Err(Flaw::TooFar);
                }
            }
            if !has(5) {
                return Ok(());
            }
        }
    }
}

/// Where a part goes.
enum Goes {
    By(Fine, Fine),
    /// One of its own places onto one of those that the letter has already.
    Onto(usize, usize),
}

struct Part {
    turn: Turn,
    goes: Goes,
}

impl Part {
    fn read(r: &mut Stream<'_>, has: &dyn Fn(u32) -> bool) -> Option<Self> {
        let (a, b) = match (has(0), has(1)) {
            (true, true) => (r.i16()?.into(), r.i16()?.into()),
            (true, false) => (r.u16()?.into(), r.u16()?.into()),
            (false, true) => (r.u8()?.cast_signed().into(), r.u8()?.cast_signed().into()),
            (false, false) => (r.u8()?.into(), r.u8()?.into()),
        };
        let mut turn = Turn {
            xx: ONE,
            xy: 0,
            yx: 0,
            yy: ONE,
        };
        if has(3) {
            turn.xx = r.i16()?.into();
            turn.yy = turn.xx;
        } else if has(6) {
            (turn.xx, turn.yy) = (r.i16()?.into(), r.i16()?.into());
        } else if has(7) {
            (turn.xx, turn.xy) = (r.i16()?.into(), r.i16()?.into());
            (turn.yx, turn.yy) = (r.i16()?.into(), r.i16()?.into());
        }
        let goes = if has(1) {
            // The way itself is scaled only if the font says so.
            let scaled = has(11) && !has(12);
            let long = |a: i64, b: i64| (a * a + b * b).unsigned_abs().isqrt().cast_signed();
            let by = |way: i64, scale: i64| match scaled {
                true => (way * FINE * scale + ONE / 2).div_euclid(ONE),
                false => way * FINE,
            };
            Goes::By(by(a, long(turn.xx, turn.xy)), by(b, long(turn.yx, turn.yy)))
        } else {
            Goes::Onto(usize::try_from(a).ok()?, usize::try_from(b).ok()?)
        };
        Some(Self { turn, goes })
    }
}

impl Turn {
    fn of(&self, x: Fine, y: Fine) -> (Fine, Fine) {
        let near = |sum: i64| (sum + ONE / 2).div_euclid(ONE);
        (
            near(x * self.xx + y * self.yx),
            near(x * self.xy + y * self.yy),
        )
    }
}

/// Reads the places of a letter that isn't put together from others.
fn simple(body: Octets<'_>, contours: usize, work: &mut Work<'_, '_>) -> Result<(), Flaw> {
    let mut r = Stream::new(body);
    let from = work.dots.len();
    work.steps.take(contours)?;
    let mut count = 0;
    for _ in 0..contours {
        let end = usize::from(r.u16().ok_or(Flaw::Broken)?) + 1;
        if end <= count {
            return Err(Flaw::Broken);
        }
        count = end;
        if from + count > POINTS {
            return Err(Flaw::TooLarge);
        }
    }
    let hints = r.u16().ok_or(Flaw::Broken)?;
    r.skip(hints.into()).ok_or(Flaw::Broken)?;
    work.steps.take(3 * count)?;

    // Each place's flags stand for the next ones too, if it says so.
    const NOTHING: Dot = Dot {
        x: 0,
        y: 0,
        on: false,
        last: false,
    };
    let mut flags = Vec::with_capacity(count);
    while flags.len() < count {
        let flag = r.u8().ok_or(Flaw::Broken)?;
        let more = match flag & 8 {
            0 => 0,
            _ => usize::from(r.u8().ok_or(Flaw::Broken)?),
        };
        let more = (more + 1).min(count - flags.len());
        flags.resize(flags.len() + more, flag);
    }
    work.dots.resize(from + count, NOTHING);
    let dots = work.dots.get_mut(from..).ok_or(Flaw::Broken)?;
    // Each axis for itself: one octet, whose sign is a flag, two octets, or
    // nothing where the place before has the same number.
    let mut axis = |short: u8, same: u8, set: &dyn Fn(&mut Dot, Fine)| {
        let mut at: Fine = 0;
        for (dot, flag) in dots.iter_mut().zip(&flags) {
            at += match (flag & short != 0, flag & same != 0) {
                (true, plus) => {
                    let by = Fine::from(r.u8()?);
                    if plus { by } else { -by }
                }
                (false, true) => 0,
                (false, false) => r.i16()?.into(),
            };
            set(dot, at * FINE);
        }
        Some(())
    };
    axis(2, 16, &|dot, x| dot.x = x).ok_or(Flaw::Broken)?;
    axis(4, 32, &|dot, y| dot.y = y).ok_or(Flaw::Broken)?;
    for (dot, flag) in dots.iter_mut().zip(&flags) {
        dot.on = flag & 1 != 0;
    }
    let mut ends = Stream::new(body);
    for _ in 0..contours {
        let end = usize::from(ends.u16().ok_or(Flaw::Broken)?);
        if let Some(dot) = dots.get_mut(end) {
            dot.last = true;
        }
    }
    Ok(())
}

/// Draws one contour. Between two control points that follow each other lies a
/// place that the outline goes through, in the middle.
fn close(contour: &[Dot], pen: &mut Pen<'_>) -> Result<(), Flaw> {
    let (Some(first), Some(last)) = (contour.first(), contour.last()) else {
        return Ok(());
    };
    let place = |dot: &Dot| [dot.x, dot.y];
    let middle = |a: &Dot, b: &Dot| [(a.x + b.x).div_euclid(2), (a.y + b.y).div_euclid(2)];
    // Where it begins, and the places that come after that.
    let (start, rest) = if first.on {
        (place(first), contour.get(1..))
    } else if last.on {
        (place(last), contour.get(..contour.len() - 1))
    } else {
        (middle(last, first), Some(contour))
    };
    pen.go(start)?;
    let mut control: Option<&Dot> = None;
    for dot in rest.unwrap_or(&[]) {
        match (control, dot.on) {
            (None, true) => pen.line(place(dot))?,
            (None, false) => control = Some(dot),
            (Some(a), true) => {
                pen.quad(place(a), place(dot))?;
                control = None;
            }
            (Some(a), false) => {
                pen.quad(place(a), middle(a, dot))?;
                control = Some(dot);
            }
        }
    }
    if let Some(a) = control {
        pen.quad(place(a), start)?;
    }
    Ok(())
}
