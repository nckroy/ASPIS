// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! PostScript's outlines: the table `CFF`, version 1.
//!
//! A letter is a small program that draws. It may call others, which draw parts
//! that many letters share. **Each of its instructions is a step,** and a letter
//! has a bounded number of those however its programs call each other.

use alloc::vec::Vec;

use crate::{
    Flaw,
    font::{FINE, Fine, Pen, Steps},
    limits::CALLS,
    octets::{Octets, Span, Stream},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cff {
    letters: Index,
    /// The programs that all letters share.
    shared: Index,
    /// Those of each of the font's parts, and which part a letter is in.
    parts: Vec<Index>,
    which: Which,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    One,
    /// An octet for each letter.
    Each(Span),
    /// Spans of letters, three octets each: the first letter, and the part.
    Spans(Span),
}

/// Most parts of a font: a letter's has an octet.
const PARTS: usize = 256;

/// A list of things of any length each. All of it lies in the file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Index {
    count: usize,
    size: usize,
    /// Where each begins, and after them the things themselves.
    places: Span,
    data: Span,
}

impl Index {
    /// Reads one that begins at `at`, and answers where it ends.
    fn read(file: &[u8], cff: Span, at: usize) -> Option<(Self, usize)> {
        let octets = cff.of(file);
        let count = usize::from(octets.u16(at)?);
        if count == 0 {
            return Some((Self::default(), at + 2));
        }
        let size = usize::from(octets.u8(at + 2)?);
        if !(1..=4).contains(&size) {
            return None;
        }
        let places = cff.part(at + 3, (count + 1) * size)?;
        // Places are counted from 1.
        let len = places.of(file).sized(count * size, size)?.checked_sub(1)?;
        let start = at + 3 + (count + 1) * size;
        let data = cff.part(start, len)?;
        let index = Self {
            count,
            size,
            places,
            data,
        };
        Some((index, start + len))
    }

    fn get<'a>(&self, file: &'a [u8], i: usize) -> Option<Octets<'a>> {
        if i >= self.count {
            return None;
        }
        let place = |i: usize| {
            let places = self.places.of(file);
            places.sized(i * self.size, self.size)?.checked_sub(1)
        };
        let (from, to) = (place(i)?, place(i + 1)?);
        self.data.of(file).part(from, to.checked_sub(from)?)
    }

    /// The program that a letter calls by a number. They are counted from the
    /// middle, so that more of them have a short number.
    fn call<'a>(&self, file: &'a [u8], number: i64) -> Option<Octets<'a>> {
        let middle = match self.count {
            0..1_240 => 107,
            1_240..33_900 => 1_131,
            _ => 32_768,
        };
        self.get(file, usize::try_from(number.checked_add(middle)?).ok()?)
    }
}

/// What is read of a list of a font's settings.
#[derive(Default)]
struct Settings {
    letters: Option<usize>,
    /// How long the settings of its one part are, and where.
    private: Option<(usize, usize)>,
    /// Where a part's programs begin, from its settings on.
    programs: Option<usize>,
    /// The parts of a font that has several, and which letter is in which.
    parts: Option<usize>,
    which: Option<usize>,
    /// The form of its letters' programs, if it isn't the usual one.
    odd: bool,
}

impl Settings {
    fn read(octets: Octets<'_>) -> Option<Self> {
        let mut settings = Self::default();
        let mut r = Stream::new(octets);
        // The last two numbers before a setting's name. None has more that
        // matters here.
        let mut last = [None; 2];
        while r.at() < octets.len() {
            let first = r.u8()?;
            let number = match first {
                28 => Some(i64::from(r.i16()?)),
                29 => Some(i64::from(r.i32()?)),
                30 => {
                    // A number with a fraction, which no setting here has.
                    while r.u8()? & 0xf != 0xf {}
                    None
                }
                32..=254 => Some(short_number(first, &mut r)?),
                name @ 0..=21 => {
                    let name = match name {
                        12 => 0x0c00 | u16::from(r.u8()?),
                        _ => name.into(),
                    };
                    let place = |v: Option<i64>| v.and_then(|v| usize::try_from(v).ok());
                    let [before, own] = last.map(place);
                    match name {
                        17 => settings.letters = Some(own?),
                        18 => settings.private = Some((before?, own?)),
                        19 => settings.programs = Some(own?),
                        0x0c06 => settings.odd = own? != 2,
                        0x0c24 => settings.parts = Some(own?),
                        0x0c25 => settings.which = Some(own?),
                        _ => {}
                    }
                    last = [None; 2];
                    continue;
                }
                _ => return None,
            };
            last = [last[1], number];
        }
        Some(settings)
    }

    /// The programs of the part that these settings are for.
    fn programs(&self, file: &[u8], cff: Span) -> Option<Index> {
        let Some((len, at)) = self.private else {
            return Some(Index::default());
        };
        let private = Self::read(cff.part(at, len)?.of(file))?;
        let Some(programs) = private.programs else {
            return Some(Index::default());
        };
        Some(Index::read(file, cff, at.checked_add(programs)?)?.0)
    }
}

/// A whole number of one octet or two, whose first octet is `first`, from 32
/// to 254.
fn short_number(first: u8, r: &mut Stream<'_>) -> Option<i64> {
    let v = i64::from(first);
    Some(match first {
        ..247 => v - 139,
        247..251 => (v - 247) * 256 + i64::from(r.u8()?) + 108,
        _ => -(v - 251) * 256 - i64::from(r.u8()?) - 108,
    })
}

impl Cff {
    pub(crate) fn open(file: &[u8], cff: Span, glyphs: u16) -> Option<Self> {
        let octets = cff.of(file);
        if octets.u8(0)? != 1 {
            return None;
        }
        let (_, at) = Index::read(file, cff, octets.u8(2)?.into())?;
        let (fonts, at) = Index::read(file, cff, at)?;
        let (_, at) = Index::read(file, cff, at)?;
        let (shared, _) = Index::read(file, cff, at)?;
        let font = Settings::read(fonts.get(file, 0)?)?;
        let (letters, _) = Index::read(file, cff, font.letters?)?;
        if font.odd || fonts.count != 1 || letters.count < usize::from(glyphs) {
            return None;
        }
        let (mut parts, mut which) = (Vec::new(), Which::One);
        if let Some(at) = font.parts {
            let (list, _) = Index::read(file, cff, at)?;
            if list.count > PARTS {
                return None;
            }
            for i in 0..list.count {
                let part = Settings::read(list.get(file, i)?)?;
                parts.push(part.programs(file, cff)?);
            }
            which = Which::read(octets, cff, font.which?, glyphs)?;
        } else {
            parts.push(font.programs(file, cff)?);
        }
        Some(Self {
            letters,
            shared,
            parts,
            which,
        })
    }

    pub(crate) fn draw(
        &self,
        file: &[u8],
        glyph: u16,
        pen: &mut Pen<'_>,
        steps: &mut Steps,
    ) -> Result<(), Flaw> {
        let part = self.which.of(file, glyph, steps)?;
        let own = self.parts.get(part).ok_or(Flaw::Broken)?;
        let program = self.letters.get(file, glyph.into()).ok_or(Flaw::Broken)?;
        let mut machine = Machine {
            stack: Stack::default(),
            at: [0; 2],
            stems: 0,
            begun: false,
            wide: false,
            pen,
            steps,
        };
        machine.run(program, |shared, number| {
            let programs = if shared { &self.shared } else { own };
            programs.call(file, number)
        })
    }
}

impl Which {
    fn read(octets: Octets<'_>, cff: Span, at: usize, glyphs: u16) -> Option<Self> {
        match octets.u8(at)? {
            0 => Some(Self::Each(cff.part(at + 1, glyphs.into())?)),
            3 => {
                let count = usize::from(octets.u16(at + 1)?);
                // After the last span comes the letter after all of them.
                Some(Self::Spans(cff.part(at + 3, 3 * count + 2)?))
            }
            _ => None,
        }
    }

    fn of(&self, file: &[u8], glyph: u16, steps: &mut Steps) -> Result<usize, Flaw> {
        let part = match self {
            Self::One => return Ok(0),
            Self::Each(each) => each.of(file).u8(glyph.into()),
            Self::Spans(spans) => {
                let (spans, count) = (spans.of(file), spans.len / 3);
                let (mut from, mut until) = (0, count);
                while from < until {
                    steps.take(1)?;
                    let middle = from + (until - from) / 2;
                    if spans.u16(3 * middle).ok_or(Flaw::Broken)? <= glyph {
                        from = middle + 1;
                    } else {
                        until = middle;
                    }
                }
                let last = from.checked_sub(1).ok_or(Flaw::Broken)?;
                spans.u8(3 * last + 2)
            }
        };
        part.map(usize::from).ok_or(Flaw::Broken)
    }
}

/// Numbers on the stack and places have 16 bits for the fraction.
type Exact = i64;
const EXACT: Exact = 1 << 16;
/// How far from its start an outline may go on its way. It ends far within that.
const FAR: Exact = (1 << 20) * EXACT;
/// Most numbers on the stack (Technical Note 5177, appendix B).
const STACK: usize = 48;

struct Stack {
    all: [Exact; STACK],
    len: usize,
}

impl Default for Stack {
    fn default() -> Self {
        Self {
            all: [0; STACK],
            len: 0,
        }
    }
}

impl Stack {
    fn push(&mut self, v: Exact) -> Option<()> {
        *self.all.get_mut(self.len)? = v;
        self.len += 1;
        Some(())
    }

    fn pop(&mut self) -> Option<Exact> {
        self.len = self.len.checked_sub(1)?;
        self.all.get(self.len).copied()
    }

    /// Takes all of them, the lowest first.
    fn take(&mut self) -> Args {
        let args = Args {
            all: self.all,
            at: 0,
            len: self.len,
        };
        self.len = 0;
        args
    }
}

/// What an instruction has been given.
struct Args {
    all: [Exact; STACK],
    at: usize,
    len: usize,
}

impl Args {
    const fn left(&self) -> usize {
        self.len - self.at
    }

    fn next(&mut self) -> Result<Exact, Flaw> {
        if self.at == self.len {
            return Err(Flaw::Broken);
        }
        self.at += 1;
        self.all.get(self.at - 1).copied().ok_or(Flaw::Broken)
    }
}

/// Runs a letter's program.
struct Machine<'a, 'p, 's> {
    stack: Stack,
    at: [Exact; 2],
    /// Hints that were declared, since a later instruction has a bit for each.
    stems: usize,
    /// A contour has begun.
    begun: bool,
    /// The letter's width, which may come before the first instruction's
    /// numbers, is behind us.
    wide: bool,
    pen: &'a mut Pen<'p>,
    steps: &'s mut Steps,
}

impl Machine<'_, '_, '_> {
    fn run<'f>(
        &mut self,
        program: Octets<'f>,
        call: impl Fn(bool, i64) -> Option<Octets<'f>>,
    ) -> Result<(), Flaw> {
        let mut now = Stream::new(program);
        // The programs that wait for this one to end.
        let mut waiting = [None; CALLS];
        let mut depth = 0;
        loop {
            self.steps.take(1)?;
            let first = now.u8().ok_or(Flaw::Broken)?;
            match first {
                10 | 29 => {
                    let number = self.stack.pop().ok_or(Flaw::Broken)?;
                    let next = call(first == 29, number.div_euclid(EXACT));
                    let place = waiting.get_mut(depth).ok_or(Flaw::TooLarge)?;
                    *place = Some(now);
                    depth += 1;
                    now = Stream::new(next.ok_or(Flaw::Parts)?);
                }
                11 => {
                    depth = depth.checked_sub(1).ok_or(Flaw::Broken)?;
                    now = waiting.get(depth).copied().flatten().ok_or(Flaw::Broken)?;
                }
                14 => {
                    // An old way to put a letter and an accent together.
                    let args = self.stack.len;
                    return match args {
                        0 | 1 => Ok(()),
                        _ => Err(Flaw::Unsupported),
                    };
                }
                28 | 32..=255 => {
                    let v = match first {
                        28 => i64::from(now.i16().ok_or(Flaw::Broken)?) * EXACT,
                        255 => i64::from(now.i32().ok_or(Flaw::Broken)?),
                        _ => short_number(first, &mut now).ok_or(Flaw::Broken)? * EXACT,
                    };
                    self.stack.push(v).ok_or(Flaw::Broken)?;
                }
                19 | 20 => {
                    self.stem();
                    now.skip(self.stems.div_ceil(8)).ok_or(Flaw::Broken)?;
                }
                12 => {
                    let second = now.u8().ok_or(Flaw::Broken)?;
                    self.steps.take(self.stack.len)?;
                    self.flex(second)?;
                }
                _ => {
                    self.steps.take(self.stack.len)?;
                    self.draw(first)?;
                }
            }
        }
    }

    /// Declares hints, two numbers each. Before the first ones the letter's
    /// width may stand.
    fn stem(&mut self) {
        self.stems += self.stack.len / 2;
        self.stack.len = 0;
        self.wide = true;
    }

    fn draw(&mut self, instruction: u8) -> Result<(), Flaw> {
        if matches!(instruction, 1 | 3 | 18 | 23) {
            self.stem();
            return Ok(());
        }
        let mut args = self.stack.take();
        let a = &mut args;
        match instruction {
            // rmoveto, hmoveto, vmoveto
            21 | 22 | 4 => {
                let own = if instruction == 21 { 2 } else { 1 };
                if !core::mem::replace(&mut self.wide, true) && a.left() == own + 1 {
                    a.next()?;
                }
                let (x, y) = match instruction {
                    21 => (a.next()?, a.next()?),
                    22 => (a.next()?, 0),
                    _ => (0, a.next()?),
                };
                self.by(x, y)?;
                self.begun = true;
                self.pen.go(fine(self.at))?;
            }
            // rlineto, and rcurveline, which ends with one line
            5 => {
                while a.left() > 0 {
                    let (x, y) = (a.next()?, a.next()?);
                    self.line(x, y)?;
                }
            }
            // hlineto, vlineto: to the side and up, one after the other
            6 | 7 => {
                let mut level = instruction == 6;
                while a.left() > 0 {
                    let by = a.next()?;
                    let (x, y) = if level { (by, 0) } else { (0, by) };
                    self.line(x, y)?;
                    level = !level;
                }
            }
            // rrcurveto, and rcurveline
            8 | 24 => {
                let after = if instruction == 24 { 2 } else { 0 };
                while a.left() > after {
                    self.curve_of(a)?;
                }
                if after > 0 {
                    let (x, y) = (a.next()?, a.next()?);
                    self.line(x, y)?;
                }
            }
            // rlinecurve
            25 => {
                while a.left() > 6 {
                    let (x, y) = (a.next()?, a.next()?);
                    self.line(x, y)?;
                }
                self.curve_of(a)?;
            }
            // vvcurveto
            26 => {
                let mut x = if a.left() % 4 == 1 { a.next()? } else { 0 };
                while a.left() > 0 {
                    let (y, bx, by, cy) = (a.next()?, a.next()?, a.next()?, a.next()?);
                    self.curve([[x, y], [bx, by], [0, cy]])?;
                    x = 0;
                }
            }
            // hhcurveto
            27 => {
                let mut y = if a.left() % 4 == 1 { a.next()? } else { 0 };
                while a.left() > 0 {
                    let (x, bx, by, cx) = (a.next()?, a.next()?, a.next()?, a.next()?);
                    self.curve([[x, y], [bx, by], [cx, 0]])?;
                    y = 0;
                }
            }
            // vhcurveto, hvcurveto: curves that begin level and end upright,
            // and the other way around, one after the other
            30 | 31 => {
                let mut level = instruction == 31;
                while a.left() > 0 {
                    let (by, bx, bend, cy) = (a.next()?, a.next()?, a.next()?, a.next()?);
                    let end = if a.left() == 1 { a.next()? } else { 0 };
                    self.curve(if level {
                        [[by, 0], [bx, bend], [end, cy]]
                    } else {
                        [[0, by], [bx, bend], [cy, end]]
                    })?;
                    level = !level;
                }
            }
            _ => return Err(Flaw::Broken),
        }
        Ok(())
    }

    /// Two curves that are nearly a line, and hint that they may be drawn as
    /// one.
    fn flex(&mut self, instruction: u8) -> Result<(), Flaw> {
        let mut args = self.stack.take();
        let a = &mut args;
        let mut next = || a.next();
        match instruction {
            // hflex
            34 => {
                let (x1, x2, y2, x3) = (next()?, next()?, next()?, next()?);
                let (x4, x5, x6) = (next()?, next()?, next()?);
                self.curve([[x1, 0], [x2, y2], [x3, 0]])?;
                self.curve([[x4, 0], [x5, -y2], [x6, 0]])
            }
            // flex, whose last number is about the hint
            35 => {
                for _ in 0..2 {
                    self.curve_of(a)?;
                }
                a.next().map(|_| ())
            }
            // hflex1
            36 => {
                let (x1, y1, x2, y2, x3) = (next()?, next()?, next()?, next()?, next()?);
                let (x4, x5, y5, x6) = (next()?, next()?, next()?, next()?);
                self.curve([[x1, y1], [x2, y2], [x3, 0]])?;
                self.curve([[x4, 0], [x5, y5], [x6, -(y1 + y2 + y5)]])
            }
            // flex1: the last place goes on along the longer way, and is as
            // high, or as far, as the first
            37 => {
                let mut ways = [[0; 2]; 5];
                let mut sum = [0; 2];
                for way in &mut ways {
                    *way = [next()?, next()?];
                    sum = [sum[0] + way[0], sum[1] + way[1]];
                }
                let last = next()?;
                let [a, b, c, d, e] = ways;
                let end = if sum[0].abs() > sum[1].abs() {
                    [last, -sum[1]]
                } else {
                    [-sum[0], last]
                };
                self.curve([a, b, c])?;
                self.curve([d, e, end])
            }
            // Sums and conditions, which the standard has given up.
            _ => Err(Flaw::Unsupported),
        }
    }

    fn by(&mut self, x: Exact, y: Exact) -> Result<(), Flaw> {
        self.at = [self.at[0] + x, self.at[1] + y];
        if self.at[0].abs().max(self.at[1].abs()) > FAR {
            return Err(Flaw::TooFar);
        }
        Ok(())
    }

    fn line(&mut self, x: Exact, y: Exact) -> Result<(), Flaw> {
        if !self.begun {
            return Err(Flaw::Broken);
        }
        self.by(x, y)?;
        self.pen.line(fine(self.at))
    }

    fn curve_of(&mut self, a: &mut Args) -> Result<(), Flaw> {
        let mut pair = || Ok([a.next()?, a.next()?]);
        let ways = [pair()?, pair()?, pair()?];
        self.curve(ways)
    }

    /// Each way begins where the one before ends.
    fn curve(&mut self, ways: [[Exact; 2]; 3]) -> Result<(), Flaw> {
        if !self.begun {
            return Err(Flaw::Broken);
        }
        let mut places = [[0; 2]; 3];
        for (place, [x, y]) in places.iter_mut().zip(ways) {
            self.by(x, y)?;
            *place = fine(self.at);
        }
        self.pen.cubic(places)
    }
}

fn fine(at: [Exact; 2]) -> [Fine; 2] {
    at.map(|v| (v + EXACT / FINE / 2).div_euclid(EXACT / FINE))
}
