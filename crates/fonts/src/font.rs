// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use alloc::vec::Vec;

use aspis_font_info::{Extent, Name, Piece, Place, limits::EMS};

use crate::{
    Flaw, Part, Refused,
    cff::Cff,
    glyf::Glyf,
    limits::{FILE, POINTS, STEPS, TABLES, UNITS},
    map::Map,
    names,
    octets::{Octets, Span},
};

/// Where everything is in a file that [`Font::open`] took. It is kept beside
/// the file's octets, so that a font needn't be opened again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tables {
    /// The file's length, so that no other file is read with it.
    len: usize,
    glyphs: u16,
    units: u16,
    hmtx: Span,
    /// How many letters have a width of their own. All others have the last
    /// one's.
    widths: u16,
    map: Map,
    outlines: Outlines,
    pub(crate) family: Name,
    pub(crate) weight: u16,
    pub(crate) italic: bool,
    pub(crate) ascent: u16,
    pub(crate) descent: u16,
    varies: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outlines {
    Glyf(Glyf),
    Cff(Cff),
}

/// A letter's number in its font. It is one that the font has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Glyph(pub(crate) u16);

impl Glyph {
    pub const fn number(self) -> u16 {
        self.0
    }
}

/// An open font: its file, and where everything is in there.
#[derive(Clone, Copy, Debug)]
pub struct Font<'a> {
    pub(crate) file: &'a [u8],
    pub(crate) tables: &'a Tables,
}

/// Counts the steps for one letter.
#[derive(Debug)]
pub(crate) struct Steps {
    left: u32,
}

impl Steps {
    pub(crate) fn take(&mut self, steps: usize) -> Result<(), Flaw> {
        let left = u32::try_from(steps).ok();
        let left = left.and_then(|steps| self.left.checked_sub(steps));
        self.left = left.ok_or(Flaw::TooLarge)?;
        Ok(())
    }
}

/// A place of an outline on its way, in 1/64 of a unit.
pub(crate) type Fine = i64;
pub(crate) const FINE: Fine = 64;

/// Takes an outline's pieces, and holds them to the limits.
pub(crate) struct Pen<'a> {
    pieces: &'a mut Vec<Piece>,
    places: usize,
    far: i64,
}

impl Pen<'_> {
    fn place(&mut self, x: Fine, y: Fine) -> Result<Place, Flaw> {
        self.places += 1;
        if self.places > POINTS {
            return Err(Flaw::TooLarge);
        }
        let near = |v: Fine| {
            let v = (v + FINE / 2).div_euclid(FINE);
            let v = (v.abs() <= self.far).then_some(v);
            v.and_then(|v| i16::try_from(v).ok()).ok_or(Flaw::TooFar)
        };
        Ok(Place {
            x: near(x)?,
            y: near(y)?,
        })
    }

    pub(crate) fn go(&mut self, to: [Fine; 2]) -> Result<(), Flaw> {
        let to = self.place(to[0], to[1])?;
        self.pieces.push(Piece::Move(to));
        Ok(())
    }

    pub(crate) fn line(&mut self, to: [Fine; 2]) -> Result<(), Flaw> {
        let to = self.place(to[0], to[1])?;
        self.pieces.push(Piece::Line(to));
        Ok(())
    }

    pub(crate) fn quad(&mut self, a: [Fine; 2], to: [Fine; 2]) -> Result<(), Flaw> {
        let (a, to) = (self.place(a[0], a[1])?, self.place(to[0], to[1])?);
        self.pieces.push(Piece::Quad(a, to));
        Ok(())
    }

    pub(crate) fn cubic(&mut self, p: [[Fine; 2]; 3]) -> Result<(), Flaw> {
        let [a, b, to] = p;
        let (a, b) = (self.place(a[0], a[1])?, self.place(b[0], b[1])?);
        let to = self.place(to[0], to[1])?;
        self.pieces.push(Piece::Cubic(a, b, to));
        Ok(())
    }
}

/// The tables that are read.
#[derive(Default)]
struct Found {
    head: Option<Span>,
    maxp: Option<Span>,
    hhea: Option<Span>,
    hmtx: Option<Span>,
    os2: Option<Span>,
    name: Option<Span>,
    cmap: Option<Span>,
    loca: Option<Span>,
    glyf: Option<Span>,
    cff: Option<Span>,
    varies: bool,
}

impl Tables {
    /// Reads what a file says of itself. No letter is looked at yet: see
    /// [`Check`](crate::Check).
    pub fn open(file: &[u8]) -> Result<Self, Refused> {
        if file.len() > FILE {
            return Err(Refused::TooLong);
        }
        let octets = Octets(file);
        let is_cff = match file.first_chunk::<4>() {
            Some(&[0, 1, 0, 0] | b"true") => false,
            Some(b"OTTO") => true,
            Some(b"ttcf") => return Err(Refused::Collection),
            Some(b"wOFF" | b"wOF2") => return Err(Refused::Compressed),
            Some([0x80, 1, ..] | b"%!PS" | b"%!Fo" | b"typ1") => return Err(Refused::Type1),
            _ => return Err(Refused::NotAFont),
        };
        let found = Found::read(octets)?;
        let part = |span: Option<Span>, part| span.ok_or(Refused::Without(part));

        let head = part(found.head, Part::Head)?.of(file);
        let broken = Refused::Broken(Part::Head);
        if head.u32(12) != Some(0x5f0f_3cf5) {
            return Err(broken);
        }
        let units = head.u16(18).filter(|units| UNITS.contains(units));
        let units = units.ok_or(broken)?;
        let long = match head.i16(50) {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(broken),
        };
        let slant = head.u16(44).ok_or(broken)?;

        let maxp = part(found.maxp, Part::Maxp)?.of(file);
        let glyphs = maxp.u16(4).filter(|glyphs| *glyphs > 0);
        let glyphs = glyphs.ok_or(Refused::Broken(Part::Maxp))?;

        let hhea = part(found.hhea, Part::Hhea)?.of(file);
        let broken = Refused::Broken(Part::Hhea);
        let widths = hhea.u16(34).filter(|n| (1..=glyphs).contains(n));
        let widths = widths.ok_or(broken)?;
        let lines = (hhea.i16(4).ok_or(broken)?, hhea.i16(6).ok_or(broken)?);
        let hmtx = part(found.hmtx, Part::Hmtx)?;
        if hmtx.len < 4 * usize::from(widths) {
            return Err(Refused::Broken(Part::Hmtx));
        }

        let look = Look::read(found.os2.map(|os2| os2.of(file)), slant, lines, units)?;
        let name = part(found.name, Part::Name)?.of(file);
        let family = names::family(name).ok_or(Refused::NoName)?;
        let map = Map::open(file, part(found.cmap, Part::Cmap)?)?;
        let outlines = if is_cff {
            let cff = found.cff.ok_or(Refused::NoOutlines)?;
            let cff = Cff::open(file, cff, glyphs).ok_or(Refused::Broken(Part::Cff))?;
            Outlines::Cff(cff)
        } else {
            let glyf = found.glyf.ok_or(Refused::NoOutlines)?;
            let loca = part(found.loca, Part::Loca)?;
            let glyf = Glyf::open(loca, glyf, long, glyphs);
            Outlines::Glyf(glyf.ok_or(Refused::Broken(Part::Loca))?)
        };
        Ok(Self {
            len: file.len(),
            glyphs,
            units,
            hmtx,
            widths,
            map,
            outlines,
            family,
            weight: look.weight,
            italic: look.italic,
            ascent: look.ascent,
            descent: look.descent,
            varies: found.varies,
        })
    }
}

impl Found {
    fn read(file: Octets<'_>) -> Result<Self, Refused> {
        let broken = Refused::Broken(Part::Directory);
        let count = usize::from(file.u16(4).ok_or(broken)?);
        if count > TABLES {
            return Err(Refused::TooManyTables);
        }
        let mut found = Self::default();
        for i in 0..count {
            let entry = file.part(12 + 16 * i, 16).ok_or(broken)?;
            let start = entry.u32(8).ok_or(broken)? as usize;
            let len = entry.u32(12).ok_or(broken)? as usize;
            let tag = entry.0.first_chunk::<4>().ok_or(broken)?;
            let place = match tag {
                b"head" => &mut found.head,
                b"maxp" => &mut found.maxp,
                b"hhea" => &mut found.hhea,
                b"hmtx" => &mut found.hmtx,
                b"OS/2" => &mut found.os2,
                b"name" => &mut found.name,
                b"cmap" => &mut found.cmap,
                b"loca" => &mut found.loca,
                b"glyf" => &mut found.glyf,
                b"CFF " => &mut found.cff,
                b"fvar" => {
                    found.varies = true;
                    continue;
                }
                _ => continue,
            };
            // It has to lie in the file, and to be there once.
            file.part(start, len).ok_or(broken)?;
            if place.replace(Span { start, len }).is_some() {
                return Err(broken);
            }
        }
        Ok(found)
    }
}

/// What a font says of its looks.
struct Look {
    weight: u16,
    italic: bool,
    ascent: u16,
    descent: u16,
}

impl Look {
    /// From `OS/2` where there is one, and else from the older tables. A number
    /// that can't be is brought to the nearest one that can.
    fn read(
        os2: Option<Octets<'_>>,
        slant: u16,
        lines: (i16, i16),
        units: u16,
    ) -> Result<Self, Refused> {
        let mut look = Self {
            weight: if slant & 1 == 0 { 400 } else { 700 },
            italic: slant & 2 != 0,
            ascent: 0,
            descent: 0,
        };
        let (mut up, mut down) = lines;
        if let Some(os2) = os2 {
            let broken = Refused::Broken(Part::Os2);
            look.weight = match os2.u16(4).ok_or(broken)? {
                // Some old fonts count from 1 to 9.
                weight @ 1..=9 => 100 * weight,
                weight => weight.clamp(1, 1_000),
            };
            let slant = os2.u16(62).ok_or(broken)?;
            look.italic = slant & (1 | 1 << 9) != 0;
            // It says itself that these are the ones to use.
            if slant & 1 << 7 != 0 || up == 0 && down == 0 {
                up = os2.i16(68).ok_or(broken)?;
                down = os2.i16(70).ok_or(broken)?;
            }
        }
        let most = EMS as u16 * units;
        look.ascent = up.max(0).unsigned_abs().min(most);
        look.descent = down.min(0).unsigned_abs().min(most);
        Ok(look)
    }
}

const _: () = assert!(*UNITS.end() as i32 * EMS <= u16::MAX as i32 + 1);

impl<'a> Font<'a> {
    /// The font of a file that `tables` came from. None for another file.
    pub fn new(file: &'a [u8], tables: &'a Tables) -> Option<Self> {
        (file.len() == tables.len).then_some(Self { file, tables })
    }

    /// How many letters it has. Some belong to no character.
    pub const fn glyphs(&self) -> u16 {
        self.tables.glyphs
    }

    /// The units of an em.
    pub const fn units(&self) -> u16 {
        self.tables.units
    }

    /// It has more than one form, and the default one is used.
    pub const fn varies(&self) -> bool {
        self.tables.varies
    }

    pub(crate) const fn map(&self) -> &Map {
        &self.tables.map
    }

    pub(crate) fn has(&self, glyph: u32) -> Option<Glyph> {
        let glyph = u16::try_from(glyph).ok()?;
        (glyph < self.tables.glyphs).then_some(Glyph(glyph))
    }

    /// The letter of a character. None if the font hasn't it.
    pub fn glyph(&self, character: char) -> Option<Glyph> {
        self.has(self.map().letter(self.file, character)?)
    }

    /// How far it is to the next letter.
    pub fn advance(&self, glyph: Glyph) -> u16 {
        let last = self.tables.widths - 1;
        let at = 4 * usize::from(glyph.0.min(last));
        self.tables.hmtx.of(self.file).u16(at).unwrap_or(0)
    }

    /// Where the letter's box begins, as the table of widths says it.
    fn bearing(&self, glyph: Glyph) -> Option<i16> {
        let (glyph, widths) = (usize::from(glyph.0), usize::from(self.tables.widths));
        let at = if glyph < widths {
            4 * glyph + 2
        } else {
            4 * widths + 2 * (glyph - widths)
        };
        self.tables.hmtx.of(self.file).i16(at)
    }

    /// Puts a letter's outline into `pieces`, whose memory is used again, and
    /// answers its sums. A letter without an outline, such as a space, has no
    /// pieces. If there is anything wrong with it, `pieces` is empty.
    pub fn outline(&self, glyph: Glyph, pieces: &mut Vec<Piece>) -> Result<Extent, Flaw> {
        self.outline_in(glyph, pieces).0
    }

    /// The same, with the steps that it took.
    pub(crate) fn outline_in(
        &self,
        glyph: Glyph,
        pieces: &mut Vec<Piece>,
    ) -> (Result<Extent, Flaw>, u32) {
        pieces.clear();
        let mut steps = Steps { left: STEPS };
        let mut pen = Pen {
            pieces,
            places: 0,
            far: i64::from(EMS) * i64::from(self.tables.units),
        };
        let done = match &self.tables.outlines {
            Outlines::Glyf(glyf) => {
                let bearing = self.bearing(glyph);
                glyf.draw(self.file, glyph.0, bearing, &mut pen, &mut steps)
            }
            Outlines::Cff(cff) => cff.draw(self.file, glyph.0, &mut pen, &mut steps),
        };
        let took = STEPS - steps.left;
        match done {
            Ok(()) => (Ok(Extent::of(pieces.iter().copied())), took),
            Err(flaw) => {
                pieces.clear();
                (Err(flaw), took)
            }
        }
    }
}
