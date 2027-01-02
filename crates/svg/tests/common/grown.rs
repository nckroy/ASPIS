// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters as fonts have them: in families that come and go, with outlines that
//! come some time after they are wanted, whose pictures are as large as the
//! transform says and cost something to make.

use std::collections::HashMap;

use aspis_raster::{Factor, Mask, Num, Path, Point, Transform};
use aspis_svg::{
    Ask, Came, Face, Generic, Glyph, Glyphs, Letter, Letters, Line, Looks, Making, Pen, Shape,
    Stand, work,
};

/// Longer ems than so many pixels have no pictures.
const MOST_PIXELS: i32 = 40;

struct Kept {
    cover: Vec<u8>,
    width: u32,
    height: u32,
    left: i32,
    above: i32,
}

#[derive(Default)]
pub struct Grown {
    stand: Stand,
    /// Which of the families A to F are there, by their bits.
    families: u16,
    /// Blocks of 32 letters that are there, by the family and their number.
    blocks: Vec<(u16, u32)>,
    /// Each block that came, in this order.
    came: Vec<u32>,
    kept: HashMap<(Face, char), Kept>,
    /// How many pictures were made, and most that one took of what was said.
    pub made: u64,
}

impl Grown {
    /// Another set of families.
    pub fn set_families(&mut self, families: u16) {
        self.families = families;
        self.stand.fonts += 1;
    }

    /// The next block that was asked for is there from now on.
    pub fn comes(&mut self, family: u16, block: u32) {
        if !self.blocks.contains(&(family, block)) {
            self.blocks.push((family, block));
            self.stand.letters += 1;
            self.came.push(block);
        }
    }

    /// 0 for the monospaced one that is always there, 1 for the other one, and
    /// from 2 on for those with names.
    fn family(&self, ask: &Ask<'_>) -> u16 {
        for name in ask.names() {
            let at = u16::from(name.as_bytes()[0].wrapping_sub(b'A'));
            if at < 6 && self.families & 1 << at != 0 {
                return at + 2;
            }
        }
        u16::from(ask.generic == Generic::Sans)
    }

    fn is_there(&self, face: Face, letter: char) -> bool {
        let [family, ..] = face.number;
        family < 2 || self.blocks.contains(&(family, letter as u32 / 32))
    }

    /// A triangle and a box that lie over each other, and reach out of the em.
    fn shape_of(face: Face, letter: char, path: &mut Path) {
        let [family, bold, ..] = face.number;
        let n = letter as i64 * 7 + i64::from(family) * 13 + i64::from(bold);
        let at = |x: i64, y: i64| {
            let on = |v: i64| Num::from_raw((v * i64::from(face.size.raw()) / 1000) as i32);
            Point::new(on(x), on(y))
        };
        let (a, b) = (n * 31 % 400 - 100, n * 17 % 500);
        path.move_to(at(a, 100)).unwrap();
        path.quad_to(at(a + 300, -900 - b / 4), at(a + 700, b / 2))
            .unwrap();
        path.close().unwrap();
        path.move_to(at(b, -b)).unwrap();
        for (x, y) in [(b + 200, -b), (b + 200, 80 - b), (b, 90 - b)] {
            path.line_to(at(x, y)).unwrap();
        }
        path.close().unwrap();
    }

    fn place(face: Face) -> Transform {
        let ratio = (i64::from(face.pixels.raw()) << 16) / i64::from(face.size.raw()).max(1);
        let scale = Factor::from_raw(ratio as i32);
        Transform::scale(scale, scale)
    }
}

impl Letters for Grown {
    fn now(&self) -> Stand {
        self.stand
    }

    fn came(&self, since: Stand) -> Came {
        let came = &self.came[since.letters as usize..];
        came.iter().fold(Came::NONE, |all, block| all.with(*block))
    }

    fn face(&self, ask: &Ask<'_>) -> Face {
        let size = i64::from(ask.size.raw());
        let pixels = ask.scale.map_or(0, |k| (size * i64::from(k.raw())) >> 16);
        let pictures = (1..=i64::from(MOST_PIXELS) * 4096).contains(&pixels);
        Face {
            number: [
                self.family(ask),
                u16::from(ask.weight >= 600),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            size: ask.size,
            pixels: Num::from_raw(if pictures { pixels as i32 } else { 0 }),
        }
    }

    fn line(&self, face: Face) -> Line {
        Line {
            monospaced: false,
            ascent: face.size,
            descent: Num::from_raw(face.size.raw() / 4),
        }
    }

    fn letter(&self, face: Face, letter: char) -> Letter {
        let part = |n: i64| Num::from_raw((i64::from(face.size.raw()) * n / 1000) as i32);
        if !self.is_there(face, letter) {
            return Letter {
                advance: part(500),
                looks: Looks::Nothing,
                waits: true,
            };
        }
        let [family, ..] = face.number;
        // Some have no width.
        let n = (letter as i64 + i64::from(family)) % 9;
        let mut looks = Looks::Nothing;
        if letter != ' ' {
            let mut path = Path::new();
            Self::shape_of(face, letter, &mut path);
            let shape = Shape::of(path.pieces().map(Ok)).unwrap().unwrap();
            looks = Looks::Path(shape);
            if face.pixels != Num::ZERO {
                let place = Self::place(face);
                let reach = shape.covers(&place);
                looks = Looks::Mask {
                    reach,
                    making: work::making(&shape, &place, &reach),
                };
            }
        }
        Letter {
            advance: part(n * 110),
            looks,
            waits: false,
        }
    }

    fn making(&self, face: Face, block: u32) -> Making {
        let mut all = Making::default();
        for letter in (block * 32..(block + 1) * 32).filter_map(char::from_u32) {
            if let Looks::Mask { reach, making } = self.letter(face, letter).looks {
                all.work += making;
                all.octets += reach.area() as u32;
            }
        }
        all
    }
}

impl Glyphs for Grown {
    fn glyph(&mut self, face: Face, letter: char, pen: &mut Pen<'_>) -> Option<Glyph<'_>> {
        let Looks::Mask { reach, making } = self.letter(face, letter).looks else {
            return None;
        };
        if reach.is_empty() {
            return None;
        }
        let key = (face, letter);
        if !self.kept.contains_key(&key) {
            let mut cover = vec![0; reach.area() as usize];
            Self::shape_of(face, letter, pen.path());
            let before = pen.took();
            pen.cover(&Self::place(face), reach, &mut cover).unwrap();
            let took = pen.took() - before;
            assert!(took <= making, "{letter:?} took {took} of {making}");
            self.made += 1;
            let kept = Kept {
                cover,
                width: reach.width(),
                height: reach.height(),
                left: -reach.x0,
                above: -reach.y0,
            };
            self.kept.insert(key, kept);
        }
        let kept = &self.kept[&key];
        Some(Glyph {
            mask: Mask::new(&kept.cover, kept.width, kept.height).unwrap(),
            left: kept.left,
            above: kept.above,
        })
    }

    fn outline(&mut self, face: Face, letter: char, path: &mut Path) -> bool {
        let there = matches!(self.letter(face, letter).looks, Looks::Path(_));
        if there {
            Self::shape_of(face, letter, path);
        }
        there
    }
}
