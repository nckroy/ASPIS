// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The faces that a document's text has, and what it takes to make the pictures
//! of their letters.
//!
//! **A letter's picture is made once and then copied,** and to make it takes some
//! ten times as long. So the price of a document has both: each letter's copy,
//! and once what it takes to make each picture. That is counted for blocks of 32
//! letters that follow each other, all of a block as soon as one of them is
//! there.
//!
//! Each element knows its face and its blocks by their places in two small
//! tables, as bits of a [`Used`]. What a document has together is the union of
//! those, which is worked out on the way up the tree like its boxes. A place in
//! a table is free again when the kept document has none of its bit.

use alloc::{boxed::Box, vec::Vec};

use aspis_raster::{Factor, Num, Transform};

use crate::{
    Bound, Families, FontFamily, Generic, List, Problem, Style,
    limits::{FACES, FAMILIES, LETTERS_KEPT, NAME, NAMES},
    memory::block,
    refused::Fault,
    text::{Ask, Came, Face, Letters, Stand},
};

/// Letters of a block.
pub const BLOCK: u32 = 32;

/// Places of the two tables. A batch may replace each face by another one, and
/// until it is kept both are there.
const HELD: usize = 2 * FACES;
const BLOCKS: usize = u128::BITS as usize;

const _: () = assert!(HELD == u32::BITS as usize);

/// Which faces and which blocks of their letters something has.
///
/// Packed, since each element has two of them, and a `u128` alone would lie at
/// 16 octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(Rust, packed(4))]
pub(crate) struct Used {
    faces: u32,
    blocks: u128,
}

impl Used {
    /// More than the tables have places for.
    const MANY: Self = Self {
        faces: u32::MAX,
        blocks: u128::MAX,
    };

    pub(crate) const fn and(self, other: Self) -> Self {
        Self {
            faces: self.faces | other.faces,
            blocks: self.blocks | other.blocks,
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.faces == 0
    }

    pub(crate) const fn faces(&self) -> usize {
        self.faces.count_ones() as usize
    }
}

/// What drawing something takes, in parts of a unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cost {
    pub(crate) work: u64,
    /// To make a picture for each letter that is drawn, as if none were made
    /// twice for nothing. It isn't in the work.
    pub(crate) making: u64,
    pub(crate) used: Used,
}

impl Cost {
    pub(crate) const fn of(work: u64) -> Self {
        Self {
            work,
            making: 0,
            used: Used {
                faces: 0,
                blocks: 0,
            },
        }
    }

    pub(crate) const fn add(&mut self, other: &Self) {
        self.work = self.work.saturating_add(other.work);
        self.making = self.making.saturating_add(other.making);
        self.used = self.used.and(other.used);
    }
}

/// What a face depends on.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Key {
    family: FontFamily,
    /// Which lists of families it is from. 0 for one that is in none.
    lists: u32,
    weight: u16,
    size: Num,
    scale: Option<Factor>,
}

#[derive(Clone, Copy, Debug)]
struct Asked {
    key: Key,
    face: Face,
}

#[derive(Clone, Copy, Debug, Default)]
struct Pair {
    work: u64,
    octets: u32,
    block: u16,
    face: u8,
}

/// A face, and which place it has. None if the table is full.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Found {
    pub(crate) face: Face,
    place: Option<u8>,
}

#[derive(Debug)]
pub(crate) struct Faces {
    asked: [Option<Asked>; HELD],
    pairs: [Pair; BLOCKS],
    /// The places that the kept document has, and those with what has come since.
    held: Used,
    taken: Used,
    /// What the letters were when all this was worked out.
    pub(crate) stand: Stand,
    /// Blocks that have letters which the document waits for. Some may have gone
    /// from it since.
    waits: Came,
    /// Steps that were taken here.
    pub(crate) steps: u64,
    /// Something found no place.
    full: bool,
    /// All texts are being counted again because of that.
    again: bool,
    lists: Lists,
    /// The number that lists got last. Texts are counted again with each, so no
    /// two that are the same meet.
    last: u32,
}

impl Faces {
    pub(crate) fn new() -> Self {
        Self {
            asked: [None; HELD],
            pairs: [Pair::default(); BLOCKS],
            held: Used::default(),
            taken: Used::default(),
            stand: Stand::default(),
            waits: Came::NONE,
            steps: 0,
            full: false,
            again: false,
            lists: Lists::default(),
            last: 0,
        }
    }

    /// The document is worked out anew, beside the kept one.
    pub(crate) const fn begin(&mut self) {
        self.taken = self.held;
        self.full = false;
    }

    pub(crate) const fn is_full(&self) -> bool {
        self.full
    }

    /// Nothing has a place any more.
    pub(crate) fn count_again(&mut self) {
        self.held = Used::default();
        self.begin();
        self.again = true;
    }

    pub(crate) const fn counts_again(&self) -> bool {
        self.again
    }

    pub(crate) const fn counted(&mut self) {
        self.again = false;
    }

    /// The document that was worked out, with all of these, is the kept one.
    pub(crate) const fn hold(&mut self, used: Used) {
        self.held = used;
    }

    fn key(&self, style: &Style, scale: Option<Factor>) -> Key {
        let family = style.font_family;
        Key {
            family,
            lists: match family {
                FontFamily::List(_) => self.lists.number,
                _ => 0,
            },
            weight: style.font_weight,
            size: style.font_size,
            scale,
        }
    }

    fn ask(&self, key: &Key) -> Ask<'_> {
        let of = |generic| ("", generic);
        let (names, generic) = match key.family {
            FontFamily::Mono => of(Generic::Mono),
            FontFamily::Sans => of(Generic::Sans),
            FontFamily::Console => of(Generic::Console),
            FontFamily::List(place) => self.lists.get(place),
        };
        Ask {
            names,
            generic,
            weight: key.weight,
            size: key.size,
            scale: key.scale,
        }
    }

    /// What a style asks for, upright and unscaled.
    pub(crate) fn asks(&self, style: &Style) -> Ask<'_> {
        self.ask(&self.key(style, Some(Factor::ONE)))
    }

    /// The face of a style where a place is so large, without a place in the
    /// table.
    pub(crate) fn look(
        &self,
        style: &Style,
        scale: Option<Factor>,
        letters: &dyn Letters,
    ) -> Found {
        let key = self.key(style, scale);
        Found {
            face: letters.face(&self.ask(&key)),
            place: None,
        }
    }

    /// The same for text that is drawn, with a place as long as there is one.
    pub(crate) fn find(
        &mut self,
        style: &Style,
        scale: Option<Factor>,
        letters: &dyn Letters,
    ) -> Found {
        let key = self.key(style, scale);
        let mut free = None;
        for (place, asked) in (0u8..).zip(&self.asked) {
            if self.taken.faces & 1 << place == 0 {
                free = free.or(Some(place));
            } else if let Some(asked) = asked.filter(|asked| asked.key == key) {
                return Found {
                    face: asked.face,
                    place: Some(place),
                };
            }
        }
        let face = letters.face(&self.ask(&key));
        self.full |= free.is_none();
        if let Some(place) = free
            && let Some(asked) = self.asked.get_mut(usize::from(place))
        {
            *asked = Some(Asked { key, face });
            self.taken.faces |= 1 << place;
        }
        Found { face, place: free }
    }

    /// Letters of a block are drawn in a face.
    pub(crate) fn uses(&mut self, found: &Found, block: u32, letters: &dyn Letters) -> Used {
        self.steps += 4;
        let Some(face) = found.place else {
            return Used::MANY;
        };
        let faces = 1 << face;
        // The last one there is has the number 34,815.
        let block = u16::try_from(block).unwrap_or(u16::MAX);
        let mut free = None;
        for (place, pair) in self.pairs.iter().enumerate() {
            let blocks = 1 << place;
            if self.taken.blocks & blocks == 0 {
                free = free.or(Some(place));
            } else if (pair.face, pair.block) == (face, block) {
                return Used { faces, blocks };
            }
        }
        self.full |= free.is_none();
        let Some(pair) = free.and_then(|place| self.pairs.get_mut(place)) else {
            return Used {
                faces,
                blocks: u128::MAX,
            };
        };
        let making = letters.making(found.face, block.into());
        *pair = Pair {
            face,
            block,
            work: making.work,
            octets: making.octets,
        };
        let blocks = free.map_or(0, |place| 1 << place);
        self.taken.blocks |= blocks;
        Used { faces, blocks }
    }

    /// Which blocks of which faces the kept document has.
    pub(crate) fn tell(&self, tell: &mut dyn FnMut(Face, u32)) {
        for (place, pair) in self.pairs.iter().enumerate() {
            let asked = self.asked.get(usize::from(pair.face)).copied().flatten();
            if self.held.blocks & 1 << place != 0
                && let Some(asked) = asked
            {
                tell(asked.face, pair.block.into());
            }
        }
    }

    /// The use of a face without a letter that has a picture.
    pub(crate) fn used(found: &Found) -> Used {
        match found.place {
            Some(place) => Used {
                faces: 1 << place,
                blocks: 0,
            },
            None => Used::MANY,
        }
    }

    /// What it takes to make the pictures of all letters once: of each block, or
    /// of each letter that is drawn if that is less, or if there are too many to
    /// be kept.
    pub(crate) fn making(&self, cost: &Cost) -> u64 {
        if cost.making == 0 || cost.used.blocks == u128::MAX {
            return cost.making;
        }
        let (mut work, mut octets) = (0u64, 0u64);
        for (place, pair) in self.pairs.iter().enumerate() {
            if cost.used.blocks & 1 << place != 0 {
                work = work.saturating_add(pair.work);
                octets = octets.saturating_add(pair.octets.into());
            }
        }
        if octets > LETTERS_KEPT {
            return cost.making;
        }
        work.min(cost.making)
    }

    /// A letter of this block isn't there yet. To ask for it takes as long as to
    /// look for a block.
    pub(crate) const fn wait(&mut self, block: u32) {
        self.steps += 4;
        self.waits = self.waits.with(block);
    }

    /// Each text that waits is counted again next, and says so again if it goes on.
    pub(crate) const fn wait_anew(&mut self) {
        self.waits = Came::NONE;
    }

    /// The letters are others now. Asks again for the faces of the kept document
    /// and for what their pictures take, **as far as something of them came:** every
    /// letter that comes for anybody brings each document here. Says whether texts
    /// have to look again too: all of them if there are other `fonts`, or else
    /// those that wait.
    pub(crate) fn again(&mut self, fonts: bool, letters: &dyn Letters) -> bool {
        let came = match fonts {
            true => Came::ALL,
            false => letters.came(self.stand),
        };
        self.stand = letters.now();
        let looks = fonts || came.meets(self.waits.or_replaced());
        for place in 0..HELD {
            let held = fonts && self.held.faces & 1 << place != 0;
            let asked = self.asked.get(place).copied().flatten();
            let Some(asked) = asked.filter(|_| held) else {
                continue;
            };
            let face = letters.face(&self.ask(&asked.key));
            if let Some(to) = self.asked.get_mut(place) {
                *to = Some(Asked { face, ..asked });
            }
        }
        for (place, pair) in self.pairs.iter_mut().enumerate() {
            let its = Came::NONE.with(pair.block.into()).or_replaced();
            if self.held.blocks & 1 << place == 0 || !came.meets(its) {
                continue;
            }
            let asked = self.asked.get(usize::from(pair.face)).copied().flatten();
            if let Some(asked) = asked {
                let making = letters.making(asked.face, pair.block.into());
                (pair.work, pair.octets) = (making.work, making.octets);
            }
        }
        looks
    }

    /// Other lists of families in place of those that it has, which it answers.
    pub(crate) fn set_lists(&mut self, lists: Lists) -> Lists {
        self.last = self.last.wrapping_add(1).max(1);
        let number = self.last;
        core::mem::replace(&mut self.lists, Lists { number, ..lists })
    }

    /// Those that were there before, with the number that they had.
    pub(crate) const fn lists_back(&mut self, lists: Lists) -> Lists {
        core::mem::replace(&mut self.lists, lists)
    }
}

/// The scale of a place where letters stand upright and are as wide as high.
/// None for all others.
pub(crate) fn scale_of(place: &Transform) -> Option<Factor> {
    let upright = place.b.raw() == 0 && place.c.raw() == 0;
    (upright && place.a == place.d && place.a.raw() > 0).then_some(place.a)
}

/// The lists of families that a document has.
#[derive(Debug, Default)]
pub(crate) struct Lists {
    kept: Vec<(Box<str>, Generic)>,
    octets: usize,
    number: u32,
}

impl Lists {
    /// Counts and checks the lists, and then calls `room` with the octets that
    /// they will take before it takes them.
    pub(crate) fn new(
        lists: List<'_, Families<'_>>,
        room: impl FnOnce(usize) -> Result<(), Fault>,
    ) -> Result<Self, Fault> {
        let count = lists.iter().take(FAMILIES + 1).count();
        if count > FAMILIES {
            return Err(Fault::Over(Bound::Families, FAMILIES));
        }
        let mut octets = block(count * size_of::<(Box<str>, Generic)>());
        for list in lists {
            let (mut names, mut len) = (0, 0);
            for name in list.names {
                names += 1;
                len += name.len() + usize::from(names > 1);
                if names > NAMES {
                    return Err(Fault::Over(Bound::Families, NAMES));
                }
                if name.is_empty() || name.len() > NAME || name.contains(char::is_control) {
                    return Err(Problem::BadValue.into());
                }
            }
            octets += block(len);
        }
        room(octets)?;
        let mut kept = Vec::with_capacity(count);
        for list in lists {
            let len = list.names.iter().map(|name| name.len() + 1).sum::<usize>();
            let mut names = alloc::string::String::with_capacity(len.saturating_sub(1));
            for name in list.names {
                if !names.is_empty() {
                    names.push('\n');
                }
                names.push_str(name);
            }
            kept.push((names.into_boxed_str(), list.generic));
        }
        Ok(Self {
            kept,
            octets,
            number: 0,
        })
    }

    pub(crate) const fn octets(&self) -> usize {
        self.octets
    }

    /// The names with the ends of lines between them, and the generic one.
    fn get(&self, place: u8) -> (&str, Generic) {
        let list = self.kept.get(usize::from(place));
        list.map_or(("", Generic::Mono), |(names, generic)| (names, *generic))
    }
}
