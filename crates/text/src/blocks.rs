// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The outlines that came, and those that are wished for.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::cell::RefCell;

use aspis_font_info::{About, BLOCK, Block, Extent, Piece};
use aspis_svg::{Came, Stand};

use crate::limits::{BLOCKS, FIRST, OUTLINES, WISHES};

/// How many of the blocks that came last are known one by one. A document hears of
/// some at a time.
const ARRIVALS: usize = 64;

/// 32 letters of a font that are wanted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Wish {
    /// The font's number, [`Font::serial`](aspis_font_info::Font::serial).
    pub font: u32,
    /// The letters from `32 * block` on.
    pub block: u32,
}

/// What is known of one letter. Its outline is in its [`Block`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Known {
    pub(crate) advance: u16,
    pub(crate) extent: Extent,
}

type All = [Option<Known>; BLOCK as usize];

/// An answer to a wish, checked and with the sums of its letters. A thread that
/// draws can leave that work to another one.
#[derive(Debug)]
pub struct Opened(Held);

impl Opened {
    /// Of the outlines of 32 letters, as [`Block::open`] reads them, of a font
    /// that says this of itself. If they aren't sound, their letters are shown as
    /// U+FFFD.
    pub fn new(octets: Box<[u8]>, about: &About) -> Self {
        Self(Block::open(octets, about).map_or(Held::Refused { later: false }, known))
    }

    pub const fn is_sound(&self) -> bool {
        !matches!(self.0, Held::Refused { .. })
    }
}

/// What became of a block.
#[derive(Debug)]
enum Held {
    There {
        outlines: Block,
        known: Box<All>,
    },
    /// The font has none of these letters.
    Bare,
    /// It wasn't sound, or there was no room for it, or whoever has it is away.
    Refused {
        /// It may come another time.
        later: bool,
    },
}

impl Held {
    /// About what it takes, with its place in the list.
    fn octets(&self) -> usize {
        const PLACE: usize = 128;
        PLACE
            + match self {
                Self::There { outlines, .. } => outlines.octets() + size_of::<All>() + 128,
                _ => 0,
            }
    }
}

/// What there is of a letter in one font.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Found {
    Known(Known),
    /// The font hasn't it.
    Missing,
    /// It was refused.
    Refused,
    /// It isn't there yet, and is wished for.
    Waits,
}

#[derive(Debug, Default)]
struct Wishes {
    /// Each with whether it was handed out.
    all: Vec<(Wish, bool)>,
    /// Some had no place since all were asked for again.
    lost: bool,
}

/// Which blocks came last, each with how many had come by then.
#[derive(Debug, Default)]
struct Arrivals {
    last: VecDeque<(u64, u32)>,
    /// Of what came up to this one nobody knows any more which it was.
    forgotten: u64,
    /// The last one took the last place ([`BLOCKS`]).
    no_place: bool,
}

/// The blocks of all fonts, by the fonts' numbers.
#[derive(Debug, Default)]
pub(crate) struct Blocks {
    held: BTreeMap<(u32, u32), Held>,
    octets: usize,
    /// Something was refused for want of room.
    full: bool,
    /// Whoever measures a text only looks, and what it lacks is written down
    /// all the same.
    wishes: RefCell<Wishes>,
    /// What everybody needs, [`FIRST`] at the most. **There is always a place to
    /// wish for these,** and they are handed out before all others.
    first: Vec<Wish>,
    arrivals: Arrivals,
}

impl Blocks {
    /// These are what everybody needs from now on.
    pub(crate) fn set_first(&mut self, first: impl Iterator<Item = Wish>) {
        self.first = first.take(FIRST).collect();
    }

    pub(crate) fn first(&self) -> &[Wish] {
        &self.first
    }

    /// Something of this block is known now, as the change of this number.
    pub(crate) fn arrived(&mut self, number: u64, block: u32) {
        let wishes = self.wishes.get_mut();
        // Whoever lost a wish has to make it again. Not each time that something
        // comes: some dozens of documents may look then.
        let again = wishes.lost && wishes.all.len() <= WISHES / 2;
        // And letters that were waited for may have no place any more.
        let no_place = core::mem::take(&mut self.arrivals.no_place);
        if again || no_place {
            wishes.lost &= !again;
            return self.forget_arrivals(number);
        }
        if self.arrivals.last.len() >= ARRIVALS
            && let Some((first, _)) = self.arrivals.last.pop_front()
        {
            self.arrivals.forgotten = first;
        }
        self.arrivals.last.push_back((number, block));
    }

    /// Up to this change anything may be another one.
    pub(crate) fn forget_arrivals(&mut self, number: u64) {
        self.arrivals.last.clear();
        self.arrivals.forgotten = number;
    }

    /// See [`Letters::came`](aspis_svg::Letters::came).
    pub(crate) fn came(&self, since: Stand) -> Came {
        if since.letters < self.arrivals.forgotten {
            return Came::ALL;
        }
        let later = self.arrivals.last.iter().rev();
        later
            .take_while(|(number, _)| *number > since.letters)
            .fold(Came::NONE, |all, (_, block)| all.with(*block))
    }

    /// Looks for a letter by its block and its place there. One that isn't there
    /// yet is wished for if `wants`.
    pub(crate) fn find(&self, font: u32, block: u32, at: usize, wants: bool) -> Found {
        match self.held.get(&(font, block)) {
            Some(Held::There { known, .. }) => match known.get(at) {
                Some(Some(known)) => Found::Known(*known),
                _ => Found::Missing,
            },
            Some(Held::Bare) => Found::Missing,
            Some(Held::Refused { .. }) => Found::Refused,
            // There is no room to know more, so nobody is asked.
            None if self.held.len() >= BLOCKS && !self.first.contains(&Wish { font, block }) => {
                Found::Refused
            }
            None => {
                if wants {
                    self.wish(Wish { font, block });
                }
                Found::Waits
            }
        }
    }

    pub(crate) fn pieces(
        &self,
        font: u32,
        block: u32,
        at: usize,
    ) -> Option<impl Iterator<Item = Piece>> {
        match self.held.get(&(font, block))? {
            Held::There { outlines, .. } => Some(outlines.letter(at)?.pieces()),
            _ => None,
        }
    }

    /// Writes a wish down. One for which there is no room is lost: whoever asked
    /// asks again once half of the others were answered ([`Blocks::arrived`]).
    pub(crate) fn wish(&self, wish: Wish) {
        // Nobody else has it while a method of this one runs.
        let Ok(mut wishes) = self.wishes.try_borrow_mut() else {
            return;
        };
        if wishes.all.iter().any(|(other, _)| *other == wish) {
            return;
        }
        let is_first = |wish: &Wish| self.first.contains(wish);
        let others = || wishes.all.iter().filter(|(wish, _)| !is_first(wish));
        if is_first(&wish) || wishes.all.len() < WISHES || others().count() < WISHES {
            wishes.all.push((wish, false));
        } else {
            wishes.lost = true;
        }
    }

    /// Whether nothing is wished for.
    pub(crate) fn has_all(&mut self) -> bool {
        self.wishes.get_mut().all.is_empty()
    }

    pub(crate) fn next_wish(&mut self) -> Option<Wish> {
        let all = &mut self.wishes.get_mut().all;
        let waits = |(_, asked): &(Wish, bool)| !asked;
        let first = |of: &(Wish, bool)| waits(of) && self.first.contains(&of.0);
        let at = all.iter().position(first);
        let at = at.or_else(|| all.iter().position(waits))?;
        let (wish, asked) = all.get_mut(at)?;
        *asked = true;
        Some(*wish)
    }

    /// Nothing that was asked for is on its way any more.
    pub(crate) fn ask_again(&mut self) {
        for (_, asked) in &mut self.wishes.get_mut().all {
            *asked = false;
        }
    }

    /// Nobody wishes for this any more. False if nobody did.
    pub(crate) fn fulfill(&mut self, wish: Wish) -> bool {
        let all = &mut self.wishes.get_mut().all;
        let place = all.iter().position(|(other, _)| *other == wish);
        place.map(|place| all.swap_remove(place)).is_some()
    }

    /// Whether everybody needs this, and only the outlines of others leave no room
    /// for it.
    pub(crate) fn has_to_give_way(&self, wish: Wish, opened: &Opened) -> bool {
        self.first.contains(&wish)
            && (self.held.len() >= BLOCKS || self.octets + opened.0.octets() > OUTLINES)
            && self
                .held
                .keys()
                .any(|&(font, block)| !self.first.contains(&Wish { font, block }))
    }

    /// What there is of this block from now on. None says that whoever has it is
    /// away.
    pub(crate) fn put(&mut self, wish: Wish, opened: Option<Opened>) {
        let away = Held::Refused { later: true };
        self.keep(wish, opened.map_or(away, |opened| opened.0));
    }

    fn keep(&mut self, wish: Wish, held: Held) {
        if let Some(old) = self.held.remove(&(wish.font, wish.block)) {
            self.octets -= old.octets();
        }
        let mut held = held;
        if self.octets + held.octets() > OUTLINES {
            held = Held::Refused { later: true };
            self.full = true;
        }
        if self.held.len() < BLOCKS {
            self.octets += held.octets();
            self.held.insert((wish.font, wish.block), held);
        }
        let no_place = self.held.len() >= BLOCKS;
        self.full |= no_place;
        self.arrivals.no_place |= no_place;
    }

    /// Everything that is wished for is refused for now.
    pub(crate) fn give_up(&mut self) -> bool {
        let all = core::mem::take(&mut self.wishes.get_mut().all);
        let some = !all.is_empty();
        for (wish, _) in all {
            self.keep(wish, Held::Refused { later: true });
        }
        some
    }

    /// Keeps those that `keep` says, and forgets each that may come another time.
    /// Says whether anything went.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Wish) -> bool) -> bool {
        let (count, octets) = (self.held.len(), &mut self.octets);
        self.full = false;
        self.held.retain(|&(font, block), held| {
            let later = matches!(held, Held::Refused { later: true });
            let stays = !later && keep(Wish { font, block });
            if !stays {
                *octets -= held.octets();
            }
            stays
        });
        self.held.len() < count
    }

    /// Forgets the outlines and wishes of each font but those that stay.
    pub(crate) fn forget_fonts(&mut self, stays: impl Fn(u32) -> bool) {
        let octets = &mut self.octets;
        self.held.retain(|&(font, _), held| {
            let stays = stays(font);
            if !stays {
                *octets -= held.octets();
            }
            stays
        });
        (self.wishes.get_mut().all).retain(|(wish, _)| stays(wish.font));
    }

    pub(crate) const fn octets(&self) -> usize {
        self.octets
    }

    pub(crate) const fn is_full(&self) -> bool {
        self.full
    }
}

/// The sums of a block's letters.
fn known(outlines: Block) -> Held {
    let mut known: Box<All> = Box::new([None; BLOCK as usize]);
    for (at, place) in known.iter_mut().enumerate() {
        *place = outlines.letter(at).map(|letter| Known {
            advance: letter.advance,
            extent: Extent::of(letter.pieces()),
        });
    }
    if known.iter().all(Option::is_none) {
        return Held::Bare;
    }
    Held::There { outlines, known }
}
