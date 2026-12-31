// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What was told of letters a moment ago. A page of output has some 6,000, of
//! some 60 kinds, and a document asks for each again whenever its line moves.

use alloc::boxed::Box;
use core::cell::Cell;

use aspis_svg::{Face, Letter, Stand};

/// A power of two. All printable letters of two faces have a place each.
const PLACES: usize = 256;

#[derive(Clone, Copy, Debug)]
struct Known {
    face: Face,
    letter: char,
    /// Nothing is known any more once this is another one.
    stand: Stand,
    is: Letter,
}

#[derive(Debug)]
pub(crate) struct Lately(Box<[Cell<Option<Known>>]>);

impl Default for Lately {
    fn default() -> Self {
        Self(alloc::vec![Cell::new(None); PLACES].into())
    }
}

impl Lately {
    fn place(&self, face: &Face, letter: char) -> Option<&Cell<Option<Known>>> {
        let [first, ..] = face.number;
        let letter = letter as usize;
        let other = usize::from(first).wrapping_mul(37) ^ (face.pixels.raw() as usize >> 12);
        self.0
            .get(letter.wrapping_add(other.wrapping_mul(96)) % PLACES)
    }

    /// What `find` says of a letter, or said when the letters stood as they do now.
    /// What still waits is asked for each time.
    pub(crate) fn get(
        &self,
        face: &Face,
        letter: char,
        stand: Stand,
        find: impl Fn() -> Letter,
    ) -> Letter {
        let Some(place) = self.place(face, letter) else {
            return find();
        };
        if let Some(known) = place.get()
            && known.letter == letter
            && known.face == *face
            && known.stand == stand
        {
            debug_assert_eq!(known.is, find());
            return known.is;
        }
        let is = find();
        if !is.waits {
            place.set(Some(Known {
                face: *face,
                letter,
                stand,
                is,
            }));
        }
        is
    }
}
