// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Outlines of 32 letters that follow each other, as octets.
//!
//! **They are asked for in blocks,** so whoever has the fonts doesn't learn
//! which letter somebody typed. The octets are both what one program tells
//! another and what the other keeps, since they are half as long as a list of
//! [`Piece`]s would be.
//!
//! For each letter there is one octet: 0 if the font hasn't it, and else 1.
//! After a 1 come its width and the number of its pieces, two octets each, and
//! the pieces. A piece is one octet, 0 for a move, 1 for a line, 2 for a
//! quadratic and 3 for a cubic curve, and the places of it, each `x` and `y` in
//! two octets. All numbers have the largest octet first. Nothing follows the
//! last letter.

use alloc::{boxed::Box, vec::Vec};

use crate::{
    About, Piece, Place,
    limits::{BLOCK_OCTETS, EMS, POINTS},
};

/// How many letters a block has.
pub const BLOCK: u32 = 32;

/// The block that a letter is in, and its place there.
pub const fn block_of(letter: char) -> (u32, usize) {
    let letter = letter as u32;
    (letter / BLOCK, (letter % BLOCK) as usize)
}

/// Writes a block, a letter at a time.
#[derive(Debug, Default)]
pub struct Writer {
    octets: Vec<u8>,
    letters: u32,
}

impl Writer {
    pub fn missing(&mut self) {
        self.octets.push(0);
        self.letters += 1;
    }

    /// Adds a letter. One that has more than 2^16 pieces is written as missing,
    /// and no font that was opened has one.
    pub fn letter(&mut self, advance: u16, pieces: &[Piece]) {
        let Ok(count) = u16::try_from(pieces.len()) else {
            return self.missing();
        };
        self.octets.push(1);
        self.octets.extend(advance.to_be_bytes());
        self.octets.extend(count.to_be_bytes());
        for piece in pieces {
            self.octets.push(match piece {
                Piece::Move(_) => 0,
                Piece::Line(_) => 1,
                Piece::Quad(..) => 2,
                Piece::Cubic(..) => 3,
            });
            for place in piece.places() {
                self.octets.extend(place.x.to_be_bytes());
                self.octets.extend(place.y.to_be_bytes());
            }
        }
        self.letters += 1;
    }

    pub const fn octets(&self) -> usize {
        self.octets.len()
    }

    /// The octets, if it has all 32 letters and isn't too long.
    pub fn done(self) -> Option<Box<[u8]>> {
        let whole = self.letters == BLOCK && self.octets.len() <= BLOCK_OCTETS;
        whole.then(|| self.octets.into())
    }
}

/// Why a block isn't taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsound {
    /// It ends too early or too late, or has an octet that means nothing.
    Form,
    /// A letter's pieces don't begin with a move, or it has too many places.
    Pieces,
    /// A place or a width is more than 4 ems away.
    Far,
}

/// A block that was checked: 32 letters, all within the limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    octets: Box<[u8]>,
    /// Where each letter begins.
    starts: [u32; BLOCK as usize],
}

const _: () = assert!(BLOCK_OCTETS <= u32::MAX as usize);

impl Block {
    /// Checks all of it. It takes as long as there are octets.
    pub fn open(octets: Box<[u8]>, about: &About) -> Result<Self, Unsound> {
        if octets.len() > BLOCK_OCTETS {
            return Err(Unsound::Form);
        }
        let far = EMS * i32::from(about.units);
        let mut starts = [0; BLOCK as usize];
        let mut r = Reader(&octets);
        for start in &mut starts {
            *start = (octets.len() - r.0.len()) as u32;
            let Some(letter) = r.letter().ok_or(Unsound::Form)? else {
                continue;
            };
            let mut places = 0;
            let mut check = letter.pieces();
            for i in 0..letter.count {
                let piece = check.next().ok_or(Unsound::Form)?;
                if i == 0 && !matches!(piece, Piece::Move(_)) {
                    return Err(Unsound::Pieces);
                }
                for place in piece.places() {
                    places += 1;
                    if i32::from(place.x).abs() > far || i32::from(place.y).abs() > far {
                        return Err(Unsound::Far);
                    }
                }
                if places > POINTS {
                    return Err(Unsound::Pieces);
                }
            }
            if i32::from(letter.advance) > far {
                return Err(Unsound::Far);
            }
            r = Reader(check.rest);
        }
        if !r.0.is_empty() {
            return Err(Unsound::Form);
        }
        Ok(Self { octets, starts })
    }

    pub const fn octets(&self) -> usize {
        self.octets.len()
    }

    /// A letter by its place in the block. None if the font hasn't it.
    pub fn letter(&self, at: usize) -> Option<Letter<'_>> {
        let start = *self.starts.get(at)? as usize;
        Reader(self.octets.get(start..)?).letter()?
    }
}

/// A letter of a block.
#[derive(Clone, Copy, Debug)]
pub struct Letter<'a> {
    pub advance: u16,
    count: u16,
    pieces: &'a [u8],
}

impl<'a> Letter<'a> {
    pub const fn pieces(&self) -> Pieces<'a> {
        Pieces {
            left: self.count,
            rest: self.pieces,
        }
    }
}

/// The pieces of a letter in a block.
#[derive(Clone, Debug)]
pub struct Pieces<'a> {
    left: u16,
    rest: &'a [u8],
}

impl Iterator for Pieces<'_> {
    type Item = Piece;

    fn next(&mut self) -> Option<Piece> {
        self.left = self.left.checked_sub(1)?;
        let mut r = Reader(self.rest);
        let piece = r.piece();
        self.rest = r.0;
        piece
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    /// The next letter, or that there is none in the font. What comes after its
    /// head is left to be read.
    fn letter(&mut self) -> Option<Option<Letter<'a>>> {
        match self.take()? {
            [0] => Some(None),
            [1] => {
                let advance = u16::from_be_bytes(self.take()?);
                let count = u16::from_be_bytes(self.take()?);
                Some(Some(Letter {
                    advance,
                    count,
                    pieces: self.0,
                }))
            }
            _ => None,
        }
    }

    fn place(&mut self) -> Option<Place> {
        Some(Place {
            x: i16::from_be_bytes(self.take()?),
            y: i16::from_be_bytes(self.take()?),
        })
    }

    fn piece(&mut self) -> Option<Piece> {
        Some(match self.take()? {
            [0] => Piece::Move(self.place()?),
            [1] => Piece::Line(self.place()?),
            [2] => Piece::Quad(self.place()?, self.place()?),
            [3] => Piece::Cubic(self.place()?, self.place()?, self.place()?),
            _ => return None,
        })
    }
}
