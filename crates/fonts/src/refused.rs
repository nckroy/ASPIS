// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use core::fmt;

/// Why a file isn't taken. Each has a sentence for whoever wanted to load it
/// (`Display`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refused {
    /// Over [`limits::FILE`](crate::limits::FILE).
    TooLong,
    /// Several faces in one file.
    Collection,
    /// WOFF or WOFF2.
    Compressed,
    /// PostScript's older form.
    Type1,
    NotAFont,
    /// Over [`limits::TABLES`](crate::limits::TABLES).
    TooManyTables,
    /// A part that every font needs isn't there.
    Without(Part),
    /// A part ends too early, or says what can't be.
    Broken(Part),
    /// Its letters are pictures, or have colors alone, or are in CFF's second
    /// version.
    NoOutlines,
    /// It doesn't say which Unicode character is which letter.
    NoCharacters,
    /// It has no name of a family, or one that is too long or can't be shown.
    NoName,
    /// A letter can't be drawn, by its number in the font.
    Letter(u16, Flaw),
    /// To check it takes too long.
    TooDear,
}

/// A part of a font file, by the name of its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// The list of the others.
    Directory,
    Head,
    Maxp,
    Hhea,
    Hmtx,
    Os2,
    Name,
    Cmap,
    Loca,
    Glyf,
    Cff,
}

/// What is wrong with a letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Flaw {
    /// It ends too early, or has an instruction that means nothing.
    Broken,
    /// It has parts that aren't there, or that lie in themselves.
    Parts,
    /// Over one of the limits for a letter.
    TooLarge,
    /// It is outside of the 4 ems around its place, or wider than 4 ems.
    TooFar,
    /// It is put together in a way that is in the standard and isn't read here.
    Unsupported,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Directory => "list of tables",
            Self::Head => "table \"head\"",
            Self::Maxp => "table \"maxp\"",
            Self::Hhea => "table \"hhea\"",
            Self::Hmtx => "table \"hmtx\"",
            Self::Os2 => "table \"OS/2\"",
            Self::Name => "table \"name\"",
            Self::Cmap => "table \"cmap\"",
            Self::Loca => "table \"loca\"",
            Self::Glyf => "table \"glyf\"",
            Self::Cff => "table \"CFF\"",
        })
    }
}

impl fmt::Display for Flaw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Broken => "is broken",
            Self::Parts => "has parts that aren't there or lie in themselves",
            Self::TooLarge => "has too many points or parts",
            Self::TooFar => "reaches too far from its place",
            Self::Unsupported => "is made in a way that ASPIS can't read",
        })
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("The file is longer than 4 MiB."),
            Self::Collection => f.write_str(
                "The file is a collection with several faces. ASPIS reads files with one face.",
            ),
            Self::Compressed => {
                f.write_str("The file is a web font (WOFF). ASPIS reads .ttf and .otf files.")
            }
            Self::Type1 => {
                f.write_str("The file is a Type 1 font. ASPIS reads .ttf and .otf files.")
            }
            Self::NotAFont => f.write_str("The file is no font."),
            Self::TooManyTables => f.write_str("The font has more than 64 tables."),
            Self::Without(part) => write!(f, "The font has no {part}."),
            Self::Broken(part) => write!(f, "The font's {part} is broken."),
            Self::NoOutlines => f.write_str(
                "The font has no outlines that ASPIS can read, only pictures, colors or CFF2.",
            ),
            Self::NoCharacters => {
                f.write_str("The font doesn't say which letters its characters have.")
            }
            Self::NoName => {
                f.write_str("The font has no family name, or one that ASPIS can't use.")
            }
            Self::Letter(number, flaw) => write!(f, "The font's letter number {number} {flaw}."),
            Self::TooDear => f.write_str("The font takes too long to check."),
        }
    }
}
