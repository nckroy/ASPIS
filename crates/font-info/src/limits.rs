// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The limits that both sides hold a font to, each with its reason. What the
//! reader of files asks beyond that is in `aspis_fonts::limits`.

/// Most octets of a font family's name, in UTF-8.
pub const NAME: usize = 64;
/// Most names that a text may give, one after another.
pub const NAMES: usize = 4;
/// Most fonts that are there at a time: the four that ship, sixteen that were
/// loaded, and some room.
pub const FONTS: usize = 32;
/// Most fonts that one text is drawn from: those of its names, that of its
/// generic name, and the fallbacks.
pub const CHAIN: usize = 8;
/// Most points of one letter's outline, with its control points. The shipped
/// faces have up to 540, but for three letters of Noto Sans Math that are made
/// of many dots, the largest with 2,620.
pub const POINTS: usize = 4_096;
/// How far from its place a letter may reach, in ems.
pub const EMS: i32 = 4;
/// The units of an em: fewer, or more, are in no font (OpenType, `head`).
pub const UNITS: core::ops::RangeInclusive<u16> = 16..=16_384;
/// Most octets of one block: 32 letters, each with a head of five octets and
/// with as many points as there may be, none of which takes more than five.
/// Those of the shipped faces have some 4 KiB.
pub const BLOCK_OCTETS: usize = 32 * (5 + 5 * POINTS);
