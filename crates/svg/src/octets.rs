// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the parts of a batch are written in octets and read
//! ([`batch`](crate::batch) has the form).

use alloc::vec::Vec;

use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};

use crate::{
    Attribute, Display, FontFamily, Ink, Kind, List, Name, Op, Rule, Segment, Step, TextAnchor,
    ViewBox, Visibility, WhiteSpace,
};

/// Octets, read from the front.
#[derive(Clone, Copy)]
pub struct Octets<'a>(&'a [u8]);

impl<'a> Octets<'a> {
    pub(crate) const fn new(octets: &'a [u8]) -> Self {
        Self(octets)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) const fn len(&self) -> usize {
        self.0.len()
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    /// A length, and so many octets.
    fn part(&mut self) -> Option<&'a [u8]> {
        let len = u32::read(self)?.try_into().ok()?;
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }
}

/// Something with a form in octets. Only this crate has such things.
pub trait Packed<'a>: Copy {
    /// Reads one. None when the octets are none, and then nobody reads on.
    #[doc(hidden)]
    fn read(from: &mut Octets<'a>) -> Option<Self>;
    #[doc(hidden)]
    fn write(&self, to: &mut Vec<u8>);
}

macro_rules! numbers {
    ($($number:ty)*) => {$(
        impl Packed<'_> for $number {
            fn read(from: &mut Octets<'_>) -> Option<Self> {
                from.take().map(Self::from_be_bytes)
            }

            fn write(&self, to: &mut Vec<u8>) {
                to.extend_from_slice(&self.to_be_bytes());
            }
        }
    )*};
}

numbers!(u8 u16 u32 u64 i32);

macro_rules! words {
    ($($word:ty)*) => {$(
        impl Packed<'_> for $word {
            fn read(from: &mut Octets<'_>) -> Option<Self> {
                Self::from_number(u8::read(from)?)
            }

            fn write(&self, to: &mut Vec<u8>) {
                self.number().write(to);
            }
        }
    )*};
}

words!(Kind Name Display Visibility FontFamily TextAnchor WhiteSpace);

/// A thing that is written as its parts, one after another.
macro_rules! parts {
    ($($thing:ty: $($part:ident)*;)*) => {$(
        impl Packed<'_> for $thing {
            fn read(from: &mut Octets<'_>) -> Option<Self> {
                Some(Self { $($part: Packed::read(from)?,)* })
            }

            fn write(&self, to: &mut Vec<u8>) {
                $(self.$part.write(to);)*
            }
        }
    )*};
}

parts! {
    Point: x y;
    Transform: a b c d e f;
    ViewBox: x y width height;
    Color: r g b a;
}

impl Packed<'_> for bool {
    fn read(from: &mut Octets<'_>) -> Option<Self> {
        match u8::read(from)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn write(&self, to: &mut Vec<u8>) {
        u8::from(*self).write(to);
    }
}

impl Packed<'_> for Num {
    fn read(from: &mut Octets<'_>) -> Option<Self> {
        i32::read(from).map(Self::from_raw)
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.raw().write(to);
    }
}

impl Packed<'_> for Factor {
    fn read(from: &mut Octets<'_>) -> Option<Self> {
        i32::read(from).map(Self::from_raw)
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.raw().write(to);
    }
}

impl Packed<'_> for Opacity {
    fn read(from: &mut Octets<'_>) -> Option<Self> {
        u16::read(from).map(Self)
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.0.write(to);
    }
}

impl Packed<'_> for FillRule {
    fn read(from: &mut Octets<'_>) -> Option<Self> {
        match u8::read(from)? {
            0 => Some(Self::NonZero),
            1 => Some(Self::EvenOdd),
            _ => None,
        }
    }

    fn write(&self, to: &mut Vec<u8>) {
        (*self == Self::EvenOdd).write(to);
    }
}

impl<'a, T: Packed<'a>> Packed<'a> for Option<T> {
    fn read(from: &mut Octets<'a>) -> Option<Self> {
        Some(if bool::read(from)? {
            Some(T::read(from)?)
        } else {
            None
        })
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.is_some().write(to);
        if let Some(thing) = self {
            thing.write(to);
        }
    }
}

/// What `write` writes, with its length before it.
fn measured(to: &mut Vec<u8>, write: impl FnOnce(&mut Vec<u8>)) {
    let start = to.len();
    0u32.write(to);
    write(to);
    // Only somebody who has 4 GiB could write a list that is as long.
    let len = u32::try_from(to.len() - start - 4).unwrap_or(u32::MAX);
    for (octet, is) in to.iter_mut().skip(start).zip(len.to_be_bytes()) {
        *octet = is;
    }
}

impl<'a, T: Packed<'a>> Packed<'a> for List<'a, T> {
    fn read(from: &mut Octets<'a>) -> Option<Self> {
        Self::read(from.part()?)
    }

    fn write(&self, to: &mut Vec<u8>) {
        measured(to, |to| self.iter().for_each(|item| item.write(to)));
    }
}

impl<'a> Packed<'a> for &'a str {
    fn read(from: &mut Octets<'a>) -> Option<Self> {
        core::str::from_utf8(from.part()?).ok()
    }

    fn write(&self, to: &mut Vec<u8>) {
        measured(to, |to| to.extend_from_slice(self.as_bytes()));
    }
}

/// A choice of several things: a number, then the parts of the one it is.
macro_rules! choices {
    ($($thing:ty: $($number:literal $one:ident $(($($part:ident),*))? $({$($named:ident),*})?;)*)*) => {$(
        impl<'a> Packed<'a> for $thing {
            fn read(from: &mut Octets<'a>) -> Option<Self> {
                Some(match u8::read(from)? {
                    $($number => {
                        $($(let $part = Packed::read(from)?;)*)?
                        $($(let $named = Packed::read(from)?;)*)?
                        Self::$one $(($($part),*))? $({$($named),*})?
                    })*
                    _ => return None,
                })
            }

            fn write(&self, to: &mut Vec<u8>) {
                match self {
                    $(Self::$one $(($($part),*))? $({$($named),*})? => {
                        to.push($number);
                        $($($part.write(to);)*)?
                        $($($named.write(to);)*)?
                    })*
                }
            }
        }
    )*};
}

choices! {
    Ink:
        0 None;
        1 Color(a);
        2 CurrentColor;
    Step:
        1 Matrix(a);
        2 Translate(a, b);
        3 Scale(a, b);
        4 Rotate(a);
        5 RotateAbout(a, b);
        6 SkewX(a);
        7 SkewY(a);
    Segment:
        1 Move(a);
        2 Line(a);
        3 Quad(a, b);
        4 Cubic(a, b, c);
        5 Arc { rx, ry, turn, large, sweep, end };
        6 Close;
    // The numbers are those of `Name`.
    Attribute<'a>:
        0 X(a);
        1 Y(a);
        2 Width(a);
        3 Height(a);
        4 Rx(a);
        5 Ry(a);
        6 Cx(a);
        7 Cy(a);
        8 R(a);
        9 X1(a);
        10 Y1(a);
        11 X2(a);
        12 Y2(a);
        13 Dx(a);
        14 Dy(a);
        15 ViewBox(a);
        16 Transform(a);
        17 Points(a);
        18 Path(a);
        19 Id(a);
        20 Class(a);
        21 Surface(a);
        22 Color(a);
        23 Fill(a);
        24 FillOpacity(a);
        25 FillRule(a);
        26 Stroke(a);
        27 StrokeOpacity(a);
        28 StrokeWidth(a);
        29 Display(a);
        30 Visibility(a);
        31 FontFamily(a);
        32 FontSize(a);
        33 FontWeight(a);
        34 TextAnchor(a);
        35 WhiteSpace(a);
    Op<'a>:
        1 Create { element, kind };
        2 Set { element, value };
        3 Unset { element, name };
        4 Text { element, text };
        5 Insert { element, into, before };
        6 Remove { element };
        7 Sheet(a);
}

impl<'a> Packed<'a> for Rule<'a> {
    fn read(from: &mut Octets<'a>) -> Option<Self> {
        Some(Self {
            kind: Packed::read(from)?,
            id: Packed::read(from)?,
            classes: Packed::read(from)?,
            sets: Packed::read(from)?,
        })
    }

    fn write(&self, to: &mut Vec<u8>) {
        self.kind.write(to);
        self.id.write(to);
        self.classes.write(to);
        self.sets.write(to);
    }
}
