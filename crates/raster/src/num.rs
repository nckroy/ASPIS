// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The three kinds of number: a document's, a transform's factors, and
//! places on the screen.

use crate::Error;

/// How many bits of a [`Num`] lie behind the point.
pub(crate) const NUM_BITS: u32 = 12;
/// How many bits of a [`Factor`] lie behind the point.
pub(crate) const FACTOR_BITS: u32 = 16;
/// How many bits of a [`Spot`]'s numbers lie behind the point.
pub(crate) const SPOT_BITS: u32 = 8;
/// A pixel's side, in a [`Spot`]'s units.
pub(crate) const PIXEL: i64 = 1 << SPOT_BITS;

/// A document's number, in 1/4096: up to 524,287 on either side of zero.
/// A place, a length, or an angle in degrees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Num(i32);

impl Num {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1 << NUM_BITS);
    pub const MIN: Self = Self(i32::MIN);
    pub const MAX: Self = Self(i32::MAX);

    /// `raw` parts in 4096, as a client sends it. Every value is valid.
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i32 {
        self.0
    }

    /// A whole number.
    pub fn whole(n: i32) -> Result<Self, Error> {
        n.checked_mul(1 << NUM_BITS)
            .map(Self)
            .ok_or(Error::Overflow)
    }

    pub fn plus(self, other: Self) -> Result<Self, Error> {
        self.0.checked_add(other.0).map(Self).ok_or(Error::Overflow)
    }

    pub fn minus(self, other: Self) -> Result<Self, Error> {
        self.0.checked_sub(other.0).map(Self).ok_or(Error::Overflow)
    }

    /// Itself, or an error when it is below zero.
    pub(crate) fn length(self) -> Result<Self, Error> {
        if self.0 < 0 {
            return Err(Error::Negative);
        }
        Ok(self)
    }

    pub(crate) fn to_f64(self) -> f64 {
        f64::from(self.0) / f64::from(Self::ONE.0)
    }

    pub(crate) fn from_f64(v: f64) -> Result<Self, Error> {
        round(v * f64::from(Self::ONE.0)).map(Self)
    }
}

/// One of a transform's four factors, in 1/65536: up to 32,767 on either
/// side of zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Factor(i32);

impl Factor {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1 << FACTOR_BITS);

    /// `raw` parts in 65,536. Every value is valid.
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i32 {
        self.0
    }

    pub(crate) fn from_f64(v: f64) -> Result<Self, Error> {
        round(v * f64::from(Self::ONE.0)).map(Self)
    }
}

/// A point of a document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Point {
    pub x: Num,
    pub y: Num,
}

impl Point {
    pub const fn new(x: Num, y: Num) -> Self {
        Self { x, y }
    }
}

/// A place on the screen, in 1/256 of a pixel. The first pixel reaches from
/// 0 to 256 on both axes, and `y` grows downward. No transform of a [`Point`]
/// is further than 2^44 from zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Spot {
    pub x: i64,
    pub y: i64,
}

/// To the nearest whole number, and up from halfway, as all of the crate
/// rounds.
fn round(v: f64) -> Result<i32, Error> {
    let v = libm::floor(v + 0.5);
    // Not a number is in no range.
    if (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&v) {
        Ok(v as i32)
    } else {
        Err(Error::Overflow)
    }
}

/// `v / 2^bits` to the nearest whole number, and up from halfway.
pub(crate) fn round_shift(v: i128, bits: u32) -> i128 {
    (v + (1 << bits >> 1)) >> bits
}
