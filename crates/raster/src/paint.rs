// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a shape is painted with, and the one rule by which it meets what is
//! there already.

/// A pixel that a shape covers whole: 256 of height times 512 of twice the
/// width, in 1/256 of a pixel.
pub(crate) const FULL: u32 = 1 << 17;

/// An sRGB color, with alpha from 0 (nothing is seen of it) to 255.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }
}

/// SVG's `fill-opacity` or `stroke-opacity`, in 1/65535.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opacity(pub u16);

impl Opacity {
    pub const NONE: Self = Self(0);
    pub const FULL: Self = Self(u16::MAX);
}

/// A color and an opacity.
///
/// **How paint meets a pixel.** The share of the pixel that a shape covers,
/// the color's alpha and the opacity are multiplied, and the product is
/// rounded once, to the nearest whole `t` from 0 to 255. Each color becomes
/// `(from * (255 - t) + to * t) / 255`, cut off, in sRGB values: the
/// kernel console's formula. So full cover with an opaque color gives exactly
/// that color, and a `t` of 0 changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Paint {
    color: Color,
    opacity: Opacity,
}

impl Paint {
    pub const fn new(color: Color) -> Self {
        Self {
            color,
            opacity: Opacity::FULL,
        }
    }

    pub const fn with_opacity(color: Color, opacity: Opacity) -> Self {
        Self { color, opacity }
    }

    pub const fn color(&self) -> Color {
        self.color
    }

    pub const fn opacity(&self) -> Opacity {
        self.opacity
    }

    /// Alpha times opacity: at most 255 * 65535.
    fn strength(&self) -> u32 {
        u32::from(self.color.a) * u32::from(self.opacity.0)
    }

    /// `t` for a cover of up to 255, as a mask has it.
    pub fn t(&self, cover: u8) -> u8 {
        const WHOLE: u32 = 255 * 65535;
        // At most 255 * 255 * 65535, and a half of WHOLE.
        ((u32::from(cover) * self.strength() + WHOLE / 2) / WHOLE) as u8
    }

    /// `t` for a cover of up to [`FULL`].
    pub(crate) fn t_of(&self, cover: u32) -> u8 {
        t_of(cover, self.strength())
    }
}

/// `t` for an opaque color: a mask's octet.
pub(crate) fn octet_of(cover: u32) -> u8 {
    t_of(cover, 255 * 65535)
}

/// At most 2^17 * 2^24 = 2^41 before the division.
fn t_of(cover: u32, strength: u32) -> u8 {
    const WHOLE: u64 = FULL as u64 * 65535;
    ((u64::from(cover) * u64::from(strength) + WHOLE / 2) / WHOLE) as u8
}

/// The kernel's formula, on pixels of four octets. The fourth, which isn't
/// shown, becomes 0. A part of a pixel at the end is left alone.
pub(crate) fn blend(pixels: &mut [u8], to: [u8; 4], t: u8) {
    match t {
        0 => {}
        255 => {
            for pixel in pixels.chunks_exact_mut(4) {
                pixel.copy_from_slice(&to);
            }
        }
        _ => {
            let (stays, comes) = (u32::from(255 - t), u32::from(t));
            let to = to.map(|c| u32::from(c) * comes);
            for pixel in pixels.chunks_exact_mut(4) {
                let mut colors = pixel.iter_mut().zip(to);
                for (from, to) in colors.by_ref().take(3) {
                    *from = ((u32::from(*from) * stays + to) / 255) as u8;
                }
                for (unseen, _) in colors {
                    *unseen = 0;
                }
            }
        }
    }
}
