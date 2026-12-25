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

/// Writes one color into all pixels.
///
/// It writes some, and then copies what is there, twice as much each time. On
/// ASPIS a program's processor may have to write to aligned addresses alone,
/// and the compiler doesn't know that pixels lie at any: it writes each of
/// their octets by itself. A copy of many octets looks, and takes eight at a
/// time.
fn fill(pixels: &mut [[u8; 4]], to: [u8; 4]) {
    /// As many as are written one by one.
    const FEW: usize = 8;
    /// As many as are copied at a time: they stay in the processor's cache.
    const MANY: usize = 512;
    let mut done = pixels.len().min(FEW);
    let (first, _) = pixels.split_at_mut(done);
    first.fill(to);
    while done < pixels.len() {
        let (there, rest) = pixels.split_at_mut(done);
        let more = done.min(MANY).min(rest.len());
        if let (Some(to), Some(from)) = (rest.get_mut(..more), there.get(..more)) {
            to.copy_from_slice(from);
        }
        done += more;
    }
}

/// The kernel's formula. A pixel's fourth octet, which isn't shown, becomes 0.
pub(crate) fn blend(pixels: &mut [[u8; 4]], to: [u8; 4], t: u8) {
    match t {
        0 => {}
        255 => fill(pixels, to),
        _ => {
            let (stays, comes) = (u32::from(255 - t), u32::from(t));
            let [a, b, c, _] = to.map(|c| u32::from(c) * comes);
            let mix = |from: u8, to: u32| ((u32::from(from) * stays + to) / 255) as u8;
            for pixel in pixels {
                let [x, y, z, _] = *pixel;
                *pixel = [mix(x, a), mix(y, b), mix(z, c), 0];
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test may panic"
)]
mod tests {
    use super::*;

    /// Rows of every length up to some, at every place of a word, and nothing
    /// beside them.
    #[test]
    fn a_fill_writes_each_pixel_and_no_other() {
        let mut octets = [0; 4 * 1_300 + 8];
        for start in 0..8 {
            for len in (0..70).chain([127, 128, 129, 511, 512, 513, 520, 521, 1_100, 1_299]) {
                octets.fill(9);
                let end = start + len * 4;
                let pixels = octets.get_mut(start..end).unwrap().as_chunks_mut().0;
                blend(pixels, [1, 2, 3, 0], 255);
                for (at, octet) in octets.iter().enumerate() {
                    let inside = (start..end).contains(&at);
                    let want = if inside {
                        [1, 2, 3, 0][(at - start) % 4]
                    } else {
                        9
                    };
                    assert_eq!(*octet, want, "{len} pixels from {start}, octet {at}");
                }
            }
        }
    }
}
