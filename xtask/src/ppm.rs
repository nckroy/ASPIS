// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A reader for the picture QEMU's `screendump` writes: a binary PPM (`P6`)
//! with 8 bits a color. A test looks at its pixels (`qemu::Picture`), which
//! a PNG would need a decoder for. It takes only a whole file: one whose
//! length isn't the one its header says is refused, since a picture cut
//! short has no last rows to look at.

/// The most pixels a side: far more than any screen here, and few enough
/// that no size overflows.
const MAX_SIDE: usize = 1 << 15;

#[derive(Debug, PartialEq, Eq)]
pub struct Ppm {
    pub width: usize,
    pub height: usize,
    /// Red, green and blue, row by row from the top left.
    pixels: Vec<[u8; 3]>,
}

impl Ppm {
    /// Reads a whole file.
    pub fn parse(file: &[u8]) -> Result<Ppm, String> {
        let mut rest = file.strip_prefix(b"P6").ok_or("not a binary PPM (P6)")?;
        let mut number = |what: &str| -> Result<usize, String> {
            // White space before a number, then its digits.
            let start = rest.iter().take_while(|c| c.is_ascii_whitespace()).count();
            let digits = rest[start..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            if start == 0 || digits == 0 || digits > 6 {
                return Err(format!("no {what} in the PPM's header"));
            }
            let text = &rest[start..start + digits];
            rest = &rest[start + digits..];
            Ok(text.iter().fold(0, |n, c| n * 10 + usize::from(c - b'0')))
        };
        let (width, height) = (number("width")?, number("height")?);
        let most = number("largest value")?;
        if most != 255 {
            return Err(format!("colors up to {most}, not 255"));
        }
        if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
            return Err(format!("a picture of {width}x{height} pixels"));
        }
        // One white-space octet, then the pixels.
        let data = match rest.split_first() {
            Some((c, data)) if c.is_ascii_whitespace() => data,
            _ => return Err("the PPM's header doesn't end".into()),
        };
        let want = width * height * 3;
        if data.len() != want {
            return Err(format!(
                "{width}x{height} pixels take {want} octets, and the file has {}",
                data.len()
            ));
        }
        Ok(Ppm {
            width,
            height,
            pixels: data.as_chunks::<3>().0.to_vec(),
        })
    }

    /// Row `y`, from the top.
    pub fn row(&self, y: usize) -> &[[u8; 3]] {
        &self.pixels[y * self.width..(y + 1) * self.width]
    }

    /// The first pixel that `bad` picks out, as a message: where it is and
    /// its color.
    pub fn find(&self, bad: impl Fn([u8; 3]) -> bool) -> Option<String> {
        let i = self.pixels.iter().position(|p| bad(*p))?;
        let [r, g, b] = self.pixels[i];
        Some(format!(
            "the pixel at column {}, row {} is #{r:02x}{g:02x}{b:02x}",
            i % self.width,
            i / self.width
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(header: &str, octets: usize) -> Vec<u8> {
        let mut f = header.as_bytes().to_vec();
        f.extend((0..octets).map(|i| i as u8));
        f
    }

    #[test]
    fn a_whole_file_reads() {
        // As QEMU writes it.
        let p = Ppm::parse(&file("P6\n2 3\n255\n", 18)).unwrap();
        assert_eq!((p.width, p.height), (2, 3));
        assert_eq!(p.row(0), [[0, 1, 2], [3, 4, 5]]);
        assert_eq!(p.row(2), [[12, 13, 14], [15, 16, 17]]);
        // A first pixel that looks like white space is a pixel.
        let mut f = file("P6 1 1 255\n", 0);
        f.extend(b"\n \t");
        assert_eq!(Ppm::parse(&f).unwrap().row(0), [*b"\n \t"]);
    }

    #[test]
    fn a_length_that_isnt_the_headers_is_refused() {
        for octets in [0, 1, 17, 19, 36] {
            let e = Ppm::parse(&file("P6\n2 3\n255\n", octets)).unwrap_err();
            assert_eq!(
                e,
                format!("2x3 pixels take 18 octets, and the file has {octets}")
            );
        }
        // Cut anywhere, the header included, it is refused.
        let whole = file("P6\n2 3\n255\n", 18);
        for n in 0..whole.len() {
            assert!(Ppm::parse(&whole[..n]).is_err(), "{n} octets");
        }
    }

    #[test]
    fn a_bad_header_is_refused() {
        for h in [
            "",
            "P5\n2 3\n255\n",
            "P6",
            "P62 3\n255\n",
            "P6\n2\n255\n",
            "P6\n-2 3\n255\n",
            "P6\n2 x\n255\n",
            "P6\n2 3\n65535\n",
            "P6\n0 3\n255\n",
            "P6\n2 0\n255\n",
            "P6\n99999 99999\n255\n",
            "P6\n18446744073709551617 3\n255\n",
            "P6\n2 3\n255x",
            // QEMU writes no comments.
            "P6\n# a comment\n2 3\n255\n",
        ] {
            assert!(Ppm::parse(&file(h, 18)).is_err(), "{h:?}");
        }
    }

    #[test]
    fn find_says_where() {
        let p = Ppm::parse(&file("P6\n2 3\n255\n", 18)).unwrap();
        assert_eq!(p.find(|c| c[0] > 100), None);
        assert_eq!(
            p.find(|c| c == [9, 10, 11]).as_deref(),
            Some("the pixel at column 1, row 1 is #090a0b")
        );
    }
}
