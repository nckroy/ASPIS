// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading numbers from octets that may end anywhere. The largest octet comes
//! first, as in all of a font.

/// Some octets, read from anywhere.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Octets<'a>(pub(crate) &'a [u8]);

impl<'a> Octets<'a> {
    pub(crate) const fn len(&self) -> usize {
        self.0.len()
    }

    fn array<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.0.get(at..)?.first_chunk().copied()
    }

    pub(crate) fn u8(&self, at: usize) -> Option<u8> {
        self.0.get(at).copied()
    }

    pub(crate) fn u16(&self, at: usize) -> Option<u16> {
        self.array(at).map(u16::from_be_bytes)
    }

    pub(crate) fn i16(&self, at: usize) -> Option<i16> {
        self.array(at).map(i16::from_be_bytes)
    }

    pub(crate) fn u32(&self, at: usize) -> Option<u32> {
        self.array(at).map(u32::from_be_bytes)
    }

    /// A number of `size` octets, 1 to 4.
    pub(crate) fn sized(&self, at: usize, size: usize) -> Option<usize> {
        let octets = self.part(at, size)?.0;
        Some(octets.iter().fold(0, |v, &b| v << 8 | usize::from(b)))
    }

    /// `len` octets from `at` on, all of which are there.
    pub(crate) fn part(&self, at: usize, len: usize) -> Option<Octets<'a>> {
        self.0.get(at..at.checked_add(len)?).map(Octets)
    }

    /// All from `at` on.
    pub(crate) fn from(&self, at: usize) -> Option<Octets<'a>> {
        self.0.get(at..).map(Octets)
    }
}

/// Where a part of a file is. It lies within the file that it was found in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) len: usize,
}

impl Span {
    pub(crate) fn of<'a>(&self, file: &'a [u8]) -> Octets<'a> {
        Octets(file)
            .part(self.start, self.len)
            .unwrap_or(Octets(&[]))
    }

    /// A part of it, if all of that lies in it.
    pub(crate) fn part(&self, at: usize, len: usize) -> Option<Self> {
        (at.checked_add(len)? <= self.len).then_some(Self {
            start: self.start + at,
            len,
        })
    }
}

/// Reads one octet after another.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stream<'a> {
    octets: Octets<'a>,
    at: usize,
}

impl<'a> Stream<'a> {
    pub(crate) const fn new(octets: Octets<'a>) -> Self {
        Self { octets, at: 0 }
    }

    pub(crate) const fn at(&self) -> usize {
        self.at
    }

    pub(crate) fn skip(&mut self, octets: usize) -> Option<()> {
        let to = self.at.checked_add(octets)?;
        (to <= self.octets.len()).then(|| self.at = to)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let v = self.octets.u8(self.at)?;
        self.at += 1;
        Some(v)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let v = self.octets.u16(self.at)?;
        self.at += 2;
        Some(v)
    }

    pub(crate) fn i16(&mut self) -> Option<i16> {
        self.u16().map(u16::cast_signed)
    }

    pub(crate) fn i32(&mut self) -> Option<i32> {
        let v = self.octets.u32(self.at)?;
        self.at += 4;
        Some(v.cast_signed())
    }
}
