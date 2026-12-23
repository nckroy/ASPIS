// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a copy lies on: RAM that survives a reset, a partition, or a file.

use aspis_crypto::hash::Sha3_256;

use crate::{BODY_AT, PAGE, PLACE_LEN, PLACES};

/// A medium failed, or an access was outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

/// Octets that can be read and written at an offset, and made to last.
///
/// This crate reads and writes a disk in whole pages of 4,096 octets, at
/// multiples of 4,096. In the region it writes a copy's pieces where they
/// lie, at multiples of 16.
pub trait Medium {
    /// Fills `to` from `at` on.
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed>;

    /// Writes `from` from `at` on. It needn't last before the next
    /// [`Self::flush`], and after a power cut any part of it may be there.
    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed>;

    /// Makes everything last that was written before.
    fn flush(&mut self) -> Result<(), Failed>;
}

/// Room for one copy, 8 MiB: the region in RAM, or one of a disk's places.
pub struct Place<'m, M: ?Sized> {
    medium: &'m mut M,
    base: u64,
}

impl<'m, M: Medium + ?Sized> Place<'m, M> {
    /// The place that a medium begins with: the region, which has no other.
    pub fn first(medium: &'m mut M) -> Self {
        Self { medium, base: 0 }
    }

    /// The place `index` of a disk's partition, or None if there is no such
    /// place.
    pub fn of_disk(medium: &'m mut M, index: usize) -> Option<Self> {
        if index >= PLACES {
            return None;
        }
        let base = u64::try_from(index).ok()?.checked_mul(PLACE_LEN)?;
        Some(Self { medium, base })
    }

    /// Where `len` octets from `at` on lie on the medium.
    fn within(&self, at: u64, len: usize) -> Result<u64, Failed> {
        let len = u64::try_from(len).map_err(|_| Failed)?;
        match at.checked_add(len) {
            Some(end) if end <= PLACE_LEN => self.base.checked_add(at).ok_or(Failed),
            _ => Err(Failed),
        }
    }

    /// Fills `to` from the place's octet `at` on.
    pub fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        let at = self.within(at, to.len())?;
        self.medium.read(at, to)
    }

    pub(crate) fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        let at = self.within(at, from.len())?;
        self.medium.write(at, from)
    }

    pub(crate) fn flush(&mut self) -> Result<(), Failed> {
        self.medium.flush()
    }

    /// Makes the place empty: its head's page is zeros, and that lasts. With
    /// the head goes the only way to the copy's key.
    pub fn clear(&mut self) -> Result<(), Failed> {
        self.write(0, &ZEROS)?;
        self.flush()
    }

    /// The SHA3-256 of a body of `length` octets, as it is read here.
    pub(crate) fn body_hash(&mut self, length: u32, buffer: &mut [u8]) -> Result<[u8; 32], Failed> {
        let mut hash = Sha3_256::new();
        self.body(length, buffer, |octets| {
            hash.update(octets);
            Ok(())
        })?;
        Ok(hash.finalize())
    }

    /// Reads a body of `length` octets in runs of whole pages, as many as fit
    /// in `buffer`, and gives each run to `take`, the last without what
    /// follows the body.
    pub(crate) fn body(
        &mut self,
        length: u32,
        buffer: &mut [u8],
        mut take: impl FnMut(&[u8]) -> Result<(), Failed>,
    ) -> Result<(), Failed> {
        let run = (buffer.len() / PAGE).saturating_mul(PAGE);
        if run == 0 {
            return Err(Failed);
        }
        let mut at = BODY_AT;
        let mut left = usize::try_from(length).map_err(|_| Failed)?;
        // Each turn takes at least one page off what is left.
        while left != 0 {
            let n = left.min(run);
            let pages = n.div_ceil(PAGE).saturating_mul(PAGE);
            let to = buffer.get_mut(..pages).ok_or(Failed)?;
            self.read(at, to)?;
            take(to.get(..n).ok_or(Failed)?)?;
            left = left.saturating_sub(n);
            at = u64::try_from(pages)
                .ok()
                .and_then(|n| at.checked_add(n))
                .ok_or(Failed)?;
        }
        Ok(())
    }
}

/// A page of zeros.
static ZEROS: [u8; PAGE] = [0; PAGE];
