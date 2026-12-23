// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sink that the core file's writer writes into: it cuts the file into
//! pieces, encrypts each and writes it to the place.
//!
//! `aspis-core-dump` writes from front to back, but for one note, whose place
//! it leaves out and fills at the very end. So this sink takes octets at the
//! front of what it has, and one gap of up to [`MAX_GAP`] octets, which is
//! filled from its start. Anything else is refused.
//!
//! A piece is encrypted once, when all of it is there and it is known whether
//! it is the last. So a piece with the gap in it stays in its buffer, and there
//! can be two. With the piece that is being written, that makes three buffers.

use aspis_core_dump::{Sink, SinkError};
use aspis_crypto::aead::ChaCha20Poly1305Key;

use crate::derive::piece_nonce;
use crate::medium::{Failed, Medium, Place};
use crate::{BODY_AT, PIECE, PIECES, SEALED, TAG};

/// The most octets that the writer may leave out. Its note has fewer than
/// 200.
pub(crate) const MAX_GAP: u64 = 256;
/// A gap touches two pieces at most.
const _: () = assert!(MAX_GAP < PIECE as u64);

/// Why the sink refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The place couldn't be written.
    Medium,
    /// The writer didn't write as this sink takes it.
    Order,
}

impl From<Failed> for Refused {
    fn from(_: Failed) -> Self {
        Refused::Medium
    }
}

/// Which part of the file was left out.
#[derive(Clone, Copy)]
enum Gap {
    /// None yet.
    No,
    /// From the first number up to the second.
    Open(u64, u64),
    /// It was there, and is filled.
    Filled,
}

pub(crate) struct Pieces<'a, 'm, M: ?Sized> {
    place: &'a mut Place<'m, M>,
    cipher: &'a ChaCha20Poly1305Key,
    buffers: &'a mut [[u8; SEALED]; 3],
    /// The piece in each buffer.
    held: [Option<usize>; 3],
    /// Where the file ends so far.
    front: u64,
    gap: Gap,
    /// Which pieces were encrypted. A piece's number is its nonce, so none is
    /// encrypted twice.
    sealed: [bool; PIECES],
    refused: Option<Refused>,
}

impl<'a, 'm, M: Medium + ?Sized> Pieces<'a, 'm, M> {
    pub(crate) fn new(
        place: &'a mut Place<'m, M>,
        cipher: &'a ChaCha20Poly1305Key,
        buffers: &'a mut [[u8; SEALED]; 3],
    ) -> Self {
        Self {
            place,
            cipher,
            buffers,
            held: [None; 3],
            front: 0,
            gap: Gap::No,
            sealed: [false; PIECES],
            refused: None,
        }
    }

    /// Why a write was refused, if one was.
    pub(crate) fn refused(&self) -> Option<Refused> {
        self.refused
    }

    /// Encrypts and writes what is left, once the writer says that the file
    /// has `size` octets. Gives the number of pieces.
    pub(crate) fn finish(mut self, size: u64) -> Result<u16, Refused> {
        let filled = !matches!(self.gap, Gap::Open(..));
        if self.refused.is_some() || !filled || size == 0 || size != self.front {
            return Err(self.refused.unwrap_or(Refused::Order));
        }
        self.settle()?;
        let last = piece_of(size.checked_sub(1).ok_or(Refused::Order)?)?;
        let start = start_of(last)?;
        let length = usize::try_from(size.checked_sub(start).ok_or(Refused::Order)?)
            .map_err(|_| Refused::Order)?;
        self.seal(last, length, true)?;
        let pieces = last.checked_add(1).ok_or(Refused::Order)?;
        let all = self.sealed.iter().take(pieces).all(|sealed| *sealed);
        if !all || self.held.iter().any(Option::is_some) {
            return Err(Refused::Order);
        }
        u16::try_from(pieces).map_err(|_| Refused::Order)
    }

    fn take(&mut self, offset: u64, data: &[u8]) -> Result<(), Refused> {
        let length = u64::try_from(data.len()).map_err(|_| Refused::Order)?;
        let end = offset.checked_add(length).ok_or(Refused::Order)?;
        if data.is_empty() {
            return Ok(());
        }
        match self.gap {
            // The note, or the next part of it.
            Gap::Open(from, to) if offset < self.front => {
                if offset != from || end > to {
                    return Err(Refused::Order);
                }
                self.put(offset, data)?;
                self.gap = if end == to {
                    Gap::Filled
                } else {
                    Gap::Open(end, to)
                };
                return self.settle();
            }
            Gap::No if offset > self.front => {
                if offset.saturating_sub(self.front) > MAX_GAP {
                    return Err(Refused::Order);
                }
                self.gap = Gap::Open(self.front, offset);
            }
            _ if offset != self.front => return Err(Refused::Order),
            _ => {}
        }
        // One piece after another, so that a full one leaves its buffer
        // before the next needs one.
        let mut at = offset;
        let mut left = data;
        while !left.is_empty() {
            let next = start_of(piece_of(at)?.checked_add(1).ok_or(Refused::Order)?)?;
            let room = usize::try_from(next.saturating_sub(at)).map_err(|_| Refused::Order)?;
            let (now, later) = left.split_at(room.min(left.len()));
            let length = u64::try_from(now.len()).map_err(|_| Refused::Order)?;
            let end = at.checked_add(length).ok_or(Refused::Order)?;
            self.front = end;
            self.settle()?;
            self.put(at, now)?;
            at = end;
            left = later;
        }
        Ok(())
    }

    /// Copies `data`, which lies in pieces that are held or, if a buffer is
    /// free, become so.
    fn put(&mut self, offset: u64, data: &[u8]) -> Result<(), Refused> {
        let mut at = offset;
        let mut left = data;
        while !left.is_empty() {
            let piece = piece_of(at)?;
            let within =
                usize::try_from(at.saturating_sub(start_of(piece)?)).map_err(|_| Refused::Order)?;
            let room = PIECE.saturating_sub(within);
            let (now, later) = left.split_at(room.min(left.len()));
            let end = within.checked_add(now.len()).ok_or(Refused::Order)?;
            let buffer = self.buffer(piece)?;
            buffer
                .get_mut(within..end)
                .ok_or(Refused::Order)?
                .copy_from_slice(now);
            at = u64::try_from(now.len())
                .ok()
                .and_then(|n| at.checked_add(n))
                .ok_or(Refused::Order)?;
            left = later;
        }
        Ok(())
    }

    /// The buffer that holds `piece`, or a free one that does from now on.
    fn buffer(&mut self, piece: usize) -> Result<&mut [u8; SEALED], Refused> {
        if self.sealed.get(piece) != Some(&false) {
            return Err(Refused::Order);
        }
        let has = |held: &Option<usize>| *held == Some(piece);
        let slot = match self.held.iter().position(has) {
            Some(slot) => slot,
            None => {
                let slot = self.held.iter().position(Option::is_none);
                let slot = slot.ok_or(Refused::Order)?;
                *self.held.get_mut(slot).ok_or(Refused::Order)? = Some(piece);
                slot
            }
        };
        self.buffers.get_mut(slot).ok_or(Refused::Order)
    }

    /// Encrypts every held piece that is all there and isn't the last: the
    /// file goes on behind it.
    fn settle(&mut self) -> Result<(), Refused> {
        for slot in 0..self.held.len() {
            let Some(piece) = self.held.get(slot).copied().flatten() else {
                continue;
            };
            let end = start_of(piece.checked_add(1).ok_or(Refused::Order)?)?;
            let start = start_of(piece)?;
            let waits = match self.gap {
                Gap::Open(from, to) => from < end && start < to,
                _ => false,
            };
            if end < self.front && !waits {
                self.seal(piece, PIECE, false)?;
            }
        }
        Ok(())
    }

    /// Encrypts the first `length` octets of a held piece, writes them with
    /// their tag, and frees the buffer.
    fn seal(&mut self, piece: usize, length: usize, last: bool) -> Result<(), Refused> {
        let has = |held: &Option<usize>| *held == Some(piece);
        let slot = self.held.iter().position(has).ok_or(Refused::Order)?;
        let done = self.sealed.get_mut(piece).ok_or(Refused::Order)?;
        if core::mem::replace(done, true) {
            return Err(Refused::Order);
        }
        let number = u16::try_from(piece).map_err(|_| Refused::Order)?;
        let whole = length.checked_add(TAG).ok_or(Refused::Order)?;
        let buffer = self.buffers.get_mut(slot).ok_or(Refused::Order)?;
        let buffer = buffer.get_mut(..whole).ok_or(Refused::Order)?;
        let (text, tag) = buffer.split_at_mut_checked(length).ok_or(Refused::Order)?;
        let made = self
            .cipher
            .seal_in_place(&piece_nonce(number, last), &[], text)
            .map_err(|_| Refused::Order)?;
        tag.copy_from_slice(&made);
        self.place.write(place_of(piece)?, buffer)?;
        *self.held.get_mut(slot).ok_or(Refused::Order)? = None;
        Ok(())
    }
}

impl<M: Medium + ?Sized> Sink for Pieces<'_, '_, M> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), SinkError> {
        if self.refused.is_some() {
            return Err(SinkError);
        }
        self.take(offset, data).map_err(|refused| {
            self.refused = Some(refused);
            SinkError
        })
    }
}

/// The piece that the file's octet `at` is in.
fn piece_of(at: u64) -> Result<usize, Refused> {
    let piece = usize::try_from(at).map_err(|_| Refused::Order)? / PIECE;
    if piece < PIECES {
        Ok(piece)
    } else {
        Err(Refused::Order)
    }
}

/// Where a piece begins in the file.
fn start_of(piece: usize) -> Result<u64, Refused> {
    let start = piece.checked_mul(PIECE).ok_or(Refused::Order)?;
    u64::try_from(start).map_err(|_| Refused::Order)
}

/// Where a piece begins in its place.
pub(crate) fn place_of(piece: usize) -> Result<u64, Refused> {
    piece
        .checked_mul(SEALED)
        .and_then(|at| u64::try_from(at).ok())
        .and_then(|at| at.checked_add(BODY_AT))
        .ok_or(Refused::Order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A place in memory, which counts the writes to each piece.
    struct Memory(Vec<u8>, Vec<u64>);

    impl Medium for Memory {
        fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
            to.copy_from_slice(&self.0[at as usize..][..to.len()]);
            Ok(())
        }
        fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
            self.0[at as usize..][..from.len()].copy_from_slice(from);
            self.1.push(at);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Failed> {
            Ok(())
        }
    }

    /// Runs `writes`, each an offset and a length, then `finish(size)`. Gives
    /// what the pieces hold once they are decrypted.
    fn run(writes: &[(u64, usize)], size: u64) -> Result<Vec<u8>, Refused> {
        let mut memory = Memory(vec![0; crate::PLACE_LEN as usize], Vec::new());
        let cipher = ChaCha20Poly1305Key::from_bytes(&[3; 32]);
        let mut buffers = vec![[0xEE; SEALED]; 3];
        let buffers: &mut [[u8; SEALED]; 3] = buffers.as_mut_slice().try_into().unwrap();
        let mut place = Place::first(&mut memory);
        let mut sink = Pieces::new(&mut place, &cipher, buffers);
        for (at, n) in writes {
            let data: Vec<u8> = (0..*n as u64).map(|i| octet(at.wrapping_add(i))).collect();
            if sink.write_at(*at, &data).is_err() {
                let why = sink.refused().unwrap();
                // Nothing more is taken, and nothing can be finished.
                assert!(sink.write_at(sink.front, &[1]).is_err());
                assert_eq!(sink.finish(size), Err(why));
                return Err(why);
            }
        }
        let pieces = usize::from(sink.finish(size)?);
        let mut once = memory.1.clone();
        once.sort();
        once.dedup();
        assert_eq!((once.len(), memory.1.len()), (pieces, pieces));
        let mut out = Vec::new();
        for piece in 0..pieces {
            let last = piece + 1 == pieces;
            let n = if last {
                size as usize - piece * PIECE
            } else {
                PIECE
            };
            let at = place_of(piece).unwrap() as usize;
            let mut text = vec![0; n];
            cipher
                .open(
                    &piece_nonce(piece as u16, last),
                    &[],
                    &memory.0[at..at + n + TAG],
                    &mut text,
                )
                .unwrap();
            out.extend(text);
        }
        Ok(out)
    }

    fn octet(at: u64) -> u8 {
        (at ^ (at >> 8) ^ (at >> 16)) as u8
    }

    const P: u64 = PIECE as u64;

    /// Every way in which the gap can lie about a piece's edge, and every size
    /// about one.
    #[test]
    fn a_gap_is_filled_last() {
        for from in [0, 1, 300, P - 200, P - 199, P - 1, P, P + 1, 2 * P - 100] {
            for size in [
                from + 200,
                from + 201,
                P,
                P + 1,
                2 * P - 1,
                2 * P,
                2 * P + 1,
                5 * P,
            ] {
                if size < from + 200 {
                    continue;
                }
                let behind = from + 200;
                let writes = [
                    (0, from as usize),
                    (behind, (size - behind) as usize),
                    (from, 60),
                    (from + 60, 140),
                ];
                // With nothing behind it, it isn't a gap.
                let whole = run(&writes, size).unwrap();
                let want: Vec<u8> = (0..size).map(octet).collect();
                assert!(whole == want, "{from} {size}");
            }
        }
    }

    #[test]
    fn small_writes_and_no_gap() {
        for size in [1, P - 1, P, P + 1, 3 * P] {
            let writes: Vec<_> = (0..size)
                .step_by(1000)
                .map(|at| (at, (size - at).min(1000) as usize))
                .collect();
            let want: Vec<u8> = (0..size).map(octet).collect();
            assert!(run(&writes, size).unwrap() == want, "{size}");
        }
    }

    /// The most a copy holds, and one octet more.
    #[test]
    fn the_limit() {
        let most = PIECES as u64 * P;
        assert_eq!(run(&[(0, most as usize)], most).unwrap().len() as u64, most);
        assert_eq!(
            run(&[(0, most as usize + 1)], most + 1),
            Err(Refused::Order)
        );
        assert_eq!(run(&[(u64::MAX, 1)], 1), Err(Refused::Order));
        assert_eq!(run(&[(u64::MAX, 2)], 1), Err(Refused::Order));
    }

    #[test]
    fn any_other_order_is_refused() {
        let cases: [(&[(u64, usize)], u64); 11] = [
            // Nothing at all, and a wrong size.
            (&[], 0),
            (&[(0, 10)], 9),
            (&[(0, 10)], 11),
            // A gap that stays, is filled in part, from its middle, or too far.
            (&[(0, 10), (20, 10)], 30),
            (&[(0, 10), (20, 10), (10, 5)], 30),
            (&[(0, 10), (20, 10), (15, 5)], 30),
            (&[(0, 10), (20, 10), (10, 11)], 30),
            // A second gap, a gap that is too long, and an octet twice.
            (&[(0, 10), (20, 10), (40, 10)], 50),
            (&[(0, 10), (20, 10), (10, 10), (40, 10)], 50),
            (&[(0, 10), (10 + MAX_GAP + 1, 10)], 20 + MAX_GAP + 1),
            (&[(0, 10), (0, 10)], 10),
        ];
        for (writes, size) in cases {
            assert_eq!(run(writes, size), Err(Refused::Order), "{writes:?}");
        }
    }
}
