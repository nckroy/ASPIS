// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Ring`]: datagrams on their way from one thread to another, in memory of
//! the process.
//!
//! **One thread writes and one reads,** which the two halves of
//! [`Ring::split`] see to. Neither ever waits. A ring has [`PLACES`]
//! places, each for one datagram with where it goes or comes from.
//!
//! **What doesn't fit isn't put there.** What then becomes of it is the
//! writer's to say. The ring counts those that the writer gave up
//! ([`Ring::counts`]).
//!
//! The octets are copied in and out, so the reader has an own copy of each
//! before anything parses it.

use core::net::Ipv6Addr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// The datagrams that a ring holds. With one peer, an answer of 64 KiB fills
/// the one going out nearly to the end: 21 to 32 of its places in QEMU. In one
/// run of some 20 it dropped 2, which QUIC sent again. More places would only
/// make datagrams wait longer, since the IP server is slower than the engine.
pub const PLACES: usize = 32;
/// The most octets of one, which is a slot of the IP server's.
pub const OCTETS: usize = 2_048;

/// Octets of a word.
const WORD: usize = 8;

/// Where a datagram comes from, or where it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Remote {
    pub address: Ipv6Addr,
    pub port: u16,
    /// Of one to send: nobody has checked that the other node is there.
    pub unproved: bool,
}

/// Why a datagram isn't in the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Not {
    /// Every place is taken.
    Room,
    /// It has more than [`OCTETS`].
    Fits,
}

#[derive(Debug)]
struct Place {
    address: [AtomicU64; 2],
    /// The length, the port, and whether it is unproved.
    rest: AtomicU64,
    words: [AtomicU64; OCTETS / WORD],
}

impl Place {
    const fn new() -> Place {
        Place {
            address: [const { AtomicU64::new(0) }; 2],
            rest: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; OCTETS / WORD],
        }
    }

    /// Only the writer calls it, and only for a place that the reader is done
    /// with.
    fn put(&self, remote: &Remote, octets: &[u8]) {
        let ip = remote.address.to_bits();
        let [high, low] = &self.address;
        high.store((ip >> 64) as u64, Ordering::Relaxed);
        low.store(ip as u64, Ordering::Relaxed);
        let rest =
            octets.len() as u64 | u64::from(remote.port) << 32 | u64::from(remote.unproved) << 48;
        self.rest.store(rest, Ordering::Relaxed);
        for (to, from) in self.words.iter().zip(octets.chunks(WORD)) {
            let mut word = [0; WORD];
            for (to, from) in word.iter_mut().zip(from) {
                *to = *from;
            }
            to.store(u64::from_ne_bytes(word), Ordering::Relaxed);
        }
    }

    /// The remote, and the length.
    fn head(&self) -> (Remote, usize) {
        let [high, low] = self.address.each_ref().map(|a| a.load(Ordering::Relaxed));
        let rest = self.rest.load(Ordering::Relaxed);
        let remote = Remote {
            address: Ipv6Addr::from_bits(u128::from(high) << 64 | u128::from(low)),
            port: (rest >> 32) as u16,
            unproved: rest >> 48 & 1 != 0,
        };
        (remote, rest as u32 as usize)
    }

    fn copy(&self, out: &mut [u8]) {
        for (to, from) in out.chunks_mut(WORD).zip(&self.words) {
            let word = from.load(Ordering::Relaxed).to_ne_bytes();
            for (to, from) in to.iter_mut().zip(word) {
                *to = from;
            }
        }
    }
}

/// What has happened to a ring since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Datagrams that the writer gave up because the ring was full.
    pub dropped: u32,
    /// The most that were in it at once.
    pub most: u32,
}

/// The ring, in a static (module docs).
#[derive(Debug)]
pub struct Ring {
    places: [Place; PLACES],
    /// How many were ever written and read, modulo 2^32.
    written: AtomicU32,
    read: AtomicU32,
    split: AtomicBool,
    dropped: AtomicU32,
    most: AtomicU32,
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

impl Ring {
    pub const fn new() -> Ring {
        Ring {
            places: [const { Place::new() }; PLACES],
            written: AtomicU32::new(0),
            read: AtomicU32::new(0),
            split: AtomicBool::new(false),
            dropped: AtomicU32::new(0),
            most: AtomicU32::new(0),
        }
    }

    /// Its two ends. None from the second call on.
    pub fn split(&self) -> Option<(Writer<'_>, Reader<'_>)> {
        let first = !self.split.swap(true, Ordering::Relaxed);
        first.then_some((Writer(self), Reader(self)))
    }

    pub fn counts(&self) -> Counts {
        Counts {
            dropped: self.dropped.load(Ordering::Relaxed),
            most: self.most.load(Ordering::Relaxed),
        }
    }

    fn place(&self, n: u32) -> Option<&Place> {
        self.places.get(n as usize % PLACES)
    }

    /// How many are in it. Only an end of the ring's may trust this: the
    /// other can only make its part of it better.
    fn len(&self) -> usize {
        // Acquire: each end sees what the other did before it moved its count.
        let written = self.written.load(Ordering::Acquire);
        let read = self.read.load(Ordering::Acquire);
        written.wrapping_sub(read) as usize
    }
}

/// The end that puts datagrams in.
#[derive(Debug)]
pub struct Writer<'r>(&'r Ring);

impl Writer<'_> {
    /// How many more it takes now.
    pub fn room(&self) -> usize {
        PLACES.saturating_sub(self.0.len())
    }

    pub fn put(&mut self, remote: &Remote, octets: &[u8]) -> Result<(), Not> {
        if octets.len() > OCTETS {
            return Err(Not::Fits);
        }
        let n = self.0.written.load(Ordering::Relaxed);
        let place = self.0.place(n).filter(|_| self.room() > 0);
        place.ok_or(Not::Room)?.put(remote, octets);
        // Release: the reader that sees this count sees the octets.
        self.0.written.store(n.wrapping_add(1), Ordering::Release);
        let len = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
        self.0.most.fetch_max(len, Ordering::Relaxed);
        Ok(())
    }

    /// The same, but one that isn't taken is gone, and counted.
    pub fn put_or_drop(&mut self, remote: &Remote, octets: &[u8]) -> bool {
        let is_there = self.put(remote, octets).is_ok();
        if !is_there {
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
        is_there
    }
}

/// The end that takes them out.
#[derive(Debug)]
pub struct Reader<'r>(&'r Ring);

impl Reader<'_> {
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Takes the oldest datagram out, into the start of `out`. It gives where
    /// it is from or goes to, and its length.
    pub fn take(&mut self, out: &mut [u8; OCTETS]) -> Option<(Remote, usize)> {
        if self.is_empty() {
            return None;
        }
        let n = self.0.read.load(Ordering::Relaxed);
        let place = self.0.place(n)?;
        let (remote, len) = place.head();
        place.copy(out.get_mut(..len)?);
        // Release: the writer that sees this count finds the place unused.
        self.0.read.store(n.wrapping_add(1), Ordering::Release);
        Some((remote, len))
    }
}
