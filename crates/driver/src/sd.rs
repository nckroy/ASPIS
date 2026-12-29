// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! An SD card as a disk behind `aspis.block` ([`crate::blk`]). How the card is
//! run is `aspis_sdcard`'s.
//!
//! **A write that answered ok is on the card already,** so a flush only asks the
//! card whether it is still there and at rest. No write waits in a cache that a
//! reset could empty.
//!
//! **Every failure starts the card anew.** A card that comes back as another one
//! ends the driver, by its identity and not by its size alone: somebody may have
//! changed it, and what the client writes next isn't for that card.

use core::fmt::{self, Display};

use aspis_sdcard::{Card, Failed, Host, REQUEST_US, SECTOR, SILENCE_US, START_US};

use crate::blk::{BUFFER, Facts, IDENTITY, LONGEST_MS, Medium, SERIAL, Serial};

/// The most sectors of one request: the client's whole buffer.
const MOST: u32 = (BUFFER / SECTOR) as u32;

const _: () = assert!(MOST <= aspis_sdcard::MOST);
const _: () = assert!(SECTOR == crate::blk::SECTOR);
// A request that fails, and the start after it, are the longest call.
const _: () = assert!(REQUEST_US + START_US + 2 * SILENCE_US < LONGEST_MS * 1_000);

/// What the card is reached by, and where the driver says what happened.
pub trait Port: Host {
    fn log(&mut self, line: fmt::Arguments<'_>);
}

/// The card.
pub struct Sd<P> {
    card: Card<P>,
    identity: [u8; IDENTITY],
}

impl<P: Port> Sd<P> {
    pub fn new(port: P) -> Self {
        Sd {
            card: Card::new(port),
            identity: [0; IDENTITY],
        }
    }

    /// What it is reached by, for tests.
    pub fn port(&mut self) -> &mut P {
        self.card.host()
    }
}

impl<P: Port> Medium for Sd<P> {
    type Fault = Failed;
    type Failed = Failed;

    fn refused(_: &Failed) -> bool {
        false
    }

    fn restart(&mut self) -> Result<Facts, Failed> {
        let facts = self.card.start()?;
        self.identity = facts.identity;
        Ok(Facts {
            sectors: facts.sectors,
            max_sectors: MOST,
            read_only: facts.read_only,
            identity: facts.identity,
        })
    }

    fn read(
        &mut self,
        _: u32,
        sector: u64,
        octets: u32,
        mut give: impl FnMut(usize, &[u8]),
    ) -> Result<(), Failed> {
        let count = octets / SECTOR as u32;
        self.card
            .read(sector, count, |n, block| give(n * SECTOR, block))
    }

    fn write(
        &mut self,
        _: u32,
        sector: u64,
        octets: u32,
        mut take: impl FnMut(usize, &mut [u8]),
    ) -> Result<(), Failed> {
        let count = octets / SECTOR as u32;
        self.card
            .write(sector, count, |n, block| take(n * SECTOR, block))
    }

    fn flush(&mut self, _: u32) -> Result<(), Failed> {
        self.card.check()
    }

    /// The card's maker, name and serial number, in hexadecimal: as many octets
    /// as there is room for.
    fn serial(&mut self, _: u32) -> Result<Option<Serial>, Failed> {
        let [maker, _, _, n0, n1, n2, n3, n4, _, s0, s1, s2, s3, ..] = self.identity;
        let mut text = [0; SERIAL];
        let octets = [maker, n0, n1, n2, n3, n4, s0, s1, s2, s3];
        for (to, o) in text.as_chunks_mut::<2>().0.iter_mut().zip(octets) {
            *to = [o >> 4, o & 15].map(|d| if d < 10 { b'0' + d } else { b'a' + d - 10 });
        }
        Ok(Serial::of(text))
    }

    fn failed(&mut self, why: &dyn Display) {
        self.card.host().log(format_args!("the card failed: {why}"));
    }

    fn say(&mut self, what: fmt::Arguments<'_>) {
        self.card.host().log(what);
    }
}
