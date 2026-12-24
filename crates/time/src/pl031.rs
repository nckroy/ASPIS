// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Arm's PL031 real-time clock, which QEMU emulates: which register says
//! what, and how one reading is taken. The driver is a program of its own.
//! It has the registers behind [`Device`], writes none of them, and hands
//! each [`Reading`] to the time service.
//!
//! **What the clock says is a whole second.** `RTCDR` holds seconds since
//! 1970, so the time at that moment is up to a second later. It wraps in
//! February 2106. The clock then says 1970, which is below the time
//! service's floor.
//!
//! **A clock that stands still is no clock,** though its control register may
//! say that it runs: its oscillator or its battery can fail. It would give
//! an old date that looks as good as any. So each reading that is handed in
//! shows another second than the one before ([`Pl031::read`]), and the first
//! one another than the driver saw at its start. Whoever sees the same
//! second twice waits [`STILL`] for the next one.
//!
//! **A read can take long,** when the driver is preempted between its two
//! looks at the count. It is taken again, [`TRIES`] times at most, and the
//! narrowest counts.

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::time::control::v1::methods::submit;
use idl_rt::view::Unknown;

use crate::{Date, LONGEST_READ, SECOND, WIDEST_READING};

/// The data register: seconds since 1970.
pub const RTCDR: usize = 0x00;
/// The control register. Bit 0 says that the clock runs.
pub const RTCCR: usize = 0x0c;
/// The first of the eight identification registers, four octets apart. The
/// low octet of each counts.
pub const ID: usize = 0xfe0;
/// The part's number, in the first and second identification octet.
pub const PART: u16 = 0x031;
/// Arm, as a maker of parts, in the second and third.
pub const MAKER: u8 = 0x41;
/// The last four octets, which every PrimeCell part has.
pub const CELL: [u8; 4] = [0x0d, 0xf0, 0x05, 0xb1];

/// How many times a slow read is taken, at most.
pub const TRIES: u32 = 4;
/// A read that took no longer than this is good enough.
pub const GOOD_READ: u64 = 100_000_000;
/// How long the driver sleeps between two readings.
pub const READ_EVERY: u64 = 10 * SECOND;
/// How long the clock may show one second before it counts as stopped. It is
/// over two seconds, so a clock that runs always shows another one.
pub const STILL: u64 = 2_200_000_000;
/// How long the driver sleeps between two looks at a clock that shows the
/// same second.
pub const LOOK_EVERY: u64 = 100_000_000;
/// How long it waits before it binds again when its session is gone, the
/// first time. Each further wait is twice as long, up to
/// [`LONGEST_WAIT`].
pub const FIRST_WAIT: u64 = 200_000_000;
/// The longest of those waits.
pub const LONGEST_WAIT: u64 = 5 * SECOND;

// The time service takes what this reads.
const _: () = assert!(GOOD_READ <= LONGEST_READ && SECOND <= WIDEST_READING);

/// The device's registers, and the node's count beside them.
pub trait Device {
    /// The 32-bit register at this offset, in octets.
    fn read(&mut self, offset: usize) -> u32;
    /// The node's virtual count. It is taken after the register read before
    /// it, and before the one after it: a device's access and the counter's
    /// need barriers for that.
    fn count(&mut self) -> u64;
}

/// Why the driver has no clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAClock {
    /// It is another part, whose identification octets are these.
    Other([u8; 8]),
    /// It is a PL031 that says that it doesn't run.
    Stopped,
    /// It says that it runs, and showed this second for [`STILL`].
    StandsStill(u32),
}

/// Checks that the device is a PL031, and that it says that it runs.
pub fn check(device: &mut impl Device) -> Result<(), NotAClock> {
    let mut id = [0; 8];
    for (at, octet) in (ID..).step_by(4).zip(&mut id) {
        // The register's upper three octets say nothing.
        *octet = (device.read(at) & 0xff) as u8;
    }
    let [part, both, maker, _, cell @ ..] = id;
    let part = u16::from(part) | u16::from(both & 0xf) << 8;
    let maker = both >> 4 | (maker & 7) << 4;
    if (part, maker, cell) != (PART, MAKER, CELL) {
        return Err(NotAClock::Other(id));
    }
    if device.read(RTCCR) & 1 == 0 {
        return Err(NotAClock::Stopped);
    }
    Ok(())
}

/// One reading: at some moment between two counts, the clock's time was
/// `earliest` or up to `width` nanoseconds later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    pub earliest: Date,
    pub width: u64,
    pub before: u64,
    pub after: u64,
}

impl Reading {
    /// As the time service takes it.
    pub fn request(&self) -> submit::Request<'static> {
        submit::Request {
            earliest: self.earliest.into(),
            width: self.width,
            before: self.before,
            after: self.after,
            unknown_: Unknown::default(),
        }
    }
}

/// The next second that the clock shows after this one, or None if it shows
/// no other for [`STILL`]. `sleep` lets at least so many nanoseconds pass.
fn after(device: &mut impl Device, last: u32, mut sleep: impl FnMut(u64)) -> Option<u32> {
    for _ in 0..STILL.div_ceil(LOOK_EVERY) {
        sleep(LOOK_EVERY);
        let seconds = device.read(RTCDR);
        if seconds != last {
            return Some(seconds);
        }
    }
    None
}

/// A PL031 that runs, with the second that it showed last.
#[derive(Debug)]
pub struct Pl031<D> {
    device: D,
    last: u32,
}

impl<D: Device> Pl031<D> {
    /// Checks the device ([`check`]), and waits for its next second.
    pub fn new(mut device: D, sleep: impl FnMut(u64)) -> Result<Self, NotAClock> {
        check(&mut device)?;
        let first = device.read(RTCDR);
        match after(&mut device, first, sleep) {
            Some(last) => Ok(Pl031 { device, last }),
            None => Err(NotAClock::StandsStill(first)),
        }
    }

    /// A reading that shows another second than the last one did. None if
    /// every try was too slow ([`read`]). An error says that the clock has
    /// stopped since.
    pub fn read(
        &mut self,
        timing: &Timing,
        sleep: impl FnMut(u64),
    ) -> Result<Option<Reading>, NotAClock> {
        let same = Date::from_seconds(self.last);
        let mut reading = read(&mut self.device, timing);
        if reading.is_some_and(|r| r.earliest == same) {
            if after(&mut self.device, self.last, sleep).is_none() {
                return Err(NotAClock::StandsStill(self.last));
            }
            reading = read(&mut self.device, timing);
        }
        if let Some(r) = reading {
            self.last = u32::try_from(r.earliest.seconds()).unwrap_or(self.last);
        }
        Ok(reading)
    }
}

/// Reads the clock (module docs). None when every try took longer than
/// [`LONGEST_READ`]: there is nothing to submit in this round.
pub fn read(device: &mut impl Device, timing: &Timing) -> Option<Reading> {
    let mut best: Option<(u64, Reading)> = None;
    for _ in 0..TRIES {
        let before = device.count();
        let seconds = device.read(RTCDR);
        let after = device.count();
        // A count that went back says nothing about how long this took.
        let took = after
            .checked_sub(before)
            .map_or(u64::MAX, |counts| timing.nanoseconds(counts));
        if best.is_none_or(|(least, _)| took < least) {
            let reading = Reading {
                earliest: Date::from_seconds(seconds),
                width: SECOND,
                before,
                after,
            };
            best = Some((took, reading));
        }
        if took <= GOOD_READ {
            break;
        }
    }
    best.filter(|(took, _)| *took <= LONGEST_READ)
        .map(|(_, reading)| reading)
}
