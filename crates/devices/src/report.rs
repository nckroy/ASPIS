// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PCIe driver's report to the device manager (ADR 0075, rules 1 and 5;
//! plan of C20b, sections 2 and 3.6).
//!
//! The device manager keeps the functions in memory only. When it ends in
//! the middle of a report, what it was told is gone, and so is the session.
//! [`report`] then binds again and makes the whole report again, every
//! [`RETRY_MS`], until [`LIMIT_MS`] have passed since the first loss. Once
//! `scanned` has answered, the device manager's end loses nothing: every
//! driver was asked for.

use crate::{Bus, roles::FUNCTIONS};

/// The time between two reports, in milliseconds.
pub const RETRY_MS: u64 = 200;
/// How long reports are repeated, in milliseconds.
pub const LIMIT_MS: u64 = 30_000;
/// Most reports in all. It bounds them also where a clock stands still.
pub const TRIES: u32 = (LIMIT_MS / RETRY_MS) as u32 + 1;

/// A function that the PCIe driver found, in `aspis.devices`' terms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Its place on the bus: the device in bits 3 to 7, and the function in
    /// bits 0 to 2. Its requester ID is this and the bus's first.
    pub place: u8,
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem: u16,
    pub class: u32,
    pub revision: u8,
}

/// Why a call brought no answer that the report can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The device manager is gone, or whether it did what was asked isn't
    /// known.
    Gone,
    /// It refused: the tree has no bridge, or there are too many functions.
    Refused,
}

/// Why a report was given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// The device manager refused a call.
    Refused,
    /// The device manager was lost again and again. How many reports were
    /// begun.
    Lost { tries: u32 },
    /// There are more functions than a report holds.
    TooMany,
    /// The bridge isn't the one that an earlier report was told of, though
    /// the device tree never changes.
    Changed,
}

/// The calls of `aspis.devices`, and time.
pub trait Manager {
    /// Opens a session, the first or a new one in place of one that is gone.
    fn bind(&mut self) -> Result<(), CallError>;
    fn bridge(&mut self) -> Result<Bus, CallError>;
    fn function(&mut self, requester: u32, found: &Found) -> Result<Option<u32>, CallError>;
    fn scanned(&mut self, first: bool) -> Result<(), CallError>;
    /// The time, in milliseconds.
    fn now_ms(&mut self) -> u64;
    fn sleep_ms(&mut self, ms: u64);
}

/// What the device manager answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub bus: Bus,
    /// The role of each function, in the order given.
    pub roles: [Option<u32>; FUNCTIONS],
    /// How many reports it took.
    pub tries: u32,
}

/// Reports `found`, which is in rising order of place, and returns the role
/// of each function. `first` says that this run of the PCIe driver hasn't
/// finished a report before.
pub fn report<M: Manager>(
    manager: &mut M,
    found: &[Found],
    first: bool,
) -> Result<Answer, ReportError> {
    if found.len() > FUNCTIONS {
        return Err(ReportError::TooMany);
    }
    let mut bus = None;
    let mut lost_at = None;
    let mut begun = 0;
    for tries in 1..=TRIES {
        begun = tries;
        match once(manager, found, first, &mut bus) {
            Ok((bus, roles)) => return Ok(Answer { bus, roles, tries }),
            Err(Stop::Error(e)) => return Err(e),
            Err(Stop::Gone) => {}
        }
        let now = manager.now_ms();
        let since = now.saturating_sub(*lost_at.get_or_insert(now));
        if since.saturating_add(RETRY_MS) > LIMIT_MS {
            break;
        }
        manager.sleep_ms(RETRY_MS);
    }
    Err(ReportError::Lost { tries: begun })
}

/// Why one report ended early.
enum Stop {
    Gone,
    Error(ReportError),
}

impl From<CallError> for Stop {
    fn from(e: CallError) -> Stop {
        match e {
            CallError::Gone => Stop::Gone,
            CallError::Refused => Stop::Error(ReportError::Refused),
        }
    }
}

/// One whole report. `known` is the bus that an earlier one was told of.
fn once<M: Manager>(
    manager: &mut M,
    found: &[Found],
    first: bool,
    known: &mut Option<Bus>,
) -> Result<(Bus, [Option<u32>; FUNCTIONS]), Stop> {
    manager.bind()?;
    let bus = manager.bridge()?;
    if *known.get_or_insert(bus) != bus {
        return Err(Stop::Error(ReportError::Changed));
    }
    let mut roles = [None; FUNCTIONS];
    for (role, f) in roles.iter_mut().zip(found) {
        *role = manager.function(bus.first_requester | u32::from(f.place), f)?;
    }
    manager.scanned(first)?;
    Ok((bus, roles))
}
