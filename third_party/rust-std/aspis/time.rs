// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's clock, which never goes back. There is no date: asking for
//! one ends the process, since `SystemTime::now` can't fail, and a wrong
//! date would be worse. A program gets the date from the clock service.

#[path = "unsupported.rs"]
#[expect(dead_code, reason = "its `Instant`, whose place the one below takes")]
mod unsupported;

pub use unsupported::{SystemTime, UNIX_EPOCH};

use crate::sys::pal::glue::__aspis_std_now;
use crate::time::Duration;

/// The time since the clock's start.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Instant(Duration);

impl Instant {
    pub fn now() -> Instant {
        Instant(Duration::from_nanos(__aspis_std_now()))
    }

    pub fn checked_sub_instant(&self, other: &Instant) -> Option<Duration> {
        self.0.checked_sub(other.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_add(*other)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_sub(*other)?))
    }
}
