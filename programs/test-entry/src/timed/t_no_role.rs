// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One who may hand in readings, but whose grant doesn't say that it is a
//! clock. It may confirm nothing either: its grant lacks that group.

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_time::Date;

use super::{Control, NOT_A_CLOCK, NOT_GRANTED, now};
use crate::{Process, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut c = Control::new(p, &["source"]);
    let (date, at) = (Date::from_seconds(u32::MAX), now());
    assert_eq!(c.submit(date, at), Err(NOT_A_CLOCK));
    assert_eq!(c.confirm(date, at, true), Err(NOT_GRANTED));
    assert_eq!(c.agreed(date, at), Err(NOT_GRANTED));
    assert_eq!(c.trying(NetworkState::OFF), Err(NOT_GRANTED));
    assert!(matches!(c.clock(), Err(NOT_GRANTED)));
    say!(p, "a caller is no clock because it says so");
    p.ready();
    stay()
}
