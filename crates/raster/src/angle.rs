// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Angles in degrees, which are document numbers as well.

use core::f64::consts::PI;

use crate::Num;

/// The angle in radians, once whole turns are taken off, exactly.
fn radians(degrees: Num) -> f64 {
    let turn = 360 * Num::ONE.raw();
    Num::from_raw(degrees.raw() % turn).to_f64() * PI / 180.0
}

pub(crate) fn sin_cos(degrees: Num) -> (f64, f64) {
    libm::sincos(radians(degrees))
}

pub(crate) fn tan(degrees: Num) -> f64 {
    libm::tan(radians(degrees))
}
