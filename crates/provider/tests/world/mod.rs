// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The world of the provider's tests, with the weak cost that only they and
//! aspis-seal's own may have.
#![allow(dead_code)] // Each test file uses its own part of it.

use aspis_seal::SealCost;

mod outside;

pub use outside::*;

impl Stand {
    pub fn new(seed: u64) -> Self {
        Self::over(World::new(seed), SealCost::weak_for_tests())
    }

    /// Ada has used her code.
    pub fn founded(seed: u64) -> Self {
        Self::founded_over(World::new(seed), SealCost::weak_for_tests())
    }
}
