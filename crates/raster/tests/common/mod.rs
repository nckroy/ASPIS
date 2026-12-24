// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share. Each uses a part of it.
#![allow(dead_code)]

use aspis_raster::{Factor, Num, Point};

/// A document's number, which has to be a whole part of 1/4096.
pub fn n(v: f64) -> Num {
    let raw = v * 4096.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no document number");
    Num::from_raw(raw as i32)
}

/// A factor, which has to be a whole part of 1/65536.
pub fn k(v: f64) -> Factor {
    let raw = v * 65536.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no factor");
    Factor::from_raw(raw as i32)
}

pub fn p(x: f64, y: f64) -> Point {
    Point::new(n(x), n(y))
}

/// Seeded numbers: SplitMix64.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// From `low` up to `high`, that one left out.
    pub fn within(&mut self, low: i64, high: i64) -> i64 {
        low + (self.next() >> 1) as i64 % (high - low)
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.next() % n == 0
    }
}
