// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fonts for dm's tests: the shipped ones, and others that are made of them.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::sync::OnceLock;

use super::stage::text::{Files, add, empty, file, shipped};
use aspis_fonts::{Catalog, info::Name};

/// Noto Sans Mono with so many units to an em instead of 1000. So its letters are as
/// much larger, and wider.
pub fn scaled(units: u16) -> Files {
    static FILE: OnceLock<Vec<u8>> = OnceLock::new();
    let mut octets = FILE.get_or_init(|| file("NotoSansMono-Regular")).clone();
    let tables = usize::from(u16::from_be_bytes([octets[4], octets[5]]));
    let head = (0..tables)
        .map(|n| &octets[12 + 16 * n..][..16])
        .find(|entry| entry.starts_with(b"head"))
        .map(|entry| u32::from_be_bytes(entry[8..12].try_into().unwrap()) as usize)
        .unwrap();
    assert_eq!(octets[head + 18..][..2], 1_000u16.to_be_bytes());
    octets[head + 18..][..2].copy_from_slice(&units.to_be_bytes());
    let mut files = empty();
    add(&mut files, octets);
    files
}

/// A font for pads whose letters aren't all as wide.
pub fn uneven() -> Files {
    let math = Name::new("Noto Sans Math").unwrap();
    let mut files = Catalog::new(math, math, vec![]);
    add(&mut files, file("NotoSansMath-Regular"));
    files
}

/// One of five: none, the shipped ones, a wider, a narrower and an uneven one.
pub fn set(which: usize) -> Files {
    match which {
        0 => empty(),
        1 => shipped(),
        2 => scaled(700),
        3 => scaled(1_300),
        _ => uneven(),
    }
}
