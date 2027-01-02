// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name of a font's family, from the table `name`.

use aspis_font_info::{Name, limits::NAME};

use crate::octets::Octets;

/// Most entries that are looked at.
const ENTRIES: usize = 1_024;

/// The family that a face belongs to with all its weights, or else the one that
/// it shares with up to three others. In English, or else in what comes first.
pub(crate) fn family(table: Octets<'_>) -> Option<Name> {
    let count = usize::from(table.u16(2)?).min(ENTRIES);
    let texts = table.from(table.u16(4)?.into())?;
    let mut best: Option<((bool, u8), Name)> = None;
    for i in 0..count {
        let at = 6 + 12 * i;
        let of = |field: usize| table.u16(at + 2 * field);
        let (platform, encoding, language, id) = (of(0)?, of(1)?, of(2)?, of(3)?);
        // 16 is the family with all weights, 1 the other one.
        let shared = match id {
            16 => false,
            1 => true,
            _ => continue,
        };
        // The name's own octets, and how well it can be read.
        let (wide, rank) = match (platform, encoding, language) {
            (3, 1 | 10, 0x409) => (true, 0),
            (0, ..) => (true, 1),
            (3, 1 | 10, _) => (true, 2),
            (1, 0, 0) => (false, 3),
            _ => continue,
        };
        if best.is_some_and(|(rank_of_best, _)| rank_of_best <= (shared, rank)) {
            continue;
        }
        let text = texts.part(of(5)?.into(), of(4)?.into());
        if let Some(name) = text.and_then(|text| read(text.0, wide)) {
            best = Some(((shared, rank), name));
        }
    }
    best.map(|(_, name)| name)
}

/// A name in UTF-16, or in the Mac's oldest alphabet, of which only the part
/// that is ASCII is read.
fn read(text: &[u8], wide: bool) -> Option<Name> {
    let mut octets = [0; NAME];
    let mut len = 0;
    let mut add = |c: char| {
        let place = octets.get_mut(len..len + c.len_utf8())?;
        len += c.encode_utf8(place).len();
        Some(())
    };
    if wide {
        let (units, rest) = text.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        let units = units.iter().map(|unit| u16::from_be_bytes(*unit));
        for c in char::decode_utf16(units) {
            add(c.ok()?)?;
        }
    } else {
        for &octet in text {
            add(octet.is_ascii().then(|| octet.into())?)?;
        }
    }
    Name::new(core::str::from_utf8(octets.get(..len)?).ok()?.trim())
}
