// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The system's own keys, over every key and every set of modifiers.

use aspis_input::system::{Means, means};
use aspis_input::usage::{Modifiers, Usage, keys};

const CONTROLS: u8 = 0x11;
const ALTS: u8 = 0x44;

#[test]
fn control_alt_escape_is_attention_and_alt_is_dm_s() {
    for held in 0..=0xff_u8 {
        for id in 0..=0xff {
            let key = Usage::key(id);
            let alt = held & ALTS != 0;
            // More modifiers than asked for change nothing.
            let expected = if !key.is_key() || key.is_modifier() || !alt {
                None
            } else if key == keys::ESCAPE && held & CONTROLS != 0 {
                Some(Means::Attention)
            } else {
                Some(Means::Dm)
            };
            assert_eq!(
                means(Modifiers::from_bits(held), key),
                expected,
                "modifiers {held:#04x}, key {id:#04x}"
            );
        }
        for button in 0..=0xff {
            assert_eq!(
                means(Modifiers::from_bits(held), Usage::button(button)),
                None
            );
        }
    }
}
