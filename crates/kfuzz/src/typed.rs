// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A likely value of a word's type and role, for a call's words
//! ([`crate::generate`]) and for the fields of what it puts in the IPC
//! buffer ([`crate::fill`]). Slots aren't here: choosing one takes knowing
//! what the program has made.

use idl_rt::kernel::{MessageInfo, buffer};

use crate::pool::WINDOW_BYTES;
use crate::program::{Choice, Operand};
use crate::rng::{Rng, interesting};
use crate::rows::Role;
use crate::sandbox::MAX_STEP_INTERVAL;
use crate::table::Type;

/// A likely value for a word of type `ty` in role `role`.
pub(crate) fn value(rng: &mut Rng, ty: Type, role: Option<Role>) -> Operand {
    match role {
        Some(Role::Range(lo, hi)) => return Operand::raw(rng.range(lo, hi)),
        Some(Role::OneOf(values)) => {
            return Operand::raw(rng.pick(values).copied().unwrap_or(0));
        }
        Some(Role::Address(windows, align)) => {
            let at = rng.below(WINDOW_BYTES);
            return match rng.pick(windows) {
                Some(w) => Operand::of(Choice::Page, *w as u8, at - at % align),
                None => Operand::ZERO,
            };
        }
        Some(Role::Timeout) => {
            return Operand::raw(match rng.below(4) {
                0 => 0,
                // The pager object's own.
                1 => u64::MAX,
                _ => rng.below(1 << 20),
            });
        }
        Some(Role::Interval) => {
            return Operand::raw(if rng.chance(1, 4) {
                0
            } else {
                rng.range(1, MAX_STEP_INTERVAL - 1)
            });
        }
        _ => {}
    }
    match ty {
        Type::Bool => Operand::raw(rng.below(2)),
        Type::Enum(values) => Operand::raw(rng.pick(values).map_or(0, |(v, _)| *v)),
        Type::Flags(bits) => {
            let all = crate::table::mask(bits);
            Operand::raw(if rng.chance(1, 2) {
                all
            } else {
                rng.word() & all
            })
        }
        Type::Info => Operand::raw(info(rng)),
        Type::Deadline => match rng.below(20) {
            0..=13 => Operand::of(Choice::Past, 0, 0),
            14..=18 => Operand::of(Choice::Soon, 0, rng.range(1, crate::sandbox::SOON_US)),
            _ => Operand::of(Choice::Never, 0, 0),
        },
        _ => Operand::raw(interesting(rng)),
    }
}

/// A sender's info word: mostly short messages, half of them with
/// capabilities.
fn info(rng: &mut Rng) -> u64 {
    let length = if rng.chance(3, 4) {
        rng.below(65)
    } else {
        rng.below(buffer::MSG_LEN as u64 + 1)
    };
    let caps = if rng.chance(1, 2) {
        rng.range(1, buffer::MAX_CAPS as u64)
    } else {
        0
    };
    MessageInfo {
        label: interesting(rng) & MessageInfo::MAX_LABEL,
        length: length as u16,
        caps: caps as u8,
        unwrapped: 0,
        advance: false,
    }
    .for_send()
    .unwrap_or(0)
}
