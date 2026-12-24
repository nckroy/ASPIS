// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The system's own keys: [`KEYS`] is the one place that names them.
//!
//! They go to dm, the display manager, whoever has the focus, and **whatever
//! modifiers are held**. No program gets any of them. **F12 is the attention
//! key:** it always leads to the real login, and no program can imitate that,
//! since none ever sees the key. A modifier that is stuck can't keep anybody
//! from it. The other function keys are dm's, for windows. All other keys are
//! the programs', also with Control and Alt.
//!
//! The project owner chose these keys on 2026-12-24.

use crate::usage::{Usage, keys};

/// What one of the system's keys means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Means {
    /// The attention key. It takes every key away from every client.
    Attention,
    /// A command for dm.
    Dm,
}

/// One row: these keys mean that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// The first key, by its number.
    pub first: Usage,
    /// And the last one, which is in it.
    pub last: Usage,
    /// What they mean.
    pub means: Means,
}

/// The system's keys. No key is in two rows.
pub const KEYS: &[Row] = &[
    Row {
        first: keys::F1,
        last: keys::F11,
        means: Means::Dm,
    },
    Row {
        first: keys::F12,
        last: keys::F12,
        means: Means::Attention,
    },
    Row {
        first: keys::F13,
        last: keys::F24,
        means: Means::Dm,
    },
];

/// What a key means, if it is the system's.
pub fn means(key: Usage) -> Option<Means> {
    KEYS.iter()
        .find(|row| {
            key.page() == row.first.page() && (row.first.id()..=row.last.id()).contains(&key.id())
        })
        .map(|row| row.means)
}
