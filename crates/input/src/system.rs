// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The system's own keys: [`KEYS`] is the one place that names them.
//!
//! They go to dm, the display manager, whoever has the focus. The
//! **attention key** always leads to the real login: no program sees it, so
//! none can imitate what it does.
//!
//! The left and the right key of a pair count the same. **More modifiers than
//! a row asks for still count,** so one that is stuck can't keep anybody from
//! the login. A modifier alone is never the system's: a client sees it go
//! down and up.

use crate::usage::{Modifiers, Usage, keys};

/// What one of the system's keys means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Means {
    /// The attention key. It takes every key away from every client.
    Attention,
    /// A command for dm.
    Dm,
}

/// Which key a row is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// This one.
    One(Usage),
    /// Any key but a modifier.
    Any,
}

/// One row: while these modifiers are held, this key means that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Of each of these pairs, one key has to be held at least.
    pub with: &'static [Modifiers],
    /// The key.
    pub key: Which,
    /// What it means.
    pub means: Means,
}

/// The system's keys. The first row that fits counts.
///
/// These are Claude's defaults until the project owner chooses.
pub const KEYS: &[Row] = &[
    Row {
        with: &[Modifiers::CONTROL, Modifiers::ALT],
        key: Which::One(keys::ESCAPE),
        means: Means::Attention,
    },
    Row {
        with: &[Modifiers::ALT],
        key: Which::Any,
        means: Means::Dm,
    },
];

/// What a key means that goes down while these modifiers are held, if it is
/// the system's. These are the ones that are really held
/// ([`Keys::held`](crate::keys::Keys::held)), also if they count for no client.
pub fn means(held: Modifiers, key: Usage) -> Option<Means> {
    if key.is_modifier() {
        return None;
    }
    KEYS.iter()
        .find(|row| {
            let fits = match row.key {
                Which::One(one) => one == key,
                Which::Any => key.is_key(),
            };
            fits && row.with.iter().all(|pair| held.any(*pair))
        })
        .map(|row| row.means)
}
