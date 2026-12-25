// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the help says. **Its texts about columns and errors are the interfaces'
//! own comments,** which `build.rs` put here as finished sentences. So a program
//! carries no definitions and nothing that reads them.

use idl_rt::error::ErrorKey;

/// An error that a call can end with, and what it means to a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub key: ErrorKey,
    /// Such as `aspis.directory/1`.
    pub interface: &'static str,
    pub name: &'static str,
    /// The table's own sentence, or else the first paragraph of the interface's
    /// comment.
    pub says: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/texts.rs"));

/// The error with this key, if a command of the table can end with it.
pub fn error(key: &ErrorKey) -> Option<&'static Error> {
    let place = ERRORS.binary_search_by(|error| error.key.cmp(key)).ok()?;
    ERRORS.get(place)
}

/// What an item of an interface is, such as `aspis.collection/1.member_kind`.
pub fn item(name: &str) -> Option<&'static str> {
    let place = ITEMS.binary_search_by(|(item, _)| (*item).cmp(name)).ok()?;
    ITEMS.get(place).map(|(_, text)| *text)
}
