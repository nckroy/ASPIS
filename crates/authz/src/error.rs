// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why a call is refused. Each names an error of the interfaces.

pub use aspis_interfaces::aspis::authz::v1::types::{WaitsFor, Why};

/// Why a set makes no epoch, or none that anybody sees yet (`aspis.authz`'s
/// errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetError {
    /// The client's role doesn't allow it.
    NotYours,
    /// Something is wrong with this change, or with the whole call.
    Invalid {
        /// What.
        why: Why,
        /// The change's place in the set, from 0.
        index: Option<u16>,
    },
    /// This change's `was` doesn't hold.
    Conflict(u16),
    /// This change's path is in a revoked branch.
    Covered(u16),
    /// The next epoch is this one.
    Moved(u64),
    /// The tree or the volume is full.
    NoSpace,
    /// The set would change too many pages.
    Spread,
    /// The audit log is full.
    LogFull,
    /// There is a realm already.
    Sealed,
    /// The disk has no state under the authority that `settle` names.
    NoState,
    /// Nothing was changed, and another try may do.
    NotNow(WaitsFor),
    /// It is stored as this epoch, and will be signed.
    Unsigned(u64),
    /// Nobody knows yet whether it was stored.
    Unfinished,
}

/// Why a reader gets nothing (`aspis.tree`'s and `aspis.audit`'s errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadError {
    /// The client's role doesn't allow it.
    NotYours,
    /// Another try may do.
    NotNow,
    /// The newest epoch that is stored is this one.
    Moved(u64),
    /// It was erased, or folded.
    Gone,
    /// There is no record at that path.
    NoRecord,
    /// There is no such file.
    NoFile,
    /// The log has no such entry, or the part no such octet.
    NoEntry,
}
