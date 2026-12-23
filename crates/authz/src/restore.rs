// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a restore of the founding node's disk means for the tree on it.

/// What the service does with a tree that was restored or copied.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AfterRestore {
    /// Nothing is signed, no root is served, and no set is taken until a
    /// session with the root's key brings a new tree key.
    NewKeyFirst,
    /// The tree goes on as it was.
    GoOn,
}

/// **The project owner decided on 2026-12-22** that the old tree isn't used
/// after a restore until somebody with the root key's file and its recovery
/// key has looked through it. The old tree may give back access that was
/// revoked after the backup was made, and its root would look fresh to every
/// reader. (Decisions 7 and 38 of C30a's notes; record 0091, not written yet.)
///
/// If the answer ever changes, change this line and the tests named
/// `restored_*`. The service reads it in one place, where it chooses the
/// phase of the state that it has loaded.
pub const AFTER_A_RESTORE: AfterRestore = AfterRestore::NewKeyFirst;
