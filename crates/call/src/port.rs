// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability operations a server's runtime makes on its own endpoint
//! and on what it keeps. `aspis-session` makes them with kernel calls, and
//! tests record them (the `testing` module).
//!
//! They take `&self`. A generated dispatcher borrows the server and its
//! responder at once, and both need them: the bind mints a badge, and the
//! responder copies what a reply carries.

use idl_rt::{cap::Rights, error::LocalError, meta::Identity};

use crate::badge::Badge;

/// All four rights: those of the copy of a badge that a manager keeps.
/// `cancel_badged_sends` needs them all. A client never gets them, since
/// read is the right to receive every client's messages.
pub const ALL_RIGHTS: Rights = Rights::READ
    .union(Rights::WRITE)
    .union(Rights::GRANT)
    .union(Rights::GRANT_REPLY);

/// A server's capability operations.
///
/// The runtime counts slots ([`crate::accounts`]), so it never asks for one
/// that a server that started doesn't have, but for the copies it is about
/// to send, whose slots are the runtime's own.
pub trait Port {
    /// A capability address in the server's capability space.
    type Cap: Clone + PartialEq + 'static;

    /// The node's virtual count.
    fn now(&self) -> u64;

    /// Makes a badged copy of the server's endpoint capability, with
    /// [`ALL_RIGHTS`]: the copy the manager keeps.
    fn mint(&self, badge: Badge) -> Result<Self::Cap, LocalError>;

    /// A copy with exactly these rights, derived from `kept`, so that
    /// revoking `kept` deletes it wherever it went.
    fn copy(&self, kept: &Self::Cap, rights: Rights) -> Result<Self::Cap, LocalError>;

    /// Releases a badge, by the copy kept of it, in this order (docs/
    /// design/kernel-specification.md, "Sessions and badges"):
    ///
    /// 1. revokes the kept copy, which deletes every copy made from it;
    /// 2. cancels the sends still queued on the endpoint under the badge;
    /// 3. deletes the kept copy, and frees its slot.
    ///
    /// All three are done when it returns: it makes a call that was
    /// preempted again. It frees no slot but the kept copy's: the slot of
    /// another copy that the server holds is empty then, and still its
    /// holder's to free, with [`delete`](Port::delete).
    fn release_badge(&self, kept: Self::Cap);

    /// Deletes a capability the server holds, and frees its slot. A revoke
    /// may have emptied the slot before.
    fn delete(&self, cap: Self::Cap);

    /// Advances an eventcount by one, which wakes its waiters.
    fn advance(&self, eventcount: &Self::Cap);

    /// The kernel's identify operation (L41). None: nothing is there.
    fn identify(&self, cap: &Self::Cap) -> Option<Identity<'static>>;

    /// Puts a body that is too long for a message into a new memory object
    /// that nobody can write any more, from its first octet, and returns a
    /// capability to it with read.
    fn spill(&self, body: &[u8]) -> Result<Self::Cap, LocalError>;

    /// `session_dup` on a session of another server's: a new badge of it.
    /// The server's own sessions are never dup'd so, since it would wait
    /// for itself. It takes no longer than the request that the server
    /// answers has left ([`Deadline::Inherit`](idl_rt::channel::Deadline)).
    fn dup(&self, session: &Self::Cap) -> Result<Self::Cap, LocalError>;

    /// `session_close` on a session of another server's, whose badge the
    /// server owns, then the capability's deletion.
    fn close(&self, session: Self::Cap);

    /// Deletes whatever is left in the slots that a message's capabilities
    /// arrive in, all three. A method keeps one by moving it elsewhere, so
    /// a slot may be empty.
    fn delete_received(&self);
}
