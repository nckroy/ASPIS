// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability operations a server's runtime makes on its own endpoint
//! and on what it keeps. `aspis-session` makes them with kernel calls, and
//! tests record them (the `testing` module).
//!
//! They take `&self`. A generated dispatcher borrows the server and its
//! responder at once, and both need them: the bind mints a badge, and the
//! responder copies what a reply carries.

use idl_rt::{cap::Rights, error::LocalError, meta::Identity};

use crate::{accounts::Payer, badge::Badge, spill::SpillRef};

/// All four rights: those of the copy of a badge that a manager keeps.
/// `cancel_badged_sends` needs them all. A client never gets them, since
/// read is the right to receive every client's messages.
pub const ALL_RIGHTS: Rights = Rights::READ
    .union(Rights::WRITE)
    .union(Rights::GRANT)
    .union(Rights::GRANT_REPLY);

/// Why a long body couldn't be copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The object can't be read there: its sender's doing.
    Theirs,
    /// The server lacks what it needs.
    Ours,
    /// The time was up first.
    Late,
}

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
    ///
    /// `asked_by` is the account of the client that asked for it, or None
    /// for a badge that the server makes unasked. A
    /// port may refuse a client whose badges are still being released, and
    /// have room for the server's own.
    fn mint(&self, badge: Badge, asked_by: Option<Payer>) -> Result<Self::Cap, LocalError>;

    /// A copy with exactly these rights, derived from `kept`, so that
    /// revoking `kept` deletes it wherever it went.
    fn copy(&self, kept: &Self::Cap, rights: Rights) -> Result<Self::Cap, LocalError>;

    /// Releases a badge that `payer` paid for, by the copy kept of it, in this
    /// order (docs/
    /// design/kernel-specification.md, "Sessions and badges"):
    ///
    /// 1. revokes the kept copy, which deletes every copy made from it;
    /// 2. cancels the sends still queued on the endpoint under the badge;
    /// 3. deletes the kept copy, and frees its slot.
    ///
    /// It makes a call that was preempted again. All three may still be to
    /// come when it returns, on another thread's time: the runtime has
    /// forgotten the badge, so a message that comes under it is refused
    /// `session_ended`, and it never releases the badge again.
    ///
    /// It frees no slot but the kept copy's: the slot of another copy that
    /// the server holds is empty once the first is done, and still its
    /// holder's to free, with [`delete`](Port::delete).
    fn release_badge(&self, kept: Self::Cap, payer: Payer);

    /// Cancels the sends that are queued on the endpoint under the badge of this
    /// kept copy, and nothing else. Whoever made one and still runs makes it again.
    fn cancel_sends(&self, kept: &Self::Cap);

    /// Deletes a capability the server holds, and frees its slot. A revoke
    /// may have emptied the slot before.
    fn delete(&self, cap: Self::Cap);

    /// Advances an eventcount by one, which wakes its waiters.
    fn advance(&self, eventcount: &Self::Cap);

    /// The kernel's identify operation (L41). None: nothing is there.
    fn identify(&self, cap: &Self::Cap) -> Option<Identity<'static>>;

    /// Copies a body out of the memory object in `cap`, which its sender may
    /// still write, into `out`, whose length is the body's. It gives up at
    /// `until`. After an error, nobody may read `out`.
    fn fetch(
        &self,
        cap: &Self::Cap,
        at: &SpillRef,
        out: &mut [u8],
        until: u64,
    ) -> Result<(), Unread>;

    /// Takes back what buffer `i` lent, so that it can be written. False:
    /// the kernel didn't, and the buffer is lost.
    fn ready(&self, i: u8) -> bool;

    /// Puts a body into buffer `i`, from its first octet, and returns a
    /// capability to it with read, to send. The buffer was made
    /// [`ready`](Port::ready) since it last lent anything.
    fn lend(&self, i: u8, body: &[u8]) -> Result<Self::Cap, LocalError>;

    /// Puts a body that is too long for a message, and that the reply cache
    /// keeps, into a new memory object, from its first octet, and returns a
    /// capability to it with read. Nobody writes that memory again (ADR
    /// 0071, rule 2).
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
