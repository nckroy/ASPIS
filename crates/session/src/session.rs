// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Session`], a client's handle on a session: the channel that generated
//! clients call through, and the badge under it.
//!
//! **Whoever owns a badge closes it, once** (docs/design/call-language.md,
//! "Sessions, badges and proxies"). A `Session` made with [`Session::new`]
//! owns its badge, and closes it when it is dropped. One made with
//! [`Session::borrowed`] doesn't: a bind grant isn't a session, and a
//! process's manager session is the process's as long as it lives.
//!
//! **Dropping one can block, and so can its next call.** A close is a call.
//! Before anything else, each operation closes the badges that the last
//! answer brought and nobody took, and tries again those that failed to
//! close in the one before. All the closes of one operation share
//! [`Timing::close`], a second, equally, so one server that never answers
//! doesn't keep the badges of the others open. A close that found no time
//! waits for the next operation, and one that was sent twice and failed
//! twice is given up: its badge stays until its session ends. The drop is
//! the last operation, so it tries each once: the badges that nobody took,
//! those that were kept, and the session's own. When that one fails, the
//! thread's [`Space`] keeps the badge, and a later bind closes it
//! ([`crate::space`]).
//!
//! The served request's deadline doesn't end the closes, since they would
//! then never leave; a call that comes after them can find that its own has
//! passed, and isn't sent.
//!
//! **Long messages** are for a session that has a [`Long`]
//! ([`Session::set_long`]), and whose `BUF` has room for its requests. The
//! binds and a manager session have none, since none of their messages
//! needs one.
//!
//! [`Timing::close`]: aspis_call::limits::Timing::close

use aspis_call::{
    MAX_INLINE,
    client::{ClientChannel, Pull},
    ids::close_share,
    limits::Timing,
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::{MAX_CAPS, Rights},
    channel::{CallOptions, CapOps, CapsOut, Channel, Deadline, Received, Sent, Unanswered},
    error::LocalError,
    meta::Identity,
    wire::{EncodeError, Writer},
};

use crate::{
    kernel::Kernel,
    space::{Space, Unclosed},
    transport::{Caller, Long, Wire},
};

/// How long a caller is ready to wait. It has no default, unlike
/// [`Deadline`], whose `Inherit` means "for ever" on a thread that serves
/// nothing: a caller that means that has to say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    /// Until the node's virtual count reaches this.
    At(u64),
    Never,
}

impl Until {
    /// As a call's deadline. The deadline of the request that the thread
    /// serves bounds both.
    pub fn deadline(self) -> Deadline {
        match self {
            Until::At(count) => Deadline::At(count),
            Until::Never => Deadline::Inherit,
        }
    }
}

/// The capability of a session that the handle owns, deleted with it.
#[derive(Debug)]
struct Owned<'a, K: Kernel> {
    kernel: K,
    space: &'a Space,
    cap: Option<CSlot>,
    /// The grant that it was bound through ([`crate::space`]).
    grant: Option<CSlot>,
}

impl<K: Kernel> Drop for Owned<'_, K> {
    fn drop(&mut self) {
        if let Some(c) = self.cap.take() {
            self.space.discard(&self.kernel, c);
        }
    }
}

/// A client's session (module docs). `BUF` is the longest request that it
/// can make, in octets, header included.
#[derive(Debug)]
pub struct Session<'a, K: Kernel, const BUF: usize = MAX_INLINE> {
    // Fields drop in this order: the channel may still have badges to close,
    // when the session isn't the handle's, and then the capability goes.
    channel: ClientChannel<Wire<'a, K>, BUF>,
    owned: Owned<'a, K>,
    timing: Timing,
}

impl<'a, K: Kernel, const BUF: usize> Session<'a, K, BUF> {
    /// The session in `cap`, whose badge is the handle's from here. `minor`
    /// is the one the client speaks: the lower of the bind's and its own.
    pub fn new(caller: &Caller<'a, K>, cap: CSlot, minor: u16) -> Self {
        Session::make(caller, cap, minor, true)
    }

    /// A session whose badge and capability stay somebody else's.
    pub fn borrowed(caller: &Caller<'a, K>, cap: CSlot, minor: u16) -> Self {
        Session::make(caller, cap, minor, false)
    }

    fn make(caller: &Caller<'a, K>, cap: CSlot, minor: u16, owned: bool) -> Self {
        Session {
            channel: ClientChannel::new(Wire::new(caller), cap, minor, caller.timing),
            owned: Owned {
                kernel: caller.kernel.clone(),
                space: caller.space,
                cap: owned.then_some(cap),
                grant: None,
            },
            timing: caller.timing,
        }
    }

    /// The session came from a bind through the grant in this slot.
    pub(crate) fn bound_through(mut self, grant: CSlot) -> Self {
        self.owned.grant = Some(grant);
        self
    }

    /// Gives the session what long messages need, and returns what it had.
    ///
    /// Without it, a request too long for a message is refused `too_large`,
    /// unsent, and a long answer can't be used, though its method ran. With
    /// it, that still holds for a one-way request, since nobody would learn
    /// when the server has copied it. A call that is to be sent again needs
    /// the buffer that it was first sent from.
    pub fn set_long(&mut self, long: Option<Long<'a, K>>) -> Option<Long<'a, K>> {
        self.channel.transport().set_long(long)
    }

    /// From here on, whatever capabilities come with an answer are deleted
    /// unread ([`ClientChannel::take_nothing`]). So the drop of a session
    /// that is [`borrowed`](Session::borrowed) then never waits, unless a
    /// call was to give something away.
    pub fn take_nothing(&mut self) {
        self.channel.take_nothing();
    }

    /// Whether the session's one-way calls go only to a server that waits in
    /// a receive at that moment. The session waits for none then, though the
    /// message's own deadline, which its server reads, is later.
    ///
    /// `Ok` says that the server has the message. When none was waiting, the
    /// call fails with `deadline_passed`, outcome unreachable, and nothing
    /// was sent.
    pub fn set_at_once(&mut self, at_once: bool) {
        self.channel.transport().set_at_once(at_once);
    }

    /// How often the session sends a call again by itself, at most: 3 times
    /// if this isn't called, and never more
    /// ([`ClientChannel::set_auto_retries`]). 0 is for a caller that has its
    /// own rule for when to try again.
    pub fn set_auto_retries(&mut self, most: u8) {
        self.channel.set_auto_retries(most);
    }

    /// Clears what the last request and its answer left in the session and in
    /// the thread's IPC buffer, for a caller whose messages hold secrets
    /// ([`ClientChannel::clear_messages`]). A long request's memory isn't among it.
    pub fn clear_messages(&mut self) {
        self.channel.clear_messages();
    }

    /// The session's capability, which stays the handle's: to share, with
    /// `CapArg::Share`.
    pub fn cap(&self) -> &CSlot {
        self.channel.session()
    }

    /// Gives the badge up without closing it: to move it to another process,
    /// with `CapArg::Move`, or to keep it. When the call that was to move it
    /// is refused, the badge is still the caller's.
    pub fn into_cap(mut self) -> CSlot {
        self.owned.cap = None;
        *self.channel.session()
    }

    /// Closes the badge now, and says whether it is closed: its server
    /// answered, or the session is over. For a session that is
    /// [`borrowed`](Session::borrowed), when the badge's owner is done with
    /// it. The capability stays the owner's to delete.
    pub fn close_now(&mut self) -> bool {
        self.channel.session_close()
    }

    pub(crate) fn kernel(&self) -> &K {
        &self.owned.kernel
    }

    pub(crate) fn timing(&self) -> Timing {
        self.timing
    }

    /// The body of the last answer ([`ClientChannel::body`]).
    pub(crate) fn last_body(&self) -> &[u8] {
        self.channel.body()
    }

    /// Pulls a stream's next entries, at most `max_items` of them.
    pub fn stream_next(
        &mut self,
        stream: u32,
        after: u64,
        max_items: u32,
        deadline: Deadline,
    ) -> Result<Pull<'_>, LocalError> {
        self.channel.stream_next(stream, after, max_items, deadline)
    }

    /// Asks for a stream's readiness eventcount, which is the caller's to
    /// delete.
    pub fn stream_ready(&mut self, stream: u32, deadline: Deadline) -> Result<CSlot, LocalError> {
        self.channel.stream_ready(stream, deadline)
    }

    /// Ends a stream.
    pub fn stream_close(&mut self, stream: u32) {
        self.channel.stream_close(stream);
    }
}

impl<K: Kernel, const BUF: usize> Drop for Session<'_, K, BUF> {
    fn drop(&mut self) {
        let Some(session) = self.owned.cap else {
            return;
        };
        if self.channel.session_close() {
            return;
        }
        let (space, grant) = (self.owned.space, self.owned.grant);
        let u = Unclosed { session, grant };
        if space.keep_unclosed(&self.owned.kernel, u, false) {
            self.owned.cap = None;
        }
    }
}

/// Closes the sessions bound through `grant` that the thread kept because their
/// first close failed ([`Space`]), in equal shares of the time until `by`. Only
/// if that ends none, it closes those whose grant it doesn't know, any of which
/// may be this server's. It keeps those that fail again. Says whether any is
/// closed.
///
/// Those of other grants stay as they are: they would make no room here, and a
/// server that never answers would cost the bind its time.
///
/// [`Space`]: crate::space
pub(crate) fn close_kept<K: Kernel>(caller: &Caller<'_, K>, grant: CSlot, by: u64) -> bool {
    [Some(grant), None]
        .into_iter()
        .any(|of| close_kept_of(caller, of, by))
}

#[inline(never)]
fn close_kept_of<K: Kernel>(caller: &Caller<'_, K>, of: Option<CSlot>, by: u64) -> bool {
    let all = caller.space.take_unclosed(&caller.kernel, of);
    let mut left = all.iter().flatten().count();
    let mut any = false;
    for u in all.into_iter().flatten() {
        let now = caller.kernel.now();
        let closed = close_share(now, by, left).is_some_and(|until| {
            let mut c = caller.clone();
            c.timing.close = until - now;
            Session::<'_, K>::borrowed(&c, u.session, 0).close_now()
        });
        left -= 1;
        // A badge that the server has taken back makes room too.
        if closed || !caller.space.keep_unclosed(&caller.kernel, u, true) {
            caller.space.discard(&caller.kernel, u.session);
            any = true;
        }
    }
    any
}

impl<K: Kernel, const BUF: usize> CapOps for Session<'_, K, BUF> {
    type Cap = CSlot;

    fn dup(&mut self, cap: &CSlot, deadline: Deadline) -> Result<CSlot, LocalError> {
        self.channel.dup(cap, deadline)
    }

    fn attenuate(&mut self, cap: &CSlot, rights: Rights) -> Result<CSlot, LocalError> {
        self.channel.attenuate(cap, rights)
    }

    fn close(&mut self, cap: CSlot) {
        self.channel.close(cap);
    }

    fn delete(&mut self, cap: CSlot) {
        self.channel.delete(cap);
    }
}

impl<K: Kernel, const BUF: usize> Channel for Session<'_, K, BUF> {
    fn session_minor(&self) -> u16 {
        self.channel.session_minor()
    }

    fn call(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<CSlot>,
    ) -> Result<Sent, Unanswered> {
        self.channel.call(method, opts, body, caps)
    }

    fn received(&self) -> Received<'_> {
        self.channel.received()
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        self.channel.identify(index)
    }

    fn take(&mut self) -> [Option<CSlot>; MAX_CAPS as usize] {
        self.channel.take()
    }

    fn send(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<CSlot>,
    ) -> Result<(), Unanswered> {
        self.channel.send(method, opts, body, caps)
    }
}
