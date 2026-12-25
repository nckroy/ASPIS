// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The call protocol over kernel IPC (C18; ADR 0064; ADR 0066; ADR 0071;
//! docs/design/call-language.md). `aspis-call` is the protocol without its
//! I/O; this crate makes the kernel calls.
//!
//! - [`kernel`]: the kernel operations it uses, behind the [`Kernel`] trait,
//!   and what each kernel result means to a call.
//! - [`buffer`]: [`Buffer`], memory of the process's own that holds one long
//!   body for others to read.
//! - [`space`]: one thread's free slots, and the three that a call's answer
//!   brings capabilities in.
//! - [`ids`]: the process's one source of request IDs.
//! - [`transport`]: [`Wire`], the [`Transport`](aspis_call::client::Transport)
//!   under a client's channel, and [`Long`], what it needs for long messages.
//! - [`session`]: [`Session`], a client's handle, which closes itself when
//!   it is dropped.
//! - [`bind`]: [`Binder`], which asks an object's manager for a session.
//! - [`manager`]: [`Manager`], the process's session with whoever started it.
//! - [`lifecycle`]: what every server answers the root server that asks
//!   whether it still takes calls.
//! - [`memory`]: [`Memory`], how a process asks the memory server for more.
//! - [`stream`]: [`Pull`], a client's end of a stream.
//! - [`port`]: [`ServerPort`], the [`Port`](aspis_call::port::Port) under a
//!   server's core.
//! - [`server`]: [`Server`], an active server's checks at start and its loop,
//!   and [`Passive`], those of a server that runs on its callers' time.
//! - [`guardian`]: [`Guardian`], the thread that lends a passive server a
//!   scheduling context when a caller leaves it without one.
//! - [`fault`]: what a process reads of a fault of a thread of its own: which
//!   page was missing.
//! - [`release`]: [`Ring`], through which another thread of the server's
//!   process releases the badges that end.
//!
//! **What a program sets up.** It makes one [`Space`] for each thread that
//! makes calls, from the slots that its start gave it, and a [`Caller`] with
//! that space. A session is made from a `Caller` and a capability,
//! and a server from a `Caller`, an endpoint and a reply object.
//!
//! **Long messages.** A body that doesn't fit in a message goes in a memory
//! object of its sender's, and its receiver copies it out (ADR 0064, rule
//! 11; docs/design/call-language.md, "Spilling"). A program that has some
//! gives a session a [`Long`], or a server its [`LongParts`]: a copier, the
//! room to copy to, and [`Buffer`]s for what it sends. The memory is the
//! program's, all of it there before the first message. Without any, a body
//! stays within its message, and one that can't is an error.
//!
//! | What | Slots | Memory |
//! |---|---|---|
//! | A [`Buffer`] | 2 | its pages, all there from the start |
//! | A copier | none | addresses for the longest body and a page more |
//! | A copy of a buffer, while it is sent | 1 | none |
//!
//! So 16 grants with two buffers each and 8 that they share take 80 slots,
//! beside the 128 of the default limits. That is more than a small
//! capability table holds. For 4 grants with 4 shared ones it is 24.
//!
//! The room, a server's answer buffer and a session's `BUF` octets are
//! wherever the program puts them. On the stack, they count against its 256
//! KiB, of which a server with the default tables takes most already.
//!
//! The crate is `no_std`, allocates nothing and has no `unsafe` code. Its
//! host tests run it on a kernel of their own (the `testing` module), since
//! a client and a server can't meet in one thread through `aspis-rt`'s host
//! backend.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]
// An error is returned by value: the crate has no allocator to box it in,
// and idl-rt's channel does the same.
#![allow(clippy::result_large_err)]

#[cfg(feature = "testing")]
extern crate std;

pub mod bind;
pub mod buffer;
pub mod fault;
pub mod guardian;
pub mod ids;
pub mod kernel;
pub mod lifecycle;
pub mod manager;
pub mod memory;
pub mod port;
pub mod release;
pub mod server;
pub mod session;
pub mod space;
pub mod stream;
#[cfg(feature = "testing")]
pub mod testing;
pub mod transport;

pub use bind::{Binder, NotBound, Want};
pub use buffer::Buffer;
pub use guardian::Guardian;
pub use kernel::{Kernel, Rt};
pub use manager::Manager;
pub use memory::Memory;
pub use port::ServerPort;
pub use release::{Bounds, Releaser, Releases, Ring};
pub use server::{LongParts, NotServing, Parts, Passive, Server, Stop, Turn};
pub use session::{Session, Until};
pub use space::Space;
pub use stream::Pull;
pub use transport::{Caller, Long, Wire};
