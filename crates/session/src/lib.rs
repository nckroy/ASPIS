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
//!   under a client's channel.
//! - [`session`]: [`Session`], a client's handle, which closes itself when
//!   it is dropped.
//! - [`bind`]: [`Binder`], which asks an object's manager for a session.
//! - [`manager`]: [`Manager`], the process's session with whoever started it.
//! - [`stream`]: [`Pull`], a client's end of a stream.
//! - [`port`]: [`ServerPort`], the [`Port`](aspis_call::port::Port) under a
//!   server's core.
//! - [`server`]: [`Server`], an active server's checks at start and its loop.
//!
//! **What a program sets up.** It makes one [`Space`] for each thread that
//! makes calls, from the slots that its start gave it, and a [`Caller`] with
//! that space. A session is made from a `Caller` and a capability,
//! and a server from a `Caller`, an endpoint and a reply object.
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
pub mod ids;
pub mod kernel;
pub mod manager;
pub mod port;
pub mod server;
pub mod session;
pub mod space;
pub mod stream;
#[cfg(feature = "testing")]
pub mod testing;
pub mod transport;

pub use bind::{Binder, NotBound, Want};
pub use buffer::Buffer;
pub use kernel::{Kernel, Rt};
pub use manager::Manager;
pub use port::ServerPort;
pub use server::{NotServing, Parts, Server, Stop, Turn};
pub use session::{Session, Until};
pub use space::Space;
pub use stream::Pull;
pub use transport::{Caller, Wire};
