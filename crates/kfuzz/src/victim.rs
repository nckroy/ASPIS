// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A victim's own capability space: a few capabilities that its loop uses,
//! which no random call reaches. The objects they name are in the pool too.
//! A [`Mode::Calls`](crate::program::Mode) victim has the executors' space
//! instead ([`crate::pool`]).

/// The root CNode's radix, and its guard, of zeros: slot `i` is at address
/// `i`.
pub const RADIX: u32 = 3;
pub const GUARD_SIZE: u32 = 64 - RADIX;

/// [`Seed::EventcountWaited`](crate::pool::Seed), to wait on.
pub const EVENTCOUNT: u64 = 1;
/// [`Seed::EndpointServed`](crate::pool::Seed), to serve.
pub const ENDPOINT: u64 = 2;
/// The reply object it serves with.
pub const REPLY: u64 = 3;
