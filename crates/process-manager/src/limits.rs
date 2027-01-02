// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of the process manager's, in one place, with its reason. Times are
//! in milliseconds.

use aspis_interfaces::aspis::pad::programs::v1::consts;

/// How many programs run at once, at most: one in each of dm's places.
pub const PROGRAMS: usize = consts::MAX_PROGRAMS as usize;
/// How many rooms there are. A room is what one program has: memory and a share of
/// a core. **One more than programs:** the next person's first program starts in
/// the free one while the last person's are still being cleared.
pub const ROOMS: usize = PROGRAMS + 1;
/// How many jobs of logins there are at once, at most. Each has a room, but for a
/// moment in which there is none.
pub const LOGINS: usize = ROOMS;

/// Pages of a room: 3 MiB, which is what a shell has.
pub const ROOM_PAGES: u64 = 768;
/// The core of every program's threads, and what a room has of it: 5%.
pub const ROOM_CORE: u16 = 1;
pub const ROOM_BUDGET_US: u64 = 5_000;
pub const ROOM_PERIOD_US: u64 = 100_000;

/// In how long a program must say that it is ready.
pub const READY: u64 = 20_000;
/// A program that has said nothing for so long is ended. Its first thread may wait
/// for dm for 2 s.
pub const SILENT: u64 = 20_000;
/// And no fewer questions than this went without an answer. If the whole machine
/// stood still, no program is to blame.
pub const MISSES: u32 = 5;
/// How often each program is asked whether it takes calls.
pub const ASK_EVERY: u64 = 2_000;
/// How long a question waits for its answer. It is what a hung program costs the
/// first thread in a turn. A program's first thread has its budget every 100 ms.
pub const QUESTION: u64 = 150;
/// A program whose pad was closed ends by itself. After this time it is asked to,
/// and after as much again it is ended.
pub const GRACE: u64 = 1_000;
/// When something is tried again that couldn't be done just now.
pub const RETRY: u64 = 200;
