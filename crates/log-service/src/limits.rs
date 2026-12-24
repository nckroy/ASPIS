// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every number that somebody may want to change, in one place. All of them
//! are defaults that nobody has settled yet (ADR 0096, Proposed).

/// How long a record is kept at most, in days.
pub const KEEP_DAYS: i64 = 30;
/// The same in seconds.
pub const KEEP_S: i64 = KEEP_DAYS * 86_400;

/// A day of the node's running time, in milliseconds: how long an allowance
/// lasts.
pub const DAY_MS: u64 = 86_400_000;

/// What a writer may have kept at once, in octets of the disk.
pub const BURST: u64 = 8 * 1024;
/// What it may have kept in each second after that.
pub const RATE: u64 = 32;
/// One part of so many of [`BURST`] is for warnings and what is above them.
pub const FOR_WARNINGS: u64 = 4;
/// The kernel and the root server have so many times as much.
pub const BIG_TIMES: u64 = 4;

/// The records that a round takes from one ring, and from the kernel's.
pub const ROUND_RECORDS: usize = 32;
pub const ROUND_KERNEL: usize = 64;
/// The time between two rounds.
pub const ROUND_MS: u64 = 500;
/// How often the log service looks for a server that it doesn't know yet.
pub const LOOK_MS: u64 = 10_000;
/// How often the counters are written, and old records erased.
pub const HOUR_MS: u64 = 3_600_000;
/// How often a server's nonsense is said at most.
pub const NONSENSE_MS: u64 = 60_000;

/// The pages that one commit changes at most, of every kind.
pub const COMMIT_PAGES: usize = 8;
/// A commit comes so long after the first new line, and after the last
/// commit.
pub const COMMIT_MS: u64 = 10_000;
/// The same for a warning, as long as [`SOONER`] allows it.
pub const SOONER_MS: u64 = 1_000;
/// How many commits may come sooner in any [`SOONER_IN_MS`].
pub const SOONER: usize = 3;
pub const SOONER_IN_MS: u64 = 60_000;
/// How long a commit may take, and the first one of a new object.
pub const ANSWER_MS: u32 = 3_000;
pub const CREATE_MS: u32 = 20_000;
/// How many pages of old records are looked at for one commit.
pub const SWEEP_LOOKS: usize = 16;

/// How long `stop` may take in all.
pub const STOP_MS: u64 = 4_000;
/// The records that it takes from one ring, and from the kernel's: as many as
/// the largest rings hold.
pub const STOP_RECORDS: usize = 256;
pub const STOP_KERNEL: usize = 1_024;

/// How often the log service asks for the node's authority while there is
/// none, and once it has its object.
pub const AUTHORITY_MS: u64 = 10_000;
pub const AUTHORITY_AGAIN_MS: u64 = 60_000;
/// How long it waits after the disk had no room for the object, and after
/// another failure.
pub const NO_ROOM_MS: u64 = 600_000;
pub const FAILED_MS: u64 = 10_000;

/// By how many seconds a new date must differ to replace the boot's.
pub const DATE_DIFFERS_S: u64 = 5;
/// How much further on a date may be than the boots before let expect. If it
/// is more, nothing is erased by age until it has stood for so long, in
/// milliseconds of running time. A node that was off for longer waits too.
pub const DATE_JUMPS_S: i64 = 7 * 86_400;
pub const DATE_STANDS_MS: u64 = DAY_MS;
/// How long the record of a boot waits for what the last boot left.
pub const BOOT_RECORD_MS: u64 = 30_000;

/// The octets of the kernel's panic report that are kept, and how many of
/// them are for the line that says what is missing.
pub const REPORT: usize = 12 * 1024;
pub const REPORT_END: usize = 64;

/// The readers that are remembered while the log isn't open. Those after them
/// are counted together.
pub const EARLY: usize = 16;

/// The pages that one `read` looks at, at most.
pub const READ_LOOKS: usize = 16;
/// The octets of a reply, at most.
pub const REPLY: usize = 8 * 1024;
