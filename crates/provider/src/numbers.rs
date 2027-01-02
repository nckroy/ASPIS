// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Every number that somebody may want to change,** in one place: how long
//! wrong tries make a person wait, how long a code and a login are good for,
//! and how many of each thing there is room for (ADR 0099, rules 16 to 18 and
//! 21).

use aspis_interfaces::aspis::{login::v1::consts as login, people::v1::consts as people};
use aspis_token::Kind;
pub use aspis_tree_replica::source::SECOND;

/// Seconds in a minute, an hour and a day.
const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// How wrong tries turn into a wait. Times are in seconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Waits {
    /// So many wrong tries cost nothing.
    pub free: u32,
    /// The wait after the next one. Each one more doubles it.
    pub first_s: u64,
    /// The longest wait.
    pub longest_s: u64,
}

/// The waits for one name, whether somebody has it or not. The longest leaves
/// 288 tries a day.
pub const NAME: Waits = Waits {
    free: 5,
    first_s: 5,
    longest_s: 5 * MINUTE,
};

/// The waits for the pad as a whole, whatever the names are.
pub const PAD: Waits = Waits {
    free: 20,
    first_s: 5,
    longest_s: 5 * MINUTE,
};

/// Each of these counts falls by one each time that so many seconds have
/// passed. **Nothing else lowers it, a good login neither.** It is as long as
/// the longest wait, so whoever never stops gets no more tries for it.
pub const FALLS_S: u64 = 5 * MINUTE;

/// The memory of a new passphrase's hash, in KiB: 64 MiB.
pub const COST_KIB: u32 = 64 << 10;
/// The passes over it.
pub const COST_PASSES: u32 = 3;

/// How long a code is good for, in seconds. The first administrator's has no
/// end.
pub const CODE_S: i64 = 7 * DAY as i64;
/// How many seconds before the making of a code the date may be. **If it is
/// further back, somebody has corrected it, and the code is over:** nobody can
/// say any more when its seven days end. A date that is set anew may be a
/// little behind the one before.
pub const CODE_BACK_S: i64 = HOUR as i64;

/// The date may go back by so many seconds, and no more: managers allow for
/// about as much between two nodes. After a larger step the realm gets another
/// key for its tokens (ADR 0099, rule 6).
pub const STEP_BACK_S: u64 = 2 * MINUTE;
/// How fast the node's running count may drift, in millionths, by which the
/// date may fall behind it without a step. It is the clock's own bound
/// (`aspis_time::clock::PPM`): that corrects the date, and never the count.
pub const DRIFT_PPM: u64 = 100;

/// How long a login lasts after the passphrase was typed, in seconds.
pub const LOGIN_S: u64 = DAY;
/// How long an access token is good for, in seconds. It is also the most that
/// one may be.
pub const ACCESS_S: u64 = Kind::Access.max_life();
/// How long a program's own token is good for, in seconds. The same holds.
pub const PROGRAM_S: u64 = Kind::Workload.max_life();

/// Most logins that are open at one time.
pub const LOGINS: usize = 128;
/// Most logins that one person has open at one time.
pub const OWN_LOGINS: usize = people::MAX_OWN_LOGINS as usize;
/// Logins that are over, and of which the provider still knows why.
pub const ENDED: usize = 64;

/// Most people of a realm that this node's provider can log in.
pub const PEOPLE: usize = 512;
/// Names that nobody has, of which the wrong tries are remembered.
pub const UNKNOWN: usize = 32;

/// The longest typed line, in octets.
pub const MAX_TYPED: usize = login::MAX_TYPED as usize;
/// Most logins and accounts on a page, and most groups on one.
pub const PAGE: usize = people::MAX_ACCOUNTS as usize;
/// Most groups on a page of `me`.
pub const GROUPS_PAGE: usize = people::MAX_GROUPS as usize;

const _: () = assert!(people::MAX_LOGINS as usize == PAGE);
