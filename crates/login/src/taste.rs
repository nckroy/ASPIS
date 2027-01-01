// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every default of the pad's looks, keys and times. **All of them are Claude's
//! defaults,** but where a comment names a record, and each can be changed here
//! alone. The sentences are in [`texts`](crate::texts).

use aspis_input::usage::{Usage, keys as usages};

const SECOND: u64 = 1_000_000_000;

// ---- Times, in nanoseconds of the node's running count --------------------

/// The screen locks by itself after so long without a key or the pointer (ADR
/// 0099, rule 21, proposed). What was half typed on a pad is wiped after the
/// same time.
pub const LOCKS_AFTER: u64 = 15 * 60 * SECOND;
/// How long the check of a passphrase may take. It took up to 16 s in
/// emulation, and other machines are up to 4 times slower. F12 stops the
/// waiting at any time.
pub const CHECK: u64 = 120 * SECOND;
/// How long any other call of the provider may take.
pub const CALL: u64 = 20 * SECOND;
/// How long the program waits until a login is ended. The end of the session
/// ends it too.
pub const END: u64 = 3 * SECOND;
/// How long after an answer the pad asks again whether the provider is ready.
pub const LOOK_AGAIN: u64 = SECOND;
/// The same for a node that was restored, which can only change when somebody
/// unlocks the realm's keys.
pub const RESTORED_AGAIN: u64 = 10 * SECOND;
/// How often the program asks whether the login still stands. Nobody tells it that
/// the provider has ended, or that an administrator ended the login, so this is how
/// long the screen may stay open after that. It costs the provider a look into its
/// memory.
pub const STANDS_EVERY: u64 = 10 * SECOND;
/// How long after a renewal without an answer the next one is asked, and how long
/// at most after several.
pub const RENEW_AGAIN: u64 = 2 * SECOND;
pub const RENEW_AGAIN_MOST: u64 = 60 * SECOND;
/// Two renewals of a token are at least so far apart, however short the token's
/// life is.
pub const RENEW_LEAST: u64 = SECOND;
/// How long a proof holds, in seconds.
pub const PROOF_S: u64 = 60;
/// The longest life that a token is believed to have, in seconds: as long as a
/// program's may last.
pub const LONGEST_LIFE_S: u64 = 3_600;
/// So long after a person has confirmed a date the policy decision point may
/// not know it yet, and refuses a bind as if the object weren't there.
pub const DATE_IS_NEW: u64 = 7 * SECOND;

// ---- How much a pad says --------------------------------------------------

/// The most letters of a line. With letters that are 9 wide it still ends well
/// before the pad does.
pub const COLUMNS: usize = 58;
/// The most lines below no field, below one and below two, with those of the
/// choices and the keys.
pub const LINES: [usize; 3] = [11, 7, 5];
/// The most marks that stand for a passphrase. **Of a longer one nobody sees how
/// long it is.**
pub const FIELD: usize = 47;
/// What stands for each letter of a passphrase.
pub const MARK: char = '*';

// ---- Keys -----------------------------------------------------------------

/// What a key does that isn't a letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    /// Goes to the next field, and sends what was typed from the last one.
    Enter,
    /// Goes to the next box, and with Shift to the one before. What was typed stays
    /// in each.
    Next,
    /// Clears all that was typed, and begins at the first field.
    Clear,
    /// Takes the last letter back.
    Back,
    Up,
    Down,
}

/// The number of a key as `aspis.surface/1` has it.
pub const fn number(key: Usage) -> u32 {
    (key.page() as u32) << 16 | key.id() as u32
}

/// Which key does what.
pub const KEYS: [(u32, Does); 7] = [
    (number(usages::ENTER), Does::Enter),
    (number(usages::KEYPAD_ENTER), Does::Enter),
    (number(usages::TAB), Does::Next),
    (number(usages::ESCAPE), Does::Clear),
    (number(usages::BACKSPACE), Does::Back),
    (number(usages::UP), Does::Up),
    (number(usages::DOWN), Does::Down),
];

// ---- What is said ---------------------------------------------------------

/// Whether the login pad says that the realm may be erased. The first realms are
/// for trying out (ADR 0099, rule 15).
pub const TRIAL_REALM: bool = true;
