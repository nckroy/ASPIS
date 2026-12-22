// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every number of the service, and where it comes from.
//!
//! Each says who chose it. **The ADR's** are ADR 0021's and ADR 0076's.
//! **Claude's defaults** were chosen while C21 was built, since the records
//! leave them open. The project owner has not decided them.
//!
//! The documents are the newest Final ones, looked up on csrc.nist.gov on
//! 2026-12-22: NIST SP 800-90A Rev. 1 (June 2015; of Rev. 2 there is only a
//! call for comments), SP 800-90B (January 2018; its two errata of May 2025
//! are in sections 5.2.4 and 6.3.1, which nothing here uses) and SP 800-90C
//! (September 2025).
//!
//! `tests/cutoffs.rs` computes the cutoffs from the formulas.

/// The credited bits that instantiate the generator: 3s/2 for a security
/// strength s of 256 bits. The ADR's (0021, rule 2); SP 800-90C, section 5.3,
/// item 8.
pub const GATE_BITS: u32 = 384;

/// The credited bits of each reseed: s. The ADR's (0021, rule 2); SP
/// 800-90C, section 5.3, item 8.
pub const RESEED_BITS: u32 = 256;

/// The most bits that the pool can hold: the length of its SHA-512 digest.
pub const POOL_BITS: u32 = 512;

/// The most requests that one seed answers: 2^48. The ADR's (0076, rule 6);
/// SP 800-90A Rev. 1, Table 2.
pub const REQUESTS: u64 = 1 << 48;

/// The bits that an octet of a conditioned hardware source earns. The ADR's
/// (0076, rule 2): a stated level of trust, not a measurement.
pub const HARDWARE_CREDIT: u32 = 1;

/// The octets of a start-up test. The ADR's (0076, rule 3); SP 800-90B,
/// section 4.3, item 4, asks for at least 1,024 samples.
pub const START_UP: u32 = 1024;

/// The samples of a window of the adaptive proportion test, for a source
/// with more than two values. SP 800-90B, section 4.4.2.
pub const WINDOW: u32 = 512;

/// The cutoffs of a source's two tests: how many equal octets are an alarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoffs {
    /// Of the repetition count test, in a row: 1 + ⌈40 / H⌉, for an entropy
    /// of H bits an octet. SP 800-90B, section 4.4.1.
    pub repetition: u32,
    /// Of the adaptive proportion test, in a window: 1 + the critical value
    /// of a binomial distribution of [`WINDOW`] tries at 2^-H. SP 800-90B,
    /// section 4.4.2.
    pub proportion: u32,
}

/// At 1 bit an octet, and a false-alarm rate of 2^-40. The rate is the ADR's
/// (0076, rule 3), and the lowest that SP 800-90B, section 4.3, item 3,
/// recommends. The cutoffs that follow from it are Claude's default.
pub const HARDWARE: Cutoffs = Cutoffs {
    repetition: 41,
    proportion: 336,
};

/// Jitter's, at the same rate and a nominal 1/4 bit an octet. That bit rate
/// is Claude's default: nobody has measured it, and it earns nothing (the
/// credit of 0 is the ADR's: 0076, rule 2).
pub const JITTER: Cutoffs = Cutoffs {
    repetition: 161,
    proportion: 483,
};

/// The 64-bit words that a source's new ones are compared with: 1,024
/// octets, so two of the longest submissions. Claude's default. The test is
/// ASPIS's own (0076, rule 3; SP 800-90B, section 4.3, item 1c, allows one).
pub const LOOK_BACK: usize = 128;

/// The words of a source's first output that are kept for the boot, to find
/// a stream that starts over. Claude's default.
pub const FIRST_WORDS: usize = 16;

/// The alarm of a boot that stops a source for good. Claude's default: SP
/// 800-90B, section 4.3, item 2, leaves it to the developer to tell an
/// intermittent failure from a persistent one. At 2^-40 a test, three in one
/// boot are a fault.
pub const ALARMS: u32 = 3;

/// The most octets of one submission, as the interface has it. What a source
/// may hold from before a restore is one of these at most, so [`START_UP`]
/// uncredited octets cover it.
pub const SUBMISSION: usize = 512;

/// The most octets of one answer. Claude's default, which 0076, rule 5 takes
/// up: a message holds little more. In QEMU, an answer of 512 octets takes
/// well under half a budget of 1 ms (R48).
pub const OUTPUT: usize = 512;

/// The octets of a child generator's seed: 384 bits. The ADR's (0021, rule
/// 7); SP 800-90C, section 7.2.1.2.
pub const SEED: usize = 48;

/// The shortest time between timed reseeds, in ms. The ADR's (0076, rule 6).
pub const INTERVAL_MIN: u64 = 1_000;
/// The longest, from an uptime of two minutes on. The ADR's (0076, rule 6).
pub const INTERVAL_MAX: u64 = 60_000;

/// How long a request for physical entropy holds back a timed reseed, in ms:
/// once from its refusal, and once more from when the bits are there.
/// Claude's default.
pub const HOLD: u64 = 5_000;

/// The submissions of a round ([`Feeder`](crate::Feeder)). Claude's default.
pub const ROUND: u32 = 32;
/// How long a source waits for demand at most, while more was wanted, in ms.
/// Claude's default.
pub const AGAIN: u32 = 1_000;
