// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stream table entry, STE: what happens to one stream's transactions
//! (Arm IHI 0070 H.a, 5.2). It is 64 octets, eight 64-bit words.
//!
//! The kernel uses three entries only. A zero entry (`V` = 0) aborts and
//! records an event, `C_BAD_STE`; the table starts full of them.
//! [`ABORT0`] aborts and records nothing. [`translate`] sends the stream
//! through stage 1 translation with one context descriptor.
//!
//! The SMMU may read an entry at any time, its words in any order, so the
//! kernel changes one by the procedure of 3.21.3.1: a store of word 0
//! alone makes an entry valid or stops it.

use crate::address;
use crate::caps::Caps;
use crate::regs::{INNER_SHAREABLE, WRITE_BACK};

/// An entry's size in octets.
pub const BYTES: u64 = 64;
/// An entry's size in words.
pub const WORDS: usize = 8;

/// `V`, bit 0.
const VALID: u64 = 1 << 0;
/// `Config`, bits 3:1.
const CONFIG_MASK: u64 = 0b111 << 1;
/// Stage 1 translates, and stage 2 is bypassed.
const CONFIG_STAGE1: u64 = 0b101 << 1;
/// `S1ContextPtr`, bits 55:6.
const CONTEXT_MASK: u64 = 0x00ff_ffff_ffff_ffc0;

/// Word 0 of an entry that aborts every transaction and records no event:
/// `V` = 1 and `Config` = 0b000, which leaves the other words ignored. The
/// kernel stops a stream by storing it over a live entry's word 0.
pub const ABORT0: u64 = VALID;

/// The entry that translates a stream of the SMMU `caps` describes through
/// the context descriptor at `cd`, or `None` where `cd` isn't aligned to 64 octets or doesn't lie
/// below 2^48.
///
/// | Field | Bits | Value |
/// |---|---|---|
/// | `V` | 0 | 1 |
/// | `Config` | 3:1 | 0b101, stage 1 only |
/// | `S1Fmt` | 5:4 | 0, ignored with one descriptor |
/// | `S1ContextPtr` | 55:6 | `cd` |
/// | `S1CDMax` | 63:59 | 0: one descriptor, so a request with a PASID aborts |
/// | `S1CIR`, `S1COR` | 67:66, 69:68 | 0b01, write-back |
/// | `S1CSH` | 71:70 | 0b11, inner shareable |
/// | `S1STALLD` | 91 | 1 where stalling is configurable, as 5.2 asks for PCIe; else 0, since 1 is then illegal |
/// | `EATS` | 93:92 | 0: address translation services are refused |
/// | `STRW` | 95:94 | 0b00, the Non-secure EL1 regime, tagged by ASID |
/// | `SHCFG` | 109:108 | 0b01, the incoming shareability |
///
/// Every other field is 0: `MEV`, so no events merge; the attribute
/// overrides, so incoming attributes are used; and stage 2's, unused.
pub const fn translate(cd: u64, caps: &Caps) -> Option<[u64; WORDS]> {
    let Some(cd) = address(cd, crate::cd::BYTES) else {
        return None;
    };
    Some([
        VALID | CONFIG_STAGE1 | cd,
        WRITE_BACK << 2
            | WRITE_BACK << 4
            | INNER_SHAREABLE << 6
            | (caps.stall_configurable as u64) << 27
            | 0b01 << 44,
        0,
        0,
        0,
        0,
        0,
        0,
    ])
}

/// The context descriptor a live entry names, from its word 0, or `None`
/// for one that doesn't translate: zero, or [`ABORT0`].
pub const fn context(word0: u64) -> Option<u64> {
    if word0 & (VALID | CONFIG_MASK) != VALID | CONFIG_STAGE1 {
        return None;
    }
    Some(word0 & CONTEXT_MASK)
}
