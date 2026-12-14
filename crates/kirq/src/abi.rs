// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The packed arguments of the interrupt control capability's calls (C13b;
//! kernel specification, "Interrupt handlers" and "MSI and the GICv3
//! ITS"), decoded here so that the test build's traps and C17a's calls
//! decode them the same way. Every bit no field owns is reserved, and a
//! call with one set fails "invalid argument", so a later meaning for it
//! never changes what an old call did.
//!
//! | Call | Register | Fields |
//! |---|---|---|
//! | `get` | x1 | INTID, bits 0-31 |
//! | `get` | x2 | edge-triggered, bit 0; target core, bits 8-15 |
//! | `msi_alloc` | x1 | requester ID, bits 0-31 ([`Rid::word`]) |
//! | `msi_alloc` | x2 | count, bits 0-31 (1 to 64); core set, bits 32 and up, one per core below `MAX_CORES` |

use crate::MAX_CORES;
use crate::intid::Intid;
use crate::its::MAX_MSIS;
use crate::msi::Rid;

/// A packed argument has a reserved bit set, or a field out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

/// `get`'s arguments: the interrupt, its trigger, and its target core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetArgs {
    pub intid: Intid,
    pub edge: bool,
    /// An index in the core table; the kernel checks that it is a core
    /// that has started.
    pub core: u8,
}

/// The bits of `get`'s x2 that fields own.
const GET_X2_KNOWN: u64 = 1 | 0xff << 8;

/// Decodes `get`'s x1 and x2.
pub const fn decode_get(x1: u64, x2: u64) -> Result<GetArgs, Invalid> {
    if x1 >> 32 != 0 || x2 & !GET_X2_KNOWN != 0 {
        return Err(Invalid);
    }
    Ok(GetArgs {
        intid: Intid(x1 as u32),
        edge: x2 & 1 != 0,
        core: (x2 >> 8) as u8,
    })
}

/// `get`'s x1 and x2 for `args`.
pub const fn encode_get(args: GetArgs) -> (u64, u64) {
    (
        args.intid.0 as u64,
        args.edge as u64 | (args.core as u64) << 8,
    )
}

/// `msi_alloc`'s arguments: the device, the number of vectors, and the
/// cores they target, vector i the (i mod k)-th of the k cores
/// ([`crate::msi::nth_core`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiAllocArgs {
    pub rid: Rid,
    /// 1 to [`MAX_MSIS`].
    pub count: u32,
    /// Bit i for core i, below [`MAX_CORES`]; never empty.
    pub cores: u8,
}

/// Decodes `msi_alloc`'s x1 and x2.
pub const fn decode_msi_alloc(x1: u64, x2: u64) -> Result<MsiAllocArgs, Invalid> {
    if x1 >> 32 != 0 {
        return Err(Invalid);
    }
    let count = x2 as u32;
    let set = x2 >> 32;
    if count == 0 || count > MAX_MSIS || set == 0 || set >> MAX_CORES != 0 {
        return Err(Invalid);
    }
    Ok(MsiAllocArgs {
        rid: Rid::from_word(x1 as u32),
        count,
        cores: set as u8,
    })
}

/// `msi_alloc`'s x1 and x2 for `args`.
pub const fn encode_msi_alloc(args: MsiAllocArgs) -> (u64, u64) {
    (
        args.rid.word() as u64,
        args.count as u64 | (args.cores as u64) << 32,
    )
}
