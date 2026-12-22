// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every C15 call's arguments, checked before any effect (kernel
//! specification, "The kernel interface library"; ADR 0047, rule 6). The checks
//! that need no object (alignment, the user-half bound, flags, rights
//! words, timeouts, the Fail key, sizes) come before any lookup; a range
//! inside an object ([`object_range`], [`pager_range`]) comes once the
//! capability and the object are found, since it needs the object's size.
//!
//! Each check reads the registers' 64-bit values as the caller wrote them,
//! with checked arithmetic, and narrows nothing before it is checked, so
//! no value wraps into range. A refusal is [`Status::InvalidArgument`]
//! unless the check names another: a word wait's misaligned address is
//! [`Status::Misaligned`]. Offsets and lengths are in pages, but a page
//! request's offset, which the IDL gives in octets.
//!
//! The kernel's dispatch table and its test trap call the same decoded
//! calls (C17a; kernel specification K23, K28 and K30).

use crate::{MAX_PAGER_PAGES, MAX_PAGES, MAX_TIMEOUT, PAGE_SIZE, Status, USER_TOP};

/// A range of pages in an object: its first page and how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pages {
    pub first: u64,
    pub count: u64,
}

impl Pages {
    /// The page past the range.
    pub const fn end(&self) -> u64 {
        self.first + self.count
    }
}

/// A memory object's size: 1 to 2^36 pages.
pub const fn object_size(pages: u64) -> Result<u64, Status> {
    if pages == 0 || pages > MAX_PAGES {
        return Err(Status::InvalidArgument);
    }
    Ok(pages)
}

/// `count` pages from `first`, within an object of `size` pages: at least
/// one, and the end, computed without wrapping, at most the size.
pub const fn object_range(first: u64, count: u64, size: u64) -> Result<Pages, Status> {
    if count == 0 || size > MAX_PAGES {
        return Err(Status::InvalidArgument);
    }
    match first.checked_add(count) {
        Some(end) if end <= size => Ok(Pages { first, count }),
        _ => Err(Status::InvalidArgument),
    }
}

/// A range of a pager call (Supply, Fail, Read-ahead and Query): 1 to 64
/// pages within the object, so the result's masks hold every page (kernel
/// specification, "The pager protocol").
pub const fn pager_range(first: u64, count: u64, size: u64) -> Result<Pages, Status> {
    if count > MAX_PAGER_PAGES {
        return Err(Status::InvalidArgument);
    }
    object_range(first, count, size)
}

/// A range of virtual addresses: `count` pages from `va`, page-aligned, at
/// least one, ending at or below 2^48, without wrapping. Returns its end.
pub const fn address_range(va: u64, count: u64) -> Result<u64, Status> {
    if va & (PAGE_SIZE - 1) != 0 || count == 0 {
        return Err(Status::InvalidArgument);
    }
    let Some(len) = count.checked_mul(PAGE_SIZE) else {
        return Err(Status::InvalidArgument);
    };
    match va.checked_add(len) {
        Some(end) if end <= USER_TOP => Ok(end),
        _ => Err(Status::InvalidArgument),
    }
}

/// A mapping's rights, as the caller passed them in one word: bit 0
/// read, bit 1 write, bit 2 execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapRights {
    pub write: bool,
    pub exec: bool,
}

/// A mapping's rights word: read set, since every user mapping is readable
/// (an execute-only one would need FEAT_EPAN); no other bits; never write
/// with execute (ADR 0048, rule 6). Whether the capability allows them,
/// and whether the object may be written or executed, the call checks
/// after its lookups.
pub const fn map_rights(word: u64) -> Result<MapRights, Status> {
    if word & !0b111 != 0 || word & 1 == 0 || word & 0b110 == 0b110 {
        return Err(Status::InvalidArgument);
    }
    Ok(MapRights {
        write: word & 2 != 0,
        exec: word & 4 != 0,
    })
}

/// A DMA mapping's access word (C20a; ADR 0075, rule 2): 1 for a device
/// that reads, 3 for one that writes too. Returns whether it writes. A
/// device that only writes needs both: the table format has no write-only
/// entry.
pub const fn dma_access(word: u64) -> Result<bool, Status> {
    match word {
        1 => Ok(false),
        3 => Ok(true),
        _ => Err(Status::InvalidArgument),
    }
}

/// A range of I/O addresses a driver may map (C20a; K86): `count` pages
/// from `io`, page-aligned, at least one, from [`crate::dma::IO_BASE`] to
/// 2^48. Returns its end.
pub const fn io_range(io: u64, count: u64) -> Result<u64, Status> {
    if io < crate::dma::IO_BASE {
        return Err(Status::InvalidArgument);
    }
    address_range(io, count)
}

/// A mapping's fetch timeout: a duration in counts of the virtual count,
/// at most 2^62, or the default of the pager-backed object its pages come
/// from (K52; ADR 0056, rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timeout {
    /// The mapper named it. 0 fails at once unless the page is resident.
    Counts(u64),
    /// The mapper named none: the pager's default applies, and the call
    /// refuses a mapping whose pages have no pager-backed root.
    Default,
}

/// The word that names no timeout: `u64::MAX`.
pub const DEFAULT_TIMEOUT: u64 = u64::MAX;

/// A fetch timeout word: at most [`MAX_TIMEOUT`], or [`DEFAULT_TIMEOUT`].
pub const fn fetch_timeout(word: u64) -> Result<Timeout, Status> {
    if word == DEFAULT_TIMEOUT {
        Ok(Timeout::Default)
    } else if word <= MAX_TIMEOUT {
        Ok(Timeout::Counts(word))
    } else {
        Err(Status::InvalidArgument)
    }
}

/// A pager-backed object's default fetch timeout, which every mapping of
/// it, or of a clone of it, takes when its mapper names none: at most
/// [`MAX_TIMEOUT`]. The default itself can't be "default".
pub const fn default_timeout(word: u64) -> Result<u64, Status> {
    if word <= MAX_TIMEOUT {
        Ok(word)
    } else {
        Err(Status::InvalidArgument)
    }
}

/// Query's flags: bit 0, clear the accessed bits, and nothing else.
pub const fn query_flags(word: u64) -> Result<bool, Status> {
    if word & !1 != 0 {
        return Err(Status::InvalidArgument);
    }
    Ok(word & 1 != 0)
}

/// A pager-backed object's flags: bit 0, immutable, and nothing else.
pub const fn pager_flags(word: u64) -> Result<bool, Status> {
    if word & !1 != 0 {
        return Err(Status::InvalidArgument);
    }
    Ok(word & 1 != 0)
}

/// Supply's source: `count` pages from `va` in the pager's own address
/// space, page-aligned, ending at or below 2^48. `count` is the range's,
/// already checked. Returns its end.
pub const fn supply_source(va: u64, count: u64) -> Result<u64, Status> {
    address_range(va, count)
}

/// A device memory object of `2^bits` bytes made from device untyped
/// memory of `2^ut_bits` bytes: 12 to 47 bits, and no larger than the
/// piece. Room and alignment are the retype's (`kcap::ops::retype`), which
/// first resets a piece that has no children, so a piece whose objects were
/// all deleted starts again from its base; a piece without room is "no
/// memory", as for every retype (kernel specification K30). Returns the
/// size bits.
pub const fn device_object(bits: u64, ut_bits: u8) -> Result<u8, Status> {
    if bits < 12 || bits > 47 || bits > ut_bits as u64 {
        return Err(Status::InvalidArgument);
    }
    Ok(bits as u8)
}

/// A word wait's or a wake's word: 4 or 8 octets at `va`, aligned to its
/// size ([`Status::Misaligned`] otherwise), below 2^48 (ADR 0053, rule 6).
pub const fn word(va: u64, size: u64) -> Result<u64, Status> {
    if size != 4 && size != 8 {
        return Err(Status::InvalidArgument);
    }
    if va & (size - 1) != 0 {
        return Err(Status::Misaligned);
    }
    match va.checked_add(size) {
        Some(end) if end <= USER_TOP => Ok(size),
        _ => Err(Status::InvalidArgument),
    }
}

/// The octets of a Fail's error key, from the five registers it travels
/// in (x3 to x7), each the big-endian reading of eight octets: the 36
/// octets of the key, then four that must be zero. The key's code (octets
/// 34 and 35) must not be 0, so the fault can't break `error_key`'s
/// `[nonzero]` code; and its interface must not be `kernel_interface`,
/// `aspis.kernel.fault`'s ID, so a pager can't forge the kernel's own keys
/// (kernel specification K74).
pub fn fail_key(words: &[u64; 5], kernel_interface: &[u8; 32]) -> Result<[u8; 36], Status> {
    let mut o = [0u8; 40];
    for (i, w) in words.iter().enumerate() {
        o[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
    }
    if o[36..].iter().any(|&b| b != 0) || (o[34] == 0 && o[35] == 0) {
        return Err(Status::InvalidArgument);
    }
    if &o[..32] == kernel_interface {
        return Err(Status::InvalidArgument);
    }
    let mut key = [0u8; 36];
    key.copy_from_slice(&o[..36]);
    Ok(key)
}
