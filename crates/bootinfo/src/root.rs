// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's record, from its load plan (kernel specification
//! K80; ADR 0041, rule 3). Only the boot stub uses this, with the `elf`
//! feature.
//!
//! The stub finds the initial image's `root-server` entry, checks its
//! digest, plans it with `aspis-elf` under the policy every spawner applies
//! (K79), allocates the plan's span in one piece of memory type
//! [`MemoryType::RootServerImage`](crate::MemoryType::RootServerImage),
//! and places it there with `aspis_elf::place` for [`ROOT_SERVER_BASE`].
//! [`record_for`] then makes the record the kernel builds the root server
//! from, given the same base, so one value decides both where the pointers
//! were relocated for and where the kernel maps the image. It is a pure
//! function, so the host tests cover every refusal.
//!
//! **The stub's refusals beyond the policy.** The kernel gives the root
//! server a fixed start area, with no thread-local storage (TLS) and the
//! default stack (K65), and points the startup block's IMAGE record at its
//! program headers. So a root server with a `PT_TLS` segment, with a
//! `PT_GNU_STACK` asking for more than [`ROOT_SERVER_STACK`], or whose
//! program headers aren't loaded in a read-only segment, is refused. The
//! stub stops the boot on any refusal, in both build flavors.
//!
//! **The segments.** Each `PT_LOAD` becomes one segment over its pages,
//! with its rights. The writable segment holding RELRO, the pages made
//! read-only after relocation, is cut in up to three: the writable pages
//! before RELRO, RELRO's pages as a read-only segment, and the writable
//! pages after, so the kernel maps RELRO read-only without knowing ELF
//! (K79). Physical addresses follow from the span's: a segment at link
//! address `a` lies at `span_phys + (a - span.start)`.

use aspis_elf::{MAX_ALIGN, MAX_SPAN, Plan};

use crate::{
    Full, ROOT_SERVER_BASE, ROOT_SERVER_STACK, RootSegment, RootServerError, RootServerImage,
    segment_flags,
};

// The default base keeps every segment's alignment (K79).
const _: () = assert!(ROOT_SERVER_BASE.is_multiple_of(MAX_ALIGN));

/// Why the stub can't start this root server (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootError {
    /// It has a `PT_TLS` segment; the kernel's start area has no TLS
    /// block.
    Tls,
    /// Its `PT_GNU_STACK` asks for this many octets, more than
    /// [`ROOT_SERVER_STACK`].
    Stack(u64),
    /// Its program headers aren't loaded in a read-only segment, where
    /// the startup block's IMAGE record would point.
    Phdrs,
    /// RELRO's split makes more than [`RootServerImage::MAX_SEGMENTS`]
    /// segments. `aspis-elf`'s bound of 16 loads keeps it from happening.
    TooManySegments,
    /// The record fails its own check: the span's physical address isn't
    /// page-aligned, or the plan broke the policy's promises.
    Record(RootServerError),
}

impl core::fmt::Display for RootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tls => f.write_str("it has thread-local storage (PT_TLS)"),
            Self::Stack(n) => write!(
                f,
                "its PT_GNU_STACK asks for {n} octets, more than the {ROOT_SERVER_STACK} it gets"
            ),
            Self::Phdrs => f.write_str("its program headers aren't in a read-only segment"),
            Self::TooManySegments => f.write_str("it has too many segments"),
            Self::Record(e) => write!(f, "{e}"),
        }
    }
}

/// The rights of an ELF segment, as the record's bits.
fn rights(writable: bool, executable: bool) -> u32 {
    let mut f = segment_flags::R;
    if writable {
        f |= segment_flags::W;
    }
    if executable {
        f |= segment_flags::X;
    }
    f
}

/// The record for a root server planned as `plan`, placed at `span_phys`
/// and relocated for `base`, the value the stub gave `aspis_elf::place`:
/// [`ROOT_SERVER_BASE`] until C78 (module docs). The record's check
/// refuses a base that isn't page-aligned, and a segment that ends past
/// `ROOT_SERVER_BASE + MAX_SPAN`, aspis-elf's span bound from the default
/// base, which a plan placed at that base never does. The bound doesn't
/// move with `base`: the kernel checks the span against the library's
/// base itself (K80), and C78, which chooses other bases, revisits it. A
/// base must also be a multiple of `aspis_elf::MAX_ALIGN`, so each segment
/// keeps its alignment (K79); the default one is.
pub fn record_for(plan: &Plan, span_phys: u64, base: u64) -> Result<RootServerImage, RootError> {
    if plan.tls().is_some() {
        return Err(RootError::Tls);
    }
    if let Some(n) = plan.stack_size()
        && n > ROOT_SERVER_STACK
    {
        return Err(RootError::Stack(n));
    }
    let phdrs = match plan.phdrs() {
        Some(p) if plan.phdrs_read_only() => p,
        _ => return Err(RootError::Phdrs),
    };
    let mut record = RootServerImage::new(
        base,
        plan.entry(),
        phdrs.vaddr,
        plan.phentsize(),
        plan.phnum(),
    );
    let span = plan.span();
    let relro = plan.relro();
    let mut push = |start: u64, end: u64, flags: u32| -> Result<(), RootError> {
        if start >= end {
            return Ok(());
        }
        // `plan` keeps every segment's pages inside the span, so neither
        // subtraction nor the sum can wrap; `check` below catches any
        // physical address that would.
        let phys = span_phys.wrapping_add(start.wrapping_sub(span.start));
        record
            .push(RootSegment {
                phys,
                offset: start,
                size: end - start,
                flags,
            })
            .map_err(|Full| RootError::TooManySegments)
    };
    for (i, s) in plan.segments().iter().enumerate() {
        let (start, end) = s.pages();
        let flags = rights(s.writable(), s.executable());
        match relro {
            Some(r) if r.segment == i => {
                // K79: RELRO's pages, read-only, between the segment's
                // writable pages.
                push(start, r.start, flags)?;
                push(r.start, r.end, segment_flags::R)?;
                push(r.end, end, flags)?;
            }
            _ => push(start, end, flags)?,
        }
    }
    record
        .check(ROOT_SERVER_BASE + MAX_SPAN)
        .map_err(RootError::Record)?;
    Ok(record)
}
