// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bounds of the service: room, pages and time. They are this version's
//! and not a part of any format. All are Claude's defaults (record 0091, not
//! written yet).

use aspis_tree::Node;

use crate::world::{SECOND, Time};

/// A page, in octets.
pub const PAGE: usize = 4096;

/// Most changes in a set (`aspis.authz`).
pub const CHANGES: usize = 64;

// ---- Room --------------------------------------------------------------

/// The most nodes that the tree can have: 4 MiB of them.
pub const NODES: u32 = 32_768;
/// Nodes in a page.
pub const NODES_IN_PAGE: u32 = (PAGE / Node::STORED_LEN) as u32;
/// How much the file of nodes grows by, in nodes.
pub const NODES_GROW: u32 = 2_048;
/// A unit of room for records, in octets.
pub const UNIT: u32 = 256;
/// The most units that records can take: 8 MiB of them.
pub const UNITS: u32 = 32_768;
/// How much the file of records grows by, in units.
pub const UNITS_GROW: u32 = 1_024;
/// Nodes that usual sets leave free, for revocations, deletions, upkeep and
/// a new key.
pub const NODES_KEPT: u32 = 2_048;
/// Units that they leave free: 256 KiB.
pub const UNITS_KEPT: u32 = 1_024;

/// The most links that the audit log has room for.
pub const LINKS: u64 = 32_768;
/// How much the file of links grows by, in links.
pub const LINKS_GROW: u64 = 512;
/// Rows of the table of segments.
pub const SEGMENTS: usize = 64;
/// The most octets of entries in one segment.
pub const SEGMENT: u32 = 512 * 1024;
/// How much a segment's file grows by, in octets.
pub const SEGMENT_GROW: u32 = 64 * 1024;
/// A segment ends this long after its first dated entry, in seconds.
pub const SEGMENT_AGE: i64 = 30 * 86_400;
/// The most octets of entries in all segments together.
pub const CONTENTS: u64 = 8 * 1024 * 1024;
/// The room for the public files, in octets.
pub const PUBLIC: u32 = 256 * 1024;
/// The longest certificate or signing request (`aspis.authz`'s
/// `max_certificate`).
pub const CERTIFICATE: u32 = 10_240;
/// The longest CRL (`max_crl`).
pub const CRL: u32 = 65_536;
/// Most revoked branches that wait to be swept.
pub const SWEEPS: usize = 1_024;

/// The places for a kind of public file (`aspis.tree`'s `file_kind`), of as
/// many octets each as the longest needs. The two kinds that are replaced
/// have two, so that a new one is never written over the one that the newest
/// durable state names. None for a kind that isn't known.
pub(crate) const fn public_places(kind: u8) -> &'static [u32] {
    // Pages for one certificate.
    const ONE: u32 = CERTIFICATE.next_multiple_of(PAGE as u32);
    const LISTS: u32 = 8 * ONE;
    const { assert!(LISTS + 2 * CRL <= PUBLIC) };
    match kind {
        1 => &[0],
        2 => &[ONE, 2 * ONE],
        3 => &[3 * ONE],
        4 => &[4 * ONE],
        5 => &[5 * ONE],
        6 => &[LISTS, LISTS + CRL],
        7 => &[6 * ONE],
        8 => &[7 * ONE],
        _ => &[],
    }
}

/// The longest file of a kind.
pub(crate) const fn public_room(kind: u8) -> u32 {
    if kind == 6 { CRL } else { CERTIFICATE }
}

// ---- Pages that one set changes ----------------------------------------

/// The most pages of nodes. Past it a set is refused with `spread`. One
/// change needs at most 261 nodes, so a set of one always passes.
pub const NODE_PAGES: u32 = 512;
/// The most pages of records. The longest records of a set take 37 if they
/// lie in one run.
pub const RECORD_PAGES: u32 = 40;
/// The most pages of the log: an entry of 34 that begins inside a page, and
/// one of links.
pub const LOG_PAGES: u32 = 36;
/// The most that one commit may have, within the 1,024 pages that the storage
/// server keeps in memory (C22).
pub const SET_PAGES: u32 = 610;

const _: () =
    assert!(NODE_PAGES + RECORD_PAGES + LOG_PAGES + crate::state::PAGES as u32 <= SET_PAGES);
const _: () = assert!(261 <= NODE_PAGES);

// ---- Time --------------------------------------------------------------

/// The longest turn. `ready_within_ms` of the program's manifest row is
/// 60,000, and C73's rule for a manager allows no more.
pub const LONGEST_TURN_MS: u64 = 50_000;
const LONGEST_TURN: u64 = LONGEST_TURN_MS * 1_000_000;

/// How long the part of a turn may take that reads, checks and writes. Before
/// each page, each change and each call the service looks at the clock, and
/// it begins no commit after this.
pub const FIRST_PART: u64 = 15 * SECOND;
/// How long a page may take to come. After it the program ends.
pub const PAGE_LIMIT: u64 = 25 * SECOND;
/// How long a call to the storage server may take.
pub const STORAGE_LIMIT: u64 = 30 * SECOND;
/// The latest that a signature is asked for in the turn of its set.
pub const SIGN_BEFORE: u64 = 35 * SECOND;
/// How long a call to the key service may take.
pub const KEY_LIMIT: u64 = 10 * SECOND;
/// What is left for checking a signature.
pub const VERIFY: u64 = 5 * SECOND;
/// How long a call to the entropy service or the time service may take.
pub const SMALL_LIMIT: u64 = 5 * SECOND;

// One last page, touched just before the first part is over, that never
// comes. Nothing follows it.
const _: () = assert!(FIRST_PART + PAGE_LIMIT <= LONGEST_TURN);
// A commit that begins just before it is over.
const _: () = assert!(FIRST_PART + STORAGE_LIMIT <= LONGEST_TURN);
// A signature after a commit that took its time.
const _: () = assert!(SIGN_BEFORE + KEY_LIMIT + VERIFY <= LONGEST_TURN);
const _: () = assert!(LONGEST_TURN_MS < 60_000);

/// Between two tries of a start that waits for another service.
pub const START_AGAIN: u64 = 5 * SECOND;
/// Between two looks at the date.
pub const LOOK_AGAIN: u64 = 60 * SECOND;
/// The first and the longest wait between two tries of a signature.
pub const SIGN_AGAIN: (u64, u64) = (SECOND, 30 * SECOND);

/// Most nodes that one `list` reads after its first item, but for those on
/// the way to its last.
pub const LIST_NODES: u32 = 256;

/// One turn: what the service does for one message, or one piece of work of
/// its own.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Turn {
    began: Time,
}

impl Turn {
    pub const fn new(began: Time) -> Self {
        Self { began }
    }

    /// Whether the part that reads and writes is over.
    pub const fn is_late(&self, now: Time) -> bool {
        now.since(self.began) >= FIRST_PART
    }

    /// By when a call of the first part must return.
    pub fn call(&self, now: Time, limit: u64) -> Time {
        now.after(limit).min(self.began.after(FIRST_PART))
    }

    /// By when a signature that is asked for now must be there, or `None` if
    /// it is too late to ask.
    pub fn sign(&self, now: Time) -> Option<Time> {
        (now.since(self.began) < SIGN_BEFORE).then(|| now.after(KEY_LIMIT))
    }
}
