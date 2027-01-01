// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bounds of the service: room, pages and time. They are this version's
//! and not a part of any format (ADR 0091, rules 9 and 12, Proposed).

use aspis_interfaces::aspis::authz::v1::types::Role;
use aspis_tree::Node;

use crate::world::{SECOND, Time};

/// A page, in octets.
pub const PAGE: usize = 4096;

/// Most changes in a set (`aspis.authz`).
pub const CHANGES: usize = 64;
/// Most changes in the genesis, `found`'s alone (`max_genesis_changes`).
pub const GENESIS_CHANGES: usize = 96;
/// Most octets of records in a set, and in the genesis.
const RECORDS: usize = 131_072;
const GENESIS_RECORDS: usize = 65_536;

// ---- Room --------------------------------------------------------------

/// The most nodes that the tree can have: 4 MiB of them. The policy programs
/// keep no more either ([`UNITS`]).
pub const NODES: u32 = 32_768;
/// Nodes in a page.
pub const NODES_IN_PAGE: u32 = (PAGE / Node::STORED_LEN) as u32;
/// How much the file of nodes grows by, in nodes.
pub const NODES_GROW: u32 = 2_048;
/// A unit of room for records, in octets.
pub const UNIT: u32 = 256;
/// The most units that records can take: 8 MiB of them. **The policy programs
/// keep no larger tree** (`aspis_policy_load::tree::BOUNDS`), and one that they
/// can't keep leaves the realm without decisions. So a larger limit here needs
/// theirs first, and room in their heap.
pub const UNITS: u32 = 32_768;
/// How much the file of records grows by, in units.
pub const UNITS_GROW: u32 = 1_024;
/// Nodes that usual sets leave free, for revocations, deletions, upkeep and
/// a new key. Each of those leaves some free for the ones after it. One
/// change needs at most 261 for a moment.
pub const NODES_KEPT: u32 = 2_048;
/// Nodes that sets of revocations and deletions leave free.
pub const NODES_KEPT_CUTTING: u32 = 1_024;
/// Nodes that collection leaves free, for the root.
pub const NODES_KEPT_EXPIRED: u32 = 512;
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
/// How many more there can be while one is swept, since what is left of it
/// waits too: at most 261 for the one (`aspis_tree::Sweep::left`).
const SWEEPING: usize = 260;

/// Room in the audit log, for entries and for links. It is used up when
/// either is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LogRoom {
    /// The octets of entries.
    pub contents: u64,
    /// Links.
    pub links: u64,
}

const KIB: u64 = 1_024;

/// How far usual sets may fill the audit log. What lies past it is divided
/// into shares, of which **nobody can use up another's.**
pub const LOG_USUAL: LogRoom = LogRoom {
    contents: 4_928 * KIB,
    links: LINKS - 5_120,
};

/// Whose room in the log past [`LOG_USUAL`] an entry takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Share {
    /// Nobody's: usual sets end there.
    None,
    /// That of the writers of one tree, for what takes away something that is
    /// there: 0 grants and policies, 1 principals, 2 certificates, 3 the
    /// catalog. So one writer's role is one share, but for the provider's,
    /// which writes a part of tree 2 beside the registry.
    Writers(u8),
    /// That of the sweeps. It has room for a leaf each for half of the nodes,
    /// 71 octets, and for the entries around them that one writer can cause by
    /// revoking one thing at a time. So nobody uses it up alone.
    Sweeps,
    /// That of the sets that delete what has expired.
    Expired,
    /// That of the provider, for the same: people, groups, the keys for
    /// tokens, and what administrators set, which it writes for them.
    Provider,
    /// All that is left: the root's sessions, and erasure.
    Root,
}

/// How many shares are counted: all but the root's.
pub const SHARES: usize = 7;

impl Share {
    /// Its place among those that are counted.
    pub(crate) const fn place(self) -> Option<usize> {
        Some(match self {
            Self::Writers(n) if n < 4 => n as usize,
            Self::Sweeps => 4,
            Self::Expired => 5,
            Self::Provider => 6,
            _ => return None,
        })
    }

    /// How large it is.
    pub const fn room(self) -> LogRoom {
        let (contents, links) = match self {
            Self::None => (0, 0),
            Self::Writers(_) | Self::Provider => (192 * KIB, 512),
            Self::Sweeps => (1_536 * KIB, 2_048),
            Self::Expired => (256 * KIB, 256),
            Self::Root => (512 * KIB, 256),
        };
        LogRoom { contents, links }
    }

    /// The share of a writer with these bits, for a change of this tree.
    pub(crate) const fn of(tree: u8, role: Role) -> Self {
        Self::Writers(match tree {
            // Keys for tokens and settings, which the provider alone has the
            // bits for in production.
            0 => return Self::Provider,
            2 if role.0 & Role::REGISTRY.0 == 0 => return Self::Provider,
            2 => 1,
            4 => 2,
            5 => 3,
            _ => 0,
        })
    }
}

// The shares are all that lies past the usual part.
const _: () = {
    let (a, b, c, d) = (
        Share::Writers(0).room(),
        Share::Sweeps.room(),
        Share::Expired.room(),
        Share::Root.room(),
    );
    // The provider's is one more like the writers'.
    assert!(Share::Provider.room().contents == a.contents);
    assert!(Share::Provider.room().links == a.links);
    let contents = 5 * a.contents + b.contents + c.contents + d.contents;
    let links = 5 * a.links + b.links + c.links + d.links;
    assert!(LOG_USUAL.contents + contents == CONTENTS);
    assert!(LOG_USUAL.links + links == LINKS);
    // An entry of either kind takes at least 90 octets beside its leaves.
    let entries = a.contents / 90;
    assert!(b.contents > NODES as u64 / 2 * 71 + entries * 130);
};

/// What a change may use up. **Whoever makes room gets more of it,** so that
/// a full tree or a full log can't end a realm.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    /// Nodes that stay free.
    pub nodes_kept: u32,
    /// Units of records that stay free.
    pub units_kept: u32,
    /// The share of the log that it may use.
    pub log: Share,
    /// Revoked branches that may wait when it is done.
    pub sweeps: usize,
}

impl Room {
    /// Usual sets. **A set that revokes where nothing is counts as one,**
    /// since it adds a marker, which stays for good, and takes nothing away.
    pub const USUAL: Self = Self {
        nodes_kept: NODES_KEPT,
        units_kept: UNITS_KEPT,
        log: Share::None,
        sweeps: Self::ROOT.sweeps - CHANGES,
    };
    /// The service's own sets, which delete what has expired.
    pub const EXPIRED: Self = Self {
        nodes_kept: NODES_KEPT_EXPIRED,
        units_kept: 0,
        log: Share::Expired,
        ..Self::USUAL
    };
    /// The root's sessions.
    pub const ROOT: Self = Self {
        nodes_kept: 0,
        units_kept: 0,
        log: Share::Root,
        // So that a sweep of any of them never needs more than there is.
        sweeps: SWEEPS - SWEEPING,
    };

    /// A set of a client with these bits that does nothing but take away what
    /// is there, first in this tree.
    pub const fn cutting(tree: u8, role: Role) -> Self {
        Self {
            nodes_kept: NODES_KEPT_CUTTING,
            units_kept: 0,
            log: Share::of(tree, role),
            ..Self::USUAL
        }
    }
}

/// From where on `status` says that the log is filling: three quarters of the
/// contents of usual sets; and for links half of the way from where folding
/// begins ([`FOLD_FROM`]) to where usual sets end, since a log that is folded
/// in time is always near three quarters.
pub const LOG_FILLING: LogRoom = LogRoom {
    contents: LOG_USUAL.contents / 4 * 3,
    links: (FOLD_FROM + LOG_USUAL.links) / 2,
};

/// The rows of the table of segments that stay free for those that end by
/// their length. Past it a segment doesn't end by its age. The longest entry
/// is some 137 KiB, so no more than 22 full ones have room in the log.
pub const SEGMENTS_KEPT: usize = 24;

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
/// lie in one run, and those of the genesis 23.
pub const RECORD_PAGES: u32 = 40;
/// The most pages of the log: an entry of 34 that begins inside a page, and
/// one of links. The genesis' entry takes 18.
pub const LOG_PAGES: u32 = 36;
/// The most that one commit may have, within the 1,024 pages that the storage
/// server keeps in memory (C22).
///
/// **It has to be written back in 20 s** (`aspis_storage::pager`), or the set is
/// refused with `not_now`, and nothing of it is kept. With the entry's 10% of a
/// core, and the storage server's, QEMU took 10.1 s for 424 pages, or 24 ms for
/// each, so 610 would take 14.6 s. The most that a real set was made to change
/// is 448 pages, with deletions as deep as they get in a tree of 30,000 nodes.
/// Those are written in time on a machine that is 1.6 times slower too, and 610
/// wouldn't be.
pub const SET_PAGES: u32 = 610;

const _: () =
    assert!(NODE_PAGES + RECORD_PAGES + LOG_PAGES + crate::state::PAGES as u32 <= SET_PAGES);
const _: () = assert!(261 <= NODE_PAGES);
// The genesis has more changes than any other set, and half of the octets. So
// it needs fewer pages of each kind: every record begins a unit, a leaf and a
// branch for each are all its nodes, and a change takes at most 80 octets of
// its entry beside its record.
const _: () = {
    const fn records(changes: usize, octets: usize) -> usize {
        (octets + changes * (UNIT as usize - 1)).div_ceil(PAGE) + 1
    }
    const fn log(changes: usize, octets: usize) -> usize {
        (octets + changes * 80).div_ceil(PAGE) + 2
    }
    let (most, octets) = (GENESIS_CHANGES, GENESIS_RECORDS);
    assert!(records(CHANGES, RECORDS) == 37 && records(most, octets) == 23);
    assert!(records(CHANGES, RECORDS) <= RECORD_PAGES as usize);
    assert!(log(most, octets) <= log(CHANGES, RECORDS));
    assert!(2 * most <= NODE_PAGES as usize);
};

// ---- Time --------------------------------------------------------------

/// The longest turn. `ready_within_ms` of the program's manifest row is
/// 60,000, and C73's rule for a manager allows no more.
pub const LONGEST_TURN_MS: u64 = 50_000;
const LONGEST_TURN: u64 = LONGEST_TURN_MS * 1_000_000;

/// How long the part of a turn may take that reads, checks and writes. Before
/// each page, each change and each call the service looks at the clock, and
/// it begins no commit after this. In QEMU a usual set took 0.2 s of it on a
/// full tree, 64 records of 2 KB took 6.8 to 10.4, and the 50 deepest deletions
/// 8.7 to 10.5. **So a machine that is 1.6 times slower may have too little for
/// these.** Such a set is refused with `not_now`, and if more tries don't help,
/// its client has to send it in parts. More isn't left: a commit, a signature
/// and its check come after.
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
/// Between two tries of a piece of upkeep that failed, and between two looks
/// at the log's oldest segment.
pub const UPKEEP_AGAIN: u64 = 60 * SECOND;
/// Between two sets that collect what has expired.
pub const COLLECT_AGAIN: u64 = 60 * SECOND;
/// Between the end of one pass over the tree for what has expired, and the
/// next.
pub const PASS_AGAIN: u64 = 3_600 * SECOND;
/// The first and the longest wait between two tries of a signature.
pub const SIGN_AGAIN: (u64, u64) = (SECOND, 30 * SECOND);

/// Most nodes that one `list` reads after its first item, but for those on
/// the way to its last.
pub const LIST_NODES: u32 = 256;

/// Most nodes that one piece of a sweep frees (`max_removed` of
/// `aspis.audit`).
pub const SWEEP_NODES: usize = 256;
/// Most nodes that one piece of collection reads, but for those on the way to
/// where it goes on.
pub const COLLECT_NODES: u32 = 256;
/// The oldest links are folded once this many are used, three quarters.
pub const FOLD_FROM: u64 = LINKS / 4 * 3;
/// Most links that one commit folds.
pub const FOLD: u64 = 1_024;
/// A day, in seconds.
pub const DAY: i64 = 86_400;
/// How long the node's date must have gone on evenly, in the service's own
/// time, before anything is erased or deleted by it. A clock that is wrong for
/// a while then does no harm.
pub const DATE_HOLDS: u64 = 86_400 * SECOND;
/// How far the date may be off from where it was, in seconds, and still have
/// gone on evenly.
pub const DATE_DRIFT: i64 = 3_600;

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

    /// Whether half of it is. A piece of work that can be cut short ends then,
    /// so that there is time to write what it did.
    pub const fn is_half(&self, now: Time) -> bool {
        now.since(self.began) >= FIRST_PART / 2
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
