// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The badges the root server chooses (C19), each with its decoder.
//!
//! - **On the endpoint for the kernel's messages** ([`Message`]), a badge
//!   says what the message is, and from which run of which entry. So the
//!   thread that receives it needs no table, and a run is known before its
//!   process exists:
//!
//!   | Message | Badge |
//!   |---|---|
//!   | a fault | `run << 8 \| entry` |
//!   | a memory request | `1 << 40 \| run << 8 \| entry` |
//!
//! - **On a copy of the log ring's capability** ([`Writer`]), a badge is
//!   `run << 7 | writer`. The kernel's rate limit has one of 128 buckets
//!   for each badge, `badge % 128`, so the low 7 bits tell writers apart:
//!   an entry's runs share a bucket, and no two writers do. The root
//!   server has two, one of them for the last boot's report alone, which is
//!   longer than a bucket holds. They and the boot monitor have no runs, and
//!   so run 0. All the programs that the process manager starts are one writer
//!   ([`Writer::Programs`]), with the run of the process manager that started
//!   them: so what they write never takes from its own allowance.
//!
//! An entry is its place in the manifest, and a run is from 1 to
//! [`MAX_RUN`]. Every function returns None outside those, and a decoder
//! for a value that no encoder makes: a bit that means nothing is never
//! skipped.
//!
//! A manager's grants are numbered here too ([`grant_number`]).

use crate::ENTRIES;
use crate::env::MAX_RUN;
use crate::manifest::consts::MAX_GRANTS;

/// The bit that tells a memory request's badge from a fault's.
const MEMORY: u64 = 1 << 40;
/// Where a message's run starts, above the entry.
const RUN_SHIFT: u32 = 8;

/// The buckets of the kernel's rate limit for the log ring's writers.
pub const LOG_BUCKETS: u64 = 128;
/// Where a log badge's run starts, above the writer.
const LOG_RUN_SHIFT: u32 = LOG_BUCKETS.trailing_zeros();
/// The writer an entry of index 0 is.
const FIRST_ENTRY: u64 = 4;
/// The writer that the programs of a programs' job are, right after the last
/// entry's.
const PROGRAMS: u64 = FIRST_ENTRY + ENTRIES as u64;
/// The name that a reader of the log gives them.
pub const PROGRAMS_NAME: &str = "programs";

// Every writer's number is below the buckets' count.
const _: () = assert!(PROGRAMS < LOG_BUCKETS);
// An entry and a run keep to their own bits.
const _: () = assert!(ENTRIES <= 1 << RUN_SHIFT);
const _: () = assert!((MAX_RUN as u64) << RUN_SHIFT < MEMORY);

/// One run of one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Run {
    /// The entry's place in the manifest.
    pub entry: usize,
    /// From 1 to [`MAX_RUN`].
    pub run: u16,
}

impl Run {
    /// Whether there can be such a run.
    fn exists(self) -> bool {
        self.entry < ENTRIES && (1..=MAX_RUN).contains(&self.run)
    }

    /// The run in the bits from `shift` up, of the entry at `entry`.
    fn read(bits: u64, shift: u32, entry: u64) -> Option<Run> {
        let run = Run {
            entry: usize::try_from(entry).ok()?,
            run: u16::try_from(bits >> shift).ok()?,
        };
        run.exists().then_some(run)
    }
}

/// What a message on the endpoint for the kernel's messages is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// A thread of this run faulted, or exited.
    Fault(Run),
    /// The job of this run asks for memory.
    Memory(Run),
}

impl Message {
    /// The badge that names this message.
    pub fn badge(self) -> Option<u64> {
        let (kind, run) = match self {
            Message::Fault(run) => (0, run),
            Message::Memory(run) => (MEMORY, run),
        };
        run.exists()
            .then(|| kind | u64::from(run.run) << RUN_SHIFT | run.entry as u64)
    }

    /// The message that `badge` names.
    pub fn of(badge: u64) -> Option<Message> {
        let rest = badge & !MEMORY;
        let run = Run::read(rest, RUN_SHIFT, rest % (1 << RUN_SHIFT))?;
        Some(if badge & MEMORY == 0 {
            Message::Fault(run)
        } else {
            Message::Memory(run)
        })
    }
}

/// Who writes to the log ring through a badged copy of its capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writer {
    RootServer,
    /// The test build's boot monitor.
    Monitor,
    /// The root server, for what the last boot left in the panic region
    /// ([`crate::last_boot`]).
    LastBoot,
    Entry(Run),
    /// Every program in the programs' job of this run of the process manager
    /// ([`crate::programs`]).
    Programs(u16),
}

impl Writer {
    /// The badge of this writer's copy.
    pub fn badge(self) -> Option<u64> {
        match self {
            Writer::RootServer => Some(1),
            Writer::Monitor => Some(2),
            Writer::LastBoot => Some(3),
            Writer::Entry(run) => run
                .exists()
                .then(|| u64::from(run.run) << LOG_RUN_SHIFT | (run.entry as u64 + FIRST_ENTRY)),
            Writer::Programs(run) => (1..=MAX_RUN)
                .contains(&run)
                .then(|| u64::from(run) << LOG_RUN_SHIFT | PROGRAMS),
        }
    }

    /// The writer that `badge` names.
    pub fn of(badge: u64) -> Option<Writer> {
        match badge {
            1 => Some(Writer::RootServer),
            2 => Some(Writer::Monitor),
            3 => Some(Writer::LastBoot),
            _ if badge % LOG_BUCKETS == PROGRAMS => {
                let run = u16::try_from(badge >> LOG_RUN_SHIFT).ok()?;
                let writer = Writer::Programs(run);
                writer.badge().map(|_| writer)
            }
            _ => {
                let entry = (badge % LOG_BUCKETS).checked_sub(FIRST_ENTRY)?;
                Run::read(badge, LOG_RUN_SHIFT, entry).map(Writer::Entry)
            }
        }
    }
}

/// The number of a grant, which the manager knows it by: the client's
/// place in the manifest, and the grant's among the client's. It is the
/// same on every boot and in every run, so a grant minted again by a new
/// instance of the manager is the one its client holds (ADR 0072, rule 5).
pub fn grant_number(client: usize, grant: usize) -> Option<u32> {
    let client = u32::try_from(client).ok().filter(|_| client < ENTRIES)?;
    let grant = u32::try_from(grant).ok().filter(|&g| g < MAX_GRANTS)?;
    Some((client << 8 | grant) + 1)
}

/// The numbers of the root server's own grant of the entropy service: no
/// entry's grant has one of them. It takes the first. When the answer to its
/// `mint` is lost, that number is gone, and it takes the next.
pub fn own_grant_numbers() -> impl Iterator<Item = u32> {
    let first = (ENTRIES as u32) << 8 | 1;
    first..first + 3
}

/// The numbers of the grants that dm mints itself, one for each place of a
/// program that the process manager starts (ADR 0113, proposed). dm's server
/// has those of its entries' clients too, and so none of them may be one of
/// these.
pub fn place_grant_numbers() -> impl ExactSizeIterator<Item = u32> {
    let first = (ENTRIES as u32 + 1) << 8 | 1;
    (0..PLACES).map(move |place| first + place)
}

/// How many such places there are.
const PLACES: u32 = aspis_interfaces::aspis::pad::programs::v1::consts::MAX_PROGRAMS;
