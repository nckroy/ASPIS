// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The audit log as it is stored: a ring of links, which stay, and segments
//! with the entries' parts, which are erased in time. Integers are
//! big-endian. What a link and a part's hash are is ADR 0084, rule 3's.
//!
//! **A link,** 128 octets, at (number - 1) modulo 32,768:
//!
//! | Offset | Length | Field |
//! |---|---|---|
//! | 0 | 1 | Version, 1 |
//! | 1 | 1 | The entry's kind |
//! | 2 | 2 | The length of *who* |
//! | 4 | 4 | The length of *what* |
//! | 8 | 4 | Where the entry begins in its segment |
//! | 12 | 4 | 0 |
//! | 16 | 8 | The number |
//! | 24 | 8 | The epoch that it made, or the newest one then |
//! | 32 | 32 | The hash of *what* |
//! | 64 | 32 | The hash of *who* |
//! | 96 | 32 | The link |
//!
//! **An entry** in a segment, one after another:
//!
//! | Offset | Length | Field |
//! |---|---|---|
//! | 0 | 1 | Version, 1 |
//! | 1 | 1 | The kind |
//! | 2 | 2 | The length of *who* |
//! | 4 | 4 | The length of *what* |
//! | 8 | 8 | The number |
//! | 16 | 16 | The salt of *what* |
//! | 32 | 16 | The salt of *who* |
//! | 48 | | *What*, then *who* |
//!
//! **A row of the table of segments,** 80 octets, or 80 zeros if it is free:
//!
//! | Offset | Length | Field |
//! |---|---|---|
//! | 0 | 1 | Version, 1 |
//! | 1 | 1 | Bits: 1 there are dates, 2 an entry without a date follows the last dated one, or none has one. A date before the log's latest one is wrong, and counts as none |
//! | 2 | 2 | 0 |
//! | 4 | 4 | The octets of its entries |
//! | 8 | 8 | The first entry's number |
//! | 16 | 8 | The last one's |
//! | 24 | 8 | The date of the first dated entry, in seconds since 1970, or 0 |
//! | 32 | 8 | The date of the last dated one, or 0 |
//! | 40 | 32 | The object's ID |
//! | 72 | 8 | 0 |

use alloc::vec::Vec;
use core::num::{NonZeroU8, NonZeroU64};

use aspis_interfaces::aspis::audit::v1::{
    MINOR,
    types::{What, Who},
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash,
    hash::{AUDIT_SALT_LEN, AuditPart, audit_link, audit_part},
};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::{
    limits::SEGMENT,
    octets::{padded, take, take_hash, take_u32, take_u64, take_zeros},
};

/// The length of the fields before an entry's parts.
pub const HEAD: usize = 48;
const VERSION: u8 = 1;
/// The kinds that this version knows (`aspis.audit`).
const KINDS: core::ops::RangeInclusive<u8> = 1..=5;

/// Why octets aren't a part of the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogError {
    /// A version that this one doesn't know.
    Version,
    /// A kind that this version doesn't know.
    Kind,
    /// Anything else that is wrong with the fixed fields.
    Field,
    /// An entry that is shorter or longer than its fields say.
    Length,
    /// *What* or *who* isn't one, or *what* is of another kind.
    Part,
}

fn version(octet: u8) -> Result<(), LogError> {
    if octet == VERSION {
        Ok(())
    } else {
        Err(LogError::Version)
    }
}

/// The lengths of the parts, which are never 0 and fit a segment.
fn lengths(who: u16, what: u32) -> Result<(), LogError> {
    if who == 0 || what == 0 || what > SEGMENT {
        return Err(LogError::Field);
    }
    Ok(())
}

/// A stored link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link {
    /// The entry's kind (`aspis.audit`'s `kind`).
    pub kind: u8,
    /// The entry's number, from 1.
    pub number: u64,
    /// The epoch that it made, or the newest one then.
    pub epoch: u64,
    /// Where the entry begins in its segment.
    pub at: u32,
    /// The length of *what*.
    pub what_len: u32,
    /// The length of *who*.
    pub who_len: u16,
    /// The hash of *what*.
    pub what: Hash,
    /// The hash of *who*.
    pub who: Hash,
    /// The link.
    pub link: Hash,
}

impl Link {
    /// The stored form's length in octets.
    pub const LEN: usize = 128;

    /// The stored form.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&[VERSION, self.kind]);
        out.extend_from_slice(&self.who_len.to_be_bytes());
        out.extend_from_slice(&self.what_len.to_be_bytes());
        out.extend_from_slice(&self.at.to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        for hash in [&self.what, &self.who, &self.link] {
            out.extend_from_slice(hash.as_octets());
        }
        padded(&out)
    }

    /// Reads a stored link. Whether it follows from the one before is
    /// [`Self::follows`]'s to say.
    pub fn decode(octets: &[u8; Self::LEN]) -> Result<Self, LogError> {
        Self::fields(&mut octets.as_slice()).ok_or(LogError::Field)?
    }

    fn fields(rest: &mut &[u8]) -> Option<Result<Self, LogError>> {
        let [stored, kind] = take(rest)?;
        let who_len = u16::from_be_bytes(take(rest)?);
        let link = Self {
            kind,
            who_len,
            what_len: take_u32(rest)?,
            at: take_u32(rest)?,
            number: {
                take_zeros::<4>(rest)?;
                take_u64(rest)?
            },
            epoch: take_u64(rest)?,
            what: take_hash(rest)?,
            who: take_hash(rest)?,
            link: take_hash(rest)?,
        };
        Some(version(stored).and_then(|()| {
            if !KINDS.contains(&kind) {
                return Err(LogError::Kind);
            }
            lengths(who_len, link.what_len)?;
            let end = u64::from(link.at) + link.entry_len();
            if link.number == 0 || link.epoch == 0 || end > SEGMENT.into() {
                return Err(LogError::Field);
            }
            Ok(link)
        }))
    }

    /// The length of its entry in the segment.
    pub fn entry_len(&self) -> u64 {
        HEAD as u64 + u64::from(self.what_len) + u64::from(self.who_len)
    }

    /// Whether it is the link that comes after `previous`.
    pub fn follows(&self, previous: &Hash) -> bool {
        link_after(self.kind, self.number, previous, &self.what, &self.who) == Some(self.link)
    }
}

/// The link of an entry. `None` for a kind or a number of 0.
pub(crate) fn link_after(
    kind: u8,
    number: u64,
    previous: &Hash,
    what: &Hash,
    who: &Hash,
) -> Option<Hash> {
    let (kind, number) = (NonZeroU8::new(kind)?, NonZeroU64::new(number)?);
    Some(audit_link(kind, number, previous, what, who))
}

/// A salt of a part.
pub type Salt = [u8; AUDIT_SALT_LEN];

/// The fields before an entry's parts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head {
    /// The kind.
    pub kind: u8,
    /// The number.
    pub number: u64,
    /// The length of *what*.
    pub what_len: u32,
    /// The length of *who*.
    pub who_len: u16,
    /// The salt of *what*.
    pub what_salt: Salt,
    /// The salt of *who*.
    pub who_salt: Salt,
}

impl Head {
    /// The stored form.
    pub fn encode(&self) -> [u8; HEAD] {
        let mut out = Vec::with_capacity(HEAD);
        out.extend_from_slice(&[VERSION, self.kind]);
        out.extend_from_slice(&self.who_len.to_be_bytes());
        out.extend_from_slice(&self.what_len.to_be_bytes());
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&self.what_salt);
        out.extend_from_slice(&self.who_salt);
        padded(&out)
    }

    /// Reads the fields.
    pub fn decode(octets: &[u8; HEAD]) -> Result<Self, LogError> {
        Self::fields(&mut octets.as_slice()).ok_or(LogError::Field)?
    }

    fn fields(rest: &mut &[u8]) -> Option<Result<Self, LogError>> {
        let [stored, kind] = take(rest)?;
        let who_len = u16::from_be_bytes(take(rest)?);
        let head = Self {
            kind,
            who_len,
            what_len: take_u32(rest)?,
            number: take_u64(rest)?,
            what_salt: take(rest)?,
            who_salt: take(rest)?,
        };
        Some(version(stored).and_then(|()| {
            if !KINDS.contains(&kind) {
                return Err(LogError::Kind);
            }
            lengths(who_len, head.what_len)?;
            if head.number == 0 {
                return Err(LogError::Field);
            }
            Ok(head)
        }))
    }
}

/// An entry with its parts.
#[derive(Clone, PartialEq, Debug)]
pub struct Entry<'a> {
    /// The fields before them.
    pub head: Head,
    /// The octets of *what*.
    pub what_octets: &'a [u8],
    /// The octets of *who*.
    pub who_octets: &'a [u8],
    /// What happened.
    pub what: What<'a>,
    /// Who asked for it, and when.
    pub who: Who<'a>,
}

impl<'a> Entry<'a> {
    /// Reads an entry, and nothing after it.
    pub fn decode(octets: &'a [u8]) -> Result<Self, LogError> {
        let (head, parts) = octets.split_first_chunk::<HEAD>().ok_or(LogError::Length)?;
        let head = Head::decode(head)?;
        let (what_octets, who_octets) = parts
            .split_at_checked(head.what_len as usize)
            .filter(|(_, who)| who.len() == usize::from(head.who_len))
            .ok_or(LogError::Length)?;
        let cx = || DecodeCx::new(MINOR, Mode::Tolerant, 0);
        let what = decode_all(what_octets, &mut cx(), What::decode).map_err(|_| LogError::Part)?;
        let who = decode_all(who_octets, &mut cx(), Who::decode).map_err(|_| LogError::Part)?;
        if kind_of(&what) != Some(head.kind) {
            return Err(LogError::Part);
        }
        Ok(Self {
            head,
            what_octets,
            who_octets,
            what,
            who,
        })
    }

    /// The hash of *what*.
    pub fn what_hash(&self) -> Hash {
        audit_part(AuditPart::What, &self.head.what_salt, self.what_octets)
    }

    /// The hash of *who*.
    pub fn who_hash(&self) -> Hash {
        audit_part(AuditPart::Who, &self.head.who_salt, self.who_octets)
    }
}

/// The kind of an entry that says what was erased.
pub(crate) const ERASED: u8 = 5;

/// The kind of what happened, if this version knows it.
pub(crate) const fn kind_of(what: &What<'_>) -> Option<u8> {
    Some(match what {
        What::ChangeSet(_) => 1,
        What::Removed(_) => 2,
        What::NewKey(_) => 3,
        What::NewCrl(_) => 4,
        What::Erased(_) => ERASED,
        _ => return None,
    })
}

/// A segment of the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Segment {
    /// The object's ID.
    pub id: ObjectId,
    /// The octets of its entries.
    pub octets: u32,
    /// The first entry's number.
    pub first: u64,
    /// The last one's.
    pub last: u64,
    /// The dates of the first and the last dated entry, in seconds since
    /// 1970, or `None` if no entry has a date. No date is before that of an
    /// earlier entry.
    pub dates: Option<(i64, i64)>,
    /// Whether an entry without a date follows the last dated one. It counts
    /// from the next dated one, which is in a later segment.
    pub undated: bool,
}

impl Segment {
    /// The stored form's length in octets.
    pub const LEN: usize = 80;

    /// The stored form.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = Vec::with_capacity(Self::LEN);
        let flags = u8::from(self.dates.is_some()) | u8::from(self.undated) << 1;
        let (first, last) = self.dates.unwrap_or_default();
        out.extend_from_slice(&[VERSION, flags, 0, 0]);
        out.extend_from_slice(&self.octets.to_be_bytes());
        out.extend_from_slice(&self.first.to_be_bytes());
        out.extend_from_slice(&self.last.to_be_bytes());
        out.extend_from_slice(&first.to_be_bytes());
        out.extend_from_slice(&last.to_be_bytes());
        out.extend_from_slice(self.id.as_octets());
        padded(&out)
    }

    /// Reads a row. `None` if it is free.
    pub fn decode(octets: &[u8; Self::LEN]) -> Result<Option<Self>, LogError> {
        if octets.iter().all(|o| *o == 0) {
            return Ok(None);
        }
        Self::fields(&mut octets.as_slice())
            .ok_or(LogError::Field)?
            .map(Some)
    }

    fn fields(rest: &mut &[u8]) -> Option<Result<Self, LogError>> {
        let [stored, flags] = take(rest)?;
        if let Err(e) = version(stored) {
            return Some(Err(e));
        }
        take_zeros::<2>(rest)?;
        let octets = take_u32(rest)?;
        let (first, last) = (take_u64(rest)?, take_u64(rest)?);
        let dates = (
            i64::from_be_bytes(take(rest)?),
            i64::from_be_bytes(take(rest)?),
        );
        let id = ObjectId::from_octets(take(rest)?);
        take_zeros::<8>(rest)?;
        let (dates, undated) = match flags {
            // Without a date, every entry is without one.
            2 if dates == (0, 0) => (None, true),
            1 | 3 => (Some(dates), flags == 3),
            _ => return None,
        };
        let sound = first != 0 && first <= last && octets != 0 && octets <= SEGMENT;
        sound.then_some(Ok(Self {
            id,
            octets,
            first,
            last,
            dates,
            undated,
        }))
    }

    /// A segment with its first entry, or with one more.
    pub(crate) fn with(this: Option<&Self>, id: ObjectId, entry: &Added) -> Self {
        let (first, octets) = this.map_or((entry.number, 0), |s| (s.first, s.octets));
        let dates = this.and_then(|s| s.dates);
        Self {
            id,
            octets: octets + entry.len,
            first,
            last: entry.number,
            dates: match entry.date {
                Some(date) => Some((dates.map_or(date, |(first, _)| first), date)),
                None => dates,
            },
            undated: entry.date.is_none(),
        }
    }
}

/// What the table of segments keeps of a new entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Added {
    pub number: u64,
    /// The entry's length, within a segment's.
    pub len: u32,
    /// In seconds since 1970, unless it is before the log's latest date.
    pub date: Option<i64>,
}
