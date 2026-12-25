// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The state object, `0xf003` under the node's authority: which tree is the
//! newest, what its files have room for, and where the audit log is.
//!
//! It has 128 KiB. This version uses the first 15 pages, and the rest is 0.
//! Integers are big-endian.
//!
//! | Page | What |
//! |---|---|
//! | 0 | The header, 848 octets |
//! | 1 | Which slots of the nodes are used, a bit for each, the first slot's the most significant of the first octet |
//! | 2 | Which units of the records are used |
//! | 3–4 | The segments of the audit log: 64 rows of 80 octets |
//! | 5–14 | The revoked branches that wait to be swept, 40 octets each: hash, address |
//!
//! **The header:**
//!
//! | Offset | Length | Field |
//! |---|---|---|
//! | 0 | 8 | `ASPISAZS`, in ASCII |
//! | 8 | 2 | Format, 1 |
//! | 10 | 1 | 1 no realm, 2 a realm, 3 a realm on a restored disk |
//! | 11 | 5 | 0 |
//! | 16 | 128 | The IDs of the nodes, records, links and public files |
//! | 144 | 128 | The hashes of the two bitmaps, the segments and the branches |
//! | 272 | 4 | How many branches there are, at most 1,024 |
//! | 276 | 4 | 0 |
//! | 280 | 32 | The realm's ID |
//! | 312 | 8 | The number of the newest CRL |
//! | 320 | 32 | SHA3-256 of the accepted tree certificate |
//! | 352 | 1 | 1 if the tree has a top, else 0 |
//! | 353 | 7 | 0 |
//! | 360 | 40 | The top: its hash, its slot |
//! | 400 | 8 | The number of the log's entry that the newest body commits to |
//! | 408 | 40 | The newest link: its number, its hash |
//! | 448 | 40 | The last link that was folded: its number, its hash |
//! | 488 | 64 | For each kind of public file, 1 to 8, where it is and how long it is, 4 octets each |
//! | 552 | 2 | The length of the newest body |
//! | 554 | 205 | The newest root's body (ADR 0084, rule 11), with zeros after it |
//! | 759 | 1 | 0 |
//! | 760 | 56 | How much of its share of the log each has used ([`Share`]): the writers of the four trees, the sweeps, what deletes the expired, and the provider, 4 octets of entries and 4 of links each |
//! | 816 | 32 | The hash of the 816 octets before |
//!
//! With no realm, everything from 272 to 815 is 0. The hashes are SHA3-256 over
//! `aspis.authz.state/1`, an octet for the part, and the part: 0 the header, 1
//! the nodes' bitmap, 2 the records', 3 the 64 rows, 4 the branches that are
//! there.
//!
//! **The generation of the key isn't stored apart:** the newest body has the
//! highest that was ever accepted. **No signature is stored:** the same body
//! signed twice is the same root.
//!
//! The storage server already finds a damaged block. The hashes also find a
//! state that isn't of one piece, and a mistake of this service's.

use alloc::{boxed::Box, vec::Vec};

use aspis_object_id::ObjectId;
use aspis_tree::{Addr, Hash, Link, root::RootBody};

use crate::{
    bitmap::Bitmap,
    limits::{
        CONTENTS, DATE_DRIFT, DAY, FOLD, FOLD_FROM, LINKS, LOG_USUAL, NODES, PAGE, PUBLIC,
        SEGMENTS, SHARES, SWEEPS, Share,
    },
    log::Segment,
    octets::{padded, state_hash, take, take_hash, take_u32, take_u64, take_zeros},
};

/// The object's length in octets.
pub const LEN: u64 = 128 * 1024;
/// The pages that this version uses.
pub const PAGES: usize = 15;
/// The header's length in octets.
pub const HEADER: usize = 848;
/// The length of a stored branch that waits.
const SWEEP: usize = 40;
/// The kinds of public file.
pub const PUBLIC_FILES: usize = 8;

const MAGIC: [u8; 8] = *b"ASPISAZS";
const FORMAT: u16 = 1;
const BODY: usize = aspis_tree::root::BODY_MAX;
/// Where the used shares of the log are in the header.
const SHARES_AT: usize = 760;

const _: () = assert!(SHARES_AT + SHARES * 8 + Hash::LEN == HEADER);
const _: () = assert!(PAGES * PAGE <= LEN as usize);
const _: () = assert!((PAGES - 5) * PAGE == SWEEPS * SWEEP);
const _: () = assert!(SEGMENTS * Segment::LEN <= 2 * PAGE);

/// Why octets aren't a state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StateError {
    /// A format that this version doesn't know.
    Format(u16),
    /// It isn't a state, or it is damaged: what is wrong.
    Damaged(&'static str),
}

/// A link of the audit log by its number. Number 0 stands before the first,
/// and its hash is zeros.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Point {
    /// The number.
    pub number: u64,
    /// The link.
    pub hash: Hash,
}

impl Point {
    /// What stands before the first link.
    pub const NONE: Self = Self {
        number: 0,
        hash: aspis_tree::hash::NO_LINK,
    };

    fn take(rest: &mut &[u8]) -> Option<Self> {
        Some(Self {
            number: take_u64(rest)?,
            hash: take_hash(rest)?,
        })
    }

    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(self.hash.as_octets());
    }

    /// Only number 0 has no hash.
    fn is_sound(&self) -> bool {
        (self.number == 0) == (self.hash == Self::NONE.hash)
    }
}

/// Where a public file is.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Extent {
    /// Its first octet.
    pub at: u32,
    /// Its length, 0 if there is no such file.
    pub len: u32,
}

/// The IDs of the files that are always there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ids {
    /// The tree's nodes.
    pub nodes: ObjectId,
    /// The records.
    pub records: ObjectId,
    /// The links.
    pub links: ObjectId,
    /// The public files.
    pub public: ObjectId,
}

impl Ids {
    fn all(&self) -> [&ObjectId; 4] {
        [&self.nodes, &self.records, &self.links, &self.public]
    }
}

/// What the state says of a realm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Realm {
    /// The disk was restored or copied, and no new key has come since.
    pub restored: bool,
    /// The realm.
    pub id: ObjectId,
    /// The number of the newest CRL.
    pub crl_number: u64,
    /// The hash of the tree certificate that was accepted.
    pub certificate: [u8; 32],
    /// The tree's top node.
    pub top: Option<Link>,
    /// The newest epoch's body. It never changes once it is stored.
    pub body: RootBody,
    /// The entry that the body commits to. Later ones made no epoch.
    pub body_link: u64,
    /// The newest link.
    pub newest: Point,
    /// The last link that was folded.
    pub folded: Point,
    /// The public files, by their kind less 1.
    pub files: [Extent; PUBLIC_FILES],
}

impl Realm {
    /// What must hold whatever the files say.
    fn check(&self) -> Result<(), &'static str> {
        let need = |right: bool, what| if right { Ok(()) } else { Err(what) };
        need(*self.body.realm() == self.id, "the body's realm")?;
        need(
            self.body.contents().tree == aspis_tree::root(self.top),
            "the tree's top",
        )?;
        need(
            self.top.is_none_or(|t| t.at.0 < u64::from(NODES)),
            "the top's slot",
        )?;
        need(
            self.newest.is_sound() && self.folded.is_sound(),
            "a link's number",
        )?;
        // The entry that made the newest epoch, and every one after it, is
        // still there: at most what lies before it is folded.
        need(
            self.folded.number < self.body_link && self.body_link <= self.newest.number,
            "the log's numbers",
        )?;
        need(
            self.body_link != self.newest.number || self.body.contents().audit == self.newest.hash,
            "the log's newest link",
        )?;
        need(
            self.files.iter().all(|f| {
                (f.len != 0 || f.at == 0)
                    && f.at.checked_add(f.len).is_some_and(|end| end <= PUBLIC)
            }),
            "the public files",
        )
    }
}

/// How much of a share of the log is used.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Used {
    /// The octets of entries.
    pub contents: u32,
    /// Links.
    pub links: u32,
}

/// The header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// The files' IDs.
    pub ids: Ids,
    /// The realm, if there is one.
    pub realm: Option<Realm>,
    /// The hashes of the nodes' bitmap, the records', the segments and the
    /// branches.
    pub parts: [Hash; 4],
    /// How many branches wait.
    pub sweeps: u32,
    /// How much of the shares of the log is used.
    pub shares: [Used; SHARES],
}

impl Header {
    /// Its stored form.
    pub fn encode(&self) -> [u8; HEADER] {
        let mut out = Vec::with_capacity(HEADER);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT.to_be_bytes());
        out.push(match &self.realm {
            None => 1,
            Some(realm) if !realm.restored => 2,
            Some(_) => 3,
        });
        out.extend_from_slice(&[0; 5]);
        for id in self.ids.all() {
            out.extend_from_slice(id.as_octets());
        }
        for part in &self.parts {
            out.extend_from_slice(part.as_octets());
        }
        out.extend_from_slice(&self.sweeps.to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        if let Some(realm) = &self.realm {
            out.extend_from_slice(realm.id.as_octets());
            out.extend_from_slice(&realm.crl_number.to_be_bytes());
            out.extend_from_slice(&realm.certificate);
            out.push(realm.top.is_some().into());
            out.extend_from_slice(&[0; 7]);
            let (hash, at) = realm
                .top
                .map_or(([0; 32], 0), |t| (t.hash.octets(), t.at.0));
            out.extend_from_slice(&hash);
            out.extend_from_slice(&at.to_be_bytes());
            out.extend_from_slice(&realm.body_link.to_be_bytes());
            realm.newest.put(&mut out);
            realm.folded.put(&mut out);
            for file in &realm.files {
                out.extend_from_slice(&file.at.to_be_bytes());
                out.extend_from_slice(&file.len.to_be_bytes());
            }
            let body = realm.body.octets();
            // 193 or 205.
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            out.resize(SHARES_AT, 0);
            for used in &self.shares {
                out.extend_from_slice(&used.contents.to_be_bytes());
                out.extend_from_slice(&used.links.to_be_bytes());
            }
        }
        out.resize(HEADER - Hash::LEN, 0);
        let hash = state_hash(0, &[&out]);
        out.extend_from_slice(hash.as_octets());
        padded(&out)
    }

    /// Reads a header.
    pub fn decode(octets: &[u8; HEADER]) -> Result<Self, StateError> {
        let rest = &mut octets.as_slice();
        // The lengths of the fields add up, so nothing is ever missing.
        let missing = StateError::Damaged("a field");
        if take(rest) != Some(MAGIC) {
            return Err(StateError::Damaged("the magic octets"));
        }
        let format = take(rest).map(u16::from_be_bytes).ok_or(missing)?;
        if format != FORMAT {
            return Err(StateError::Format(format));
        }
        let (covered, hash) = octets.split_last_chunk::<{ Hash::LEN }>().ok_or(missing)?;
        if state_hash(0, &[covered]).as_octets() != hash {
            return Err(StateError::Damaged("the header's hash"));
        }
        let header = Self::fields(rest).ok_or(missing)?;
        if let Some(realm) = &header.realm {
            realm.check().map_err(StateError::Damaged)?;
        }
        Ok(header)
    }

    fn fields(rest: &mut &[u8]) -> Option<Self> {
        let [kind] = take(rest)?;
        take_zeros::<5>(rest)?;
        let mut id = || take(rest).map(ObjectId::from_octets);
        let ids = Ids {
            nodes: id()?,
            records: id()?,
            links: id()?,
            public: id()?,
        };
        let mut part = || take_hash(rest);
        let parts = [part()?, part()?, part()?, part()?];
        let sweeps = take_u32(rest).filter(|n| *n <= SWEEPS as u32)?;
        take_zeros::<4>(rest)?;
        let realm = match kind {
            1 => {
                take_zeros::<{ HEADER - Hash::LEN - 280 }>(rest)?;
                None
            }
            2 | 3 => Some(Self::realm(rest, kind == 3)?),
            _ => return None,
        };
        let mut shares = [Used::default(); SHARES];
        if realm.is_some() {
            for used in &mut shares {
                used.contents = take_u32(rest)?;
                used.links = take_u32(rest)?;
            }
        }
        (realm.is_some() || sweeps == 0).then_some(Self {
            ids,
            realm,
            parts,
            sweeps,
            shares,
        })
    }

    fn realm(rest: &mut &[u8], restored: bool) -> Option<Realm> {
        let id = ObjectId::from_octets(take(rest)?);
        let crl_number = take_u64(rest)?;
        let certificate = take(rest)?;
        let [has_top] = take(rest)?;
        take_zeros::<7>(rest)?;
        let top = link(take(rest)?);
        let top = match has_top {
            0 => (top == link([0; SWEEP])).then_some(None)?,
            1 => Some(top),
            _ => return None,
        };
        let body_link = take_u64(rest)?;
        let newest = Point::take(rest)?;
        let folded = Point::take(rest)?;
        let mut files = [Extent::default(); PUBLIC_FILES];
        for file in &mut files {
            *file = Extent {
                at: take_u32(rest)?,
                len: take_u32(rest)?,
            };
        }
        let len = take(rest).map(u16::from_be_bytes)?;
        let body: [u8; BODY] = take(rest)?;
        take_zeros::<1>(rest)?;
        let (body, after) = body.split_at_checked(len.into())?;
        if after.iter().any(|o| *o != 0) {
            return None;
        }
        Some(Realm {
            restored,
            id,
            crl_number,
            certificate,
            top,
            body: RootBody::decode(body).ok()?,
            body_link,
            newest,
            folded,
            files,
        })
    }
}

/// A stored link: hash, then address.
fn link(octets: [u8; SWEEP]) -> Link {
    let (hash, at) = octets.split_at(Hash::LEN);
    Link {
        hash: Hash::from_octets(padded(hash)),
        at: Addr(u64::from_be_bytes(padded(at))),
    }
}

/// All of the state, in memory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct State {
    /// The files' IDs.
    pub ids: Ids,
    /// The realm, if there is one.
    pub realm: Option<Realm>,
    /// The used slots of the nodes.
    pub nodes: Bitmap,
    /// The used units of the records.
    pub records: Bitmap,
    /// The segments of the log. A row keeps its number while it is used.
    pub segments: [Option<Segment>; SEGMENTS],
    /// The revoked branches that nobody has swept.
    pub sweeps: Vec<Link>,
    /// How much of the shares of the log is used, since it last had room for
    /// usual sets.
    pub shares: [Used; SHARES],
}

impl State {
    /// The state of a node that has no realm.
    pub fn new(ids: Ids) -> Self {
        Self {
            ids,
            realm: None,
            nodes: Bitmap::new(),
            records: Bitmap::new(),
            segments: [None; SEGMENTS],
            sweeps: Vec::new(),
            shares: [Used::default(); SHARES],
        }
    }

    /// The newest epoch that is stored, 0 without a realm.
    pub fn epoch(&self) -> u64 {
        self.realm.map_or(0, |r| r.body.epoch().get())
    }

    /// The segment that takes the next entry: the one with the newest.
    pub fn current(&self) -> Option<(u8, &Segment)> {
        (0..)
            .zip(&self.segments)
            .filter_map(|(row, s)| Some((row, s.as_ref()?)))
            .max_by_key(|(_, s)| s.first)
    }

    /// The segment that has an entry.
    pub fn segment_of(&self, number: u64) -> Option<(u8, &Segment)> {
        (0..)
            .zip(&self.segments)
            .filter_map(|(row, s)| Some((row, s.as_ref()?)))
            .find(|(_, s)| (s.first..=s.last).contains(&number))
    }

    /// The octets of the log's entries in all segments.
    pub fn contents(&self) -> u64 {
        let segments = self.segments.iter().flatten();
        segments.map(|s| u64::from(s.octets)).sum()
    }

    /// Counts a new entry of so many octets against the usual part of the log,
    /// or else against a share of the rest. `None` if there is no room.
    ///
    /// Past the usual part there is never more than what the shares have
    /// used, and what the root's sessions wrote.
    pub(crate) fn take_room(&mut self, share: Share, len: u32) -> Option<()> {
        let links = self.realm.map_or(0, |r| r.newest.number - r.folded.number);
        let contents = self.contents();
        let (new_contents, new_links) = (contents + u64::from(len), links + 1);
        if new_contents > CONTENTS || new_links > LINKS {
            return None;
        }
        // Erasure and folding give the shares back.
        for used in &mut self.shares {
            if contents <= LOG_USUAL.contents {
                used.contents = 0;
            }
            if links <= LOG_USUAL.links {
                used.links = 0;
            }
        }
        let past = (
            new_contents > LOG_USUAL.contents,
            new_links > LOG_USUAL.links,
        );
        if past == (false, false) || share == Share::Root {
            return Some(());
        }
        let used = self.shares.get_mut(share.place()?)?;
        if past.0 {
            used.contents = used.contents.checked_add(len)?;
        }
        if past.1 {
            used.links = used.links.checked_add(1)?;
        }
        let room = share.room();
        let fits = u64::from(used.contents) <= room.contents && u64::from(used.links) <= room.links;
        fits.then_some(())
    }

    /// The latest date of any entry of the log that has one, in seconds since
    /// 1970.
    pub(crate) fn latest_date(&self) -> Option<i64> {
        let dates = self.segments.iter().flatten().filter_map(|s| s.dates);
        dates.map(|(_, last)| last).max()
    }

    /// The log's oldest segment and its row, if its newest entry was made
    /// more than `keep` days before `today`. An entry without a date counts
    /// from the next one that has a date. If there is none yet, nobody knows
    /// how old it is.
    pub(crate) fn old_segment(&self, today: i64, keep: u32) -> Option<(u8, Segment)> {
        let rows = (0..).zip(&self.segments);
        let mut rows: Vec<(u8, &Segment)> = rows
            .filter_map(|(row, s)| Some((row, s.as_ref()?)))
            .collect();
        rows.sort_by_key(|(_, s)| s.first);
        let mut rows = rows.into_iter();
        let (row, oldest) = rows.next()?;
        let date = match oldest.dates {
            Some((_, last)) if !oldest.undated => last,
            _ => rows.find_map(|(_, s)| s.dates)?.0,
        };
        let kept = i64::from(keep) * DAY;
        (today.saturating_sub(date) > kept).then_some((row, *oldest))
    }

    /// Whether the log has dates that can't have come yet.
    pub(crate) fn is_ahead(&self, today: i64) -> bool {
        self.latest_date()
            .is_some_and(|latest| latest.saturating_sub(today) > DATE_DRIFT)
    }

    /// Takes today for each date after it, so that those entries' time counts
    /// from now. Else nothing would ever be old again.
    pub(crate) fn not_ahead(&mut self, today: i64) {
        for segment in self.segments.iter_mut().flatten() {
            segment.dates = segment
                .dates
                .map(|(first, last)| (first.min(today), last.min(today)));
        }
    }

    /// The last link that may be folded in the next commit, if three quarters
    /// of the room for links are used and the entries of some of the oldest
    /// are gone. `erased` is the row of a segment that goes in that commit.
    pub(crate) fn foldable(&self, erased: Option<u8>) -> Option<u64> {
        let realm = self.realm?;
        if realm.newest.number - realm.folded.number < FOLD_FROM {
            return None;
        }
        let rows = (0..).zip(&self.segments);
        let kept = rows.filter(|(row, _)| Some(*row) != erased);
        let first = kept.filter_map(|(_, s)| s.as_ref().map(|s| s.first)).min();
        let gone = first.map_or(realm.newest.number, |first| first.saturating_sub(1));
        let last = gone
            .min(realm.body_link.saturating_sub(1))
            .min(realm.folded.number.saturating_add(FOLD));
        (last > realm.folded.number).then_some(last)
    }

    fn rows(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SEGMENTS * Segment::LEN);
        for segment in &self.segments {
            let row = segment.as_ref().map_or([0; Segment::LEN], Segment::encode);
            out.extend_from_slice(&row);
        }
        out
    }

    fn branches(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.sweeps.len() * SWEEP);
        for link in &self.sweeps {
            out.extend_from_slice(link.hash.as_octets());
            out.extend_from_slice(&link.at.0.to_be_bytes());
        }
        out
    }

    /// Its pages that differ from those of `old`, or all of them.
    pub fn pages(&self, old: Option<&Self>) -> Vec<(u64, Box<[u8; PAGE]>)> {
        let mut out = Vec::new();
        let mut put = |page: u64, new: &[u8], old: Option<&[u8]>| {
            if old.is_none_or(|old| old != new) {
                out.push((page, Box::new(padded(new))));
            }
        };
        let (rows, branches) = (self.rows(), self.branches());
        let (nodes, records) = (self.nodes.octets(), self.records.octets());
        let header = Header {
            ids: self.ids,
            realm: self.realm,
            parts: part_hashes(nodes, records, &rows, &branches),
            // At most `SWEEPS`.
            sweeps: self.sweeps.len() as u32,
            shares: self.shares,
        };
        put(0, &header.encode(), None);
        put(1, nodes, old.map(|o| &o.nodes.octets()[..]));
        put(2, records, old.map(|o| &o.records.octets()[..]));
        for (first, last, new, old) in [
            (3, 5, &rows, old.map(Self::rows)),
            (5, PAGES, &branches, old.map(Self::branches)),
        ] {
            let mut new = new.chunks(PAGE);
            let mut old = old.as_ref().map(|o| o.chunks(PAGE));
            for page in first..last {
                let new = new.next().unwrap_or_default();
                let old = old.as_mut().map(|o| o.next().unwrap_or_default());
                put(page as u64, new, old);
            }
        }
        out
    }

    /// Reads a state from its pages.
    pub fn from_pages(pages: &[[u8; PAGE]]) -> Result<Self, StateError> {
        let missing = StateError::Damaged("a page");
        let page = |n: usize| pages.get(n).ok_or(missing);
        let header = page(0)?.first_chunk().ok_or(missing)?;
        let header = Header::decode(header)?;
        let (nodes, records) = (page(1)?, page(2)?);
        let joined = |first: usize, last: usize, len: usize| -> Result<Vec<u8>, StateError> {
            let mut out = pages.get(first..last).ok_or(missing)?.concat();
            out.truncate(len);
            Ok(out)
        };
        let rows = joined(3, 5, SEGMENTS * Segment::LEN)?;
        let branches = joined(5, PAGES, header.sweeps as usize * SWEEP)?;
        if part_hashes(nodes, records, &rows, &branches) != header.parts {
            return Err(StateError::Damaged("a part's hash"));
        }
        let mut segments = [None; SEGMENTS];
        for (segment, row) in segments.iter_mut().zip(rows.chunks(Segment::LEN)) {
            *segment =
                Segment::decode(&padded(row)).map_err(|_| StateError::Damaged("a segment"))?;
        }
        let state = Self {
            ids: header.ids,
            realm: header.realm,
            nodes: Bitmap::from_octets(nodes),
            records: Bitmap::from_octets(records),
            segments,
            sweeps: branches.chunks(SWEEP).map(|b| link(padded(b))).collect(),
            shares: header.shares,
        };
        state.check().map_err(StateError::Damaged)?;
        Ok(state)
    }

    /// What must hold between the parts.
    fn check(&self) -> Result<(), &'static str> {
        let mut segments: Vec<&Segment> = self.segments.iter().flatten().collect();
        segments.sort_by_key(|s| s.first);
        let in_a_row = segments
            .iter()
            .zip(segments.iter().skip(1))
            .all(|(a, b)| a.last.checked_add(1) == Some(b.first));
        let last = segments.last().map(|s| s.last);
        if !in_a_row || last != self.realm.map(|r| r.newest.number) {
            return Err("the segments' numbers");
        }
        // The links of what a segment still holds are there too.
        let first = segments.first().map(|s| s.first);
        if first.is_some_and(|first| self.realm.is_some_and(|r| first <= r.folded.number)) {
            return Err("a folded entry");
        }
        let top = self.realm.and_then(|r| r.top);
        let used = |link: &Link| {
            u32::try_from(link.at.0).is_ok_and(|at| at < NODES && self.nodes.is_used(at))
        };
        if !self.sweeps.iter().chain(&top).all(used) {
            return Err("a free slot in use");
        }
        if self.realm.is_none() && (self.nodes.used() != 0 || self.records.used() != 0) {
            return Err("a tree without a realm");
        }
        Ok(())
    }
}

fn part_hashes(nodes: &[u8], records: &[u8], rows: &[u8], branches: &[u8]) -> [Hash; 4] {
    [
        state_hash(1, &[nodes]),
        state_hash(2, &[records]),
        state_hash(3, &[rows]),
        state_hash(4, &[branches]),
    ]
}
