// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The files as one turn sees them: page by page, with a look at the clock
//! before each; the room that a set may take; and the log's newest entry.

use alloc::{string::String, vec, vec::Vec};

use aspis_object_id::ObjectId;
use aspis_tree::{
    Addr, Found, Key, Link, Node, Nodes, ReadNodes, RecordRef,
    hash::{self, AuditPart, audit_part},
    record::{self, Entry},
    root::Date,
};

use crate::{
    bitmap::Bitmap,
    limits::*,
    log::{self, Added, HEAD, Head, Salt, Segment, link_after},
    state::{Extent, PUBLIC_FILES, Point, Realm, State},
    trust::Settings,
    world::{File, StoreError, Time, World},
};

/// Why a turn's work on the files stops.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Trouble {
    /// The turn's first part is over.
    Late,
    /// The storage server refused or didn't answer.
    Storage,
    /// The volume is full, or the tree is.
    Full,
    /// The set would change too many pages.
    Spread,
    /// The log is full.
    LogFull,
    /// A file isn't what it must be, and where.
    Damaged(&'static str),
}

impl From<StoreError> for Trouble {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Refused | StoreError::Unknown => Self::Storage,
            StoreError::Full => Self::Full,
        }
    }
}

/// The sizes of the files that are open, in octets.
#[derive(Clone, Default, Debug)]
pub(crate) struct Sizes {
    pub nodes: u64,
    pub records: u64,
    pub links: u64,
    pub public: u64,
    /// The state under another authority, while it is moved.
    pub former: u64,
    /// The segment that takes the next entry.
    pub current: Option<(u8, u64)>,
    /// An older one, which somebody reads.
    pub older: Option<(u8, u64)>,
    /// Segments that nobody needs open any more. They are closed in a turn of
    /// their own.
    pub leaving: Vec<u8>,
}

impl Sizes {
    fn of(&mut self, file: File) -> Option<&mut u64> {
        let named = |s: &Option<(u8, u64)>, row| s.is_some_and(|(r, _)| r == row);
        match file {
            File::State => None,
            File::Former => Some(&mut self.former),
            File::Nodes => Some(&mut self.nodes),
            File::Records => Some(&mut self.records),
            File::Links => Some(&mut self.links),
            File::Public => Some(&mut self.public),
            File::Segment(row) if named(&self.current, row) => {
                self.current.as_mut().map(|(_, size)| size)
            }
            File::Segment(row) if named(&self.older, row) => {
                self.older.as_mut().map(|(_, size)| size)
            }
            File::Segment(_) => None,
        }
    }

    /// A segment that is deleted, and so closed.
    pub fn forget(&mut self, row: u8) {
        self.older = self.older.filter(|(older, _)| *older != row);
        self.leaving.retain(|leaving| *leaving != row);
    }
}

/// The files, for one turn.
pub(crate) struct Disk<'a, W> {
    pub w: &'a mut W,
    pub turn: Turn,
    pub sizes: &'a mut Sizes,
    /// Whether something was written, or asked for, that isn't committed.
    pub dirty: &'a mut bool,
    /// How many nodes were read.
    pub reads: u32,
}

impl<W: World> Disk<'_, W> {
    /// Looks at the clock.
    pub fn look(&mut self) -> Result<Time, Trouble> {
        let now = self.w.now();
        if self.turn.is_late(now) {
            return Err(Trouble::Late);
        }
        Ok(now)
    }

    /// By when a call to the storage server must return.
    pub fn until(&mut self) -> Result<Time, Trouble> {
        let now = self.look()?;
        Ok(self.turn.call(now, STORAGE_LIMIT))
    }

    fn within(&mut self, file: File, at: u64, len: usize) -> Result<(), Trouble> {
        let size = match file {
            File::State => crate::state::LEN,
            _ => self.sizes.of(file).map_or(0, |size| *size),
        };
        let end = at.checked_add(len as u64);
        if end.is_none_or(|end| end > size) {
            return Err(Trouble::Damaged("a place past a file's end"));
        }
        Ok(())
    }

    /// Reads octets, a page at a time.
    pub fn get(&mut self, file: File, at: u64, out: &mut [u8]) -> Result<(), Trouble> {
        self.within(file, at, out.len())?;
        let mut at = at;
        let mut rest = out;
        while !rest.is_empty() {
            let (part, later) = rest.split_at_mut(in_page(at).min(rest.len()));
            self.look()?;
            self.w.read(file, at, part);
            at += part.len() as u64;
            rest = later;
        }
        Ok(())
    }

    /// Reads `N` octets.
    pub fn array<const N: usize>(&mut self, file: File, at: u64) -> Result<[u8; N], Trouble> {
        let mut out = [0; N];
        self.get(file, at, &mut out)?;
        Ok(out)
    }

    /// Writes octets, a page at a time.
    pub fn put(&mut self, file: File, at: u64, octets: &[u8]) -> Result<(), Trouble> {
        self.within(file, at, octets.len())?;
        let mut at = at;
        let mut rest = octets;
        while !rest.is_empty() {
            let (part, later) = rest.split_at(in_page(at).min(rest.len()));
            self.look()?;
            *self.dirty = true;
            self.w.write(file, at, part);
            at += part.len() as u64;
            rest = later;
        }
        Ok(())
    }

    /// Makes a file at least `len` octets long, in steps of `step`, up to
    /// `most`.
    fn grow(&mut self, file: File, len: u64, step: u64, most: u64) -> Result<(), Trouble> {
        let size = self.sizes.of(file).map_or(0, |size| *size);
        if len <= size {
            return Ok(());
        }
        if len > most {
            return Err(Trouble::Full);
        }
        let new = len.div_ceil(step).saturating_mul(step).min(most);
        let until = self.until()?;
        *self.dirty = true;
        self.w.resize(file, new, until)?;
        if let Some(size) = self.sizes.of(file) {
            *size = new;
        }
        Ok(())
    }

    // ---- Records --------------------------------------------------------

    /// The octets behind a leaf, if they are the ones that it names.
    pub fn record(&mut self, record: &RecordRef) -> Result<Vec<u8>, Trouble> {
        const WHERE: Trouble = Trouble::Damaged("a record");
        if record.len as usize > aspis_tree::RECORD_MAX || record.at.0 >= UNITS.into() {
            return Err(WHERE);
        }
        let mut octets = vec![0; record.len as usize];
        self.get(File::Records, record.at.0 * u64::from(UNIT), &mut octets)?;
        if hash::record(&octets) != record.hash {
            return Err(WHERE);
        }
        Ok(octets)
    }

    /// Finds room for records of these lengths, marks it as used, and gives
    /// each one's unit. `kept` units stay free.
    ///
    /// They go into one run if there is one, so that few pages change. Else
    /// each goes into the first run that is long enough.
    pub fn place_records(
        &mut self,
        used: &mut Bitmap,
        lens: &[u32],
        kept: u32,
    ) -> Result<Vec<u32>, Trouble> {
        let units: Vec<u32> = lens.iter().map(|len| units(*len)).collect();
        let total: u32 = units.iter().sum();
        if total == 0 {
            return Ok(Vec::new());
        }
        if used.used().saturating_add(total) > UNITS - kept {
            return Err(Trouble::Full);
        }
        let mut places = Vec::with_capacity(units.len());
        if let Some(mut at) = used.run(total) {
            for units in &units {
                places.push(at);
                at += units;
            }
        } else {
            let mut free = used.clone();
            let mut pages = Vec::new();
            for units in &units {
                let at = free.run(*units).ok_or(Trouble::Full)?;
                (at..at + units).for_each(|unit| {
                    free.set(unit, true);
                    pages.push(unit * UNIT / PAGE as u32);
                });
                places.push(at);
            }
            pages.sort_unstable();
            pages.dedup();
            if pages.len() > RECORD_PAGES as usize {
                return Err(Trouble::Spread);
            }
        }
        for (at, units) in places.iter().zip(&units) {
            (*at..at + units).for_each(|unit| {
                used.set(unit, true);
            });
        }
        let unit = u64::from(UNIT);
        let step = u64::from(UNITS_GROW) * unit;
        let len = u64::from(used.end()) * unit;
        self.grow(File::Records, len, step, u64::from(UNITS) * unit)?;
        Ok(places)
    }

    // ---- The public files -----------------------------------------------

    /// The octets of a public file, or `None` if there is no such file.
    pub fn public(&mut self, realm: &Realm, kind: u8) -> Result<Option<Vec<u8>>, Trouble> {
        let Some(file) = extent(&realm.files, kind) else {
            return Ok(None);
        };
        let mut octets = vec![0; file.len as usize];
        self.get(File::Public, file.at.into(), &mut octets)?;
        Ok(Some(octets))
    }

    /// Writes public files, each at a place that no file of `old` is in, and
    /// gives where they all are then.
    pub fn place_files(
        &mut self,
        old: &[Extent; PUBLIC_FILES],
        new: &[(u8, &[u8])],
    ) -> Result<[Extent; PUBLIC_FILES], Trouble> {
        const WHERE: Trouble = Trouble::Damaged("a public file's place");
        let mut files = *old;
        for (kind, octets) in new {
            let len = octets.len() as u32;
            let free = |at: &&u32| {
                let end = **at + public_room(*kind);
                !old.iter()
                    .any(|f| f.len != 0 && f.at < end && **at < f.at + f.len)
            };
            let at = *public_places(*kind).iter().find(free).ok_or(WHERE)?;
            let file = usize::from(*kind).checked_sub(1);
            let file = file.and_then(|i| files.get_mut(i)).ok_or(WHERE)?;
            *file = Extent { at, len };
            let end = u64::from(at) + u64::from(len);
            self.grow(File::Public, end, PAGE as u64, PUBLIC.into())?;
            self.put(File::Public, at.into(), octets)?;
        }
        Ok(files)
    }

    /// What the realm's own record says.
    pub fn settings(&mut self, realm: &Realm) -> Result<Settings, Trouble> {
        const WHERE: Trouble = Trouble::Damaged("the realm's record");
        let path = Key::Realm.path();
        let found = aspis_tree::get(self, realm.top, &path).map_err(crate::rules::trouble)?;
        let Found::Present(record) = found else {
            return Err(WHERE);
        };
        settings(&self.record(&record)?).ok_or(WHERE)
    }

    // ---- The log --------------------------------------------------------

    /// The stored link with this number, if it is that link.
    pub fn link(&mut self, number: u64) -> Result<log::Link, Trouble> {
        const WHERE: Trouble = Trouble::Damaged("a link");
        let slot = number.checked_sub(1).ok_or(WHERE)? % LINKS;
        let octets = self.array(File::Links, slot * log::Link::LEN as u64)?;
        let link = log::Link::decode(&octets).map_err(|_| WHERE)?;
        if link.number == number {
            Ok(link)
        } else {
            Err(WHERE)
        }
    }

    /// Writes an entry and its link, and says so in the state. Past the usual
    /// part of the log it takes the room of this share.
    pub fn append(
        &mut self,
        state: &mut State,
        new: &NewEntry<'_>,
        share: Share,
    ) -> Result<Point, Trouble> {
        const LEN: Trouble = Trouble::Damaged("an entry's length");
        let newest = state.realm.map_or(Point::NONE, |r| r.newest);
        let number = newest.number.checked_add(1).ok_or(Trouble::LogFull)?;
        let len = HEAD + new.what.len() + new.who.len();
        let len = u32::try_from(len).map_err(|_| LEN)?;
        state.take_room(share, len).ok_or(Trouble::LogFull)?;
        // The clock was set back, or was ahead before. The next entry with a
        // date that isn't older says enough of this one's age.
        let latest = state.latest_date();
        let date = new.date.map(|d| d.seconds());
        let date = date.filter(|date| latest.is_none_or(|latest| *date >= latest));
        let (row, at, id) = self.room_in_segment(state, len, date, new)?;
        let head = Head {
            kind: new.kind,
            number,
            what_len: u32::try_from(new.what.len()).map_err(|_| LEN)?,
            who_len: u16::try_from(new.who.len()).map_err(|_| LEN)?,
            what_salt: new.salts.0,
            who_salt: new.salts.1,
        };
        let file = File::Segment(row);
        let mut to = u64::from(at);
        for part in [&head.encode()[..], new.what, new.who] {
            self.put(file, to, part)?;
            to += part.len() as u64;
        }
        let what = audit_part(AuditPart::What, &new.salts.0, new.what);
        let who = audit_part(AuditPart::Who, &new.salts.1, new.who);
        let link = link_after(new.kind, number, &newest.hash, &what, &who).ok_or(LEN)?;
        let stored = log::Link {
            kind: new.kind,
            number,
            epoch: new.epoch,
            at,
            what_len: head.what_len,
            who_len: head.who_len,
            what,
            who,
            link,
        };
        let slot = (number - 1) % LINKS;
        let size = log::Link::LEN as u64;
        self.grow(
            File::Links,
            (slot + 1) * size,
            LINKS_GROW * size,
            LINKS * size,
        )?;
        self.put(File::Links, slot * size, &stored.encode())?;
        if let Some(segment) = state.segments.get_mut(usize::from(row)) {
            let added = Added { number, len, date };
            *segment = Some(Segment::with(segment.as_ref(), id, &added));
        }
        Ok(Point { number, hash: link })
    }

    /// Where an entry of this length goes: the row of its segment, the place
    /// in it, and the segment's ID.
    fn room_in_segment(
        &mut self,
        state: &State,
        len: u32,
        date: Option<i64>,
        new: &NewEntry<'_>,
    ) -> Result<(u8, u32, ObjectId), Trouble> {
        let (step, most) = (u64::from(SEGMENT_GROW), u64::from(SEGMENT));
        let rows = (0..).zip(&state.segments);
        let mut free = rows.filter(|(row, s)| s.is_none() && Some(*row) != new.erased);
        if let Some((row, s)) = state.current() {
            let old = date
                .zip(s.dates)
                .is_some_and(|(now, (first, _))| now.saturating_sub(first) >= SEGMENT_AGE)
                && free.clone().count() > SEGMENTS_KEPT;
            let end = u64::from(s.octets) + u64::from(len);
            if !old && end <= most {
                self.grow(File::Segment(row), end, step, most)?;
                return Ok((row, s.octets, s.id));
            }
        }
        let (row, _) = free.next().ok_or(Trouble::LogFull)?;
        let size = u64::from(len).div_ceil(step) * step;
        if size > most {
            return Err(Trouble::LogFull);
        }
        let until = self.until()?;
        *self.dirty = true;
        let id = self.w.create(File::Segment(row), new.random, size, until)?;
        // The one before stays open, since a revert may bring it back.
        let before = self.sizes.current.replace((row, size));
        let older = core::mem::replace(&mut self.sizes.older, before);
        self.sizes.leaving.extend(older.map(|(row, _)| row));
        Ok((row, 0, id))
    }

    /// Opens the segment in a row, if it isn't open, and closes the older one
    /// that was.
    pub fn open_segment(&mut self, row: u8, segment: &Segment) -> Result<(), Trouble> {
        let file = File::Segment(row);
        if self.sizes.of(file).is_some() {
            return Ok(());
        }
        if let Some((older, _)) = self.sizes.older {
            let until = self.until()?;
            self.w.close(File::Segment(older), until)?;
            self.sizes.older = None;
        }
        let until = self.until()?;
        let size = self.w.open(file, &segment.id, until)?;
        let size = size
            .filter(|size| *size >= segment.octets.into())
            .ok_or(Trouble::Damaged("a segment"))?;
        self.sizes.older = Some((row, size));
        self.sizes.leaving.retain(|r| *r != row);
        Ok(())
    }
}

/// An entry for the log.
pub(crate) struct NewEntry<'a> {
    pub kind: u8,
    pub what: &'a [u8],
    pub who: &'a [u8],
    pub salts: (Salt, Salt),
    /// The random field of a new segment's ID.
    pub random: [u8; 5],
    pub epoch: u64,
    pub date: Option<Date>,
    /// The row of a segment that the same commit deletes. Its place isn't
    /// free before.
    pub erased: Option<u8>,
}

/// Where a public file of this kind is, if there is one.
pub(crate) fn extent(files: &[Extent; PUBLIC_FILES], kind: u8) -> Option<Extent> {
    let file = usize::from(kind).checked_sub(1).and_then(|i| files.get(i));
    file.copied().filter(|f| f.len != 0)
}

/// What a realm's record says, or `None` if it isn't one.
pub(crate) fn settings(octets: &[u8]) -> Option<Settings> {
    match record::decode(octets) {
        Ok(Entry::Realm(realm)) => Some(Settings {
            domain: String::from(&*realm.domain),
            keep_log_days: realm.keep_log_days,
        }),
        _ => None,
    }
}

/// How many octets lie between a place and the end of its page.
fn in_page(at: u64) -> usize {
    PAGE - (at % PAGE as u64) as usize
}

/// Frees the units of a record that no newer tree has.
pub(crate) fn free_record(used: &mut Bitmap, record: &RecordRef) -> Result<(), Trouble> {
    let first = u32::try_from(record.at.0).unwrap_or(UNITS);
    for unit in first..first.saturating_add(units(record.len)) {
        if !used.set(unit, false) {
            return Err(Trouble::Damaged("a free unit in use"));
        }
    }
    Ok(())
}

/// How many units a record of this length takes.
pub(crate) const fn units(len: u32) -> u32 {
    len.div_ceil(UNIT)
}

/// The slot of a node's address.
fn slot(at: Addr) -> Option<u32> {
    u32::try_from(at.0).ok().filter(|slot| *slot < NODES)
}

impl<W: World> ReadNodes for Disk<'_, W> {
    type Error = Trouble;

    fn read(&mut self, at: Addr) -> Result<Node, Trouble> {
        const WHERE: Trouble = Trouble::Damaged("a node");
        let slot = slot(at).ok_or(WHERE)?;
        self.reads = self.reads.saturating_add(1);
        let place = u64::from(slot) * Node::STORED_LEN as u64;
        Node::decode(&self.array(File::Nodes, place)?).map_err(|_| WHERE)
    }
}

/// The nodes of a set that is being written.
///
/// **A slot that the set frees stays used until the set is over,** so that
/// nothing which the newest durable tree reaches is ever written over. It is
/// free for a later set.
pub(crate) struct NewNodes<'d, 'a, W> {
    pub disk: &'d mut Disk<'a, W>,
    used: &'d mut Bitmap,
    /// Slots that must stay free.
    kept: u32,
    /// The page that is being filled, and how many there were.
    page: Option<u32>,
    pages: u32,
    freed: Vec<u32>,
    detached: Vec<Link>,
}

impl<'d, 'a, W: World> NewNodes<'d, 'a, W> {
    pub fn new(disk: &'d mut Disk<'a, W>, used: &'d mut Bitmap, kept: u32) -> Self {
        Self {
            disk,
            used,
            kept,
            page: None,
            pages: 0,
            freed: Vec::new(),
            detached: Vec::new(),
        }
    }

    /// Frees what the new tree doesn't use, and gives the branches that a
    /// revocation dropped unread.
    pub fn finish(self) -> Result<Vec<Link>, Trouble> {
        for slot in self.freed {
            if !self.used.set(slot, false) {
                return Err(Trouble::Damaged("a free node in use"));
            }
        }
        Ok(self.detached)
    }

    /// The next free slot: in the page that is being filled, else in the
    /// emptiest one, else in a new part of the file.
    fn next_slot(&mut self) -> Result<u32, Trouble> {
        if self.used.used() >= NODES - self.kept {
            return Err(Trouble::Full);
        }
        let in_page = |page: u32| page * NODES_IN_PAGE..(page + 1) * NODES_IN_PAGE;
        if let Some(slot) = self.page.and_then(|page| self.used.free_in(in_page(page))) {
            return Ok(slot);
        }
        let stored = Node::STORED_LEN as u64;
        let there = |sizes: &Sizes| (sizes.nodes / stored).min(NODES.into()) as u32;
        let mut end = there(self.disk.sizes);
        let mut page = self.used.emptiest(NODES_IN_PAGE, end);
        if page.is_none() {
            let (step, most) = (u64::from(NODES_GROW) * stored, u64::from(NODES) * stored);
            let len = self.disk.sizes.nodes + 1;
            self.disk.grow(File::Nodes, len, step, most)?;
            end = there(self.disk.sizes);
            page = self.used.emptiest(NODES_IN_PAGE, end);
        }
        let page = page.ok_or(Trouble::Full)?;
        if self.pages >= NODE_PAGES {
            return Err(Trouble::Spread);
        }
        self.pages += 1;
        self.page = Some(page);
        self.used.free_in(in_page(page)).ok_or(Trouble::Full)
    }
}

impl<W: World> ReadNodes for NewNodes<'_, '_, W> {
    type Error = Trouble;

    fn read(&mut self, at: Addr) -> Result<Node, Trouble> {
        self.disk.read(at)
    }
}

impl<W: World> Nodes for NewNodes<'_, '_, W> {
    fn add(&mut self, node: &Node) -> Result<Addr, Trouble> {
        let octets = node.encode().map_err(|_| Trouble::Damaged("a new node"))?;
        let slot = self.next_slot()?;
        let place = u64::from(slot) * Node::STORED_LEN as u64;
        self.disk.put(File::Nodes, place, &octets)?;
        self.used.set(slot, true);
        Ok(Addr(slot.into()))
    }

    fn free(&mut self, at: Addr) -> Result<(), Trouble> {
        self.freed.push(slot(at).ok_or(Trouble::Damaged("a node"))?);
        Ok(())
    }

    fn detach(&mut self, subtree: Link) -> Result<(), Trouble> {
        self.detached.push(subtree);
        Ok(())
    }
}
