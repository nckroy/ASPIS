// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The places of a disk's partition: which copy lies where, which place the
//! next one takes, and how a copy gets from the region to the disk so that a
//! reset or a power cut at any moment leaves whole copies alone.

use crate::copy::Room;
use crate::medium::{Failed, Medium, Place};
use crate::page;
use crate::types::CrashHead;
use crate::{MAX_SEQUENCE, Name, PAGE, PIECE, PLACE_LEN, PLACES};

/// The most copies of one server that a disk keeps, over all boots.
pub const OF_ONE_SERVER: usize = 2;
/// The most copies of one server that a boot makes.
pub const IN_ONE_BOOT: u8 = 2;
/// How long a copy is kept, in seconds: 30 days.
pub const KEPT_S: i64 = 30 * 24 * 60 * 60;
const _: () = assert!(KEPT_S == 2_592_000);

/// What a head says that matters for the places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The copy's sequence number.
    pub sequence: u64,
    /// The server that it is of.
    pub server: Name,
    /// When it was made, in seconds since 1970, if the node knew the time.
    pub made: Option<i64>,
    /// The hash in the head's page.
    pub head: [u8; 32],
}

impl Entry {
    fn of(head: &CrashHead<'_>, page: &[u8; PAGE]) -> Option<Self> {
        Some(Self {
            sequence: head.sequence,
            server: Name::new(&head.server)?,
            made: head.time.as_ref().map(|time| time.seconds),
            head: page::digest(page),
        })
    }
}

/// What a place has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// No head, or a damaged one, whose copy can't be opened.
    Empty,
    /// A head that a later version wrote. It is left alone for as long as
    /// there is another place.
    Unknown,
    /// A copy.
    Copy(Entry),
}

impl Found {
    fn of(page: &[u8; PAGE]) -> Self {
        match page::read(page) {
            Ok(Some(head)) => Entry::of(&head, page).map_or(Found::Empty, Found::Copy),
            Ok(None) | Err(page::PageError::Damaged) => Found::Empty,
            Err(page::PageError::Format(_) | page::PageError::Method(_)) => Found::Unknown,
        }
    }
}

/// What was read in the 16 places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Places([Found; PLACES]);

impl Places {
    /// Of a node whose disk isn't there, or not yet.
    pub const NONE: Self = Self([Found::Empty; PLACES]);

    /// Reads each place's head.
    pub fn read<M: Medium + ?Sized>(disk: &mut M, room: &mut Room) -> Result<Self, Failed> {
        let mut found = Self::NONE;
        for (index, to) in found.0.iter_mut().enumerate() {
            let mut place = Place::of_disk(disk, index).ok_or(Failed)?;
            place.read(0, &mut room.page)?;
            *to = Found::of(&room.page);
        }
        Ok(found)
    }

    /// What each place has, in the disk's order.
    pub fn found(&self) -> &[Found; PLACES] {
        &self.0
    }

    /// The copies, each with its place.
    pub fn copies(&self) -> impl Iterator<Item = (usize, &Entry)> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(at, found)| match found {
                Found::Copy(entry) => Some((at, entry)),
                _ => None,
            })
    }

    /// The next copy's number: one more than the highest on the disk, from 1
    /// on.
    ///
    /// If somebody wrote the highest number there is onto the disk, it is used
    /// again: the copies keep coming, and the place alone tells the older one.
    pub fn next_sequence(&self) -> u64 {
        self.copies()
            .map(|(_, entry)| entry.sequence)
            .max()
            .map_or(1, |highest| highest.saturating_add(1).min(MAX_SEQUENCE))
    }

    /// Where the copy with this head lies.
    pub fn place_of(&self, head: &[u8; 32]) -> Option<usize> {
        self.copies()
            .find_map(|(at, entry)| (entry.head == *head).then_some(at))
    }

    /// The oldest of the copies that `which` names: the one with the lowest
    /// number, and among equals the one in the lower place.
    fn oldest(&self, which: impl Fn(&Entry) -> bool) -> Option<usize> {
        self.copies()
            .filter(|(_, entry)| which(entry))
            .min_by_key(|(at, entry)| (entry.sequence, *at))
            .map(|(at, _)| at)
    }

    fn count(&self, server: &Name) -> usize {
        self.copies()
            .filter(|(_, entry)| entry.server == *server)
            .count()
    }

    /// Which place the next copy of `server` takes, the first that fits:
    ///
    /// 1. If the server has two copies or more, the oldest of them. So a
    ///    server never gets a third one, however many places are empty.
    /// 2. An empty place, the lowest.
    /// 3. The oldest copy of a server that has two or more.
    /// 4. The oldest of all.
    /// 5. If a later version wrote everything there is, the first place.
    pub fn choose(&self, server: &Name) -> usize {
        let has_two = |server: &Name| self.count(server) >= OF_ONE_SERVER;
        let own = has_two(server)
            .then(|| self.oldest(|entry| entry.server == *server))
            .flatten();
        own.or_else(|| self.0.iter().position(|found| *found == Found::Empty))
            .or_else(|| self.oldest(|entry| has_two(&entry.server)))
            .or_else(|| self.oldest(|_| true))
            .unwrap_or(0)
    }
}

/// How often each server was copied in this boot. The copies of an attempt
/// that was given up count too, since each costs the node time.
///
/// Whoever asks for the copies keeps it: a copier that was restarted would
/// begin again.
#[derive(Clone, Debug)]
pub struct ThisBoot([(Option<Name>, u8); SERVERS]);

/// The most servers that a boot manifest names.
const SERVERS: usize = 32;

impl ThisBoot {
    /// A boot in which nothing has crashed.
    pub const fn new() -> Self {
        Self([(None, 0); SERVERS])
    }

    /// Counts a copy of `server` that is about to begin, and says whether it
    /// may.
    pub fn begin(&mut self, server: &Name) -> bool {
        let slot = self
            .0
            .iter()
            .position(|(name, _)| *name == Some(*server))
            .or_else(|| self.0.iter().position(|(name, _)| name.is_none()));
        let Some((name, count)) = slot.and_then(|slot| self.0.get_mut(slot)) else {
            // More servers than a manifest can name.
            return false;
        };
        *name = Some(*server);
        if *count >= IN_ONE_BOOT {
            return false;
        }
        *count = count.saturating_add(1);
        true
    }
}

impl Default for ThisBoot {
    fn default() -> Self {
        Self::new()
    }
}

/// The copy that waits in the region, if there is a whole one: its head can be
/// read, and its body has the hash in the head.
///
/// The region keeps its first copy until that is on the disk, so ask this
/// before [`crate::copy()`].
pub fn waiting<R: Medium + ?Sized>(
    region: &mut Place<'_, R>,
    room: &mut Room,
) -> Result<Option<Entry>, Failed> {
    Ok(whole(region, room)?.map(|(entry, _)| entry))
}

/// The same, with the body's length. The head's page is in `room` then.
fn whole<R: Medium + ?Sized>(
    region: &mut Place<'_, R>,
    room: &mut Room,
) -> Result<Option<(Entry, u32)>, Failed> {
    let Room { page, buffers, .. } = room;
    let [buffer, ..] = buffers;
    region.read(0, page)?;
    let Ok(Some(head)) = page::read(page) else {
        return Ok(None);
    };
    if region.body_hash(head.body_length, buffer)? != page::array(&head.body_hash) {
        return Ok(None);
    }
    Ok(Entry::of(&head, page).map(|entry| (entry, head.body_length)))
}

/// What became of the region's copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// There was none, or not a whole one. The region is free.
    Nothing,
    /// It is on the disk, in this place, and the region is free.
    At(usize),
    /// It was on the disk already: the last start ended between the two. The
    /// region is free.
    Already(usize),
}

/// Writes the region's copy to the disk, and then frees the region.
///
/// The order is: the chosen place's head is cleared, the body written, then
/// the head, with a flush after each, and only then is the region's head
/// cleared. So wherever this ends, a place has a head only if its body is
/// whole, and the copy is on the disk or in the region:
///
/// | It ends | On the disk | In the region |
/// |---|---|---|
/// | before the place's head is gone | every older copy | the copy |
/// | before the new head is there | every older copy but the one that lay there | the copy |
/// | before the region's head is gone | the new copy | the same copy, which the next call drops |
///
/// If it fails, call it again, once the disk is there: it looks at the disk
/// anew each time.
pub fn store<R, D>(
    region: &mut Place<'_, R>,
    disk: &mut D,
    room: &mut Room,
) -> Result<Stored, Failed>
where
    R: Medium + ?Sized,
    D: Medium + ?Sized,
{
    let places = Places::read(disk, room)?;
    let Some((entry, length)) = whole(region, room)? else {
        region.clear()?;
        return Ok(Stored::Nothing);
    };
    if let Some(at) = places.place_of(&entry.head) {
        region.clear()?;
        return Ok(Stored::Already(at));
    }
    let at = places.choose(&entry.server);
    let mut place = Place::of_disk(disk, at).ok_or(Failed)?;
    place.clear()?;
    transfer(region, &mut place, length, room)?;
    place.flush()?;
    place.write(0, &room.page)?;
    place.flush()?;
    region.clear()?;
    Ok(Stored::At(at))
}

/// Copies a body in whole pages, with zeros behind its end.
fn transfer<R, D>(
    from: &mut Place<'_, R>,
    to: &mut Place<'_, D>,
    length: u32,
    room: &mut Room,
) -> Result<(), Failed>
where
    R: Medium + ?Sized,
    D: Medium + ?Sized,
{
    let [buffer, second, _] = &mut room.buffers;
    let mut at = crate::BODY_AT;
    from.body(length, buffer, |octets| {
        let pages = octets.len().div_ceil(PAGE).saturating_mul(PAGE);
        let out = second.get_mut(..pages).ok_or(Failed)?;
        out.fill(0);
        out.get_mut(..octets.len())
            .ok_or(Failed)?
            .copy_from_slice(octets);
        to.write(at, out)?;
        at = u64::try_from(pages)
            .ok()
            .and_then(|pages| at.checked_add(pages))
            .ok_or(Failed)?;
        Ok(())
    })
}

/// Erases every copy that was made 30 days ago or longer, and says how many
/// they were. `now` is in seconds since 1970, from a trusted clock: without
/// one, don't call this.
///
/// A copy without a time stays, and so does one from the future: the clock may
/// have been wrong, and an erased copy can't come back. So does one whose age
/// no `i64` holds, since no clock gave such a time.
pub fn expire<D: Medium + ?Sized>(
    disk: &mut D,
    now: i64,
    room: &mut Room,
) -> Result<usize, Failed> {
    let places = Places::read(disk, room)?;
    let mut erased = 0usize;
    for (at, entry) in places.copies() {
        let age = entry.made.and_then(|made| now.checked_sub(made));
        if age.is_some_and(|age| age >= KEPT_S) {
            erase(disk, at, room)?;
            erased = erased.saturating_add(1);
        }
    }
    Ok(erased)
}

/// Writes zeros over a whole place: its head first, so that no part of a copy
/// is ever left under a head.
pub fn erase<D: Medium + ?Sized>(
    disk: &mut D,
    index: usize,
    room: &mut Room,
) -> Result<(), Failed> {
    let mut place = Place::of_disk(disk, index).ok_or(Failed)?;
    place.clear()?;
    let [zeros, ..] = &mut room.buffers;
    let zeros = zeros.get_mut(..PIECE).ok_or(Failed)?;
    zeros.fill(0);
    // One page less than the pieces' octets make up, since the head's page was
    // first: the last write is shorter.
    let mut at = crate::BODY_AT;
    while at < PLACE_LEN {
        let left = usize::try_from(PLACE_LEN.saturating_sub(at)).map_err(|_| Failed)?;
        let now = zeros.get(..left.min(PIECE)).ok_or(Failed)?;
        place.write(at, now)?;
        at = at.checked_add(PIECE as u64).ok_or(Failed)?;
    }
    place.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn name(n: usize) -> Name {
        Name::new(&format!("server-{n}")).unwrap()
    }

    /// Places with the copies `(server, sequence)`, and empty ones behind.
    fn places(copies: &[(usize, u64)]) -> Places {
        let mut places = Places::NONE;
        for (to, (n, sequence)) in places.0.iter_mut().zip(copies) {
            *to = Found::Copy(Entry {
                sequence: *sequence,
                server: name(*n),
                made: None,
                head: [0; 32],
            });
        }
        places
    }

    #[test]
    fn the_choice_of_a_place() {
        // Empty: the first. One of its own: beside it.
        assert_eq!(places(&[]).choose(&name(1)), 0);
        assert_eq!(places(&[(1, 9)]).choose(&name(1)), 1);
        // Two of its own: the older, although places are empty, wherever it
        // lies. Among equals the lower. Of three the oldest.
        assert_eq!(places(&[(1, 9), (1, 8)]).choose(&name(1)), 1);
        assert_eq!(places(&[(2, 1), (1, 8), (1, 8)]).choose(&name(1)), 1);
        assert_eq!(places(&[(1, 9), (1, 7), (1, 8)]).choose(&name(1)), 1);

        // Full. Sixteen servers with one copy each: the oldest of all.
        let mut full: Vec<_> = (0..PLACES).map(|n| (n, 100 - n as u64)).collect();
        assert_eq!(places(&full).choose(&name(99)), 15);
        // A server with one of them takes the oldest of all too.
        assert_eq!(places(&full).choose(&name(3)), 15);
        // One has two: the older of those, though others are older still.
        full[4] = (7, 1000);
        full[7] = (7, 999);
        assert_eq!(places(&full).choose(&name(99)), 7);
        // Unless the server itself has two.
        full[1] = (0, 5000);
        full[0] = (0, 5001);
        assert_eq!(places(&full).choose(&name(0)), 1);
    }

    #[test]
    fn what_a_later_version_wrote_goes_last() {
        let mut some = places(&[(1, 5), (2, 6)]);
        for found in &mut some.0[2..] {
            *found = Found::Unknown;
        }
        assert_eq!(some.choose(&name(3)), 0);
        assert_eq!(Places([Found::Unknown; PLACES]).choose(&name(3)), 0);
        some.0[9] = Found::Empty;
        assert_eq!(some.choose(&name(3)), 9);
    }

    #[test]
    fn the_next_number() {
        assert_eq!(places(&[]).next_sequence(), 1);
        assert_eq!(places(&[(1, 5), (2, 4)]).next_sequence(), 6);
        assert_eq!(places(&[(1, MAX_SEQUENCE)]).next_sequence(), MAX_SEQUENCE);
    }

    #[test]
    fn two_copies_of_a_server_a_boot() {
        let mut boot = ThisBoot::new();
        for n in 0..SERVERS {
            assert!(boot.begin(&name(n)));
        }
        for n in 0..SERVERS {
            assert!(boot.begin(&name(n)) && !boot.begin(&name(n)));
            assert!(!boot.begin(&name(n)));
        }
        assert!(!boot.begin(&name(SERVERS)));
        assert!(ThisBoot::new().begin(&name(0)));
    }
}
