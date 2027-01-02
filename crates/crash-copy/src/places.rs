// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The places of eschatology, the partition for copies: which copy lies where,
//! which place the next one takes, how a copy gets from the region to the disk
//! so that a reset or a power cut at any moment leaves whole copies alone, and
//! when a copy is erased.
//!
//! # Which copy is older
//!
//! Every copy goes through the region, one after the other. So the order in
//! which they are stored is the order of their age, and [`store`] writes it
//! into the head's page: a number that is one more than the newest copy's on
//! the disk, from 1 on. The head's own sequence number can't tell the age. A
//! copy that is made before the disk could be read has the number 1, whatever
//! is on the disk.
//!
//! **The numbers go around:** after 2^64 - 1 comes 0. The newest copy is the
//! one with the widest gap behind it. No node comes near the end. But whoever
//! writes the disk once can put any number there, and a highest one with
//! nothing after it would leave the node one useful place for good. This way a
//! copy that was just stored is never the oldest one on the disk.

use crate::copy::Room;
use crate::eschatology::{Eschatology, Seen};
use crate::medium::{Failed, Medium, Place};
use crate::page;
use crate::types::CrashHead;
use crate::{MAX_SEQUENCE, Name, OPENS_A_DISK, PAGE, PIECE, PLACE_LEN, PLACES};

/// The most copies of one server that a disk keeps, over all boots.
pub const OF_ONE_SERVER: usize = 2;
/// The most copies of one server that a boot makes.
pub const IN_ONE_BOOT: u8 = 2;
/// For how many days at the most a copy is kept that opens a whole disk.
pub const DISK_DAYS: u32 = 30;
/// A day in seconds.
const DAY_S: i64 = 24 * 60 * 60;

/// What a head says that matters for the places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The copy's sequence number, which says nothing of its age.
    pub sequence: u64,
    /// Its number in the disk's order: 0 in the region.
    pub order: u64,
    /// The server that it is of.
    pub server: Name,
    /// When it was made, in seconds since 1970, if the node knew the time.
    pub made: Option<i64>,
    /// The hash in the head's page when the copy was made.
    pub head: [u8; 32],
}

impl Entry {
    /// What the partition's head calls the copy by.
    fn short(&self) -> [u8; 16] {
        self.head.first_chunk().copied().unwrap_or_default()
    }

    /// Of a page, its head and its digest.
    fn of(page: &[u8; PAGE], head: &CrashHead<'_>, digest: [u8; 32]) -> Option<Self> {
        Some(Self {
            sequence: head.sequence,
            order: page::order(page),
            server: Name::new(&head.server)?,
            made: head.time.as_ref().map(|time| time.seconds),
            head: digest,
        })
    }
}

/// What a place has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// No head.
    Empty,
    /// A damaged head, whose copy can't be opened. The place is as free as an
    /// empty one, but what is there may still be put right by hand, so
    /// [`expire`] erases it.
    Damaged,
    /// A head that a later version wrote. It is left alone for as long as
    /// there is another place.
    Unknown,
    /// A copy.
    Copy(Entry),
}

impl Found {
    fn of(page: &[u8; PAGE]) -> Self {
        match page::read_with_digest(page) {
            Ok(Some((head, digest))) => {
                Entry::of(page, &head, digest).map_or(Found::Damaged, Found::Copy)
            }
            Ok(None) => Found::Empty,
            Err(page::PageError::Damaged) => Found::Damaged,
            Err(page::PageError::Format(_) | page::PageError::Method(_)) => Found::Unknown,
        }
    }

    fn is_free(&self) -> bool {
        matches!(self, Found::Empty | Found::Damaged)
    }
}

/// What was read in a partition's places.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    found: [Found; PLACES],
    /// How many of them the partition has.
    count: usize,
}

impl Places {
    /// Of a node whose disk isn't there, or not yet.
    pub const NONE: Self = Self {
        found: [Found::Empty; PLACES],
        count: 0,
    };

    /// Reads each place's head.
    pub fn read<M: Medium + ?Sized>(
        disk: &mut Eschatology<'_, M>,
        room: &mut Room,
    ) -> Result<Self, Failed> {
        let mut places = Self {
            count: disk.places(),
            ..Self::NONE
        };
        for (index, to) in places.found.iter_mut().take(places.count).enumerate() {
            let mut place = disk.place(index).ok_or(Failed)?;
            place.read(0, &mut room.page)?;
            *to = Found::of(&room.page);
        }
        Ok(places)
    }

    /// What each place has, in their order on the disk.
    pub fn found(&self) -> &[Found] {
        self.found.get(..self.count).unwrap_or_default()
    }

    /// The copies, each with its place.
    pub fn copies(&self) -> impl Iterator<Item = (usize, &Entry)> {
        self.found()
            .iter()
            .enumerate()
            .filter_map(|(at, found)| match found {
                Found::Copy(entry) => Some((at, entry)),
                _ => None,
            })
    }

    /// The next copy's sequence number: one more than the highest on the disk,
    /// from 1 on. It goes into the copy's keys, beside its random octets. If
    /// somebody wrote the highest number there is onto the disk, it is used
    /// again.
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

    /// The next copy's number in the disk's order: one more than the newest
    /// copy's, or 1 on a disk without any.
    ///
    /// The newest is the one with the widest gap behind it, up to the next
    /// number that is there, all the way around. Among equals it is the one
    /// with the highest number.
    pub fn next_order(&self) -> u64 {
        let orders = || self.copies().map(|(_, entry)| entry.order);
        let gap = |order: u64| {
            let to_others = orders().map(|other| other.wrapping_sub(order));
            to_others.filter(|gap| *gap != 0).min().unwrap_or(u64::MAX)
        };
        orders()
            .max_by_key(|order| (gap(*order), *order))
            .unwrap_or(0)
            .wrapping_add(1)
    }

    /// The oldest of the copies that `which` names: the first behind the
    /// number that comes next, and among equals the one in the lower place.
    fn oldest(&self, which: impl Fn(&Entry) -> bool) -> Option<usize> {
        let next = self.next_order();
        self.copies()
            .filter(|(_, entry)| which(entry))
            .min_by_key(|(at, entry)| (entry.order.wrapping_sub(next), *at))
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
    /// 2. An empty place or one with a damaged head, the lowest.
    /// 3. The oldest copy of a server that has two or more.
    /// 4. The oldest of all.
    /// 5. If a later version wrote everything there is, the first place.
    pub fn choose(&self, server: &Name) -> usize {
        let has_two = |server: &Name| self.count(server) >= OF_ONE_SERVER;
        let own = has_two(server)
            .then(|| self.oldest(|entry| entry.server == *server))
            .flatten();
        own.or_else(|| self.found().iter().position(Found::is_free))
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
    let Ok(Some((head, digest))) = page::read_with_digest(page) else {
        return Ok(None);
    };
    if region.body_hash(head.body_length, buffer)? != page::array(&head.body_hash) {
        return Ok(None);
    }
    Ok(Entry::of(page, &head, digest).map(|entry| (entry, head.body_length)))
}

/// What became of the region's copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// There was none, or not a whole one. The region is free.
    Nothing,
    /// It is on the disk, in this place, and the region is free.
    At(usize),
    /// It was on the disk already: the last call ended between the two. The
    /// region is free.
    Already(usize),
}

/// Writes the region's copy to the disk, and then frees the region.
///
/// The order is: the chosen place's head is cleared, the body written, then
/// the head with its number in the disk's order, with a flush after each, and
/// only then is the region's head cleared. So wherever this ends, a place has a
/// head only if its body is whole, and the copy is on the disk or in the
/// region:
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
    disk: &mut Eschatology<'_, D>,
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
        // What was read may be in the disk's cache alone, if the last call
        // ended with the flush behind the head.
        disk.flush()?;
        region.clear()?;
        return Ok(Stored::Already(at));
    }
    let at = places.choose(&entry.server);
    let mut place = disk.place(at).ok_or(Failed)?;
    place.clear()?;
    transfer(region, &mut place, length, room)?;
    place.flush()?;
    page::set_order(&mut room.page, places.next_order());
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

/// Erases every copy that was kept for long enough, and every place with a
/// damaged head, and says how many they were. `now` is in seconds since 1970,
/// from a trusted clock: without one, don't call this.
///
/// **How long is enough** is what the partition's head says
/// ([`Eschatology::keep_for`]). Without a number there, nothing goes for its
/// age, but for the next point.
///
/// **A copy of the storage server goes after [`DISK_DAYS`] at the most,** in
/// every case, since it opens the whole disk. If it has no time of its own, or
/// one from the future, it counts from the first call of this that saw it. The
/// partition's head keeps that date, which is written before anything is
/// erased. A date there that is later than `now` is no trusted clock's any
/// more, and counts from now on.
///
/// A damaged head doesn't say how old its copy is, or of which server, and
/// nothing here can open it. But one wrong bit is easily put right by hand, so
/// it goes at once.
///
/// Another server's copy without a time stays, and so does one from the future:
/// the clock may have been wrong, and an erased copy can't come back. So does
/// one whose age no `i64` holds, since no clock gave such a time, and so does
/// one of a later format, whose server and time this version can't read.
pub fn expire<D: Medium + ?Sized>(
    disk: &mut Eschatology<'_, D>,
    now: i64,
    room: &mut Room,
) -> Result<usize, Failed> {
    let age = |then: i64| now.checked_sub(then).filter(|age| *age >= 0);
    let places = Places::read(disk, room)?;
    let (at, mut head) = disk.newest(room)?;
    let limit = |days: u32| i64::from(days).saturating_mul(DAY_S);
    let set = head.days.map(limit);

    let mut ends = [false; PLACES];
    let mut seen = [None; PLACES];
    let every = places.found().iter().zip(&head.seen);
    for ((found, was), (ends, seen)) in every.zip(ends.iter_mut().zip(&mut seen)) {
        let entry = match found {
            Found::Copy(entry) => entry,
            Found::Damaged => {
                *ends = true;
                continue;
            }
            Found::Empty | Found::Unknown => continue,
        };
        let own = entry.made.and_then(age);
        if entry.server.as_str() != OPENS_A_DISK {
            *ends = own.zip(set).is_some_and(|(own, set)| own >= set);
            continue;
        }
        let copy = entry.short();
        // It counts on once the copy's own time is past, too.
        *seen = was.filter(|seen| seen.copy == copy && age(seen.first).is_some());
        if own.is_none() && seen.is_none() {
            *seen = Some(Seen { copy, first: now });
        }
        let known = seen.and_then(|seen| age(seen.first));
        let most = limit(DISK_DAYS);
        *ends = own.max(known) >= Some(set.map_or(most, |set| set.min(most)));
    }
    // Dates of copies that are gone are dropped when there is a new one.
    let new = |(seen, was): (&Option<Seen>, _)| seen.is_some() && seen != was;
    if seen.iter().zip(&head.seen).any(new) {
        head.seen = seen;
        disk.write(at, head, room)?;
    }

    let mut erased = 0usize;
    for (at, _) in ends.iter().enumerate().filter(|(_, ends)| **ends) {
        erase(&mut disk.place(at).ok_or(Failed)?, room)?;
        erased = erased.saturating_add(1);
    }
    // What a call before this one wrote may be in the disk's cache alone, if
    // it failed: a date, or a head's zeros.
    disk.flush()?;
    Ok(erased)
}

/// Writes zeros over a whole place: its head first, so that no part of a copy
/// is ever left under a head.
pub fn erase<M: Medium + ?Sized>(place: &mut Place<'_, M>, room: &mut Room) -> Result<(), Failed> {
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

    fn with_room_for(count: usize) -> Places {
        Places {
            count,
            ..Places::NONE
        }
    }

    /// 16 places with the copies `(server, order)`, and empty ones behind. What
    /// the sequence numbers are is nothing to the choice.
    fn places(copies: &[(usize, u64)]) -> Places {
        let mut places = with_room_for(16);
        for (to, (n, order)) in places.found.iter_mut().zip(copies) {
            *to = Found::Copy(Entry {
                sequence: 100u64.wrapping_sub(*order),
                order: *order,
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
        let mut full: Vec<_> = (0..16).map(|n| (n, 100 - n as u64)).collect();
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

    /// The places behind the partition's end are nobody's.
    #[test]
    fn a_partition_has_as_many_places_as_it_has() {
        for count in [1, 16, 63, 64] {
            let mut some = with_room_for(count);
            assert_eq!(some.found().len(), count);
            for at in 0..count {
                assert_eq!(some.choose(&name(99)), at);
                some.found[at] = places(&[(at, 100 - at as u64)]).found[0];
            }
            assert_eq!(some.copies().count(), count);
            assert_eq!(some.choose(&name(99)), count - 1);
        }
    }

    #[test]
    fn what_a_later_version_wrote_goes_last() {
        let mut some = places(&[(1, 5), (2, 6)]);
        for found in &mut some.found[2..] {
            *found = Found::Unknown;
        }
        assert_eq!(some.choose(&name(3)), 0);
        let all = Places {
            found: [Found::Unknown; PLACES],
            count: PLACES,
        };
        assert_eq!(all.choose(&name(3)), 0);
        for free in [Found::Empty, Found::Damaged] {
            some.found[9] = free;
            assert_eq!(some.choose(&name(3)), 9);
        }
    }

    #[test]
    fn the_next_numbers() {
        let sequence = |numbers: &[u64]| {
            let mut places = places(&[(1, 0), (2, 0)]);
            for (found, number) in places.found.iter_mut().zip(numbers) {
                let Found::Copy(entry) = found else { panic!() };
                entry.sequence = *number;
            }
            places.next_sequence()
        };
        assert_eq!(Places::NONE.next_sequence(), 1);
        assert_eq!(sequence(&[5, 4]), 6);
        assert_eq!(sequence(&[MAX_SEQUENCE, 1]), MAX_SEQUENCE);

        let order = |orders: &[u64]| {
            let copies: Vec<_> = orders.iter().map(|order| (1, *order)).collect();
            places(&copies).next_order()
        };
        assert_eq!(order(&[]), 1);
        assert_eq!(order(&[1]), 2);
        assert_eq!(order(&[5, 4, 5]), 6);
        // Around the end: the widest gap is behind the newest.
        assert_eq!(order(&[u64::MAX]), 0);
        assert_eq!(order(&[u64::MAX, 0, u64::MAX - 1]), 1);
        // Two gaps of one width: behind the higher number.
        assert_eq!(order(&[0, 1 << 63]), (1 << 63) + 1);
    }

    #[test]
    fn the_oldest_around_the_end_of_the_numbers() {
        let full: Vec<_> = (0..16).map(|n| (n, (n as u64).wrapping_sub(5))).collect();
        assert_eq!(places(&full).choose(&name(99)), 0);
        let own = [(1, 0), (1, u64::MAX), (2, u64::MAX - 1)];
        assert_eq!(places(&own).choose(&name(1)), 1);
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
