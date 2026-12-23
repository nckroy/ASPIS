// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients' side: for each row of [`ROWS`] the memory that its client
//! shares with the server, and whose each slot of it is.
//!
//! A flow is found by its session, or by its place in [`ROWS`], and never by
//! its port. Its memory is made when it is first opened, and used again by
//! each later session.
//!
//! **Every slot is in one place at any time.** One to receive is empty,
//! holds a datagram that the client doesn't have yet, or is the client's.
//! One to send is the client's, waits at the stack, or is done with and
//! waits for the client's `sent`.
//!
//! **A client that takes nothing loses its own datagrams,** once its slots
//! are full. Nothing else waits for it.

use aspis_interfaces::aspis::net::udp::v1::consts;
use aspis_net::{
    policy::{ROWS, Row},
    stack::{Inbound, Session},
};

use crate::{machine::Flow, small::List};

/// A slot's octets.
pub const SLOT: usize = consts::SLOT_SIZE as usize;
/// The slots to receive, and as many to send after them.
pub const EACH_WAY: usize = 32;
/// A flow's memory.
pub const OCTETS: usize = 2 * EACH_WAY * SLOT;
/// The most datagrams or slots that one call names.
pub const BATCH: usize = consts::MAX_BATCH as usize;

const FIRST_TO_SEND: u16 = EACH_WAY as u16;
/// All slots of a kind.
const EVERY: u32 = u32::MAX;
const _: () = assert!(EACH_WAY == u32::BITS as usize);

/// Why a client's call is refused. Nothing of it was done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The session has no flow.
    NotAllowed,
    /// A slot isn't one of its kind, isn't the client's, or is named twice.
    BadSlot,
    /// A datagram is longer than its slot, or a segment shorter than a TCP
    /// header.
    BadLength,
    /// The session hasn't opened its flow, or has lost it.
    NotOpen,
}

/// A datagram that came, in a slot.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct Came {
    pub(crate) slot: u16,
    pub(crate) length: u16,
    pub(crate) remote: [u8; 16],
    pub(crate) remote_port: u16,
    pub(crate) local: [u8; 16],
    pub(crate) ecn: u8,
}

/// The flow of one row.
#[derive(Debug)]
struct Place<F> {
    lent: Option<F>,
    session: Option<Session>,
    /// The receive slots that are empty and the server's, a bit for each.
    empty: u32,
    /// What came, the oldest first.
    came: List<Came, EACH_WAY>,
    /// The send slots that wait at the stack, and those that are done with.
    waits: u32,
    done: u32,
    /// The length of the datagram in each send slot.
    lengths: [u16; EACH_WAY],
    /// The client's eventcount is to advance.
    news: bool,
}

impl<F> Place<F> {
    const NONE: Self = Place {
        lent: None,
        session: None,
        empty: 0,
        came: List::NONE,
        waits: 0,
        done: 0,
        lengths: [0; EACH_WAY],
        news: false,
    };

    /// The receive slots that are the client's.
    fn held(&self) -> u32 {
        let came = self.came.as_slice().iter();
        !(self.empty | came.fold(0, |all, c| all | bit(c.slot)))
    }
}

impl List<Came, EACH_WAY> {
    const NONE: Self = List::empty(Came {
        slot: 0,
        length: 0,
        remote: [0; 16],
        remote_port: 0,
        local: [0; 16],
        ecn: 0,
    });
}

/// The bit of a slot's number among those of its kind, from 0 to 31.
fn bit(n: u16) -> u32 {
    1_u32.checked_shl(n.into()).unwrap_or(0)
}

/// The bit of a slot to send. 0 if it is none.
fn send_bit(slot: u16) -> u32 {
    slot.checked_sub(FIRST_TO_SEND).map_or(0, bit)
}

/// The slots of a mask, the lowest first.
fn slots(mask: u32) -> impl Iterator<Item = u16> {
    (0..FIRST_TO_SEND).filter(move |n| mask & bit(*n) != 0)
}

/// Where a slot's octets are.
fn at(slot: u16) -> usize {
    usize::from(slot) * SLOT
}

/// Every flow (module docs).
#[derive(Debug)]
pub(crate) struct Clients<F> {
    places: [Place<F>; ROWS.len()],
    /// Datagrams that came for a client with no slot free.
    pub(crate) lost: u32,
}

impl<F: Flow> Clients<F> {
    pub(crate) const fn new() -> Self {
        Clients {
            places: [const { Place::NONE }; ROWS.len()],
            lost: 0,
        }
    }

    fn of(&mut self, session: Session) -> Option<&mut Place<F>> {
        let mut places = self.places.iter_mut();
        places.find(|p| p.session == Some(session))
    }

    fn opened(&mut self, session: Session) -> Result<&mut Place<F>, Error> {
        self.of(session).ok_or(Error::NotOpen)
    }

    /// Gives a row's flow to a session, with every slot empty, and gives
    /// what to lend it. What an earlier session had of it is gone.
    pub(crate) fn open(
        &mut self,
        row: &Row,
        session: Session,
        make: impl FnOnce(usize) -> F,
    ) -> Option<&mut F> {
        let n = ROWS.iter().position(|r| r == row)?;
        let place = self.places.get_mut(n)?;
        let lent = place.lent.get_or_insert_with(|| make(n));
        lent.take_back();
        lent.clear();
        place.session = Some(session);
        place.empty = EVERY;
        place.came = List::NONE;
        (place.waits, place.done) = (0, 0);
        place.news = false;
        Some(lent)
    }

    /// The sessions that have a flow.
    pub(crate) fn sessions(&self) -> [Option<Session>; ROWS.len()] {
        self.places.each_ref().map(|p| p.session)
    }

    /// Takes a session's flow away. Its client has nothing of it any more.
    pub(crate) fn close(&mut self, session: Session) {
        if let Some(place) = self.of(session) {
            place.session = None;
            if let Some(lent) = &mut place.lent {
                lent.take_back();
            }
        }
    }

    // ---- What comes ----------------------------------------------------

    /// Puts a datagram into an empty slot. Without one it is lost.
    pub(crate) fn deliver(&mut self, session: Session, d: &Inbound<'_>) {
        let put = self.of(session).and_then(|p| {
            let slot = slots(p.empty).next()?;
            let length = u16::try_from(d.data.len()).ok()?;
            (d.data.len() <= SLOT).then_some(())?;
            p.lent.as_mut()?.write(at(slot), d.data);
            p.empty &= !bit(slot);
            p.news = true;
            p.came.push(Came {
                slot,
                length,
                remote: d.remote.octets(),
                remote_port: d.remote_port,
                local: d.local.octets(),
                ecn: d.ecn,
            });
            Some(())
        });
        if put.is_none() {
            self.lost = self.lost.saturating_add(1);
        }
    }

    /// Takes slots back, and gives the client the oldest datagrams.
    pub(crate) fn receive(
        &mut self,
        session: Session,
        give_back: impl Iterator<Item = u16>,
    ) -> Result<List<Came, BATCH>, Error> {
        let place = self.opened(session)?;
        let held = place.held();
        let mut named = 0;
        for slot in give_back {
            let bit = bit(slot);
            if held & bit == 0 || named & bit != 0 {
                return Err(Error::BadSlot);
            }
            named |= bit;
        }
        place.empty |= named;
        let given = List::of(place.came.as_slice().iter().copied());
        place.came.take_first(BATCH);
        // The client waits past the count that it read before this call. So
        // it must hear of what didn't fit.
        place.news |= !place.came.as_slice().is_empty();
        Ok(given)
    }

    // ---- What goes -----------------------------------------------------

    /// Checks the slots and then the lengths of all datagrams of a `send`.
    pub(crate) fn check(
        &mut self,
        session: Session,
        datagrams: &[(u16, u16)],
    ) -> Result<(), Error> {
        let place = self.opened(session)?;
        let theirs = !(place.waits | place.done);
        let mut named = 0;
        for (slot, _) in datagrams {
            let bit = send_bit(*slot);
            if theirs & bit == 0 || named & bit != 0 {
                return Err(Error::BadSlot);
            }
            named |= bit;
        }
        for (_, length) in datagrams {
            if usize::from(*length) > SLOT {
                return Err(Error::BadLength);
            }
        }
        Ok(())
    }

    /// A datagram of the client's goes to the stack, with its slot.
    pub(crate) fn hand(&mut self, session: Session, slot: u16, length: u16) {
        let Some(place) = self.of(session) else {
            return;
        };
        place.waits |= send_bit(slot);
        let n = usize::from(slot.saturating_sub(FIRST_TO_SEND));
        if let Some(to) = place.lengths.get_mut(n) {
            *to = length;
        }
    }

    /// The stack refused it: its slot is the client's again.
    pub(crate) fn refused(&mut self, session: Session, slot: u16) {
        if let Some(place) = self.of(session) {
            place.waits &= !send_bit(slot);
        }
    }

    /// The stack is done with it: its slot goes back with the next `sent`.
    pub(crate) fn done(&mut self, session: Session, slot: u16) {
        if let Some(place) = self.of(session) {
            let bit = send_bit(slot) & place.waits;
            place.waits &= !bit;
            place.done |= bit;
            place.news = true;
        }
    }

    /// Reads a datagram's data, once, and gives how much of `to` it takes.
    pub(crate) fn read(&mut self, session: Session, slot: u16, to: &mut [u8]) -> Option<usize> {
        let place = self.of(session)?;
        let n = usize::from(slot.checked_sub(FIRST_TO_SEND)?);
        let length = usize::from(*place.lengths.get(n)?);
        let to = to.get_mut(..length)?;
        place.lent.as_mut()?.read(at(slot), to);
        Some(length)
    }

    /// Gives slots back to the client.
    pub(crate) fn sent(&mut self, session: Session) -> Result<List<u16, BATCH>, Error> {
        let place = self.opened(session)?;
        let free = List::of(slots(place.done).map(|n| n + FIRST_TO_SEND));
        for slot in free.as_slice() {
            place.done &= !send_bit(*slot);
        }
        // As in `receive`.
        place.news |= place.done != 0;
        Ok(free)
    }

    // ---- What a client hears -------------------------------------------

    /// Something that `state` gives has changed.
    pub(crate) fn changed(&mut self) {
        for place in &mut self.places {
            place.news = true;
        }
    }

    /// Advances the eventcount of each client with news.
    pub(crate) fn tell(&mut self) {
        for place in &mut self.places {
            if core::mem::take(&mut place.news)
                && place.session.is_some()
                && let Some(lent) = &mut place.lent
            {
                lent.advance();
            }
        }
    }

    // ---- For tests -----------------------------------------------------

    /// Whether every slot is in one place, and each session in one flow.
    #[cfg(feature = "testing")]
    pub(crate) fn audit(&self) -> Result<(), &'static str> {
        for place in &self.places {
            let mut came = 0;
            for c in place.came.as_slice() {
                if (place.empty | came) & bit(c.slot) != 0 || bit(c.slot) == 0 {
                    return Err("a receive slot is in two places");
                }
                came |= bit(c.slot);
            }
            if place.waits & place.done != 0 {
                return Err("a send slot is in two places");
            }
            let same = |p: &&Place<F>| p.session.is_some() && p.session == place.session;
            if self.places.iter().filter(same).count() > 1 {
                return Err("a session has two flows");
            }
        }
        Ok(())
    }
}
