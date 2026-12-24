// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The genesis slot, for the key service: `aspis.store.genesis/1` (ADR 0077,
//! rule 4; ADR 0086, rule 12).
//!
//! The slot is in the volume's root record, **in the open:** the volume's key
//! doesn't cover it, and nothing else does yet. Whoever copies the disk has
//! what is in it.
//!
//! **Only the key service gets the slot.** The interface's name on a grant
//! isn't enough: the grant's role has to be [`ROLE`]. Every other session hears
//! `method_not_granted`, whatever it asks.
//!
//! **The pieces hold private keys.** The server never prints one, and keeps
//! them in one place, the [`Staging`]. That is cleared
//!
//! - after every `replace` and `renew`, whatever came of it;
//! - when a client starts over at 0;
//! - when the session that filled it ends or another one begins, and when that
//!   one asks for anything;
//! - when the process is asked to finish.
//!
//! The program calls [`Server::forget_staged`] after each message, which finds
//! out about sessions that came and went. It says too whether that message was
//! one of this interface. Then the program clears the memory that the message
//! went through, which this crate can't reach: its own buffer, the thread's IPC
//! buffer and its stack.
//!
//! **Every change of the slot goes through [`Relock`],** which is the one place
//! that writes a new lock. So far no change asks for one.
//!
//! **After a change that failed, nobody knows what the slot holds.** The disk
//! has the old record or the new one, and the store's memory the new one. So
//! nothing is read from then on. The next start of the server finds out.

use core::fmt;

use aspis_interfaces::aspis::store::genesis::v1::{
    self as genesis, consts,
    errors::{Error, detail},
    methods as m,
};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_store::{Error as Failed, format::root::MAX_GENESIS};
use idl_rt::{
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Bytes, Unknown},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    disk::{HasSerial, Serial},
    handed::{NotKept, Relock},
    pager::{Machine, Storage},
    serve::Server,
};

/// The role of the key service's grant: the number of `aspis.keys` among the
/// well-known object IDs (ADR 0070, rule 5).
pub const ROLE: u32 = 0x0204;

/// The longest piece, in octets.
pub const PIECE: usize = consts::MAX_PIECE as usize;

const _: () = assert!(consts::MAX_RECORD as usize == MAX_GENESIS);

/// The record that the next change stores, while its pieces come (module
/// docs). It is memory for two pages, and stays where it is.
pub struct Staging {
    record: [u8; MAX_GENESIS],
    /// How much of it is there.
    filled: usize,
    /// Where the last piece begins.
    last: usize,
    /// The session that fills it, by its number.
    by: Option<u64>,
}

/// It prints no octet of the record.
impl fmt::Debug for Staging {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Staging { .. }")
    }
}

impl Staging {
    /// One with nothing in it.
    pub const NEW: Staging = Staging {
        record: [0; MAX_GENESIS],
        filled: 0,
        last: 0,
        by: None,
    };

    /// Whether it is all zeros, and nobody's.
    pub fn is_clear(&self) -> bool {
        let nothing = self.filled == 0 && self.last == 0 && self.by.is_none();
        nothing && self.record.iter().all(|octet| *octet == 0)
    }

    fn clear(&mut self) {
        self.record.zeroize();
        (self.filled, self.last, self.by) = (0, 0, None);
    }

    /// Takes a piece of this session's.
    fn put(&mut self, by: u64, at: usize, part: &[u8]) -> Result<(), Refused> {
        let end = at.saturating_add(part.len());
        if end > MAX_GENESIS {
            return Err(Refused::OutOfRange);
        }
        if part.is_empty() {
            return Err(Refused::OutOfOrder(self.filled));
        }
        if at == self.last && end == self.filled && self.record.get(at..end) == Some(part) {
            return Ok(());
        }
        if at == 0 {
            self.clear();
        } else if at != self.filled {
            return Err(Refused::OutOfOrder(self.filled));
        }
        let to = self.record.get_mut(at..end).ok_or(Refused::OutOfRange)?;
        to.copy_from_slice(part);
        (self.last, self.filled, self.by) = (at, end, Some(by));
        Ok(())
    }

    /// The record, if it is of this length. A slot isn't emptied by a change,
    /// so no record is empty.
    fn whole(&self, len: usize) -> Result<&[u8], Refused> {
        let whole = len == self.filled && len > 0;
        let record = self.record.get(..len).filter(|_| whole);
        record.ok_or(Refused::Incomplete(self.filled))
    }
}

/// What the server keeps for the slot.
pub(crate) struct Slot<'m> {
    relock: Relock<'m>,
    staging: &'m mut Staging,
    /// A change failed, so nobody knows what the slot holds.
    in_doubt: bool,
    /// The number of the key service's newest session so far.
    newest: u64,
}

/// Why a request isn't done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Refused {
    OutOfOrder(usize),
    OutOfRange,
    Incomplete(usize),
    HasRow,
    Full,
    NoAuthority,
    UnknownSerial,
    /// Nothing changed, or for a read: nobody knows.
    Offline,
    /// A change failed halfway.
    Failed,
    /// This server has no slot to give.
    NoSlot,
}

impl<'m, M: Machine> Storage<'m, M> {
    /// Serves the volume's genesis slot from now on. `relock` is what the start
    /// gave, for as long as the server runs.
    pub fn with_slot(mut self, relock: Relock<'m>, staging: &'m mut Staging) -> Self {
        staging.clear();
        self.slot = Some(Slot {
            relock,
            staging,
            in_doubt: false,
            newest: 0,
        });
        self
    }

    /// Whether nothing of a record is in the staging area.
    pub fn is_staging_clear(&self) -> bool {
        let slot = self.slot.as_ref();
        slot.is_none_or(|slot| slot.staging.is_clear())
    }

    /// Lets go of what is staged.
    pub(crate) fn clear_staging(&mut self) {
        if let Some(slot) = &mut self.slot {
            slot.staging.clear();
        }
    }

    /// The slot, for a request of this session's. What another one staged goes.
    fn slot_for(&mut self, by: u64) -> Result<&mut Slot<'m>, Refused> {
        let slot = self.slot.as_mut().ok_or(Refused::NoSlot)?;
        if slot.staging.by.is_some_and(|other| other != by) {
            slot.staging.clear();
        }
        Ok(slot)
    }

    fn genesis_facts(&mut self, by: u64) -> Result<(bool, Option<Serial>), Refused> {
        self.slot_for(by)?;
        let serial = self.store.device().serial();
        let serial = serial.map_err(|_| Refused::UnknownSerial)?;
        Ok((self.store.has_authorities(), serial))
    }

    /// Copies a piece of the slot's record, and gives its length and the
    /// record's.
    fn genesis_piece(
        &mut self,
        by: u64,
        at: usize,
        into: &mut [u8; PIECE],
    ) -> Result<(usize, usize), Refused> {
        if self.slot_for(by)?.in_doubt {
            return Err(Refused::Offline);
        }
        let record = self.store.genesis();
        let rest = record.get(at..).ok_or(Refused::OutOfRange)?;
        let part = rest.get(..PIECE).unwrap_or(rest);
        let to = into.get_mut(..part.len()).ok_or(Refused::OutOfRange)?;
        to.copy_from_slice(part);
        Ok((part.len(), record.len()))
    }

    /// Stores the staged record, with a counter for `authority` if there is
    /// one, and clears the staging area whatever comes of it.
    fn change_genesis(
        &mut self,
        by: u64,
        len: usize,
        authority: Option<&Uuid>,
    ) -> Result<(), Refused> {
        self.slot_for(by)?;
        let takes_changes = self.takes_changes();
        self.changed = true;
        let slot = self.slot.as_mut().ok_or(Refused::NoSlot)?;
        let done = if takes_changes {
            slot.staging.whole(len).and_then(|record| {
                let kept = match authority {
                    // No change asks for the new lock yet: that comes with the
                    // slot's own sealing.
                    None => slot.relock.keep(&mut self.store, record, false),
                    Some(new) => slot.relock.renew(&mut self.store, record, new, false),
                };
                kept.map_err(refused)
            })
        } else {
            Err(Refused::Offline)
        };
        slot.in_doubt |= done == Err(Refused::Failed);
        slot.staging.clear();
        done
    }
}

/// What the store's refusal is here. Those that aren't named left the volume
/// offline, and a root record may have the change.
fn refused(e: NotKept) -> Refused {
    match e {
        NotKept::Withheld | NotKept::Store(Failed::Offline) => Refused::Offline,
        NotKept::Store(Failed::Exists) => Refused::HasRow,
        NotKept::Store(Failed::Full) => Refused::Full,
        // The length was checked, and there is no lock.
        NotKept::Store(Failed::Invalid) => Refused::NoAuthority,
        NotKept::Store(_) => Refused::Failed,
    }
}

impl<M: Machine> Server<'_, '_, M> {
    /// After each message, with the numbers of the live sessions of this
    /// interface that a grant with [`ROLE`] has (`aspis_call`'s
    /// `Registry::numbers`): lets go of what is staged if the session that did
    /// it has ended, or another has begun. Says whether the message was one of
    /// the slot's interface, whose pieces the program then has to clear (module
    /// docs).
    pub fn forget_staged(&mut self, live: impl Iterator<Item = u64>) -> bool {
        if let Some(mut storage) = self.storage()
            && let Some(slot) = &mut storage.slot
        {
            let (by, mut newest, mut is_live) = (slot.staging.by, slot.newest, false);
            for number in live {
                newest = newest.max(number);
                is_live |= by == Some(number);
            }
            if by.is_some() && (!is_live || newest > slot.newest) {
                slot.staging.clear();
            }
            slot.newest = newest;
        }
        core::mem::take(&mut self.had_piece)
    }
}

/// Answers a request of the session with this role and this number.
pub(crate) fn dispatch<M: Machine>(
    server: &mut Server<'_, '_, M>,
    role: Option<u32>,
    by: u64,
    req: Request<'_, CSlot>,
    resp: &mut dyn Responder<Cap = CSlot>,
) {
    server.had_piece = true;
    let mut on = On {
        server,
        by: (role == Some(ROLE)).then_some(by),
        part: Zeroizing::new([0; PIECE]),
        serial: None,
    };
    genesis::dispatch(&mut on, req, resp);
}

/// One request.
struct On<'v, 'c, 'm, M: Machine> {
    server: &'v mut Server<'c, 'm, M>,
    /// The session's number, if it is the key service's.
    by: Option<u64>,
    /// A piece of the slot, on its way out.
    part: Zeroizing<[u8; PIECE]>,
    serial: Option<Serial>,
}

type Answer<'a, R> = Result<R, Fail<'a, Error<'a>>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn fail<'a>(r: Refused) -> Fail<'a, Error<'a>> {
    // At most a record's length, which fits.
    let octets = |filled: usize| u16::try_from(filled).unwrap_or(u16::MAX);
    Fail::app(match r {
        Refused::OutOfOrder(filled) => Error::OutOfOrder(detail::OutOfOrder {
            filled: octets(filled),
            unknown_: u(),
        }),
        Refused::Incomplete(filled) => Error::Incomplete(detail::Incomplete {
            filled: octets(filled),
            unknown_: u(),
        }),
        Refused::OutOfRange => Error::OutOfRange(detail::OutOfRange { unknown_: u() }),
        Refused::HasRow => Error::HasRow(detail::HasRow { unknown_: u() }),
        Refused::Full => Error::Full(detail::Full { unknown_: u() }),
        Refused::NoAuthority => Error::NoAuthority(detail::NoAuthority { unknown_: u() }),
        Refused::UnknownSerial => Error::UnknownSerial(detail::UnknownSerial { unknown_: u() }),
        Refused::Offline => Error::VolumeOffline(detail::VolumeOffline { unknown_: u() }),
        Refused::Failed => Error::MediaError(detail::MediaError { unknown_: u() }),
        Refused::NoSlot => return Fail::rpc(not_granted()),
    })
}

fn not_granted() -> RpcError<'static> {
    RpcError::MethodNotGranted(rpc::MethodNotGranted { unknown_: u() })
}

impl<'m, M: Machine> On<'_, '_, 'm, M> {
    /// Does this with the storage, for the key service alone.
    fn with<'a, R>(
        &mut self,
        f: impl FnOnce(&mut Storage<'m, M>, u64, &mut [u8; PIECE]) -> Result<R, Refused>,
    ) -> Answer<'a, R> {
        let by = self.by.ok_or_else(|| Fail::rpc(not_granted()))?;
        let storage = self.server.storage();
        let mut storage = storage
            .ok_or_else(|| Fail::rpc(RpcError::Internal(rpc::Internal { unknown_: u() })))?;
        f(&mut storage, by, &mut self.part).map_err(fail)
    }
}

impl<M: Machine> genesis::Server for On<'_, '_, '_, M> {
    type Cap = CSlot;

    fn facts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::facts::Request<'a>,
    ) -> Answer<'a, m::facts::Reply<'a>> {
        let (counters, serial) = self.with(|s, by, _| s.genesis_facts(by))?;
        self.serial = serial;
        let serial = self.serial.as_ref();
        Ok(m::facts::Reply {
            counters,
            serial: serial.map(|s| Bytes::Borrowed(s.as_slice())),
            unknown_: u(),
        })
    }

    fn read<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::read::Request<'a>,
    ) -> Answer<'a, m::read::Reply<'a>> {
        let at = usize::from(req.at);
        let (len, record) = self.with(|s, by, part| s.genesis_piece(by, at, part))?;
        Ok(m::read::Reply {
            part: Bytes::Borrowed(self.part.get(..len).unwrap_or(&[])),
            // At most a record's length, which fits.
            length: u16::try_from(record).unwrap_or(u16::MAX),
            unknown_: u(),
        })
    }

    fn put<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::put::Request<'a>,
    ) -> Answer<'a, m::put::Reply<'a>> {
        let at = usize::from(req.at);
        self.with(|s, by, _| s.slot_for(by)?.staging.put(by, at, &req.part))?;
        Ok(m::put::Reply { unknown_: u() })
    }

    fn replace<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::replace::Request<'a>,
    ) -> Answer<'a, m::replace::Reply<'a>> {
        self.with(|s, by, _| s.change_genesis(by, req.length.into(), None))?;
        Ok(m::replace::Reply { unknown_: u() })
    }

    fn renew<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::renew::Request<'a>,
    ) -> Answer<'a, m::renew::Reply<'a>> {
        let new = Uuid::from_octets(req.authority);
        self.with(|s, by, _| s.change_genesis(by, req.length.into(), Some(&new)))?;
        Ok(m::renew::Reply { unknown_: u() })
    }
}
