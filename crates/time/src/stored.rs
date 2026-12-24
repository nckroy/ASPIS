// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Stored`], the keeper's [`Store`] over the storage server
//! (`aspis.store/1`; ADR 0088, rule 5).
//!
//! The record is the attribute [`ATTRIBUTE`] of the node's object `0xf002`.
//! The object has no octets, so nothing of it is ever mapped, and a restart of
//! the storage server can't fault this process. To set and read an attribute
//! the object needn't be open. Only `create` opens it, so it is closed again
//! at once, and the two capabilities that came with it are given up.
//!
//! **One session is kept,** and a new one is bound only when that is gone, in
//! the next call. The call that found it gone fails, and the keeper waits
//! before it tries again, so a storage server that keeps ending is never
//! asked in a hot loop. A call that only took too long leaves the session as
//! it is: its server may be slow, and closing sessions of a slow server and
//! binding new ones is how a client uses up all that it may have.

use aspis_interfaces::aspis::{
    page_error::v1 as page_error,
    store::v1::{self as store, errors, methods as m},
};
use aspis_object_id::{Uuid, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, RpcError},
    rpc::v1::types::IndeterminateCause,
    view::{Bytes, Seq, Unknown},
    wire::Id,
};

use crate::{
    keeper::{Failure, Found, Store},
    record::RECORD_MAX,
};

/// The attribute that holds the record. A later form of it would take the
/// next number.
pub const ATTRIBUTE: u32 = 0x100;

/// The client's name in the storage server's log.
const LABEL: &str = "aspis-time";

/// Why a call brought nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    NoObject,
    NoAttribute,
    Exists,
    Damaged,
    /// The session is gone, or the server's run that had it.
    Gone,
    /// Anything else. The session may still be good.
    Other,
}

impl Ended {
    fn of(e: &CallError<'_, errors::Error<'_>>) -> Ended {
        match (e.app(), e.rpc()) {
            (Some(errors::Error::NoSuchObject(_)), _) => Ended::NoObject,
            (Some(errors::Error::NoSuchAttribute(_)), _) => Ended::NoAttribute,
            (Some(errors::Error::ObjectExists(_)), _) => Ended::Exists,
            (Some(errors::Error::MediaError(_)), _) => Ended::Damaged,
            (_, Some(RpcError::SessionEnded(_))) => Ended::Gone,
            (_, Some(RpcError::Indeterminate(d)))
                if d.cause == IndeterminateCause::SERVER_EXITED =>
            {
                Ended::Gone
            }
            _ => Ended::Other,
        }
    }
}

impl From<Ended> for Failure {
    fn from(e: Ended) -> Failure {
        match e {
            Ended::NoObject => Failure::NoObject,
            Ended::Damaged => Failure::Damaged,
            Ended::NoAttribute | Ended::Exists | Ended::Gone | Ended::Other => Failure::Unavailable,
        }
    }
}

type Client<'a, K> = store::Client<Session<'a, K>>;

/// The record's place on the node's volume (module docs).
#[derive(Debug)]
pub struct Stored<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    client: Option<Client<'a, K>>,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// The object that holds the record. None if the node's UUID is none.
fn object(node: &Uuid) -> Result<Id, Failure> {
    let id = well_known::clock_record(*node).ok_or(Failure::Unavailable)?;
    Ok(id.octets())
}

impl<'a, K: Kernel> Stored<'a, K> {
    /// Over a bind grant on the storage server, which stays the caller's, and
    /// whose role says whose objects these are. Nothing is called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Stored {
            caller: caller.clone(),
            grant,
            client: None,
        }
    }

    /// Makes a call on the session, or on a new one if there is none, until
    /// this moment.
    fn ask<R>(
        &mut self,
        until: u64,
        call: impl FnOnce(&mut Client<'a, K>, &CallOptions) -> Result<R, Ended>,
    ) -> Result<R, Ended> {
        let until = Until::At(self.caller.timing.counts(until));
        let client = match &mut self.client {
            Some(client) => client,
            none => {
                let mut binder = Binder::new(&self.caller, self.grant);
                let bound = binder.bind(&Want::all(&store::META, LABEL), until);
                let channel = bound.map_err(|_| Ended::Other)?;
                none.insert(store::Client { channel })
            }
        };
        let done = call(client, &CallOptions::new(until.deadline()));
        if matches!(done, Err(Ended::Gone)) {
            // Its drop tries to close it, and what refused the call refuses
            // that too.
            self.client = None;
        }
        done
    }

    /// Closes the object, which stays open otherwise for as long as the
    /// storage server runs.
    fn close(&mut self, object: Id, until: u64) -> Result<(), Ended> {
        self.ask(until, |c, opts| {
            let req = m::close::Request {
                object,
                unknown_: unknown(),
            };
            c.close(opts, req).map(drop).map_err(|e| Ended::of(&e))
        })
    }
}

impl<K: Kernel> Store for Stored<'_, K> {
    fn read(
        &mut self,
        node: &Uuid,
        into: &mut [u8; RECORD_MAX],
        until: u64,
    ) -> Result<Found, Failure> {
        let object = object(node)?;
        let read = self.ask(until, |c, opts| {
            let req = m::attribute::Request {
                object,
                attribute: ATTRIBUTE,
                unknown_: unknown(),
            };
            let r = c.attribute(opts, req).map_err(|e| Ended::of(&e))?;
            for (to, from) in into.iter_mut().zip(r.value.iter()) {
                *to = *from;
            }
            Ok(r.value.len())
        });
        match read {
            Ok(len) => Ok(Found::Octets(len)),
            Err(Ended::NoObject | Ended::NoAttribute) => Ok(Found::Nothing),
            Err(e) => Err(e.into()),
        }
    }

    fn create(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        let object = object(node)?;
        let caller = self.caller.clone();
        let made = self.ask(until, |c, opts| {
            let req = m::create::Request {
                object,
                size: 0,
                maximum: 0,
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } = c.create(opts, req).map_err(|e| Ended::of(&e))?;
            if let Some(memory) = caps.take(reply.memory) {
                caller.space.discard(&caller.kernel, memory);
            }
            if let Some(errors) = caps.take(reply.errors) {
                // A session of its own, which its drop closes.
                drop(Session::<K>::new(&caller, errors, page_error::MINOR));
            }
            Ok(())
        });
        match made {
            // An earlier try may have made it, and left it open.
            Ok(()) | Err(Ended::Exists) => self.close(object, until).map_err(Failure::from),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&mut self, node: &Uuid, octets: &[u8], until: u64) -> Result<(), Failure> {
        let object = object(node)?;
        let written = self.ask(until, |c, opts| {
            let req = m::set_attribute::Request {
                object,
                attribute: ATTRIBUTE,
                value: Bytes::Borrowed(octets),
                unknown_: unknown(),
            };
            let r = c.set_attribute(opts, req);
            r.map(drop).map_err(|e| Ended::of(&e))
        });
        written.map_err(Failure::from)
    }

    fn commit(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        let objects = [object(node)?];
        let kept = self.ask(until, |c, opts| {
            let req = m::commit::Request {
                objects: Seq::Slice(&objects),
                unknown_: unknown(),
            };
            c.commit(opts, req).map(drop).map_err(|e| Ended::of(&e))
        });
        kept.map_err(Failure::from)
    }
}
