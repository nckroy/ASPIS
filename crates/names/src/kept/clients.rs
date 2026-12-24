// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The traits of [`kept`](super) over sessions: [`Store`] of
//! `aspis.store/1`, [`Sequence`] of `aspis.sequence/1`, and [`Drawn`] of
//! `aspis.entropy/1`.
//!
//! **None of the calls has the deadline of the request that the service
//! serves.** A thread that serves one passes its deadline on by itself, so
//! every call here goes out through `apart`, as the storage server's own do
//! (`aspis_storage::calls`).
//!
//! **Storage is bound by the first call,** within that call's time. It may be
//! in another manager's long commit then, and that is no failure: the call is
//! late like any other, and the next one binds. So the service answers its
//! clients meanwhile. **The session isn't bound again.** When storage ends, the
//! root server ends the name service with it. Until then each change is
//! refused.

use aspis_interfaces::aspis::{
    page_error::v1 as page_error,
    sequence::v1::{self as sequence, errors::Error as NoBlock},
    store::v1::{self as store, errors::Error, methods as m},
};
use aspis_object_id::{Block, Uuid, sequence::Counter};
use aspis_random::{DRAW, Service};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, NotBound, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, Disposition, Outcome},
    view::{Bytes, Seq, Unknown},
};

use super::{NoNumbers, Numbers, Randoms, Storage, Why};
use crate::stored::{LISTED, Listed, PAGE};

type Id = [u8; 32];

/// The octets of the longest request and of the longest answer of storage, a
/// page with what is around it: two pages of memory each.
pub const LONG: usize = 2 * PAGE;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Makes a call of the service's own, with this limit and no other (module
/// docs).
fn apart<K: Kernel, R>(kernel: &K, by: u64, call: impl FnOnce(&CallOptions) -> R) -> R {
    let _serving = kernel.serve(None);
    call(&CallOptions::new(Until::At(by).deadline()))
}

/// Whether the server may have run a call that failed. An earlier copy of it
/// may have been delivered to a server that then ended.
fn may_have_run<E>(e: &CallError<'_, E>) -> bool {
    e.outcome == Outcome::Indeterminate || e.sent.is_some_and(|s| s.may_have_run)
}

/// What an error of storage means.
pub(crate) fn why(e: &CallError<'_, Error<'_>>) -> Why {
    if may_have_run(e) {
        return Why::Unsure;
    }
    match e.app() {
        Some(Error::NoSpace(_)) => Why::NoSpace,
        Some(Error::TooManyOpen(_) | Error::WriteBackUnfinished(_)) => Why::Busy,
        Some(Error::VolumeOffline(_)) => Why::Offline,
        Some(Error::MediaError(_)) => Why::Failed,
        Some(Error::DamagedPage(_) | Error::PastEnd(_)) => Why::Damaged,
        Some(Error::NoSuchObject(_)) => Why::NoSuchObject,
        Some(_) => match e.outcome {
            Outcome::Refused => Why::Refused,
            // One that a later minor has, and that may have done something.
            _ => Why::Failed,
        },
        None => match e.outcome {
            Outcome::Unreachable => Why::Undelivered,
            Outcome::Refused if e.disposition == Disposition::LATER => Why::Busy,
            Outcome::Refused => Why::Refused,
            _ => Why::Failed,
        },
    }
}

/// What an error of a bind means. A bind changes nothing in the store, so it
/// is no matter whether the server had it.
fn why_unbound(e: &NotBound<'_>) -> Why {
    match e {
        NotBound::Call(e) => match e.outcome {
            Outcome::Unreachable | Outcome::Indeterminate => Why::Undelivered,
            _ if e.disposition == Disposition::LATER => Why::Busy,
            _ => Why::Refused,
        },
        NotBound::Short { .. } => Why::Refused,
    }
}

/// The storage server, by the name service's grant (module docs).
#[derive(Debug)]
pub struct Store<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    /// The memory of long messages, until the session has it.
    long: Option<Long<'a, K>>,
    client: Option<Channel<'a, K>>,
}

impl<'a, K: Kernel> Store<'a, K> {
    /// Over the grant in this slot, which stays the caller's. It calls nobody
    /// yet. `long` has room for an answer and a buffer for a request, of
    /// [`LONG`] octets each ([`Session::set_long`]).
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, long: Long<'a, K>) -> Self {
        Store {
            caller: caller.clone(),
            grant,
            long: Some(long),
            client: None,
        }
    }

    /// Binds the session. Its frame is large, and no other call needs it.
    #[inline(never)]
    fn bind(&mut self, by: u64) -> Result<(), Why> {
        let caller = &self.caller;
        let mut binder = Binder::new(caller, self.grant);
        let want = Want::all(&store::META, "names");
        let bound = apart(&caller.kernel, by, |_| {
            binder.bind_with(&want, Until::At(by))
        });
        let mut session = bound.map_err(|e| why_unbound(&e))?;
        // A second try would have the time of the first, and what comes next
        // is decided by who makes the change.
        session.set_auto_retries(0);
        drop(session.set_long(self.long.take()));
        self.client = Some(store::Client { channel: session });
        Ok(())
    }

    fn ask<R>(
        &mut self,
        by: u64,
        call: impl FnOnce(&mut Channel<'a, K>, &CallOptions, &Caller<'a, K>) -> Result<R, Why>,
    ) -> Result<R, Why> {
        if self.client.is_none() {
            self.bind(by)?;
        }
        let (client, caller) = (self.client.as_mut().ok_or(Why::Refused)?, &self.caller);
        apart(&caller.kernel, by, |opts| call(client, opts, caller))
    }
}

type Channel<'a, K> = store::Client<Session<'a, K, LONG>>;

/// Gives back what came with an object that the server opened. Nobody maps it
/// or asks why a page isn't there.
fn unused<K: Kernel>(caller: &Caller<'_, K>, mut got: WithCaps<m::create::Reply<'_>, CSlot>) {
    let (memory, errors) = (got.reply.memory, got.reply.errors);
    if let Some(slot) = got.caps.take(memory) {
        caller.space.discard(&caller.kernel, slot);
    }
    let of = &page_error::META;
    match got.caps.take_session(errors, of, page_error::MINOR) {
        // Its drop closes it.
        Ok(slot) => drop(Session::<K>::new(caller, slot, page_error::MINOR)),
        Err(short) => {
            if let Some(slot) = short.cap {
                caller.space.discard(&caller.kernel, slot);
            }
        }
    }
}

impl<K: Kernel> Storage for Store<'_, K> {
    fn read_page(
        &mut self,
        object: &Id,
        page: u32,
        into: &mut [u8; PAGE],
        by: u64,
    ) -> Result<u64, Why> {
        self.ask(by, |c, opts, _| {
            let req = m::read_page::Request {
                object: *object,
                page: page.into(),
                unknown_: u(),
            };
            let got = c.read_page(opts, req).map_err(|e| why(&e))?;
            into.fill(0);
            // The interface bounds it.
            let part = into.get_mut(..got.data.len()).ok_or(Why::Damaged)?;
            part.copy_from_slice(&got.data);
            Ok(got.size)
        })
    }

    fn write_page(&mut self, object: &Id, page: u32, data: &[u8], by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::write_page::Request {
                object: *object,
                page: page.into(),
                data: Bytes::Borrowed(data),
                unknown_: u(),
            };
            c.write_page(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    /// The server opens what it makes, and an open object's pages can't be
    /// written by calls. So it is closed at once.
    fn create(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, caller| {
            let req = m::create::Request {
                object: *object,
                size,
                maximum: 0,
                unknown_: u(),
            };
            let got = c.create(opts, req).map_err(|e| why(&e))?;
            unused(caller, got);
            let req = m::close::Request {
                object: *object,
                unknown_: u(),
            };
            c.close(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn resize(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::resize::Request {
                object: *object,
                size,
                unknown_: u(),
            };
            c.resize(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn delete(&mut self, object: &Id, by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::delete::Request {
                object: *object,
                unknown_: u(),
            };
            c.delete(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn revert(&mut self, object: &Id, by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::revert::Request {
                object: *object,
                unknown_: u(),
            };
            c.revert(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn commit(&mut self, objects: &[Id], by: u64) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::commit::Request {
                objects: Seq::Slice(objects),
                unknown_: u(),
            };
            c.commit(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn set_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<(), Why> {
        self.ask(by, |c, opts, _| {
            let req = m::set_attribute::Request {
                object: *object,
                attribute,
                value: Bytes::Borrowed(value),
                unknown_: u(),
            };
            c.set_attribute(opts, req).map(drop).map_err(|e| why(&e))
        })
    }

    fn has_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<bool, Why> {
        self.ask(by, |c, opts, _| {
            let req = m::attribute::Request {
                object: *object,
                attribute,
                unknown_: u(),
            };
            match c.attribute(opts, req) {
                Ok(got) => Ok(*got.value == *value),
                Err(e) => match e.app() {
                    Some(Error::NoSuchAttribute(_)) => Ok(false),
                    _ => Err(why(&e)),
                },
            }
        })
    }

    fn objects(
        &mut self,
        from_start: bool,
        found: &mut [Id; LISTED],
        by: u64,
    ) -> Result<Listed, Why> {
        self.ask(by, |c, opts, _| {
            let req = m::objects::Request {
                from_start,
                unknown_: u(),
            };
            let got = c.objects(opts, req).map_err(|e| why(&e))?;
            let mut count = 0;
            for (to, id) in found.iter_mut().zip(got.objects.iter()) {
                *to = id;
                count += 1;
            }
            Ok(Listed {
                count,
                done: got.done,
                missing: got.missing,
            })
        })
    }
}

/// The counters of storage, by the session that it offers the root server,
/// which gives it on to the name service.
#[derive(Debug)]
pub struct Sequence<'a, K: Kernel> {
    kernel: K,
    client: sequence::Client<Session<'a, K>>,
}

impl<'a, K: Kernel> Sequence<'a, K> {
    /// `session` is one of `aspis.sequence/1`. The root server has its badge,
    /// for the name service's next run too, so it is a borrowed one
    /// ([`Session::borrowed`]).
    pub fn new(caller: &Caller<'a, K>, mut session: Session<'a, K>) -> Self {
        session.set_auto_retries(0);
        Sequence {
            kernel: caller.kernel.clone(),
            client: sequence::Client { channel: session },
        }
    }
}

impl<K: Kernel> Numbers for Sequence<'_, K> {
    fn reserve(&mut self, authority: &Uuid, count: u32, by: u64) -> Result<Block, NoNumbers> {
        let client = &mut self.client;
        apart(&self.kernel, by, |opts| {
            let req = sequence::methods::reserve::Request {
                authority: authority.octets(),
                count,
                unknown_: u(),
            };
            let got = client.reserve(opts, req).map_err(|e| match e.app() {
                Some(NoBlock::NoSuchAuthority(_)) => NoNumbers::NoSuchAuthority,
                _ => NoNumbers::Other,
            })?;
            block(got.first, got.last).ok_or(NoNumbers::Other)
        })
    }
}

/// The block of these numbers. None if they can't be one.
fn block(first: u64, last: u64) -> Option<Block> {
    let size = last.checked_sub(first)?.checked_add(1)?;
    let mut counter = Counter::resume(Some(first.checked_sub(1)?));
    let p = counter.reserve(size).ok()?;
    ((p.first(), p.last()) == (first, last)).then(|| p.recorded())
}

/// The entropy service, by a grant for everyday use. It binds with the first
/// draw, and again when its session is gone.
pub struct Drawn<'a, K: Kernel> {
    kernel: K,
    service: Service<'a, K, ()>,
}

impl<'a, K: Kernel> Drawn<'a, K> {
    /// `grant` stays the caller's.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Drawn {
            kernel: caller.kernel.clone(),
            service: Service::new(caller, grant, DRAW, "names", ()),
        }
    }
}

impl<K: Kernel> Randoms for Drawn<'_, K> {
    fn draw(&mut self, by: u64) -> Option<[u8; 5]> {
        let mut bits = [0; 5];
        let service = &mut self.service;
        apart(&self.kernel, by, |_| service.generate(&mut bits, by)).ok()?;
        Some(bits)
    }
}
