// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server's clients, over `aspis.store/1` (C22; ADR 0077).
//!
//! Each behavior is a module, which panics if what it finds isn't right.
//! Eight entries at most have a grant on the server
//! (`aspis_storage::wire::LIMITS`), and it keeps 3 open objects for each. A
//! client here has 16 open at once, which leaves room for four entries at
//! most, so [`worker`] does most of them, one after the other.
//!
//! **An object's number** says whose it is: the role of the entry's grant is
//! in it, so no two entries make one ID, but for the test in [`owner`] that
//! wants to.

pub mod basic;
pub mod big;
pub mod hurry;
pub mod kept;
pub mod late;
pub mod mapped;
pub mod owner;
pub mod pages;
pub mod past_end;
pub mod power;
pub mod revert;
pub mod set;
pub mod shrink;
pub mod squeeze;
pub mod worker;

use aspis_interfaces::aspis::page_error::v1 as page_error;
use aspis_interfaces::aspis::store::v1::{self as store, errors::Error, methods as m};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Rw};
use aspis_session::{Binder, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, Deadline, WithCaps};
use idl_rt::error::{CallError, Outcome, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Seq, Unknown};
use idl_rt::wire::Id;

use crate::{Calls, PAGE, Process, limit, opts, sleep_ms};

/// The authority that the storage server of a test build has a row for:
/// `aspis_storage::test_start::AUTHORITY`.
pub const AUTHORITY: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");

/// How often a client asks whether the server is there, and how often it
/// tries to bind again: 40 s, which is twice what a restart may take on a
/// machine 3 times slower than a laptop.
const EVERY_MS: u64 = 500;
const TRIES: u32 = 80;

/// The object `n` of the manager with this role.
pub fn id(role: u32, n: u32) -> Id {
    let sequence = ObjectId::FIRST_MINTED + (u64::from(role) << 32) + u64::from(n);
    let of = ObjectId::VERSION_1;
    ObjectId::from_parts(AUTHORITY, sequence, of, Class::GENERAL, Random::ZERO).octets()
}

/// Why a call brought nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Exists,
    NoSuchObject,
    NoSuchAttribute,
    NoSpace,
    OverMaximum {
        maximum: u64,
    },
    TooManyOpen,
    Unfinished,
    /// The server has another run, or none.
    Ended,
    /// Anything else.
    Other,
}

/// A call's error, and whether the method ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub said: Said,
    pub outcome: Outcome,
}

fn why(e: &CallError<'_, Error<'_>>) -> Refusal {
    let said = match (e.app(), e.rpc()) {
        (Some(Error::ObjectExists(_)), _) => Said::Exists,
        (Some(Error::NoSuchObject(_)), _) => Said::NoSuchObject,
        (Some(Error::NoSuchAttribute(_)), _) => Said::NoSuchAttribute,
        (Some(Error::NoSpace(_)), _) => Said::NoSpace,
        (Some(Error::OverMaximum(d)), _) => Said::OverMaximum { maximum: d.maximum },
        (Some(Error::TooManyOpen(_)), _) => Said::TooManyOpen,
        (Some(Error::WriteBackUnfinished(_)), _) => Said::Unfinished,
        (_, Some(RpcError::SessionEnded(_))) => Said::Ended,
        _ => Said::Other,
    };
    Refusal {
        said,
        outcome: e.outcome,
    }
}

/// An object that is open, with the capabilities that came for it.
pub struct Opened<'p> {
    pub id: Id,
    pub memory: CSlot,
    pub size: u64,
    /// The session that says why a page isn't there. Its drop closes it.
    pub errors: page_error::Client<Session<'p, Rt>>,
}

/// A manager's session with the server, and the addresses to map one object
/// at a time.
pub struct Stored<'p> {
    caller: &'p Calls<'p>,
    grant: CSlot,
    pub role: u32,
    client: store::Client<Session<'p, Rt>>,
    area: Option<Area>,
}

fn unknown<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// Binds with the grant, as soon as that works: the root server hands it out
/// anew after a restart, once the server is ready.
fn bind<'p>(caller: &'p Calls<'p>, grant: CSlot) -> store::Client<Session<'p, Rt>> {
    for _ in 0..TRIES {
        let mut b = Binder::new(caller, grant);
        if let Ok(channel) = b.bind(&Want::all(&store::META, "stored"), limit()) {
            return store::Client { channel };
        }
        sleep_ms(EVERY_MS);
    }
    panic!("the grant on the store doesn't bind");
}

impl<'p> Stored<'p> {
    /// Binds the grant `objects`. `pages` is the most that it will map at
    /// once.
    pub fn new(p: &mut Process<'p, '_>, pages: u64) -> Stored<'p> {
        let grant = p.named("objects");
        Stored {
            caller: p.caller,
            grant,
            role: p.number("ROLE") as u32,
            client: bind(p.caller, grant),
            area: Some(p.addresses(pages)),
        }
    }

    /// Its object `n`.
    pub fn id(&self, n: u32) -> Id {
        id(self.role, n)
    }

    /// Binds again, after the server's restart.
    pub fn again(&mut self) {
        self.client = bind(self.caller, self.grant);
    }

    /// Asks the server for nothing but an answer.
    pub fn is_there(&mut self) -> Result<(), Refusal> {
        let req = m::info::Request {
            unknown_: unknown(),
        };
        self.client
            .info(&opts(), req)
            .map(drop)
            .map_err(|e| why(&e))
    }

    /// Asks until the server's run has ended, for as long as the root server
    /// lets this process be, and then binds with the next one.
    pub fn next_run(&mut self) {
        loop {
            sleep_ms(EVERY_MS);
            if let Err(e) = self.is_there()
                && e.said == Said::Ended
            {
                self.again();
                return;
            }
        }
    }

    pub fn create(&mut self, id: Id, size: u64, maximum: u64) -> Result<Opened<'p>, Refusal> {
        let req = m::create::Request {
            object: id,
            size,
            maximum,
            unknown_: unknown(),
        };
        let r = self.client.create(&opts(), req).map_err(|e| why(&e))?;
        let WithCaps { reply, mut caps } = r;
        let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
        Ok(opened(self.caller, id, size, memory, errors))
    }

    pub fn open(&mut self, id: Id, maximum: u64) -> Result<Opened<'p>, Refusal> {
        let req = m::open::Request {
            object: id,
            maximum,
            unknown_: unknown(),
        };
        let r = self.client.open(&opts(), req).map_err(|e| why(&e))?;
        let WithCaps { reply, mut caps } = r;
        let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
        Ok(opened(self.caller, id, reply.size, memory, errors))
    }

    pub fn open_read_only(&mut self, id: Id) -> Result<Opened<'p>, Refusal> {
        let req = m::open_read_only::Request {
            object: id,
            unknown_: unknown(),
        };
        let r = self.client.open_read_only(&opts(), req);
        let WithCaps { reply, mut caps } = r.map_err(|e| why(&e))?;
        let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
        Ok(opened(self.caller, id, reply.size, memory, errors))
    }

    pub fn resize(&mut self, id: Id, size: u64) -> Result<(), Refusal> {
        let req = m::resize::Request {
            object: id,
            size,
            unknown_: unknown(),
        };
        let r = self.client.resize(&opts(), req);
        r.map(drop).map_err(|e| why(&e))
    }

    /// One commit, for which the client waits until then. The runtime sends
    /// it once: it would try again by itself after `write_back_unfinished`,
    /// and nobody here would know that the server took more than one turn.
    pub fn try_commit(&mut self, ids: &[Id], until: Deadline) -> Result<(), Refusal> {
        let req = m::commit::Request {
            objects: Seq::Slice(ids),
            unknown_: unknown(),
        };
        self.client.channel.set_auto_retries(0);
        let r = self.client.commit(&CallOptions::new(until), req);
        let r = r.map(drop).map_err(|e| why(&e));
        // As many as there may be, for every other call.
        self.client.channel.set_auto_retries(u8::MAX);
        r
    }

    /// Commits with no deadline, and again for as long as the write-back
    /// doesn't end in one call's time. Returns how many calls it took.
    pub fn commit(&mut self, ids: &[Id]) -> u32 {
        for n in 1..=20 {
            match self.try_commit(ids, Until::Never.deadline()) {
                Ok(()) => return n,
                Err(e) if e.said == Said::Unfinished => {}
                Err(e) => panic!("commit: {e:?}"),
            }
        }
        panic!("the commit doesn't end");
    }

    pub fn delete(&mut self, id: Id) -> Result<(), Refusal> {
        let req = m::delete::Request {
            object: id,
            unknown_: unknown(),
        };
        let r = self.client.delete(&opts(), req);
        r.map(drop).map_err(|e| why(&e))
    }

    pub fn revert(&mut self, id: Id) -> Result<(), Refusal> {
        let req = m::revert::Request {
            object: id,
            unknown_: unknown(),
        };
        let r = self.client.revert(&opts(), req);
        r.map(drop).map_err(|e| why(&e))
    }

    /// Closes the object, and gives up what came with it.
    pub fn close(&mut self, o: Opened<'p>) {
        let req = m::close::Request {
            object: o.id,
            unknown_: unknown(),
        };
        if let Err(e) = self.client.close(&opts(), req) {
            panic!("close: {:?}", why(&e));
        }
        self.forget(o);
    }

    /// Gives up what came with an object, which the server has closed or has
    /// open still.
    pub fn forget(&mut self, o: Opened<'p>) {
        let Opened { memory, errors, .. } = o;
        drop(errors);
        self.caller.space.discard(&self.caller.kernel, memory);
    }

    pub fn set_attribute(&mut self, id: Id, attribute: u32, value: &[u8]) {
        let req = m::set_attribute::Request {
            object: id,
            attribute,
            value: Bytes::Borrowed(value),
            unknown_: unknown(),
        };
        if let Err(e) = self.client.set_attribute(&opts(), req) {
            panic!("set_attribute {attribute}: {:?}", why(&e));
        }
    }

    /// Whether the attribute has this value.
    pub fn has_attribute(&mut self, id: Id, attribute: u32, value: &[u8]) -> Result<bool, Refusal> {
        let req = m::attribute::Request {
            object: id,
            attribute,
            unknown_: unknown(),
        };
        let r = self.client.attribute(&opts(), req);
        r.map(|r| &*r.value == value).map_err(|e| why(&e))
    }

    /// The number that an attribute of the object holds.
    pub fn number(&mut self, id: Id, attribute: u32) -> Result<u32, Refusal> {
        self.octets(id, attribute).map(u32::from_be_bytes)
    }

    /// The octets that an attribute of the object holds, which are so many.
    pub fn octets<const N: usize>(&mut self, id: Id, attribute: u32) -> Result<[u8; N], Refusal> {
        let req = m::attribute::Request {
            object: id,
            attribute,
            unknown_: unknown(),
        };
        let r = self.client.attribute(&opts(), req).map_err(|e| why(&e))?;
        match <[u8; N]>::try_from(&*r.value) {
            Ok(octets) => Ok(octets),
            Err(e) => panic!("attribute {attribute} hasn't {N} octets: {e}"),
        }
    }

    /// Maps the first `pages` pages of an object for as long as `look`
    /// runs.
    pub fn with<R>(&mut self, o: &Opened<'_>, pages: u64, look: impl FnOnce(&Rw) -> R) -> R {
        let (there, rest) = match self.area.take().map(|a| a.split(pages)) {
            Some(Ok(parts)) => parts,
            _ => panic!("no addresses for {pages} pages"),
        };
        let window = match Rw::map_in(there, Memory::from(Slot(o.memory.address)), 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map {pages} pages: {e:?}"),
        };
        let r = look(&window);
        let there = match window.unmap() {
            Ok(a) => a,
            Err(e) => panic!("can't unmap: {e:?}"),
        };
        self.area = match rest {
            None => Some(there),
            Some(rest) => there.join(rest).ok(),
        };
        r
    }

    /// Writes a word into each page, at its start and at its end, which says
    /// the object's number, the page's and `round`.
    pub fn fill(&mut self, o: &Opened<'_>, pages: core::ops::Range<u64>, round: u32) {
        let n = number(o.id);
        self.with(o, pages.end, |w| {
            for page in pages {
                put(w, n, page, round);
            }
        });
    }

    /// Whether every page still says that.
    pub fn check(&mut self, o: &Opened<'_>, pages: core::ops::Range<u64>, round: u32) {
        let n = number(o.id);
        self.with(o, pages.end, |w| {
            for page in pages {
                for at in ENDS {
                    let is = w.read_word(page * PAGE + at);
                    let want = word(n, page, round) ^ at;
                    assert_eq!(is, Some(want), "page {page} of {n:#x}, at {at}");
                }
            }
        });
    }
}

fn opened<'p>(
    caller: &'p Calls<'p>,
    id: Id,
    size: u64,
    memory: Option<CSlot>,
    errors: Option<CSlot>,
) -> Opened<'p> {
    let (Some(memory), Some(errors)) = (memory, errors) else {
        panic!("an object came without its capabilities");
    };
    let channel = Session::new(caller, errors, page_error::MINOR);
    Opened {
        id,
        memory,
        size,
        errors: page_error::Client { channel },
    }
}

/// Where a page's first and last word are.
const ENDS: [u64; 2] = [0, PAGE - 8];

fn number(id: Id) -> u64 {
    ObjectId::from_octets(id).sequence()
}

/// Writes a page of the object with this number, as [`Stored::fill`] does.
pub fn put(w: &Rw, object: u64, page: u64, round: u32) {
    for at in ENDS {
        let word = word(object, page, round) ^ at;
        assert!(w.write_word(page * PAGE + at, word), "page {page}");
    }
}

/// What a page holds. It is never 0.
fn word(object: u64, page: u64, round: u32) -> u64 {
    let of = object.rotate_left(40) ^ page.rotate_left(20) ^ u64::from(round);
    of | 1 << 63
}

/// Requires that a call was refused for this.
pub fn refused<R>(r: Result<R, Refusal>, said: Said, what: &str) {
    match r {
        Ok(_) => panic!("{what} works"),
        Err(e) => assert_eq!((e.said, e.outcome), (said, Outcome::Refused), "{what}"),
    }
}

/// What must work.
pub fn must<R>(r: Result<R, Refusal>, what: &str) -> R {
    match r {
        Ok(r) => r,
        Err(e) => panic!("{what}: {e:?}"),
    }
}
