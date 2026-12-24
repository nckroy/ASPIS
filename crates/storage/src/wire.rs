// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients and the kernel call: `aspis.store/1`, `aspis.sequence/1`,
//! `aspis.page_error/1` and `aspis.kernel.pager/1`, over [`Server`]. The key
//! service alone calls `aspis.store.genesis/1` ([`genesis`]). And what the
//! root server calls before it ends the process, and to see whether it hangs:
//! `aspis.lifecycle/1`, on a session that the program offers it. The memory
//! server has an endpoint and a thread of its own ([`crate::ear`]).
//!
//! **A session of the store is a manager.** Its role is the number that the
//! store keeps with each of its objects. A session without a role has no
//! objects, and can't create one.
//!
//! **A session of page errors is an object's.** Each reply that gives an
//! object's memory makes one, and the caller's account pays for it. It
//! outlives the object, whose ID another manager may use after that. So it
//! answers only for an object of the manager that it was made for
//! ([`Managers`]).
//!
//! **Nothing of the storage stays borrowed** while a method runs, since the
//! server hears the memory server in the middle of one, and evicts pages. The
//! page that a `read_page` answers is in the storage's own buffer. So the
//! storage is borrowed from the end of that method until its answer is written,
//! in which the server does nothing else.
//!
//! **Two methods have long messages** (ADR 0064, rule 11), those that read and
//! write a page. [`BUFFERS`] is the memory that the program has for them.
//!
//! **A search for a manager's objects has its place here** ([`Managers`]), one
//! for each grant. A client never learns the place, since that may be another
//! manager's object.

use aspis_call::{
    accounts::Payer,
    authorize::Objects,
    grants::Groups,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Issue, Service},
    session::{NotMade, Object},
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    kernel::pager::v1 as pager,
    lifecycle::v1 as lifecycle,
    page_error::v1 as page_error,
    sequence::v1 as sequence,
    store::genesis::v1 as slot,
    store::v1::{
        self as store,
        errors::{Error, detail as own},
        methods as m,
    },
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::Rt;
use aspis_store::{format::log::MAX_SET, format::record::MAX_ATTRIBUTE};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    meta::InterfaceMeta,
    rpc::v1::errors::detail as rpc,
    view::{Bytes, Seq, Unknown},
};

use crate::{
    genesis,
    pager::{Machine, PAGE},
    serve::{LARGEST, MOST_LISTED, Opened, PageRead, Refused, Server, Unfinished},
};

/// The interfaces, by their places in [`SERVED`].
const STORE: u8 = 0;
/// The place of `aspis.sequence/1`, which the program may offer.
pub const SEQUENCE: u8 = 1;
const PAGE_ERROR: u8 = 2;
/// The place of `aspis.lifecycle/1`, which the program offers.
pub const LIFECYCLE: u8 = 3;
/// The place of `aspis.store.genesis/1`, which only the key service may call.
pub const GENESIS: u8 = 4;

/// What the storage server serves.
pub static SERVED: [Served; 5] = [
    Served {
        meta: &store::META,
        highest_minor: store::MINOR,
    },
    Served {
        meta: &sequence::META,
        highest_minor: sequence::MINOR,
    },
    Served {
        meta: &page_error::META,
        highest_minor: page_error::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
    Served {
        meta: &slot::META,
        highest_minor: slot::MINOR,
    },
];

/// Its limits, for eight grants and the two sessions that it may offer.
pub const LIMITS: Limits = Limits {
    slots: 116,
    runtime_slots: 32,
    grants: 8,
    issued: 2,
    // An object that is opened costs one, for its page errors.
    badges: Bound { floor: 2, max: 40 },
    // The answer of a `create` or an `open` holds two.
    held: Bound { floor: 2, max: 8 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 40,
        floor: 2,
        max: 16,
    },
    // No interface that clients call has a one-way method.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The call runtime's server, with the tables that [`LIMITS`] needs. It
/// serves a [`Server`] of this crate.
pub type Sessions<'s, K = Rt> =
    aspis_session::Server<'s, K, aspis_call::authorize::Bootstrap, 8, 11, 58, 1, 40, 0>;

/// The server's buffers for long answers: one for each account of a client,
/// and two that any may borrow, one at a time.
pub const BUFFERS: Table = Table {
    total: 12,
    floor: 1,
    max: 2,
};
/// The octets of one of them, of the room for a long request, and of the
/// loop's memory for an answer: what a page takes with what is around it.
pub const LONG: usize = 2 * PAGE as usize;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(rpc::Internal { unknown_: u() })
}

fn no_such_object() -> RpcError<'static> {
    RpcError::NoSuchObject(rpc::NoSuchObject { unknown_: u() })
}

fn not_granted() -> RpcError<'static> {
    RpcError::MethodNotGranted(rpc::MethodNotGranted { unknown_: u() })
}

type Answer<'a, R> = Result<R, Fail<'a, Error<'a>>>;

/// One of the store interface's own errors.
macro_rules! own {
    ($e:ident $(, $f:ident: $v:expr)*) => {
        Fail::app(Error::$e(own::$e {
            $($f: $v,)*
            unknown_: u(),
        }))
    };
}

fn fail<'a>(r: Refused) -> Fail<'a, Error<'a>> {
    match r {
        Refused::Exists => own!(ObjectExists),
        Refused::NoSuchObject => own!(NoSuchObject),
        Refused::InvalidObject => own!(InvalidObject),
        Refused::TooLarge => own!(TooLarge, largest: LARGEST),
        Refused::NoSpace(available) => own!(NoSpace, available: available),
        Refused::OverMaximum(maximum) => own!(OverMaximum, maximum: maximum),
        Refused::InvalidSet => own!(InvalidSet),
        Refused::NoSuchAttribute => own!(NoSuchAttribute),
        Refused::InvalidAttribute => own!(InvalidAttribute),
        Refused::TooManyOpen => own!(TooManyOpen),
        Refused::ObjectIsOpen => own!(ObjectIsOpen),
        Refused::PastEnd => own!(PastEnd),
        Refused::Damaged => own!(DamagedPage),
        // No time to wait: the next try goes on where this one ended.
        Refused::Unfinished => own!(WriteBackUnfinished),
        Refused::Offline => own!(VolumeOffline),
        Refused::Failed => own!(MediaError),
        Refused::System => Fail::rpc(internal()),
    }
}

// ---- The service ----------------------------------------------------------

impl<M: Machine> Objects for Server<'_, '_, M> {
    /// The volume is the one object that a bind can name, by naming none.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// No interface here has a stream.
impl<M: Machine> Source for Server<'_, '_, M> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::End(EndReason::CLOSED)
    }

    fn ended(&mut self, _: u64) {}
}

impl<M: Machine> Service<CSlot> for Server<'_, '_, M> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        // Its turn begins.
        if self.turn().is_none() {
            return;
        }
        if served == GENESIS {
            let session = host.session();
            let (role, number) = (session.role, session.number);
            return genesis::dispatch(self, role, number, req, resp);
        }
        let mut on = On {
            server: self,
            host,
            shared: None,
            value: [0; MAX_ATTRIBUTE],
            page: None,
            listed: [[0; 32]; MOST_LISTED],
        };
        match served {
            STORE => store::dispatch(&mut on, req, resp),
            SEQUENCE => sequence::dispatch(&mut on, req, resp),
            LIFECYCLE => lifecycle::dispatch(&mut on, req, resp),
            _ => page_error::dispatch(&mut on, req, resp),
        }
    }

    /// Every value has an interface, since the runtime would take one that
    /// has none for a mistake of the server's. A request that comes late is
    /// dropped by [`Server::fault`].
    fn kernel_interface(&self, _: u64) -> Option<&'static InterfaceMeta> {
        Some(&pager::META)
    }

    fn kernel(
        &mut self,
        value: u64,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let server = self;
        pager::dispatch(&mut Fault { server, value }, req, resp);
    }
}

/// A request for a page.
struct Fault<'v, 'c, 'm, M: Machine> {
    server: &'v mut Server<'c, 'm, M>,
    value: u64,
}

impl<M: Machine> pager::Server for Fault<'_, '_, '_, M> {
    type Cap = CSlot;

    fn page_request<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: pager::methods::page_request::Request<'a>,
    ) {
        self.server.fault(self.value, req.offset);
    }
}

/// Which manager each account is, and how far its search has come. A session
/// that no bind made has no role, but the account of the session whose reply
/// gave it, which is its grant's. A grant keeps its role and its account for
/// the whole run.
#[derive(Debug, Default)]
pub(crate) struct Managers([Option<Manager>; LIMITS.grants as usize]);

#[derive(Debug)]
struct Manager {
    payer: Payer,
    number: u32,
    /// The last object that its search looked at, which may be another's.
    /// None: it hasn't begun.
    last: Option<ObjectId>,
}

impl Managers {
    fn of(&self, payer: Payer) -> Option<u32> {
        let mut all = self.0.iter().flatten();
        all.find(|m| m.payer == payer).map(|m| m.number)
    }

    /// None if there are more accounts than grants, which can't be.
    fn note(&mut self, payer: Payer, number: u32) -> Option<&mut Manager> {
        let is = |m: &&mut Option<Manager>| m.as_ref().is_none_or(|m| m.payer == payer);
        let place = self.0.iter_mut().find(is)?;
        let new = || Manager {
            payer,
            number,
            last: None,
        };
        let m = place.get_or_insert_with(new);
        if m.number != number {
            // Another grant, with the account of one that is over.
            *m = new();
        }
        Some(m)
    }
}

/// One request on a session.
struct On<'v, 'c, 'm, M: Machine> {
    server: &'v mut Server<'c, 'm, M>,
    host: &'v mut dyn Host<CSlot>,
    /// The capability that the answer shares.
    shared: Option<CSlot>,
    /// An attribute's value, while it is sent.
    value: [u8; MAX_ATTRIBUTE],
    /// A page, while it is sent, with the storage that has it.
    page: Option<PageRead<'c, 'm, M>>,
    /// The objects of an answer, while it is sent.
    listed: [[u8; 32]; MOST_LISTED],
}

impl<M: Machine> On<'_, '_, '_, M> {
    /// The manager that this session is (module docs).
    fn manager<'a>(&self) -> Answer<'a, u32> {
        let role = self.host.session().role;
        role.ok_or_else(|| fail(Refused::NoSuchObject))
    }

    /// A session of an object's page errors. One that no reply gives ends
    /// with the call, so it is made before anything is changed.
    fn errors<'a>(&mut self, object: [u8; 32], manager: u32) -> Answer<'a, CSlot> {
        let noted = self
            .server
            .managers
            .note(self.host.session().payer, manager);
        noted.ok_or_else(|| Fail::rpc(internal()))?;
        let label = self.host.session().label;
        let session = self.host.issue(Issue {
            served: PAGE_ERROR,
            groups: Groups::All,
            object: Object::Id(object),
            label: label.as_str(),
        });
        session.map_err(|e| {
            Fail::rpc(match e {
                NotMade::Limit(l) => l.error(),
                NotMade::Port(e) => e.error,
                NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => internal(),
            })
        })
    }

    /// The memory of an open object, for a reply to copy.
    fn memory<'a>(&mut self, o: Opened, read_only: bool) -> Answer<'a, CapArg<'_, CSlot>> {
        let slot = self.server.with(|s| {
            let (_, slots) = s.table().get(o.row).ok_or(Refused::System)?;
            Ok(match read_only {
                true => slots.read_only,
                false => slots.memory,
            })
        });
        Ok(CapArg::Share(self.shared.insert(slot.map_err(fail)?)))
    }
}

impl<M: Machine> store::Server for On<'_, '_, '_, M> {
    type Cap = CSlot;

    fn create<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::create::Request<'a>,
    ) -> Answer<'a, m::create::Reply<'a, CapArg<'a, CSlot>>> {
        // It names no object that isn't there.
        let role = self.host.session().role;
        let manager = role.ok_or_else(|| Fail::rpc(not_granted()))?;
        let errors = self.errors(req.object, manager)?;
        let id = ObjectId::from_octets(req.object);
        let made = self.server.create(id, manager, req.size, req.maximum);
        Ok(m::create::Reply {
            memory: self.memory(made.map_err(fail)?, false)?,
            errors: CapArg::Move(errors),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::open::Request<'a>,
    ) -> Answer<'a, m::open::Reply<'a, CapArg<'a, CSlot>>> {
        let manager = self.manager()?;
        let errors = self.errors(req.object, manager)?;
        let id = ObjectId::from_octets(req.object);
        let open = self.server.open(id, manager, req.maximum);
        let open = open.map_err(fail)?;
        Ok(m::open::Reply {
            memory: self.memory(open, false)?,
            errors: CapArg::Move(errors),
            size: open.size,
            unknown_: u(),
        })
    }

    fn open_read_only<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::open_read_only::Request<'a>,
    ) -> Answer<'a, m::open_read_only::Reply<'a, CapArg<'a, CSlot>>> {
        let manager = self.manager()?;
        let errors = self.errors(req.object, manager)?;
        let id = ObjectId::from_octets(req.object);
        let open = self.server.open_read_only(id, manager);
        let open = open.map_err(fail)?;
        Ok(m::open_read_only::Reply {
            memory: self.memory(open, true)?,
            errors: CapArg::Move(errors),
            size: open.size,
            unknown_: u(),
        })
    }

    fn resize<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::resize::Request<'a>,
    ) -> Answer<'a, m::resize::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let resized = self.server.resize(id, manager, req.size);
        resized.map_err(fail)?;
        Ok(m::resize::Reply { unknown_: u() })
    }

    fn commit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::commit::Request<'a>,
    ) -> Answer<'a, m::commit::Reply<'a>> {
        let manager = self.manager()?;
        let mut ids = [ObjectId::from_octets([0; 32]); MAX_SET];
        let mut count = 0;
        for (object, id) in req.objects.iter().zip(&mut ids) {
            *id = ObjectId::from_octets(object);
            count += 1;
        }
        // The interface's bound is the store's, so none was left out.
        let set = ids.get(..count).unwrap_or(&[]);
        self.server.commit(set, manager).map_err(fail)?;
        Ok(m::commit::Reply { unknown_: u() })
    }

    fn delete<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::delete::Request<'a>,
    ) -> Answer<'a, m::delete::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        self.server.delete(id, manager).map_err(fail)?;
        Ok(m::delete::Reply { unknown_: u() })
    }

    fn attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::attribute::Request<'a>,
    ) -> Answer<'a, m::attribute::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let (server, buffer) = (&mut *self.server, &mut self.value);
        let value = server.attribute(id, manager, req.attribute, buffer);
        Ok(m::attribute::Reply {
            value: Bytes::Borrowed(value.map_err(fail)?),
            unknown_: u(),
        })
    }

    fn set_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::set_attribute::Request<'a>,
    ) -> Answer<'a, m::set_attribute::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let set = self
            .server
            .set_attribute(id, manager, req.attribute, &req.value);
        set.map_err(fail)?;
        Ok(m::set_attribute::Reply { unknown_: u() })
    }

    fn remove_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::remove_attribute::Request<'a>,
    ) -> Answer<'a, m::remove_attribute::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let removed = self.server.remove_attribute(id, manager, req.attribute);
        removed.map_err(fail)?;
        Ok(m::remove_attribute::Reply { unknown_: u() })
    }

    fn close<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::close::Request<'a>,
    ) -> Answer<'a, m::close::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        self.server.close(id, manager).map_err(fail)?;
        Ok(m::close::Reply { unknown_: u() })
    }

    fn revert<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::revert::Request<'a>,
    ) -> Answer<'a, m::revert::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        self.server.revert(id, manager).map_err(fail)?;
        Ok(m::revert::Reply { unknown_: u() })
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::info::Request<'a>,
    ) -> Answer<'a, m::info::Reply<'a>> {
        let role = self.host.session().role;
        role.ok_or_else(|| Fail::rpc(not_granted()))?;
        let info = self.server.with(|s| Ok(s.store().info())).map_err(fail)?;
        Ok(m::info::Reply {
            block_size: PAGE as u32,
            blocks: info.blocks,
            available: info.available.saturating_mul(PAGE),
            unknown_: u(),
        })
    }

    fn objects<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::objects::Request<'a>,
    ) -> Answer<'a, m::objects::Reply<'a>> {
        // It names no object that isn't there.
        let role = self.host.session().role;
        let manager = role.ok_or_else(|| Fail::rpc(not_granted()))?;
        let payer = self.host.session().payer;
        let noted = self.server.managers.note(payer, manager);
        let last = noted.ok_or_else(|| Fail::rpc(internal()))?.last;
        let after = last.filter(|_| !req.from_start);
        // If it fails, it had found nothing, and the next call begins there.
        let found = self.server.objects(manager, after).map_err(fail)?;
        if let Some(m) = self.server.managers.note(payer, manager) {
            m.last = found.last();
        }
        for (to, id) in self.listed.iter_mut().zip(found.ids()) {
            *to = id.octets();
        }
        let listed = self.listed.get(..found.ids().len());
        Ok(m::objects::Reply {
            objects: Seq::Slice(listed.unwrap_or(&[])),
            done: found.done,
            missing: found.missing,
            unknown_: u(),
        })
    }

    fn read_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::read_page::Request<'a>,
    ) -> Answer<'a, m::read_page::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let read = self.server.read_page(id, manager, req.page);
        let page = self.page.insert(read.map_err(fail)?);
        Ok(m::read_page::Reply {
            data: Bytes::Borrowed(page.data()),
            size: page.size,
            unknown_: u(),
        })
    }

    fn write_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::write_page::Request<'a>,
    ) -> Answer<'a, m::write_page::Reply<'a>> {
        let manager = self.manager()?;
        let id = ObjectId::from_octets(req.object);
        let written = self.server.write_page(id, manager, req.page, &req.data);
        written.map_err(fail)?;
        Ok(m::write_page::Reply { unknown_: u() })
    }
}

impl<M: Machine> sequence::Server for On<'_, '_, '_, M> {
    type Cap = CSlot;

    fn reserve<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: sequence::methods::reserve::Request<'a>,
    ) -> Result<sequence::methods::reserve::Reply<'a>, Fail<'a, sequence::errors::Error<'a>>> {
        use aspis_store::Error as E;
        use sequence::errors::{Error, detail};
        let authority = Uuid::from_octets(req.authority);
        let reserved = self.server.reserve(&authority, req.count);
        let (first, last) = reserved.map_err(|e| {
            Fail::app(match e {
                E::NoAuthority => Error::NoSuchAuthority(detail::NoSuchAuthority { unknown_: u() }),
                E::Invalid => Error::InvalidCount(detail::InvalidCount { unknown_: u() }),
                E::Exhausted => Error::Exhausted(detail::Exhausted { unknown_: u() }),
                // The numbers are never given, so asking again is right.
                _ => Error::VolumeOffline(detail::VolumeOffline { unknown_: u() }),
            })
        })?;
        Ok(sequence::methods::reserve::Reply {
            first,
            last,
            unknown_: u(),
        })
    }
}

impl<M: Machine> page_error::Server for On<'_, '_, '_, M> {
    type Cap = CSlot;

    fn page_error<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: page_error::methods::page_error::Request<'a>,
    ) -> Result<page_error::methods::page_error::Reply<'a>, Fail<'a, page_error::errors::Error<'a>>>
    {
        let Object::Id(object) = self.host.session().object else {
            // One that was bound, and not made for an object.
            return Err(Fail::rpc(no_such_object()));
        };
        let manager = self.server.managers.of(self.host.session().payer);
        let manager = manager.ok_or_else(|| Fail::rpc(internal()))?;
        let page = req.offset / PAGE;
        let id = ObjectId::from_octets(object);
        let storage = self.server.storage();
        let checked = storage.map(|mut s| s.check(id, manager, page));
        let checked = checked.ok_or_else(|| Fail::rpc(internal()))?;
        checked.map_err(Fail::app)?;
        Ok(page_error::methods::page_error::Reply {
            offset: page * PAGE,
            length: PAGE,
            unknown_: u(),
        })
    }
}

impl<M: Machine> lifecycle::Server for On<'_, '_, '_, M> {
    type Cap = CSlot;

    /// The call's deadline isn't looked at: the pieces have times of their
    /// own, which end well within what the root server gives (ADR 0081, rule
    /// 4). Where it ends sooner, that is a restart like any other.
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        use lifecycle::errors::{Error, detail};
        let storage = self.server.storage();
        match storage.map_or(Err(Unfinished::Failed), |mut s| s.finish()) {
            Ok(()) => Ok(lifecycle::methods::stop::Reply { unknown_: u() }),
            Err(why) => Err(Fail::app(Error::Unfinished(detail::Unfinished {
                detail: match why {
                    Unfinished::Stopped => 1,
                    Unfinished::Seed => 2,
                    Unfinished::Failed => 3,
                },
                unknown_: u(),
            }))),
        }
    }

    /// The thread that serves the clients answers, between two turns. So an
    /// answer says that they are served too, whatever the volume's state.
    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        aspis_session::lifecycle::alive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The place of a search stays with its grant, and goes with it: whoever
    /// has the account next begins anew.
    #[test]
    fn a_place_is_its_grants() {
        let last = Some(ObjectId::from_octets([1; 32]));
        let mut m = Managers::default();
        m.note(Payer::SERVER, 7).unwrap().last = last;
        assert_eq!(m.note(Payer::SERVER, 7).unwrap().last, last);
        assert_eq!(m.of(Payer::SERVER), Some(7));
        assert_eq!(m.note(Payer::SERVER, 9).unwrap().last, None);
        assert_eq!(m.of(Payer::SERVER), Some(9));
    }
}
