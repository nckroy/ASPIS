// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false storage server on the fake kernel, behind the real server's loop,
//! and the key service's process. What the server has "on the disk" outlives
//! its run, and the rest doesn't.

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use aspis_call::{
    authorize::Objects,
    grants::Groups,
    limits::Served,
    server::{Host, Issue, Service},
    session::Object,
};
use aspis_interfaces::aspis::{
    page_error::v1::{self as page_error, errors as pe},
    sequence::v1::{self as sequence, errors as se},
    store::genesis::v1::{self as genesis, errors as ge},
    store::v1::{self as store, errors as oe, methods as m},
};
use aspis_key_sessions::{Grants, Page, Stored, TABLE_LEN, now};
use aspis_keys::{
    ROWS,
    row::PAGE,
    world::{PIECE, STORAGE_LIMIT, Time},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Fault, Node, Op, Thread};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::{Bytes, Unknown},
};

#[path = "../../../storage/tests/common/site.rs"]
mod site;
use site::{Process, Site};

pub const TABLE: ObjectId = ObjectId::from_octets([0x42; 32]);
/// A UUID that has a counter from the start, and one that has none.
pub const OLD: Uuid = Uuid::from_octets(*b"an old\x80\x01\x80authori");
pub const NEW: Uuid = Uuid::from_octets(*b"a node\x80\x01\x80authori");

const STORE: u8 = 0;
const SEQUENCE: u8 = 1;
const PAGE_ERROR: u8 = 2;

static SERVED: [Served; 4] = [
    Served {
        meta: &store::META,
        highest_minor: 0,
    },
    Served {
        meta: &sequence::META,
        highest_minor: 0,
    },
    Served {
        meta: &page_error::META,
        highest_minor: 0,
    },
    Served {
        meta: &genesis::META,
        highest_minor: 0,
    },
];

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The pages of the key table, as they are on the disk.
pub type Pages = Vec<u8>;

/// What is on the disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Disk {
    pub slot: Vec<u8>,
    pub counters: BTreeMap<[u8; 16], u64>,
    pub objects: BTreeMap<[u8; 32], Pages>,
}

/// What the test tells the server, and what the server was asked.
#[derive(Default)]
pub struct Control {
    pub disk: RefCell<Disk>,
    pub serial: RefCell<Option<Vec<u8>>>,
    /// The disk's driver doesn't answer.
    pub silent: Cell<bool>,
    /// The volume takes no changes.
    pub offline: Cell<bool>,
    /// Pages of the table that the disk can't read, and whether it can read
    /// what leads to them.
    pub bad: RefCell<BTreeSet<u64>>,
    pub lost_table: Cell<bool>,
    /// The next change fails in the middle: made or not.
    pub breaks: Cell<Option<bool>>,
    /// Each request takes this many counts.
    pub takes: Cell<u64>,
    /// The next commits can't write everything back.
    pub unfinished: Cell<u32>,
    /// The names of the methods that were asked for, in order.
    pub asked: RefCell<Vec<&'static str>>,
    /// The deadlines of the requests, as the server sees them.
    pub deadlines: RefCell<Vec<Option<u64>>>,
}

/// One run of the server.
struct False {
    k: Thread,
    c: Rc<Control>,
    staging: Vec<u8>,
    /// The memory of the open objects, in these slots of the process's.
    open: BTreeMap<[u8; 32], CSlot>,
    next: u64,
    /// Objects that are created and not committed.
    new: BTreeSet<[u8; 32]>,
    session: Option<Object>,
}

struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

site::no_streams!(False);

impl Service<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.k.node().pass(self.c.takes.get());
        self.session = Some(host.session().object);
        let mut on = On {
            errors: None,
            memory: None,
            s: self,
            host,
        };
        match served {
            STORE => store::dispatch(&mut on, req, resp),
            SEQUENCE => sequence::dispatch(on.s, req, resp),
            PAGE_ERROR => page_error::dispatch(on.s, req, resp),
            _ => genesis::dispatch(on.s, req, resp),
        }
    }
}

struct On<'v> {
    s: &'v mut False,
    host: &'v mut dyn Host<CSlot>,
    errors: Option<CSlot>,
    memory: Option<CSlot>,
}

macro_rules! own {
    ($of:ident, $e:ident $(, $f:ident: $v:expr)*) => {
        Fail::app($of::Error::$e($of::detail::$e {
            $($f: $v,)*
            unknown_: u(),
        }))
    };
}

impl False {
    fn ask(&self, what: &'static str, deadline: Option<u64>) {
        self.c.asked.borrow_mut().push(what);
        self.c.deadlines.borrow_mut().push(deadline);
    }

    /// Whether the volume can be changed, and whether the change that comes
    /// is to be made or to fail: made or not.
    fn breaks(&self) -> Option<bool> {
        let how = self.c.breaks.take();
        if how.is_some() {
            self.c.offline.set(true);
        }
        how
    }

    /// The object's memory, with what is on the disk.
    fn memory(&mut self, id: [u8; 32], pages: &[u8]) -> CSlot {
        if let Some(at) = self.open.get(&id) {
            return *at;
        }
        self.next += 1;
        let at = self.k.slot(100 + self.next % 20);
        self.k.memory(at, ROWS);
        let w = self.k.map(at, 0, ROWS as u64, true).unwrap();
        use aspis_session::Kernel;
        assert!(self.k.write(&w, 0, pages));
        self.k.unmap(&w);
        self.open.insert(id, at);
        at
    }

    fn drop_memory(&mut self, id: [u8; 32]) {
        if let Some(at) = self.open.remove(&id) {
            self.k.destroy(at);
        }
    }

    fn change_slot(&mut self, length: u16, authority: Option<[u8; 16]>) -> Result<(), Changed> {
        let staging = std::mem::take(&mut self.staging);
        if staging.len() != usize::from(length) || staging.is_empty() {
            return Err(Changed::Incomplete(staging.len() as u16));
        }
        if self.c.offline.get() {
            return Err(Changed::Offline);
        }
        let mut disk = self.c.disk.borrow_mut();
        if authority.is_some_and(|a| disk.counters.contains_key(&a)) {
            return Err(Changed::HasRow);
        }
        if authority.is_some() && disk.counters.len() >= 3 {
            return Err(Changed::Full);
        }
        let how = self.breaks();
        if how != Some(false) {
            disk.slot = staging;
            if let Some(a) = authority {
                disk.counters.insert(a, 0);
            }
        }
        if how.is_some() {
            return Err(Changed::Broken);
        }
        Ok(())
    }
}

enum Changed {
    Incomplete(u16),
    Offline,
    HasRow,
    Full,
    Broken,
}

impl Changed {
    fn fail(self) -> Fail<'static, ge::Error<'static>> {
        match self {
            Changed::Incomplete(filled) => own!(ge, Incomplete, filled: filled),
            Changed::Offline => own!(ge, VolumeOffline),
            Changed::HasRow => own!(ge, HasRow),
            Changed::Full => own!(ge, Full),
            Changed::Broken => own!(ge, MediaError),
        }
    }
}

type Slot<'a, R> = Result<R, Fail<'a, ge::Error<'a>>>;

impl genesis::Server for False {
    type Cap = CSlot;

    fn facts<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: genesis::methods::facts::Request<'a>,
    ) -> Slot<'a, genesis::methods::facts::Reply<'a>> {
        self.ask("facts", cx.deadline);
        if self.c.silent.get() {
            return Err(own!(ge, UnknownSerial));
        }
        let serial = self.c.serial.borrow().clone();
        Ok(genesis::methods::facts::Reply {
            counters: !self.c.disk.borrow().counters.is_empty(),
            serial: serial.map(|s| Bytes::Borrowed(Box::leak(s.into_boxed_slice()))),
            unknown_: u(),
        })
    }

    fn read<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: genesis::methods::read::Request<'a>,
    ) -> Slot<'a, genesis::methods::read::Reply<'a>> {
        self.ask("read", cx.deadline);
        if self.c.offline.get() {
            return Err(own!(ge, VolumeOffline));
        }
        let slot = self.c.disk.borrow().slot.clone();
        let Some(rest) = slot.get(usize::from(req.at)..) else {
            return Err(own!(ge, OutOfRange));
        };
        let part = rest[..rest.len().min(PIECE)].to_vec();
        Ok(genesis::methods::read::Reply {
            part: Bytes::Borrowed(Box::leak(part.into_boxed_slice())),
            length: slot.len() as u16,
            unknown_: u(),
        })
    }

    fn put<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: genesis::methods::put::Request<'a>,
    ) -> Slot<'a, genesis::methods::put::Reply<'a>> {
        self.ask("put", cx.deadline);
        if req.at == 0 {
            self.staging.clear();
        }
        let at = usize::from(req.at);
        // The last piece again changes nothing.
        let again = self.staging.get(at..) == Some(&req.part[..]);
        if !again && at != self.staging.len() {
            let filled = self.staging.len() as u16;
            return Err(own!(ge, OutOfOrder, filled: filled));
        }
        if !again {
            self.staging.extend_from_slice(&req.part);
        }
        Ok(genesis::methods::put::Reply { unknown_: u() })
    }

    fn replace<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: genesis::methods::replace::Request<'a>,
    ) -> Slot<'a, genesis::methods::replace::Reply<'a>> {
        self.ask("replace", cx.deadline);
        let done = self.change_slot(req.length, None);
        done.map_err(Changed::fail)?;
        Ok(genesis::methods::replace::Reply { unknown_: u() })
    }

    fn renew<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: genesis::methods::renew::Request<'a>,
    ) -> Slot<'a, genesis::methods::renew::Reply<'a>> {
        self.ask("renew", cx.deadline);
        let done = self.change_slot(req.length, Some(req.authority));
        done.map_err(Changed::fail)?;
        Ok(genesis::methods::renew::Reply { unknown_: u() })
    }
}

impl sequence::Server for False {
    type Cap = CSlot;

    fn reserve<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: sequence::methods::reserve::Request<'a>,
    ) -> Result<sequence::methods::reserve::Reply<'a>, Fail<'a, se::Error<'a>>> {
        self.ask("reserve", cx.deadline);
        if self.c.offline.get() {
            return Err(own!(se, VolumeOffline));
        }
        let mut disk = self.c.disk.borrow_mut();
        let Some(mark) = disk.counters.get_mut(&req.authority) else {
            return Err(own!(se, NoSuchAuthority));
        };
        if *mark == u64::MAX {
            return Err(own!(se, Exhausted));
        }
        let first = *mark + 1;
        *mark += u64::from(req.count);
        Ok(sequence::methods::reserve::Reply {
            first,
            last: *mark,
            unknown_: u(),
        })
    }
}

impl page_error::Server for False {
    type Cap = CSlot;

    fn page_error<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: page_error::methods::page_error::Request<'a>,
    ) -> Result<page_error::methods::page_error::Reply<'a>, Fail<'a, pe::Error<'a>>> {
        self.ask("page_error", cx.deadline);
        let Some(Object::Id(id)) = self.session else {
            panic!("a session of no object");
        };
        assert!(self.open.contains_key(&id));
        let (offset, length) = (req.offset, PAGE as u64);
        if self.c.silent.get() {
            return Err(own!(pe, VolumeOffline));
        }
        if self.c.bad.borrow().contains(&(offset / length)) {
            return Err(own!(pe, ChecksumMismatch, offset: offset, length: length));
        }
        Ok(page_error::methods::page_error::Reply {
            offset,
            length,
            unknown_: u(),
        })
    }
}

type Answer<'a, R> = Result<R, Fail<'a, oe::Error<'a>>>;

impl On<'_> {
    fn hand_out(&mut self, id: [u8; 32], pages: &[u8]) {
        let issue = Issue {
            served: PAGE_ERROR,
            groups: Groups::All,
            object: Object::Id(id),
            label: "page errors",
        };
        self.errors = Some(self.host.issue(issue).unwrap());
        self.memory = Some(self.s.memory(id, pages));
    }
}

impl store::Server for On<'_> {
    type Cap = CSlot;

    fn create<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::create::Request<'a>,
    ) -> Answer<'a, m::create::Reply<'a, CapArg<'a, CSlot>>> {
        self.s.ask("create", cx.deadline);
        assert_eq!((req.size, req.maximum), (TABLE_LEN, TABLE_LEN));
        if self.s.c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        let there = self.s.c.disk.borrow().objects.contains_key(&req.object);
        if there || !self.s.new.insert(req.object) {
            return Err(own!(oe, ObjectExists));
        }
        self.hand_out(req.object, &[0; TABLE_LEN as usize]);
        Ok(m::create::Reply {
            memory: CapArg::Share(self.memory.as_ref().unwrap()),
            errors: CapArg::Move(self.errors.take().unwrap()),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::open::Request<'a>,
    ) -> Answer<'a, m::open::Reply<'a, CapArg<'a, CSlot>>> {
        self.s.ask("open", cx.deadline);
        if self.s.c.lost_table.get() || self.s.c.silent.get() {
            return Err(own!(oe, MediaError));
        }
        let pages = self.s.c.disk.borrow().objects.get(&req.object).cloned();
        let new = self.s.new.contains(&req.object);
        let pages = pages.or(new.then(|| vec![0; TABLE_LEN as usize]));
        let Some(pages) = pages else {
            return Err(own!(oe, NoSuchObject));
        };
        self.hand_out(req.object, &pages);
        Ok(m::open::Reply {
            memory: CapArg::Share(self.memory.as_ref().unwrap()),
            errors: CapArg::Move(self.errors.take().unwrap()),
            size: TABLE_LEN,
            unknown_: u(),
        })
    }

    fn commit<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::commit::Request<'a>,
    ) -> Answer<'a, m::commit::Reply<'a>> {
        self.s.ask("commit", cx.deadline);
        let id: [u8; 32] = req.objects.iter().next().unwrap();
        if self.s.c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        let unfinished = self.s.c.unfinished.get();
        if unfinished > 0 {
            self.s.c.unfinished.set(unfinished - 1);
            return Err(own!(oe, WriteBackUnfinished));
        }
        let there = self.s.c.disk.borrow().objects.contains_key(&id);
        if !there && !self.s.new.contains(&id) {
            return Err(own!(oe, NoSuchObject));
        }
        let mut pages = vec![0; TABLE_LEN as usize];
        match self.s.open.get(&id) {
            Some(at) => {
                let w = self.s.k.map(*at, 0, ROWS as u64, false).unwrap();
                assert!(w.read(0, &mut pages));
                self.s.k.unmap(&w);
            }
            None if there => pages = self.s.c.disk.borrow().objects[&id].clone(),
            None => {}
        }
        let how = self.s.breaks();
        if how != Some(false) {
            self.s.c.disk.borrow_mut().objects.insert(id, pages);
            self.s.new.remove(&id);
        }
        if how.is_some() {
            return Err(own!(oe, MediaError));
        }
        Ok(m::commit::Reply { unknown_: u() })
    }

    fn revert<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: m::revert::Request<'a>,
    ) -> Answer<'a, m::revert::Reply<'a>> {
        self.s.ask("revert", cx.deadline);
        if self.s.c.offline.get() {
            return Err(own!(oe, VolumeOffline));
        }
        self.s.drop_memory(req.object);
        self.s.new.remove(&req.object);
        if !self.s.c.disk.borrow().objects.contains_key(&req.object) {
            return Err(own!(oe, NoSuchObject));
        }
        Ok(m::revert::Reply { unknown_: u() })
    }

    fn open_read_only<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::open_read_only::Request<'a>,
    ) -> Answer<'a, m::open_read_only::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("never asked")
    }

    fn resize<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::resize::Request<'a>,
    ) -> Answer<'a, m::resize::Reply<'a>> {
        panic!("never asked")
    }

    fn delete<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::delete::Request<'a>,
    ) -> Answer<'a, m::delete::Reply<'a>> {
        panic!("never asked")
    }

    fn attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::attribute::Request<'a>,
    ) -> Answer<'a, m::attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn set_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::set_attribute::Request<'a>,
    ) -> Answer<'a, m::set_attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn remove_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::remove_attribute::Request<'a>,
    ) -> Answer<'a, m::remove_attribute::Reply<'a>> {
        panic!("never asked")
    }

    fn close<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::close::Request<'a>,
    ) -> Answer<'a, m::close::Reply<'a>> {
        panic!("never asked")
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::info::Request<'a>,
    ) -> Answer<'a, m::info::Reply<'a>> {
        panic!("never asked")
    }

    fn objects<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::objects::Request<'a>,
    ) -> Answer<'a, m::objects::Reply<'a>> {
        panic!("never asked")
    }

    fn read_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::read_page::Request<'a>,
    ) -> Answer<'a, m::read_page::Reply<'a>> {
        panic!("never asked")
    }

    fn write_page<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::write_page::Request<'a>,
    ) -> Answer<'a, m::write_page::Reply<'a>> {
        panic!("never asked")
    }
}

/// The key service's mapping. An access that would fault ends the test, and
/// so does one to a page that the disk can't read.
pub struct Hands {
    k: Thread,
    c: Rc<Control>,
    pub refuses: Rc<Cell<bool>>,
}

impl Hands {
    fn there(&self, page: u64, fetch: u64) {
        assert!(fetch > 0, "the access would fault at once");
        assert!(!self.c.bad.borrow().contains(&page), "it would fault");
    }
}

impl Page for Hands {
    fn load(&mut self, object: CSlot, page: u64, fetch: u64, to: &mut [u8; PAGE]) -> bool {
        self.there(page, fetch);
        if self.refuses.get() {
            return false;
        }
        let Some(w) = self.k.map(object, page, 1, false) else {
            return false;
        };
        assert!(w.read(0, to), "the access faults");
        self.k.unmap(&w);
        true
    }

    fn save(&mut self, object: CSlot, page: u64, fetch: u64, from: &[u8; PAGE]) -> bool {
        use aspis_session::Kernel;
        self.there(page, fetch);
        if self.refuses.get() {
            return false;
        }
        let Some(w) = self.k.map(object, page, 1, true) else {
            return false;
        };
        assert!(self.k.write(&w, 0, from), "the access faults");
        self.k.unmap(&w);
        true
    }
}

thread_local! {
    /// How often the stack was cleared.
    pub static CLEARED: Cell<u32> = const { Cell::new(0) };
}

fn clear() {
    CLEARED.set(CLEARED.get() + 1);
}

/// A node with the storage server, which can start again, and the key
/// service's process.
pub struct World {
    pub node: Node,
    pub site: Rc<Site>,
    pub c: Rc<Control>,
    pub client: Process,
    grants: Grants,
    pub refuses: Rc<Cell<bool>>,
}

/// The free slots of the process, with no session.
pub struct Free(u64);

impl World {
    /// The disk has a slot, a counter and no table.
    pub fn new() -> World {
        let node = Node::new();
        let site = Rc::new(Site::new(&node, &SERVED).offers(SEQUENCE));
        let c = Rc::<Control>::default();
        *c.disk.borrow_mut() = Disk {
            slot: record(1, 1500),
            counters: BTreeMap::from([(OLD.octets(), 64)]),
            objects: BTreeMap::new(),
        };
        *c.serial.borrow_mut() = Some(b"0123456789abcdef".to_vec());
        start(&site, &c);
        let client = Process::new(&node);
        let slot = |n| client.k.slot(n);
        let grants = Grants {
            objects: slot(1),
            numbers: slot(2),
        };
        site.grant((&client.k, grants.objects));
        site.offered((&client.k, grants.numbers));
        World {
            node,
            site,
            c,
            client,
            grants,
            refuses: Rc::default(),
        }
    }

    /// The disk has the key table too, with other octets on each page.
    pub fn with_table() -> World {
        let w = World::new();
        let pages = (0..ROWS).flat_map(|n| page(n as u8 + 1)).collect();
        let mut disk = w.c.disk.borrow_mut();
        disk.objects.insert(TABLE.octets(), pages);
        drop(disk);
        w
    }

    /// The seam that is tested, in a new run of the key service.
    pub fn stored(&self) -> Stored<'static, Thread, Hands> {
        let hands = Hands {
            k: self.client.k.clone(),
            c: self.c.clone(),
            refuses: self.refuses.clone(),
        };
        Stored::new(&self.client.caller(), self.grants, hands, clear)
    }

    /// The storage server starts again. What it hadn't committed is gone.
    pub fn restart(&self) {
        restart(&self.site, &self.c);
    }

    /// Has it start again just before the next operation that `which` picks,
    /// which may go wrong besides.
    pub fn restart_before(&self, which: fn(&Op) -> bool, fault: Option<Fault>) {
        let (site, c) = (self.site.clone(), self.c.clone());
        self.client.k.before(which, move || {
            restart(&site, &c);
            fault
        });
    }

    /// The limit that the key service gives a call to the storage server.
    pub fn until(&self) -> Time {
        now(&self.client.caller()).after(STORAGE_LIMIT)
    }

    pub fn disk(&self) -> Disk {
        self.c.disk.borrow().clone()
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.c.asked.take()
    }

    /// Nothing is left of what the calls used, once the seam is gone.
    pub fn check(&self) {
        assert_eq!(self.client.k.mappings(), 0);
        assert_eq!(self.client.space.unclosed(), 0);
        assert_eq!(self.client.space.available(), self.client.all);
    }
}

fn start(site: &Site, c: &Rc<Control>) {
    let c = c.clone();
    site.start(move |k| False {
        k: k.clone(),
        c,
        staging: Vec::new(),
        open: BTreeMap::new(),
        next: 0,
        new: BTreeSet::new(),
        session: None,
    });
}

fn restart(site: &Site, c: &Rc<Control>) {
    site.stop();
    start(site, c);
}

/// A slot's record, for these tests.
pub fn record(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// A page of the table.
pub fn page(fill: u8) -> [u8; PAGE] {
    let mut page = [fill; PAGE];
    page[17] = 0xEE;
    page
}
