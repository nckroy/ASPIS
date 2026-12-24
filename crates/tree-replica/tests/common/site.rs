// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's process on `aspis-session`'s fake kernel: a
//! real server of `aspis.tree/1`, with long messages, over the [`Model`]. The
//! root server's process has the endpoint and the grants, and starts a new run
//! of the service. The client is a process beside them. A count is a
//! millisecond, and it goes on only when something waits.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::{
    cell::{Cell, RefCell, RefMut},
    collections::VecDeque,
    rc::Rc,
};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table, Timing},
    loans::Loan,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{self, Pulled},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    tree::v1::{
        self as tree,
        errors::{Error, detail},
        methods::{changes, file, list, newest, prove, record, trust, wait_points},
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Buffer, Caller, Kernel, LongParts, Parts, Server, Session, Space, Until,
    testing::{Copier, Node, Op, Thread},
};
use aspis_tree::Path;
use aspis_tree_replica::{
    Time,
    client::{Client, ROOM},
    source::{Part, Refused, Source},
};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    view::{Array, Bytes, Unknown},
};

use crate::common::{MS, model::Model};

pub const T: Timing = Timing::at(1_000);
/// The pages of the longest answer.
const PAGES: usize = 3;
/// A bind in the lists of what was called.
pub const BIND: u16 = 0xB1;
pub const POINTS: u16 = wait_points::NUMBER;
pub const NEWEST: u16 = newest::NUMBER;
pub const LIST: u16 = list::NUMBER;
pub const CLOSE: u16 = 0xFF04;

static SERVED: [Served; 1] = [Served {
    meta: &tree::META,
    highest_minor: tree::MINOR,
}];

const LIMITS: Limits = Limits {
    slots: 60,
    runtime_slots: 16,
    grants: 1,
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const SHARES: Table = Table {
    total: 5,
    floor: 1,
    max: 2,
};

type Serving = Server<'static, Thread, Bootstrap, 1, 3, 24, 1, 16, 16>;

/// What the service does besides what the model says, until told otherwise.
#[derive(Default)]
pub struct Script {
    /// How long each of the next calls takes, in milliseconds.
    pub takes: VecDeque<u64>,
    /// The grant's role opens nothing.
    pub not_yours: bool,
    /// `wait_points` gives something else.
    pub no_eventcount: bool,
}

/// What the server answers with.
struct Desk {
    k: Thread,
    changed: CSlot,
    other: CSlot,
    model: Model,
    script: Rc<RefCell<Script>>,
    /// What the last answer had.
    octets: Vec<u8>,
    more: Vec<u8>,
}

type No<'a> = Fail<'a, Error<'a>>;

fn no<'a>(refused: Refused, absent: Error<'a>) -> No<'a> {
    let unknown_ = Unknown::default();
    Fail::app(match refused {
        Refused::NotNow => Error::NotNow(detail::NotNow { unknown_ }),
        Refused::Moved(epoch) => Error::Moved(detail::Moved { epoch, unknown_ }),
        Refused::Gone => Error::Gone(detail::Gone { unknown_ }),
        Refused::Absent => absent,
    })
}

fn no_file<'a>() -> Error<'a> {
    let unknown_ = Unknown::default();
    Error::NoFile(detail::NoFile { unknown_ })
}

fn no_record<'a>() -> Error<'a> {
    let unknown_ = Unknown::default();
    Error::NoRecord(detail::NoRecord { unknown_ })
}

impl Desk {
    fn begin<'a>(&self) -> Result<(), No<'a>> {
        let takes = self.script.borrow_mut().takes.pop_front();
        self.k.node().pass(takes.unwrap_or(0));
        if self.script.borrow().not_yours {
            return Err(Fail::app(Error::NotYours(detail::NotYours {
                unknown_: Unknown::default(),
            })));
        }
        Ok(())
    }

    fn keep(&mut self, part: Part) -> u32 {
        self.octets = part.octets;
        part.length
    }
}

fn path(octets: &Array<'_, u8, 33>) -> [u8; Path::LEN] {
    let octets: Vec<u8> = octets.0.iter().collect();
    octets.try_into().unwrap()
}

impl tree::Server for Desk {
    type Cap = CSlot;

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: newest::Request<'a>,
    ) -> Result<newest::Reply<'a>, No<'a>> {
        self.begin()?;
        let newest = self.model.newest().map_err(|e| no(e, no_file()))?;
        let is_there = newest.root.is_some();
        self.octets = newest.root.unwrap_or_default();
        Ok(newest::Reply {
            root: is_there.then(|| Bytes::from(&self.octets[..])),
            current: newest.current,
            crl_number: newest.crl_number,
            unknown_: Unknown::default(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: wait_points::Request<'a>,
    ) -> Result<wait_points::Reply<'a, CapArg<'a, CSlot>>, No<'a>> {
        self.begin()?;
        let other = self.script.borrow().no_eventcount;
        Ok(wait_points::Reply {
            changed: CapArg::Share(if other { &self.other } else { &self.changed }),
            unknown_: Unknown::default(),
        })
    }

    fn changes<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: changes::Request<'a>,
    ) -> Result<changes::Reply<'a>, No<'a>> {
        self.begin()?;
        let part = self.model.changes(req.epoch, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_file()))?);
        Ok(changes::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: list::Request<'a>,
    ) -> Result<list::Reply<'a>, No<'a>> {
        self.begin()?;
        assert!(req.under.is_empty(), "the whole tree");
        let page = self.model.list(req.epoch, req.after.as_ref().map(path));
        let page = page.map_err(|e| no(e, no_file()))?;
        self.octets = page.items;
        Ok(list::Reply {
            items: Bytes::from(&self.octets[..]),
            more: page.more,
            unknown_: Unknown::default(),
        })
    }

    fn record<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: record::Request<'a>,
    ) -> Result<record::Reply<'a>, No<'a>> {
        self.begin()?;
        let path = Path::from_octets(path(&req.path)).unwrap();
        let part = self.model.record(req.epoch, &path, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_record()))?);
        Ok(record::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }

    fn prove<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: prove::Request<'a>,
    ) -> Result<prove::Reply<'a>, No<'a>> {
        self.begin()?;
        let path = Path::from_octets(path(&req.path)).unwrap();
        let proved = self.model.prove(&path).map_err(|e| no(e, no_record()))?;
        let is_there = proved.record.is_some();
        self.more = proved.record.unwrap_or_default();
        self.octets = proved.proof;
        Ok(prove::Reply {
            epoch: proved.epoch,
            record: is_there.then(|| Bytes::from(&self.more[..])),
            proof: Bytes::from(&self.octets[..]),
            unknown_: Unknown::default(),
        })
    }

    fn trust<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: trust::Request<'a>,
    ) -> Result<trust::Reply<'a>, No<'a>> {
        self.begin()?;
        let trust = self.model.trust().map_err(|e| no(e, no_file()))?;
        self.octets = trust.certificate;
        Ok(trust::Reply {
            certificate: Bytes::from(&self.octets[..]),
            crl_number: trust.crl_number,
            crl_length: trust.crl_length,
            unknown_: Unknown::default(),
        })
    }

    fn file<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: file::Request<'a>,
    ) -> Result<file::Reply<'a>, No<'a>> {
        self.begin()?;
        let part = self.model.file(req.which, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_file()))?);
        Ok(file::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }
}

struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl streams::Source for Desk {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        panic!("there is no stream");
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Desk {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        tree::dispatch(self, req, resp);
    }
}

/// A process's thread and its slots, which last as long as the test.
struct Process {
    k: Thread,
    space: &'static Space,
}

impl Process {
    fn new(node: &Node) -> Self {
        let k = node.process();
        let space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Self { k, space }
    }

    fn caller(&self, prefix: aspis_session::ids::Prefix) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix,
            timing: T,
        }
    }

    fn buffer(&self, slot: u64) -> Buffer<'static, Thread> {
        let at = self.k.slot(slot);
        self.k.memory(at, PAGES);
        let window = self.k.map(at, 0, PAGES as u64, true).unwrap();
        Buffer::new(&self.k, self.space, at, window).unwrap()
    }
}

// Slots of the root server's and of a run's processes.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const CHANGED: u64 = 3;
const OTHER: u64 = 4;
/// The client's grant.
pub const GRANT: u64 = 9;

struct Inner {
    node: Node,
    root: Process,
    /// The process of the run that serves, and the runs so far.
    run: RefCell<Thread>,
    runs: Cell<u16>,
    model: Model,
    script: Rc<RefCell<Script>>,
}

#[derive(Clone)]
pub struct Site {
    pub node: Node,
    pub model: Model,
    pub client: Thread,
    space: &'static Space,
    free: u64,
    inner: Rc<Inner>,
}

impl Site {
    /// A service over this model, and a client with a grant on it.
    pub fn new(model: &Model) -> Self {
        let node = Node::new();
        let (root, client) = (Process::new(&node), Process::new(&node));
        root.k.endpoint(root.k.slot(ENDPOINT));
        let inner = Inner {
            node: node.clone(),
            run: RefCell::new(root.k.clone()),
            root,
            runs: Cell::new(0),
            model: model.clone(),
            script: Rc::default(),
        };
        let first = inner.start();
        let to = (&client.k, client.k.slot(GRANT));
        node.give((&inner.root.k, first), to, Rights(15), 0);
        Self {
            node,
            model: model.clone(),
            free: client.space.available(),
            space: client.space,
            client: client.k,
            inner: Rc::new(inner),
        }
    }

    pub fn now(&self) -> Time {
        Time(self.node.now() * MS)
    }

    pub fn script(&self) -> RefMut<'_, Script> {
        self.inner.script.borrow_mut()
    }

    /// The service's process ends, and a new run serves on its endpoint. Its
    /// sessions are gone, and its eventcount with every copy of it. The grant
    /// is as good as before.
    pub fn restart(&self) {
        // What the old server had goes with it.
        self.stop();
        let old = self.inner.run.borrow().clone();
        let changed = old.slot(CHANGED);
        assert!(old.revoke(changed) && old.delete(changed));
        self.inner.start();
    }

    /// The service receives nothing from now on.
    pub fn stop(&self) {
        let k = &self.inner.root.k;
        self.node.stop(k, k.slot(ENDPOINT));
    }

    /// It tells that `newest` would say something else.
    pub fn advance(&self) {
        let run = self.inner.run.borrow().clone();
        assert!(run.advance(run.slot(CHANGED)));
    }

    /// The client's process as it calls.
    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: self.space,
            prefix: || Some(*b"replica1"),
            timing: T,
        }
    }

    pub fn copier(&self) -> Copier {
        self.client.copier(PAGES as u64 + 1)
    }

    pub fn grant(&self) -> CSlot {
        self.client.slot(GRANT)
    }

    /// A client that tells of eventcounts here.
    pub fn source<F: FnMut(CSlot)>(&self, tell: F) -> Client<'static, Thread, F> {
        let room = Vec::leak(vec![0; ROOM]);
        Client::new(&self.caller(), self.grant(), self.copier(), room, tell)
    }

    /// The methods of the client's calls since the last time.
    pub fn called(&self) -> Vec<u16> {
        let ops = self.client.take_ops().into_iter();
        ops.filter_map(|op| match op {
            Op::Call(sent) if sent.on == self.grant().address => Some(BIND),
            Op::Call(sent) => Some(sent.method()),
            _ => None,
        })
        .collect()
    }

    /// The client has its grant, and nothing else.
    pub fn check(&self) {
        assert_eq!(self.client.full(), [self.grant().address]);
        assert_eq!(self.space.available(), self.free, "a slot is lost");
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }
}

impl Inner {
    /// Starts a run of the service, and gives the grant of its first client.
    fn start(&self) -> CSlot {
        let own = Process::new(&self.node);
        let k = own.k.clone();
        let (endpoint, reply) = (k.slot(ENDPOINT), k.slot(REPLY));
        let from = (&self.root.k, self.root.k.slot(ENDPOINT));
        self.node.give(from, (&k, endpoint), Rights(15), 0);
        k.reply_object(reply);
        k.eventcount(k.slot(CHANGED));
        k.memory(k.slot(OTHER), 1);
        self.runs.set(self.runs.get() + 1);

        let buffers: Vec<_> = (0..u64::from(SHARES.total))
            .map(|n| own.buffer(10 + n))
            .collect();
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: self.runs.get(),
            served: &SERVED,
            long: Some(LongParts {
                copier: k.copier(PAGES as u64 + 1),
                room: Vec::leak(vec![0; 256]),
                loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
                buffers: Vec::leak(buffers),
                shares: SHARES,
            }),
        };
        let caller = own.caller(|| Some(*b"service1"));
        let mut server = Serving::start(parts, &caller, Bootstrap).unwrap();
        let minter = {
            let (core, port) = server.split();
            core.issue_minter(port).unwrap().cap
        };
        let mut desk = Desk {
            changed: k.slot(CHANGED),
            other: k.slot(OTHER),
            k: k.clone(),
            model: self.model.clone(),
            script: self.script.clone(),
            octets: Vec::new(),
            more: Vec::new(),
        };
        let mut buf = vec![0; ROOM + 256];
        self.node.serve(&k, endpoint, move || {
            server.turn(&mut desk, &mut buf);
        });
        *self.run.borrow_mut() = k.clone();
        self.mint((&k, minter))
    }

    /// The root server mints the client's grant, by the same number for each
    /// run.
    fn mint(&self, minter: (&Thread, CSlot)) -> CSlot {
        let root = &self.root;
        let at = root.space.alloc().unwrap();
        self.node.give(minter, (&root.k, at), Rights(15), 0);
        let caller = root.caller(|| Some(*b"root0001"));
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        let never = CallOptions::new(Until::Never.deadline());
        let mint = minting::mint::Request {
            number: 1,
            object: None,
            role: Some(1),
            label: "replica".into(),
            remote: false,
            unknown_: Unknown::default(),
        };
        let mut got = to.mint(&never, mint).unwrap();
        let grant = got.caps.take(got.reply.grant).unwrap();
        let allow = minting::allow::Request {
            number: 1,
            allows: grants::types::Allowed {
                interface: tree::ID,
                major: tree::MAJOR,
                groups: None,
                unknown_: Unknown::default(),
            },
            unknown_: Unknown::default(),
        };
        to.allow(&never, allow).unwrap();
        grant
    }
}
