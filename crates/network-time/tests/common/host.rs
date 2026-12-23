// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's process on the fake kernel, behind the real server's loop,
//! for a service that a test wrote. Whoever tests it gets grants.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Bound, Limits, Served, Table, Timing};
use aspis_call::server::Service as Serves;
use aspis_call::session::Object;
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread};
use aspis_session::{Caller, Kernel, Parts, Server, Session, Space, Stop, Until};
use idl_rt::cap::Rights;
use idl_rt::channel::CallOptions;
use idl_rt::view::Unknown;
use idl_rt::wire::Id;

/// 1,000 counts a second, so a count is a millisecond.
pub const T: Timing = Timing::at(1_000);

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

const GRANTS: usize = 4;
const ACCOUNTS: usize = GRANTS + 1;
const BADGES: usize = 4;
const CELLS: usize = 4 * ACCOUNTS;

/// The network server's own limits.
const LIMITS: Limits = Limits {
    slots: 44,
    runtime_slots: 16,
    grants: GRANTS as u8,
    issued: 0,
    badges: Bound {
        floor: 2,
        max: BADGES as u8,
    },
    held: Bound { floor: 2, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: ACCOUNTS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: 1,
    cells_per_badge: 6,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

type Loop =
    Server<'static, Thread, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, ACCOUNTS>;

/// The service is one object, without an ID.
pub struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&Id>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// A process's thread and its space.
#[derive(Clone)]
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    /// How many slots were free at the start.
    pub all: u64,
}

impl Process {
    pub fn new(node: &Node) -> Process {
        let k = node.process();
        // A server is the node's as long as the node lasts.
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        let all = space.available();
        Process { k, space, all }
    }

    pub fn caller(&self, prefix: fn() -> Option<[u8; 8]>) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix,
            timing: T,
        }
    }
}

/// The slots of every server's process that this module uses. A service has
/// those from [`OWN`] on.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
pub const OWN: u64 = 10;

/// A service that serves, and what mints grants for it.
pub struct Hosted<S> {
    pub process: Process,
    pub service: Rc<RefCell<S>>,
    server: Rc<RefCell<Loop>>,
    /// How long it takes over each call, in counts.
    pub slow: Rc<Cell<u64>>,
    root: Process,
    minted: u32,
}

impl<S: Serves<CSlot> + 'static> Hosted<S> {
    /// `make` makes the service in its process.
    pub fn new(
        node: &Node,
        served: &'static [Served],
        make: impl FnOnce(&Process) -> S,
    ) -> Hosted<S> {
        let process = Process::new(node);
        let k = &process.k;
        k.endpoint(k.slot(ENDPOINT));
        k.reply_object(k.slot(REPLY));
        let parts = Parts {
            endpoint: k.slot(ENDPOINT),
            reply: k.slot(REPLY),
            limits: LIMITS,
            epoch: 0,
            served,
            long: None,
        };
        let caller = process.caller(|| Some(*b"service1"));
        let mut server = Loop::start(parts, &caller, Bootstrap).expect("it starts");
        // The root server, which mints.
        let root = Process::new(node);
        let (core, port) = server.split();
        let made = core.issue_minter(port).expect("a minter").cap;
        node.give((k, made), (&root.k, root.k.slot(1)), Rights(15), 0);
        process.space.discard(k, made);
        let hosted = Hosted {
            service: Rc::new(RefCell::new(make(&process))),
            process,
            server: Rc::new(RefCell::new(server)),
            slow: Rc::default(),
            root,
            minted: 0,
        };
        hosted.answers();
        hosted
    }

    /// It serves from now on.
    pub fn answers(&self) {
        let (server, service) = (self.server.clone(), self.service.clone());
        let slow = self.slow.clone();
        let mut buf = vec![0; 4_096];
        let k = &self.process.k;
        let node = k.node().clone();
        k.node().serve(k, k.slot(ENDPOINT), move || {
            node.pass(slow.get());
            let stop = server
                .borrow_mut()
                .run(&mut *service.borrow_mut(), &mut buf);
            assert_eq!(stop, Stop::Canceled);
        });
    }

    /// It answers nobody from now on: a process that hangs.
    pub fn hangs(&self) {
        let k = &self.process.k;
        k.node().stop(k, k.slot(ENDPOINT));
    }

    fn minter(&self) -> grants::Client<Session<'static, Thread>> {
        let caller = self.root.caller(|| Some(*b"rootserv"));
        grants::Client {
            channel: Session::borrowed(&caller, self.root.k.slot(1), 0),
        }
    }

    /// A grant for this interface, in this slot. Its number.
    pub fn grant(&mut self, interface: Id, to: (&Thread, CSlot)) -> u32 {
        self.minted += 1;
        let number = self.minted;
        let mut minter = self.minter();
        let request = minting::mint::Request {
            number,
            object: None,
            role: None,
            label: "network-time".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&now(), request).expect("a grant");
        let cap = got.caps.take(got.reply.grant).expect("a grant");
        let request = minting::allow::Request {
            number,
            allows: grants::types::Allowed {
                interface,
                major: 1,
                groups: None,
                unknown_: u(),
            },
            unknown_: u(),
        };
        minter.allow(&now(), request).expect("it is allowed");
        let node = self.root.k.node();
        node.give((&self.root.k, cap), to, Rights(14), 0);
        number
    }

    /// Every session is over, as when the server started again.
    pub fn end_sessions(&self) {
        for number in 1..=self.minted {
            let request = minting::end_sessions::Request {
                number,
                unknown_: u(),
            };
            self.minter()
                .end_sessions(&now(), request)
                .expect("it does");
        }
    }
}

impl<S> Drop for Hosted<S> {
    fn drop(&mut self) {
        // The node has the server, and the server the node.
        let k = &self.process.k;
        k.node().stop(k, k.slot(ENDPOINT));
    }
}

fn now() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// An eventcount that is made anew: every copy of the old one is gone.
pub fn renew(k: &Thread, at: CSlot) {
    assert!(k.revoke(at) && k.delete(at));
    k.eventcount(at);
}
