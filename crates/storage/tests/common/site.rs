// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server of the call runtime's on the fake kernel, which can restart and
//! gives grants, and the storage server's process beside it.

#![allow(dead_code, unused_imports, unused_macros)]

use std::cell::{Cell, RefCell};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    grants::Groups,
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Issue, Service},
    session::Object,
};
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Buffer, Caller, Kernel, LongParts, Parts, Server, Session, Space, Stop, Turn, Until,
    testing::{Node, Thread},
};
use aspis_storage::wire;
use idl_rt::{cap::Rights, channel::CallOptions, meta::InterfaceMeta, view::Unknown};

/// 1,000 counts a second, so a count is a millisecond.
pub const T: Timing = Timing::at(1_000);

/// Few of everything, for one client at a time.
const LIMITS: Limits = Limits {
    slots: 70,
    runtime_slots: 16,
    grants: 1,
    issued: 3,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 6 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 20,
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

/// The root server's slot for the session that a run offers.
const OFFERED: u64 = 20;
/// The slots of a server's objects for long answers, from here on.
const BUFFERS: u64 = 30;
/// The pages of each, and of a long request with one more at its start.
const PAGES: usize = wire::LONG / 4096;

/// The server is one object, itself.
pub struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// A service with no streams.
macro_rules! no_streams {
    ($of:ty) => {
        impl aspis_call::streams::Source for $of {
            fn pull(
                &mut self,
                _: u64,
                _: u64,
                _: &mut aspis_call::stream::BatchWriter<'_>,
            ) -> aspis_call::streams::Pulled {
                aspis_call::streams::Pulled::Batch
            }

            fn ended(&mut self, _: u64) {}
        }
    };
}
pub(crate) use no_streams;

/// A server, each run of which is a process of its own. The endpoint and the
/// grant outlive them, in a process that stands for the root server.
pub struct Site {
    pub node: Node,
    root: Thread,
    space: &'static Space,
    served: &'static [Served],
    epoch: Cell<u16>,
    run: RefCell<Option<Thread>>,
    /// Which of the interfaces each run offers the root server a session of.
    offers: Cell<Option<u8>>,
}

impl Site {
    pub fn new(node: &Node, served: &'static [Served]) -> Site {
        let root = node.process();
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut root.slots())));
        root.endpoint(root.slot(1));
        Site {
            node: node.clone(),
            root,
            space,
            served,
            epoch: Cell::new(0),
            run: RefCell::new(None),
            offers: Cell::new(None),
        }
    }

    /// Each run from now on offers a session of the interface at this place.
    pub fn offers(self, served: u8) -> Site {
        self.offers.set(Some(served));
        self
    }

    /// Starts a run, which knows no session of an earlier one, and mints the
    /// grant again, which works from then on. `service` gets its thread.
    pub fn start<V: Service<CSlot> + 'static>(&self, service: impl FnOnce(&Thread) -> V) {
        self.start_as::<1, 5, 40, 1, 24, 20, V>(LIMITS, &[None], service, |_, _, _| {});
    }

    /// The same with other limits and tables, and with a grant for each
    /// role. `after` runs after each message, as the rest of the loop does,
    /// and gets the roles of the grants that there are then. It can ask too
    /// which sessions of an interface a role has.
    pub fn start_as<
        const G: usize,
        const A: usize,
        const N: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
        V: Service<CSlot> + 'static,
    >(
        &self,
        limits: Limits,
        roles: &[Option<u32>],
        service: impl FnOnce(&Thread) -> V,
        mut after: impl FnMut(&mut V, &[Option<u32>; G], &dyn Fn(u8, u32) -> Vec<u64>) + 'static,
    ) {
        let k = self.node.process();
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        let (endpoint, reply) = (k.slot(1), k.slot(2));
        self.node.give(
            (&self.root, self.root.slot(1)),
            (&k, endpoint),
            Rights(15),
            0,
        );
        k.reply_object(reply);
        self.epoch.set(self.epoch.get() + 1);
        let mut service = service(&k);
        let caller = Caller {
            kernel: k.clone(),
            space,
            prefix: || Some(*b"server01"),
            timing: T,
        };
        let parts = Parts {
            endpoint,
            reply,
            limits,
            epoch: self.epoch.get(),
            served: self.served,
            long: Some(long_parts(&k, space, A as u16)),
        };
        let mut server = Server::<'static, Thread, Bootstrap, G, A, N, S, CELLS, MARKS>::start(
            parts, &caller, Bootstrap,
        )
        .unwrap();
        let (core, port) = server.split();
        let minter = core.issue_minter(port).unwrap().cap;
        if let Some(served) = self.offers.get() {
            let issue = Issue {
                served,
                groups: Groups::All,
                object: Object::Unnamed,
                label: "offered",
            };
            let payer = core.open_account().unwrap();
            let session = core.issue(payer, issue, port).unwrap().cap;
            let kept = self.root.slot(OFFERED);
            self.root.delete(kept);
            let to = (&self.root, kept);
            self.node.give((&k, session), to, Rights(15), 0);
            space.discard(&k, session);
        }
        let mut buf = vec![0; wire::LONG];
        self.node.serve(&k, endpoint, move || {
            loop {
                match server.turn(&mut service, &mut buf) {
                    Turn::Message => {
                        let (core, _) = server.split();
                        let roles = core.registry().roles();
                        after(&mut service, &roles, &|of, role| {
                            core.registry().numbers(of, role).collect()
                        });
                    }
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("{t:?}"),
                }
            }
        });
        self.mint((&k, minter), roles);
        space.discard(&k, minter);
        *self.run.borrow_mut() = Some(k);
    }

    /// The root server mints the grants, and keeps the first ones.
    fn mint(&self, minter: (&Thread, CSlot), roles: &[Option<u32>]) {
        let (root, space) = (&self.root, self.space);
        let at = space.alloc().unwrap();
        self.node.give(minter, (root, at), Rights(15), 0);
        let caller = Caller {
            kernel: root.clone(),
            space,
            prefix: || Some(*b"root0001"),
            timing: T,
        };
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        let unknown_ = Unknown::default;
        let now = CallOptions::new(Until::Never.deadline());
        for (i, role) in roles.iter().enumerate() {
            let number = i as u32 + 1;
            let req = minting::mint::Request {
                number,
                object: None,
                role: *role,
                label: "storage".into(),
                remote: false,
                unknown_: unknown_(),
            };
            let mut got = to.mint(&now, req).unwrap();
            let cap = got.caps.take(got.reply.grant).unwrap();
            // What a run offers comes by no grant, and a grant names four
            // interfaces at the most.
            let offered = self.offers.get().map(usize::from);
            let bound = self.served.iter().enumerate();
            for (_, s) in bound.filter(|(i, _)| Some(*i) != offered) {
                let req = minting::allow::Request {
                    number,
                    allows: grants::types::Allowed {
                        interface: s.meta.id,
                        major: s.meta.major,
                        groups: None,
                        unknown_: unknown_(),
                    },
                    unknown_: unknown_(),
                };
                to.allow(&now, req).unwrap();
            }
            let kept = root.slot(2 + i as u64);
            if root.holds(kept).is_none() {
                root.move_to(cap, kept).unwrap();
                space.free(cap);
            } else {
                space.discard(root, cap);
            }
        }
    }

    /// The run ends, and its capabilities go with it. A message that comes
    /// now waits for the next one.
    pub fn stop(&self) {
        let k = self.run.borrow_mut().take().expect("a run");
        let endpoint = k.slot(1);
        self.node.stop(&k, endpoint);
        for address in k.full() {
            assert!(k.delete(CSlot {
                address,
                ..endpoint
            }));
        }
    }

    /// Gives the first grant to a process.
    pub fn grant(&self, to: (&Thread, CSlot)) {
        self.grant_of(0, to);
    }

    /// Gives the grant of the role at this place to a process.
    pub fn grant_of(&self, role: u64, to: (&Thread, CSlot)) {
        let from = (&self.root, self.root.slot(2 + role));
        self.node.give(from, to, Rights(15), 0);
    }

    /// Gives a process the session that the run offered.
    pub fn offered(&self, to: (&Thread, CSlot)) {
        let from = (&self.root, self.root.slot(OFFERED));
        self.node.give(from, to, Rights(15), 0);
    }

    /// Gives a process a capability to the server's endpoint with this
    /// badge, as the server itself does.
    pub fn send_right(&self, badge: u64, to: (&Thread, CSlot)) {
        let from = (&self.root, self.root.slot(1));
        self.node.give(from, to, Rights(14), badge);
    }
}

/// The memory for long messages of a server with so many accounts, each
/// buffer of which is an object of its own, as in the program.
fn long_parts(
    k: &Thread,
    space: &'static Space,
    accounts: u16,
) -> LongParts<'static, 'static, Thread> {
    // One for each client's account, and two for all.
    let shares = Table {
        total: accounts + 1,
        ..wire::BUFFERS
    };
    let buffers = (0..u64::from(shares.total)).map(|i| {
        let at = k.slot(BUFFERS + i);
        k.memory(at, PAGES);
        let window = k.map(at, 0, PAGES as u64, true).unwrap();
        Buffer::new(k, space, at, window).unwrap()
    });
    let buffers: Vec<_> = buffers.collect();
    LongParts {
        copier: k.copier(PAGES as u64 + 1),
        room: Vec::leak(vec![0; wire::LONG]),
        loans: Vec::leak(vec![Default::default(); buffers.len()]),
        buffers: Vec::leak(buffers),
        shares,
    }
}

/// The process of the server that is tested.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    pub all: u64,
}

impl Process {
    pub fn new(node: &Node) -> Process {
        let k = node.process();
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Process {
            all: space.available(),
            k,
            space,
        }
    }

    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: || Some(*b"storage1"),
            timing: T,
        }
    }
}

pub const fn served(meta: &'static InterfaceMeta) -> [Served; 1] {
    [Served {
        meta,
        highest_minor: 0,
    }]
}
