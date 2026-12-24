// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The peer's processes beside its network server: a manager, as
//! `programs/test-rpc` is one at the other node, and whoever is a client.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_call::authorize::Bootstrap;
use aspis_call::limits::{Limits, Timing};
use aspis_call::loans::Loan;
use aspis_interfaces::aspis::bind::grants::v1 as grants;
use aspis_rpc_trial::{BODY, BUFFERS, LIMITS, SERVED, Shop, Tables, v1};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread};
use aspis_session::{Buffer, Caller, LongParts, Parts, Session, Space, Stop, Turn};
use idl_rt::cap::Rights;
use idl_rt::channel::{CallOptions, Deadline};
use idl_rt::view::Unknown;

use crate::net::HZ;

pub const TIMING: Timing = Timing::at(HZ);
/// All the rights of a session or a minter.
const EVERY: Rights = Rights(15);
/// The pages of a long body.
pub const PAGES: usize = BODY / 4_096;

/// A process, with one thread and its slots. It is there as long as the
/// node is.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    pub caller: Caller<'static, Thread>,
    /// The last of the slots that a spawner fills.
    fixed: u64,
}

impl Process {
    pub fn new(node: &Node, prefix: fn() -> Option<[u8; 8]>) -> Process {
        let k = node.process();
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Process {
            caller: Caller {
                kernel: k.clone(),
                space,
                prefix,
                timing: TIMING,
            },
            k,
            space,
            fixed: 0,
        }
    }

    /// Another of the slots that a spawner fills.
    pub fn slot(&mut self) -> CSlot {
        self.fixed += 1;
        self.k.slot(self.fixed)
    }

    /// Memory for a long body, in a slot of its own.
    pub fn buffer(&mut self, pages: usize) -> Buffer<'static, Thread> {
        let at = self.slot();
        buffer(&self.k, self.space, at, pages)
    }
}

/// The same for a thread, in this slot.
pub fn buffer(
    k: &Thread,
    space: &'static Space,
    at: CSlot,
    pages: usize,
) -> Buffer<'static, Thread> {
    k.memory(at, pages);
    let window = k.map(at, 0, pages as u64, true).expect("a mapping");
    Buffer::new(k, space, at, window).expect("a buffer")
}

/// The manager, which serves for as long as the node is there.
pub struct Manager {
    process: Process,
    server: Rc<RefCell<Tables<'static, Thread>>>,
    shop: Rc<RefCell<Shop<'static, Thread>>>,
}

impl Manager {
    pub fn new(node: &Node) -> Manager {
        let mut process = Process::new(node, || Some(*b"manager0"));
        let k = process.k.clone();
        let (endpoint, reply) = (process.slot(), process.slot());
        k.endpoint(endpoint);
        k.reply_object(reply);
        let buffers: Vec<_> = (0..BUFFERS.total).map(|_| process.buffer(PAGES)).collect();
        let parts = Parts {
            endpoint,
            reply,
            limits: Limits {
                slots: 100,
                grants: 4,
                ..LIMITS
            },
            epoch: 0,
            served: &SERVED,
            long: Some(LongParts {
                copier: k.copier(PAGES as u64 + 1),
                room: Vec::leak(vec![0; BODY]),
                loans: Vec::leak(vec![Loan::Free; buffers.len()]),
                buffers: Vec::leak(buffers),
                shares: BUFFERS,
            }),
        };
        let mut server = Tables::start(parts, &process.caller, Bootstrap).expect("the manager");
        server.split().0.take_remote();
        let shop = Shop::new(process.caller.clone(), Vec::leak(vec![0; BODY]));
        let (server, shop) = (Rc::new(RefCell::new(server)), Rc::new(RefCell::new(shop)));
        let to = (server.clone(), shop.clone());
        let mut buf = vec![0; BODY + 1_024];
        node.serve(&k, endpoint, move || {
            let (mut server, mut shop) = (to.0.borrow_mut(), to.1.borrow_mut());
            loop {
                match server.turn(&mut *shop, &mut buf) {
                    // That kernel's way to say that nothing waits.
                    Turn::Stop(Stop::Canceled) => return,
                    Turn::Message => {}
                    t => panic!("the manager's turn: {t:?}"),
                }
            }
        });
        Manager {
            process,
            server,
            shop,
        }
    }

    /// Mints a grant on all of the manager's interface. It is in a slot of
    /// that thread's space. `remote` says that it is for another node.
    pub fn grant(&self, to: (&Thread, &'static Space), number: u32, remote: bool) -> CSlot {
        let mut server = self.server.borrow_mut();
        let (core, port) = server.split();
        let made = core.issue_minter(port).expect("a minter").cap;
        drop(server);
        let from = (&self.process.k, made);
        let minter = give(from, to);
        self.process.space.discard(&self.process.k, made);
        mint(to, minter, (number, &v1::META.id), remote)
    }

    /// Whether the other node's client is through ([`Shop::is_through`]).
    pub fn is_through(&self, calls: u32) -> bool {
        self.shop.borrow().is_through(calls)
    }

    pub fn seen(&self) -> v1::types::Runs<'static> {
        self.shop.borrow().seen()
    }
}

/// Gives another process a copy of a session.
pub fn give(from: (&Thread, CSlot), (k, space): (&Thread, &'static Space)) -> CSlot {
    let to = space.alloc().expect("a slot");
    from.0.node().give(from, (k, to), EVERY, 0);
    to
}

/// Mints a grant that allows all of an interface, as a spawner does.
pub fn mint(
    (k, space): (&Thread, &'static Space),
    minter: CSlot,
    (number, interface): (u32, &[u8; 32]),
    remote: bool,
) -> CSlot {
    let caller = Caller {
        kernel: k.clone(),
        space,
        prefix: || Some(*b"spawner0"),
        timing: TIMING,
    };
    const NOW: CallOptions = CallOptions {
        deadline: Deadline::Inherit,
        again: None,
    };
    let unknown_ = Unknown::default;
    let mut to = grants::Client {
        channel: Session::<Thread>::new(&caller, minter, 0),
    };
    let req = grants::methods::mint::Request {
        number,
        object: None,
        role: None,
        label: "rpc-peer".into(),
        remote,
        unknown_: unknown_(),
    };
    let mut got = to.mint(&NOW, req).expect("a grant");
    let grant = got.caps.take(got.reply.grant).expect("the grant itself");
    let req = grants::methods::allow::Request {
        number,
        allows: grants::types::Allowed {
            interface: *interface,
            major: 1,
            groups: None,
            unknown_: unknown_(),
        },
        unknown_: unknown_(),
    };
    to.allow(&NOW, req).expect("what the grant allows");
    grant
}
