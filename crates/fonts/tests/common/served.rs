// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real font service on `aspis-session`'s fake kernel. The root server's
//! process has the endpoint and the grants, and starts new runs of the service.
//! The client is a process beside them. A count is a millisecond, and it goes on
//! only when something waits. `crates/text`'s tests use this file too.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_call::{MAX_INLINE, authorize::Bootstrap, limits::Timing};
use aspis_fonts::{
    Catalog, Checked,
    info::Name,
    library::{File, Job},
    service::{Digest, FontService, LIMITS, Outside, SERVED, Tables},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    font::v1 as font,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel, Parts, Session, Space, Until,
    testing::{Node, Op, Thread},
};
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    view::{Seq, Str, Unknown},
};

pub const T: Timing = Timing::at(1_000);
/// A bind in the lists of what was called.
pub const BIND: u16 = 0xB1;

// Slots of the root server's and of a run's processes.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const CHANGED: u64 = 3;
const TO_READ: u64 = 4;
/// The client's grant.
pub const GRANT: u64 = 9;

pub struct Out {
    k: Thread,
    /// What the other thread was asked for, which these tests play.
    pub jobs: Vec<Job>,
    /// Whether it can be told anything.
    pub hears: bool,
}

impl Outside for Out {
    fn changed(&mut self) {
        assert!(self.k.advance(self.k.slot(CHANGED)));
    }

    fn now(&self) -> u64 {
        T.nanoseconds(self.k.now())
    }

    fn ask(&mut self, job: Job) -> bool {
        if self.hears {
            self.jobs.push(job);
        }
        self.hears
    }
}

pub type Real = FontService<File, Out>;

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
}

pub struct Site {
    pub node: Node,
    pub client: Thread,
    space: &'static Space,
    free: u64,
    root: Process,
    run: Thread,
    runs: Cell<u16>,
    /// The service of this run.
    pub service: Rc<RefCell<Real>>,
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// A digest that is as good as any here.
pub fn digest(file: &[u8]) -> Digest {
    let mut all = [0; 64];
    let mut sum = 0xcbf2_9ce4_8422_2325_u64;
    for (i, octet) in file.iter().enumerate() {
        sum = (sum ^ u64::from(*octet)).wrapping_mul(0x0100_0000_01b3);
        all[i % 64] ^= sum.to_be_bytes()[3];
    }
    all[..8].copy_from_slice(&sum.to_be_bytes());
    all
}

impl Site {
    /// A service without a font, and a client with a grant on it.
    pub fn new() -> Self {
        let node = Node::new();
        let (root, client) = (Process::new(&node), Process::new(&node));
        root.k.endpoint(root.k.slot(ENDPOINT));
        let runs = Cell::new(0);
        let (run, service, grant) = start(&node, &root, &runs);
        let to = (&client.k, client.k.slot(GRANT));
        node.give((&root.k, grant), to, Rights(15), 0);
        Self {
            free: client.space.available(),
            space: client.space,
            client: client.k,
            node,
            root,
            run,
            runs,
            service,
        }
    }

    /// The service's process ends. Nobody receives a call from now on, and its
    /// eventcount is gone with every copy of it.
    pub fn end(&self) {
        self.node.stop(&self.root.k, self.root.k.slot(ENDPOINT));
        let changed = self.run.slot(CHANGED);
        if self.run.holds(changed).is_some() {
            assert!(self.run.revoke(changed) && self.run.delete(changed));
        }
    }

    /// It ends, and a new run serves on its endpoint, without a font. The grant
    /// is as good as before.
    pub fn restart(&mut self) {
        self.end();
        let (run, service, _) = start(&self.node, &self.root, &self.runs);
        (self.run, self.service) = (run, service);
    }

    /// The service has checked this file.
    pub fn add(&self, file: &[u8]) -> u32 {
        let checked = Checked::new(file).unwrap();
        let mut service = self.service.borrow_mut();
        service
            .add(File::Heap(file.into()), checked, digest(file), true)
            .unwrap()
    }

    /// The client's process as it calls.
    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: self.space,
            prefix: || Some(*b"displays"),
            timing: T,
        }
    }

    pub fn grant(&self) -> CSlot {
        self.client.slot(GRANT)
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

impl Drop for Site {
    fn drop(&mut self) {
        // The service has the node, which has the service.
        self.node.stop(&self.root.k, self.root.k.slot(ENDPOINT));
    }
}

/// Starts a run of the service, and gives the grant of its client.
fn start(node: &Node, root: &Process, runs: &Cell<u16>) -> (Thread, Rc<RefCell<Real>>, CSlot) {
    let own = Process::new(node);
    let k = own.k.clone();
    let (endpoint, reply) = (k.slot(ENDPOINT), k.slot(REPLY));
    let from = (&root.k, root.k.slot(ENDPOINT));
    node.give(from, (&k, endpoint), Rights(15), 0);
    k.reply_object(reply);
    k.eventcount(k.slot(CHANGED));
    k.copy(k.slot(CHANGED), k.slot(TO_READ), Rights::READ)
        .unwrap();
    runs.set(runs.get() + 1);
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: runs.get(),
        served: &SERVED,
        long: None,
    };
    let caller = own.caller(|| Some(*b"fontserv"));
    let mut server: Tables<'static, Thread> = Tables::start(parts, &caller, Bootstrap).unwrap();
    let minter = {
        let (core, port) = server.split();
        core.issue_minter(port).unwrap().cap
    };
    let catalog = Catalog::new(
        name("Noto Sans Mono"),
        name("Noto Sans Mono"),
        vec![name("Noto Sans Math"), name("Noto Sans Symbols")],
    );
    let out = Out {
        k: k.clone(),
        jobs: Vec::new(),
        hears: true,
    };
    let service = FontService::new(catalog, runs.get(), k.slot(TO_READ), out);
    let service = Rc::new(RefCell::new(service));
    let to = service.clone();
    node.serve(&k, endpoint, move || {
        let mut buf = vec![0; MAX_INLINE];
        server.turn(&mut *to.borrow_mut(), &mut buf);
    });
    let grant = mint(node, root, (&k, minter));
    (k, service, grant)
}

/// The root server mints the client's grant, by the same number for each run.
fn mint(node: &Node, root: &Process, minter: (&Thread, CSlot)) -> CSlot {
    let at = root.space.alloc().unwrap();
    node.give(minter, (&root.k, at), Rights(15), 0);
    let caller = root.caller(|| Some(*b"root0001"));
    let mut to = grants::Client {
        channel: Session::<_>::new(&caller, at, grants::MINOR),
    };
    let never = CallOptions::new(Until::Never.deadline());
    let mint = minting::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "display".into(),
        remote: false,
        unknown_: Unknown::default(),
    };
    let mut got = to.mint(&never, mint).unwrap();
    let grant = got.caps.take(got.reply.grant).unwrap();
    let allow = minting::allow::Request {
        number: 1,
        allows: grants::types::Allowed {
            interface: font::ID,
            major: font::MAJOR,
            // As the boot manifest has it.
            groups: Some(Seq::Slice(&[
                Str::Borrowed("read"),
                Str::Borrowed("change"),
            ])),
            unknown_: Unknown::default(),
        },
        unknown_: Unknown::default(),
    };
    to.allow(&never, allow).unwrap();
    grant
}
