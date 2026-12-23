// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's process on the fake kernel, and the servers of its node:
//! the time service ([`keeper`]), the entropy service of `aspis-random`'s
//! tests ([`entropy`]), and in this crate's own tests a network server that
//! says what a test wants ([`net`]). `fuzz/nts-peer` includes this too, with
//! the real network server.
//!
//! A count is a millisecond.

// Each test binary uses a part of it.
#![allow(dead_code)]

#[path = "../../../time/tests/common/mod.rs"]
pub mod clocks;
#[path = "../../../random/tests/common/mod.rs"]
pub mod entropy;
pub mod host;
pub mod keeper;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_network_time::{Grants, Line, Machine, Memory, Parts, Program, Wait};
use aspis_public_cert::servers::Server;
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread, Window};
use aspis_session::{Caller, Kernel};

use clocks::build;
use entropy::View;
use host::{Hosted, Process};
use keeper::Keeper;

/// What the program's process did.
#[derive(Default)]
pub struct Did {
    /// The log, with the counts at which its lines came.
    pub lines: RefCell<Vec<(u64, String)>>,
    /// How many flows are mapped, and how many ever were.
    pub mapped: Cell<u32>,
    pub maps: Cell<u32>,
    /// The next maps fail.
    pub no_maps: Cell<bool>,
    /// What happens in the middle of a turn, once the `n`th flow ever is
    /// mapped. The next packet goes into that flow.
    pub at_map: RefCell<Option<(u32, Act)>>,
}

/// What a test does in the middle of a turn.
type Act = Box<dyn FnOnce()>;

pub struct Own {
    k: Thread,
    did: Rc<Did>,
}

/// A flow's memory. A touch once it has gone would end the process.
pub struct Mapped {
    k: Thread,
    window: Window,
}

impl Memory for Mapped {
    fn read(&self, at: usize, to: &mut [u8]) -> bool {
        assert!(self.window.is_there(), "the server's memory has gone");
        self.window.read(at as u64, to)
    }

    fn write(&self, at: usize, from: &[u8]) -> bool {
        assert!(self.window.is_there(), "the server's memory has gone");
        self.k.write(&self.window, at as u64, from)
    }
}

impl Machine for Own {
    type Memory = Mapped;

    fn map(&mut self, object: CSlot, octets: usize) -> Option<Mapped> {
        if self.did.no_maps.get() {
            return None;
        }
        let pages = octets.div_ceil(4096) as u64;
        let window = self.k.map(object, 0, pages, true)?;
        self.did.maps.set(self.did.maps.get() + 1);
        let now = |at: &mut (u32, _)| at.0 == self.did.maps.get();
        let act = self.did.at_map.borrow_mut().take_if(now);
        if let Some((_, act)) = act {
            act();
        }
        self.did.mapped.set(self.did.mapped.get() + 1);
        assert!(self.did.mapped.get() <= 2, "it has room for two");
        Some(Mapped {
            k: self.k.clone(),
            window,
        })
    }

    fn unmap(&mut self, memory: Mapped) {
        self.did.mapped.set(self.did.mapped.get() - 1);
        self.k.unmap(&memory.window);
    }

    fn log(&mut self, line: &Line<'_>) {
        let line = (self.k.now(), line.to_string());
        self.did.lines.borrow_mut().push(line);
    }
}

/// The program on a kernel of this kind.
pub type On<K> = Program<'static, K, Own, View>;
pub type Real = On<Thread>;

/// The program's process, and its servers but for the network's.
pub struct Rig {
    pub node: Node,
    pub own: Process,
    pub grants: Grants,
    pub did: Rc<Did>,
    pub time: Hosted<Keeper>,
    pub entropy: entropy::World,
}

/// Where the program's process has its grants.
const DATAGRAMS: u64 = 3;
const SEGMENTS: u64 = 4;
const TIME: u64 = 5;
const CONTROL: u64 = 6;
const ENTROPY: u64 = 7;

impl Rig {
    /// `flows` gives the two grants on the network's server.
    pub fn new(node: &Node, flows: impl FnOnce(&Thread, [CSlot; 2])) -> Rig {
        let own = Process::new(node);
        let at = |n| own.k.slot(n);
        let grants = Grants {
            datagrams: at(DATAGRAMS),
            segments: at(SEGMENTS),
            time: at(TIME),
            control: at(CONTROL),
            entropy: at(ENTROPY),
        };
        flows(&own.k, [grants.datagrams, grants.segments]);
        let mut time = keeper::start(node);
        time.grant(time_id(), (&own.k, grants.time));
        time.grant(control_id(), (&own.k, grants.control));
        let entropy = entropy::World::on(node);
        let from = (&entropy.client.k, entropy.grant);
        let all = idl_rt::cap::Rights(14);
        node.give(from, (&own.k, grants.entropy), all, 0);
        entropy.c.open();
        Rig {
            node: node.clone(),
            own,
            grants,
            did: Rc::default(),
            time,
            entropy,
        }
    }

    /// The program, which asks these servers.
    pub fn program(
        &self,
        list: &'static [Server<'static>],
        setting: Option<&'static [u8]>,
    ) -> Real {
        self.program_on(self.own.k.clone(), list, setting)
    }

    /// The same with its thread as another kind of kernel.
    pub fn program_on<K: Kernel>(
        &self,
        kernel: K,
        list: &'static [Server<'static>],
        setting: Option<&'static [u8]>,
    ) -> On<K> {
        let Caller {
            space,
            prefix,
            timing,
            ..
        } = self.own.caller(|| Some(*b"net-time"));
        let parts = Parts {
            caller: Caller {
                kernel,
                space,
                prefix,
                timing,
            },
            grants: self.grants,
            machine: Own {
                k: self.own.k.clone(),
                did: self.did.clone(),
            },
            page: View::of(&self.own.k),
            build: build(),
            servers: setting,
        };
        Program::with(parts, list)
    }

    pub fn now(&self) -> u64 {
        self.node.now()
    }

    /// The log's lines so far, without their times.
    pub fn lines(&self) -> Vec<String> {
        let lines = self.did.lines.borrow();
        lines.iter().map(|l| l.1.clone()).collect()
    }

    /// Whether what the program waits for has come.
    pub fn is_over(&self, wait: &Wait) -> bool {
        let there = wait.on.is_some_and(|(events, target)| {
            // One that is gone ends the wait as well.
            self.own.k.count(events).is_none_or(|n| n >= target)
        });
        there || self.now() >= wait.until
    }

    /// The program is gone, and gave back all that it had. The sessions that a
    /// slow server didn't hear the close of are kept for the next bind, each in
    /// its slot.
    pub fn check(&self) {
        let space = &self.own.space;
        let kept = space.unclosed() as u64;
        assert_eq!(space.available() + kept, self.own.all, "a slot is lost");
        assert_eq!(self.own.k.mappings(), 0, "a mapping is left");
        assert_eq!(self.did.mapped.get(), 0);
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }
}

fn time_id() -> idl_rt::wire::Id {
    aspis_interfaces::aspis::time::v1::ID
}

fn control_id() -> idl_rt::wire::Id {
    aspis_interfaces::aspis::time::control::v1::ID
}
