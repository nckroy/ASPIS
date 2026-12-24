// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that calls the IP server, and nobody else does. What it does is
//! [`Net`]'s, tested on the host. Here is what only a process can do: it maps
//! the flow's memory, and waits for the IP server's eventcount and for its own
//! at once, on a wait set (ADR 0053, rule 4).

use aspis_driver::Calls;
use aspis_log::fixed;
use aspis_network_server::net::{Host, Lost, Net, Note, SLOTS as DATAGRAMS};
use aspis_network_server::rings::{OCTETS, Reader, Writer};
use aspis_rt::interfaces::wait_set::v1 as wait_set;
use aspis_rt::kernel::{Memory, WaitSet};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Rw};
use aspis_session::{Kernel, Rt, Space};
use idl_rt::error::{ErrorKind, RpcError};
use idl_rt::kernel::Slot;

use crate::record::{LOG, NAME};
use crate::shared::{Bells, count, ring};
use crate::threads::{PAGE, Place, begin};

/// The deepest call is a bind. It has used 41 KB.
pub const STACK: u64 = 64 << 10;
/// For its session, the flow's two capabilities, and what a new one brings.
pub const SLOTS: u64 = 24;
/// The pages of a flow's memory: the slots of both directions.
pub const PAGES: u64 = (2 * DATAGRAMS * OCTETS) as u64 / PAGE;
/// The size of the wait set, as a power of two: room for three entries.
pub const SET_BITS: u8 = 8;

/// Its entries.
const BELL: u8 = 0;
const EVENTS: u8 = 1;

/// How long it waits without the IP server's eventcount when the kernel
/// doesn't take it, before the next look says that it is gone.
const LOOK_MS: u64 = 100;

pub struct Given {
    pub set: CSlot,
    /// Where a flow's memory is mapped.
    pub area: Area,
    pub grant: CSlot,
    pub to_engine: Writer<'static>,
    pub from_engine: Reader<'static>,
    pub bells: Bells,
}

pub static GIVEN: Place<Given> = Place::new();

pub extern "C" fn thread(_: u64) -> ! {
    begin(&GIVEN, run)
}

struct Seat<'c> {
    kernel: Rt,
    space: &'c Space,
    set: WaitSet,
    bells: Bells,
    /// None while a flow's memory is mapped there.
    area: Option<Area>,
    /// [`LOOK_MS`], in counts.
    look: u64,
}

pub struct Flow {
    window: Rw,
    /// The addresses that a smaller memory leaves.
    rest: Option<Area>,
    caps: [CSlot; 2],
}

impl Seat<'_> {
    fn discard(&self, caps: [CSlot; 2]) {
        for cap in caps {
            self.space.discard(&self.kernel, cap);
        }
    }

    /// Takes back the addresses. Once two parts don't fit together, there is
    /// no flow any more, and the log says so at each attempt to open one.
    fn gives_back(&mut self, area: Area, rest: Option<Area>) {
        self.area = match rest {
            Some(rest) => area.join(rest).ok(),
            None => Some(area),
        };
    }

    /// Puts an eventcount into the set, to wake past `seen`.
    fn enter(&self, entry: u8, eventcount: CSlot, seen: u64) -> bool {
        // The entry may be empty.
        let _ = wait_set::Calls::remove(&self.set, entry);
        let target = seen.saturating_add(1);
        wait_set::Calls::add(&self.set, entry, Slot(eventcount.address), target).is_ok()
    }
}

impl Host for Seat<'_> {
    type Flow = Flow;

    fn attach(&mut self, memory: CSlot, events: CSlot, octets: usize) -> Option<Flow> {
        let caps = [memory, events];
        let pages = (octets as u64).div_ceil(PAGE);
        let (area, rest) = match self.area.take().map(|a| a.split(pages)) {
            Some(Ok(parts)) => parts,
            Some(Err(whole)) => {
                self.area = Some(whole);
                self.discard(caps);
                return None;
            }
            None => {
                self.discard(caps);
                return None;
            }
        };
        match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
            Ok(window) => Some(Flow { window, rest, caps }),
            Err((area, _)) => {
                self.gives_back(area, rest);
                self.discard(caps);
                None
            }
        }
    }

    fn detach(&mut self, flow: Flow) {
        let _ = wait_set::Calls::remove(&self.set, EVENTS);
        if let Ok(area) = flow.window.unmap() {
            self.gives_back(area, flow.rest);
        }
        self.discard(flow.caps);
    }

    fn read(&mut self, flow: &Flow, at: usize, to: &mut [u8]) -> bool {
        flow.window.read(at as u64, to)
    }

    fn write(&mut self, flow: &Flow, at: usize, from: &[u8]) -> bool {
        flow.window.write(at as u64, from)
    }

    fn events(&self, flow: &Flow) -> Option<u64> {
        self.kernel.count(flow.caps[1])
    }

    fn bell(&self) -> u64 {
        count(&self.kernel, self.bells.net)
    }

    fn wait(&mut self, bell: u64, flow: Option<(&Flow, u64)>, until: u64) {
        let own = self.enter(BELL, self.bells.net, bell);
        assert!(own, "the wait set doesn't take this process's eventcount");
        let mut until = until;
        match flow {
            Some((f, seen)) if !self.enter(EVENTS, f.caps[1], seen) => {
                until = until.min(self.kernel.now().saturating_add(self.look));
            }
            Some(_) => {}
            None => {
                let _ = wait_set::Calls::remove(&self.set, EVENTS);
            }
        }
        match wait_set::Calls::wait(&self.set, Some(until)) {
            Ok(_) => {}
            Err(e) => match e.kind {
                ErrorKind::Rpc(RpcError::DeadlinePassed(_) | RpcError::Canceled(_)) => {}
                _ => panic!("the wait for datagrams: {e:?}"),
            },
        }
    }

    fn wake_engine(&mut self) {
        ring(&self.kernel, self.bells.engine);
    }

    fn note(&mut self, note: Note) {
        match note {
            Note::Open { port } => {
                fixed!(LOG, INFO, "it can use the network, on UDP port {}", port);
            }
            Note::Lost(Lost::Session) => fixed!(LOG, WARNING, "the IP server is gone"),
            Note::Lost(Lost::NoAnswer) => fixed!(LOG, WARNING, "the IP server didn't answer"),
            Note::Lost(Lost::NotOpen) => fixed!(LOG, WARNING, "the IP server gives no flow"),
            Note::Lost(Lost::Moved) => fixed!(LOG, NOTICE, "the network has changed"),
            Note::Lost(Lost::Wrong) => {
                fixed!(LOG, WARNING, "the IP server gave an answer that can't be");
            }
        }
    }
}

fn run(caller: &Calls<'_>, given: Given) {
    let Given {
        set,
        area,
        grant,
        to_engine,
        from_engine,
        bells,
    } = given;
    let kernel = caller.kernel;
    let seat = Seat {
        kernel,
        space: caller.space,
        set: WaitSet::from(Slot(set.address)),
        bells,
        area: Some(area),
        look: caller.timing.counts(LOOK_MS * 1_000_000),
    };
    let mut net = Net::new(caller.clone(), grant, NAME, to_engine, from_engine, seat);
    ring(&kernel, bells.ready);
    loop {
        net.round();
    }
}
