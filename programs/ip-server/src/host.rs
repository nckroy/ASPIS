// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process, as the worker sees it ([`Machine`]).

use core::cell::Cell;

use aspis_boot::check::KEEP_MEMORY;
use aspis_driver::lent::{LentCount, LentMemory};
use aspis_driver::net::Events as _;
use aspis_driver::{Buffer as _, Log, Process};
use aspis_ip_server::link::{SLOT, SLOTS_MAX};
use aspis_ip_server::{Flow, Fresh, Machine, Note, Slots, clients};
use aspis_net::Keep;
use aspis_net::keep::KEEP_OCTETS;
use aspis_net::policy::TEST_FLOWS;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::{Memory, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Rw};
use idl_rt::kernel::Slot;

use crate::random::Octets;
use crate::words::Words;

/// The most pages that a driver's memory has.
const DRIVER_PAGES: u64 = LentMemory::pages(2 * SLOTS_MAX as usize * SLOT);

pub struct Host<'a, 'c, 's, 'u> {
    p: &'a mut Process<'c, 's>,
    log: Log,
    /// The lines that the log refused since the last that it took.
    lost: u32,
    /// The worker's own thread.
    thread: Thread,
    /// Where the driver's memory is mapped, while it isn't.
    area: Option<Area>,
    keep: Rw,
    octets: Octets<'c>,
    usable: &'u Cell<bool>,
    /// Only for a boot test: an eventcount of our own, to see that the thread
    /// has let the driver's go.
    pub own: Option<CSlot>,
}

/// The record that the last run left in the entry's keep memory, if it is
/// one, and the window onto it.
pub fn kept(p: &mut Process<'_, '_>) -> (Option<Keep>, Rw) {
    let memory = Memory::from(Slot(p.named(KEEP_MEMORY).address));
    let window = match Rw::map_in(p.addresses(1), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map the keep memory: {e:?}"),
    };
    let mut octets = [0; KEEP_OCTETS];
    assert!(window.read(0, &mut octets), "a page is shorter than that");
    (Keep::read(&octets), window)
}

impl<'a, 'c, 's, 'u> Host<'a, 'c, 's, 'u> {
    pub fn new(
        p: &'a mut Process<'c, 's>,
        thread: CSlot,
        keep: Rw,
        octets: Octets<'c>,
        usable: &'u Cell<bool>,
    ) -> Self {
        Host {
            log: p.log(),
            lost: 0,
            thread: Thread::from(Slot(thread.address)),
            area: Some(p.addresses(DRIVER_PAGES)),
            p,
            keep,
            octets,
            usable,
            own: None,
        }
    }

    fn discard(&self, caps: [CSlot; 2]) {
        for slot in caps {
            self.p.caller.space.discard(&self.p.caller.kernel, slot);
        }
    }

    /// Ends the binding of whatever eventcount the thread has. It may have
    /// none, or that of a driver that has ended, so the answer says nothing.
    fn unbind(&self) {
        let _ = thread::Calls::unbind_eventcount(&self.thread);
    }

    /// Maps the first `octets` octets.
    fn map(&mut self, frames: CSlot, octets: usize) -> Option<Mapping> {
        // Lost if the last mapping couldn't be ended.
        let area = match self.area.take() {
            Some(a) => a,
            None => self.p.addresses(DRIVER_PAGES),
        };
        let (area, rest) = match area.split(LentMemory::pages(octets)) {
            Ok(parts) => parts,
            Err(whole) => {
                self.area = Some(whole);
                return None;
            }
        };
        match Rw::map_in(area, Memory::from(Slot(frames.address)), 0) {
            Ok(window) => Some(Mapping { window, rest }),
            Err((area, _)) => {
                self.gives_back(area, rest);
                None
            }
        }
    }

    fn unmap(&mut self, m: Mapping) {
        if let Ok(area) = m.window.unmap() {
            self.gives_back(area, m.rest);
        }
    }

    fn gives_back(&mut self, area: Area, rest: Option<Area>) {
        self.area = match rest {
            // Two that don't fit together were never one.
            Some(rest) => area.join(rest).ok(),
            None => Some(area),
        };
    }

    fn try_log(&mut self, note: &Note) -> bool {
        match note {
            Note::Stack(line) => self.log.try_say(format_args!("{}", Words(line))),
            note => self.log.try_say(format_args!("{note}")),
        }
    }
}

struct Mapping {
    window: Rw,
    /// What is left of the area.
    rest: Option<Area>,
}

/// The driver's memory and its eventcount.
pub struct Attached {
    mapping: Mapping,
    caps: [CSlot; 2],
}

impl Slots for Attached {
    fn read(&mut self, at: usize, to: &mut [u8]) -> bool {
        self.mapping.window.read(at as u64, to)
    }

    fn write(&mut self, at: usize, from: &[u8]) -> bool {
        self.mapping.window.write(at as u64, from)
    }
}

/// What the client of a flow has for a while.
pub struct Lent<'c> {
    memory: LentMemory<'c>,
    count: LentCount<'c>,
}

impl Flow for Lent<'_> {
    fn take_back(&mut self) {
        self.memory.take_back();
        self.count.take_back();
    }

    fn clear(&mut self) {
        self.memory.clear();
    }

    fn read(&mut self, at: usize, to: &mut [u8]) {
        self.memory.read(at, to);
    }

    fn write(&mut self, at: usize, from: &[u8]) {
        self.memory.write(at, from);
    }

    fn advance(&mut self) {
        self.count.advance();
    }

    fn lend(&mut self) -> (&CSlot, &CSlot) {
        (self.memory.lent.lend(), self.count.lent.lend())
    }
}

impl<'c> Machine for Host<'_, 'c, '_, '_> {
    type Slots = Attached;
    type Flow = Lent<'c>;

    fn attach(&mut self, frames: CSlot, events: CSlot, octets: usize) -> Option<Attached> {
        let caps = [frames, events];
        let Some(mapping) = self.map(frames, octets) else {
            self.discard(caps);
            return None;
        };
        // The thread takes one. The last driver's is gone already, but for a
        // mistake of ours.
        self.unbind();
        let bound = thread::Calls::bind_eventcount(&self.thread, Slot(events.address));
        if bound.is_err() {
            self.unmap(mapping);
            self.discard(caps);
            return None;
        }
        Some(Attached { mapping, caps })
    }

    fn detach(&mut self, slots: Attached) {
        self.unbind();
        if let Some(own) = &self.own {
            // An honest driver takes its eventcount back, and then it is gone
            // from here too. One that keeps it must not keep the thread.
            let bound = thread::Calls::bind_eventcount(&self.thread, Slot(own.address));
            assert!(bound.is_ok(), "the driver's eventcount is still bound");
            self.unbind();
            if let Some(mark) = TEST_FLOWS {
                let line = format_args!("{mark}: the driver's eventcount is let go");
                self.log.try_say(line);
            }
        }
        self.unmap(slots.mapping);
        self.discard(slots.caps);
    }

    fn flow(&mut self, _: usize) -> Lent<'c> {
        Lent {
            memory: LentMemory::make(self.p, LentMemory::pages(clients::OCTETS)),
            count: LentCount::make(self.p),
        }
    }

    fn keep(&mut self, keep: &Keep) {
        assert!(self.keep.write(0, &keep.write()), "it is within a page");
    }

    fn fresh(&mut self) -> Fresh {
        self.octets.fresh()
    }

    /// A line that the log refuses is lost: a client would wait for it.
    fn log(&mut self, note: Note) {
        let lost = self.lost;
        if lost > 0 && self.log.try_say(format_args!("{lost} lines are missing")) {
            self.lost = 0;
        }
        if !self.try_log(&note) {
            self.lost = self.lost.saturating_add(1);
        }
    }

    fn usable(&mut self, is: bool) {
        self.usable.set(is);
    }
}
