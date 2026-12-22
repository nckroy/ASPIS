// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Objects of the driver's run that a client has for a while: the memory
//! that it shares with the driver, and an eventcount.
//!
//! The driver keeps the object and its own mapping of it. A client's
//! capability derives from a copy that the driver made for that client, so
//! taking that back ends the client's mappings and leaves the driver's.

use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::{Eventcount, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use aspis_session::kernel::Kernel;
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use crate::{Buffer, Calls, Process, net};

const PAGE: u64 = 4096;
const READ_WRITE: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

/// An object, and the copy of its capability that a client has.
pub struct Lent<'c> {
    caller: &'c Calls<'c>,
    own: CSlot,
    copy: CSlot,
    rights: Rights,
    lent: bool,
}

impl<'c> Lent<'c> {
    /// The object in the slot `own`. Clients get these rights.
    pub fn new(p: &Process<'c, '_>, own: CSlot, rights: Rights) -> Lent<'c> {
        Lent {
            caller: p.caller,
            own,
            copy: p.slot(),
            rights,
            lent: false,
        }
    }

    /// The slot of the object's own capability.
    pub fn own(&self) -> CSlot {
        self.own
    }

    /// Ends every copy that a client got, and every mapping made with one.
    pub fn take_back(&mut self) {
        if !self.lent {
            return;
        }
        let kernel = &self.caller.kernel;
        // A client that kept it would see the next one's data.
        assert!(
            kernel.revoke(self.copy) && kernel.delete(self.copy),
            "a client's copy can't be taken back"
        );
        self.lent = false;
    }

    /// The copy for the client that has the driver's device now. An answer
    /// shares it, so it stays here.
    pub fn lend(&mut self) -> &CSlot {
        if !self.lent {
            let kernel = &self.caller.kernel;
            if let Err(e) = kernel.copy(self.own, self.copy, self.rights) {
                panic!("no copy for a client: {e:?}");
            }
            self.lent = true;
        }
        &self.copy
    }
}

/// An eventcount that the driver advances and its client waits on. A client
/// gets the right to read it alone.
pub struct LentCount<'c> {
    pub lent: Lent<'c>,
    count: Eventcount,
}

impl<'c> LentCount<'c> {
    pub fn make(p: &mut Process<'c, '_>) -> LentCount<'c> {
        let own = p.make(Object::Eventcount);
        LentCount {
            lent: Lent::new(p, own, Rights::READ),
            count: Eventcount::from(Slot(own.address)),
        }
    }
}

impl net::Events for LentCount<'_> {
    fn take_back(&mut self) {
        self.lent.take_back();
    }

    fn advance(&mut self) {
        if let Err(e) = eventcount::Calls::advance(&self.count) {
            panic!("a client's eventcount doesn't advance: {e:?}");
        }
    }
}

/// Memory that the driver shares with its client.
pub struct LentMemory<'c> {
    pub lent: Lent<'c>,
    window: Rw,
}

impl<'c> LentMemory<'c> {
    /// Makes an object of `pages` pages, and maps it.
    pub fn make(p: &mut Process<'c, '_>, pages: u64) -> LentMemory<'c> {
        let own = p.slot();
        if let Err(e) = p.start.untyped.make_memory(pages, &own) {
            panic!("no memory of {pages} pages for a client: {e:?}");
        }
        let memory = Memory::from(Slot(own.address));
        let window = match Rw::map_in(p.addresses(pages), memory, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map a client's memory: {e:?}"),
        };
        LentMemory {
            lent: Lent::new(p, own, READ_WRITE),
            window,
        }
    }

    pub fn octets(&self) -> u64 {
        self.window.len()
    }

    /// How many pages `octets` octets take.
    pub const fn pages(octets: usize) -> u64 {
        (octets as u64).div_ceil(PAGE)
    }
}

impl Buffer for LentMemory<'_> {
    fn take_back(&mut self) {
        self.lent.take_back();
    }

    fn clear(&mut self) {
        self.window.zero(0, self.window.len());
    }

    fn read(&mut self, at: usize, to: &mut [u8]) {
        let inside = self.window.read(at as u64, to);
        assert!(inside, "a copy from {at:#x} leaves the buffer");
    }

    fn write(&mut self, at: usize, from: &[u8]) {
        let inside = self.window.write(at as u64, from);
        assert!(inside, "a copy to {at:#x} leaves the buffer");
    }
}
