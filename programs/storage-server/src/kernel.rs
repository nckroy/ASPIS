// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's calls that the server's logic wants done: the driver's
//! buffer, the open objects' pages, and the server's own sight of them.
//! Nothing is decided here.
//!
//! **Not run yet:** an object's memory comes from the cache job, which the
//! root server doesn't make so far. Its slots are empty, so
//! [`Pager::make`] answers that it can't, and no object is ever open.

use aspis_call::badge::Badge;
use aspis_driver::{Calls, Process};
use aspis_pager::clock::Pages;
use aspis_rt::interfaces::{pager_object::v1 as pager_object, untyped::v1 as untyped};
use aspis_rt::kernel::{Memory, PagerObject, Untyped};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Access, Area, Paged, Rw};
use aspis_session::Kernel as _;
use aspis_storage::calls::{Buffers, FETCH_MS};
use aspis_storage::open::Slots;
use aspis_storage::pager::{GROUP, Pager, Window};
use aspis_store::{BLOCK_SIZE, Block};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

/// The first page of the driver's buffer, which is all that the server uses.
pub struct Buffer {
    /// Where it is mapped, while it isn't.
    area: Option<Area>,
}

impl Buffer {
    pub fn new(p: &mut Process<'_, '_>) -> Buffer {
        Buffer {
            area: Some(p.addresses(1)),
        }
    }
}

impl Buffers for Buffer {
    type Buffer = Rw;

    fn map(&mut self, memory: CSlot) -> Option<Rw> {
        let object = Memory::from(Slot(memory.address));
        match Rw::map_in(self.area.take()?, object, 0) {
            Ok(window) => Some(window),
            Err((area, _)) => {
                self.area = Some(area);
                None
            }
        }
    }

    fn copy_out(&mut self, buffer: &Rw, into: &mut [u8]) -> bool {
        buffer.read(0, into)
    }

    fn copy_in(&mut self, buffer: &Rw, from: &[u8]) -> bool {
        buffer.write(0, from)
    }

    /// The driver may have taken the pages back, and then there is nothing
    /// to unmap, which is no error.
    fn unmap(&mut self, buffer: Rw) {
        self.area = buffer.unmap().ok();
    }
}

/// The open objects' memory.
pub struct Cache<'a> {
    caller: &'a Calls<'a>,
    /// The server's endpoint, where the kernel sends the page requests.
    endpoint: CSlot,
    /// A slot for the endpoint with an object's badge, while it is made.
    badged: CSlot,
    /// How long a client waits for a page, in counts.
    fetch: u64,
    /// The addresses for a look at [`GROUP`] pages, but for those that the
    /// look has. None once an unmap has failed.
    look: Option<Area>,
    looks: Option<(Paged, Option<Area>)>,
    /// The address for a page to make zero.
    one: Option<Area>,
}

impl<'a> Cache<'a> {
    pub fn new<'p: 'a>(p: &mut Process<'p, '_>, endpoint: CSlot) -> Cache<'a> {
        Cache {
            caller: p.caller,
            endpoint,
            badged: p.slot(),
            fetch: p.caller.timing.counts(FETCH_MS * 1_000_000),
            look: Some(p.addresses(GROUP.into())),
            looks: None,
            one: Some(p.addresses(1)),
        }
    }
}

fn pager(slots: &Slots) -> PagerObject {
    PagerObject::from(Slot(slots.pager.address))
}

fn memory(slots: &Slots) -> Memory {
    Memory::from(Slot(slots.memory.address))
}

impl Pager for Cache<'_> {
    fn make(&mut self, slots: &Slots, pages: u64, badge: u64) -> bool {
        use pager_object::types::Rights;
        let kernel = &self.caller.kernel;
        let Some(badge) = Badge::kernel(badge) else {
            return false;
        };
        if kernel.mint(self.endpoint, self.badged, badge.0).is_err() {
            return false;
        }
        let made = untyped::Calls::make_pager(
            &Untyped::from(Slot(slots.untyped.address)),
            Slot(self.badged.address),
            pages,
            self.fetch,
            untyped::types::PagerFlags(0),
            slots.pager.address,
        );
        // The object keeps the endpoint.
        kernel.delete(self.badged);
        let both = Rights(Rights::READ.0 | Rights::WRITE.0);
        let derive = || pager_object::Calls::derive(&pager(slots), slots.memory.address, both);
        if made.is_ok() && derive().is_ok() {
            return true;
        }
        self.destroy(slots);
        false
    }

    fn make_read_only(&mut self, slots: &Slots) -> bool {
        let made = (self.caller.kernel).copy(slots.memory, slots.read_only, Rights::READ);
        made.is_ok()
    }

    fn supply(&mut self, slots: &Slots, page: u64, from: &Block) {
        // An error is an object that went, or no memory for the page. Then
        // whoever waits for it is told by the time that it waits.
        let source = from.0.as_ptr() as u64;
        let _ = pager_object::Calls::supply(&pager(slots), page, 1, source);
    }

    fn fail(&mut self, slots: &Slots, page: u64, key: &[u8; 36]) {
        let mut words = [0; 5];
        for (word, octets) in words.iter_mut().zip(key.chunks(8)) {
            let mut whole = [0; 8];
            if let Some(to) = whole.get_mut(..octets.len()) {
                to.copy_from_slice(octets);
            }
            *word = u64::from_be_bytes(whole);
        }
        let [w0, w1, w2, w3, w4] = words;
        let key = pager_object::plain::FailKey { w0, w1, w2, w3, w4 };
        let _ = pager_object::Calls::fail(&pager(slots), page, 1, key);
    }

    fn query(&mut self, slots: &Slots, first: u64, count: u32, clear: bool) -> Option<Pages> {
        use pager_object::types::QueryFlags;
        let flags = match clear {
            true => QueryFlags::CLEAR_ACCESSED,
            false => QueryFlags(0),
        };
        let is = pager_object::Calls::query(&pager(slots), first, count.into(), flags).ok()?;
        Some(Pages {
            dirty: is.dirty,
            accessed: is.accessed,
            resident: is.resident,
        })
    }

    fn clean(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        pager_object::Calls::clean(&pager(slots), first, count).is_ok()
    }

    fn evict(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        pager_object::Calls::evict(&pager(slots), first, count).is_ok()
    }

    fn resident(&mut self, slots: &Slots) -> Option<u64> {
        let info = pager_object::Calls::info(&pager(slots)).ok()?;
        Some(info.resident)
    }

    /// All that was made in the row's memory goes with whatever derives from
    /// it: the pager capability, the server's own two and every client's.
    fn destroy(&mut self, slots: &Slots) {
        self.caller.kernel.revoke(slots.untyped);
    }
}

/// Every mapping has a fetch timeout of 0. The server is these objects'
/// pager, so it would wait for itself. It looks only at pages that it found
/// resident, and nobody else evicts them.
impl Window for Cache<'_> {
    fn look(&mut self, slots: &Slots, first: u64, count: u32) -> bool {
        let Some(area) = self.look.take() else {
            return false;
        };
        let (part, rest) = match area.split(count.into()) {
            Ok(parts) => parts,
            Err(area) => {
                self.look = Some(area);
                return false;
            }
        };
        match Paged::map_in(part, memory(slots), first, Access::Read, 0) {
            Ok(window) => {
                self.looks = Some((window, rest));
                true
            }
            Err((part, _)) => {
                self.look = whole(part, rest);
                false
            }
        }
    }

    fn copy(&mut self, at: u32, into: &mut Block) -> bool {
        let window = self.looks.as_ref().map(|(window, _)| window);
        window.is_some_and(|w| w.read_page(at.into(), &mut into.0))
    }

    fn end(&mut self) {
        if let Some((window, rest)) = self.looks.take() {
            self.look = window.unmap().ok().and_then(|part| whole(part, rest));
        }
    }

    fn zero(&mut self, slots: &Slots, page: u64, from: usize) -> bool {
        let Some(area) = self.one.take() else {
            return false;
        };
        match Paged::map_in(area, memory(slots), page, Access::ReadWrite, 0) {
            Ok(window) => {
                let rest = BLOCK_SIZE.saturating_sub(from);
                let done = window.zero(from as u64, rest as u64);
                self.one = window.unmap().ok();
                done
            }
            Err((area, _)) => {
                self.one = Some(area);
                false
            }
        }
    }
}

/// An area again, from its two parts.
fn whole(part: Area, rest: Option<Area>) -> Option<Area> {
    match rest {
        None => Some(part),
        Some(rest) => part.join(rest).ok(),
    }
}
