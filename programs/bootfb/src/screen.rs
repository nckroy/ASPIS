// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver asks the kernel for: the framebuffer's shape and memory,
//! who draws on it, and the clients' buffers.
//!
//! **A buffer is read by a thread of its own,** the copier
//! ([`crate::copier`]), with plain loads from its mapping ([`Theirs`]). Its
//! client can take the memory away at any moment. The copier then stands at a
//! fault, and the frame is lost.
//!
//! **The driver's page tables are made at its start,** for every address at
//! which it ever maps the framebuffer or a buffer. The kernel takes a table
//! from the job of whoever has the addresses, here the driver's, and keeps
//! it when the mapping goes. So otherwise a client could use up the driver's
//! memory for all that come after it, and a load that may not wait would miss
//! a table.

use core::fmt;

use aspis_display::{
    BUFFERS, Band, MAX_FRAMEBUFFER, NotMapped, PixelFormat, Port, Retired, Shape, StillMapped,
    Unreadable,
};
use aspis_driver::lent::LentCount;
use aspis_driver::net::Events as _;
use aspis_driver::{Calls, Log, Process};
use aspis_rt::interfaces::boot_framebuffer::v1 as boot_framebuffer;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::{BootFramebuffer, Memory};
use aspis_rt::row_copier::{RowCopier, Stopped};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, CopyError, Rows, Rw, Theirs};
use aspis_session::fault::missed;
use idl_rt::kernel::Slot;

use boot_framebuffer::errors::Error;
use boot_framebuffer::plain::Console;
use boot_framebuffer::types::{PixelFormat as Format, State};

use crate::copier;

/// `memory/info`'s flags word (`aspis.kernel.memory`): the kind, and what a
/// client's buffer may not be: destroyed, still being made, or an object of
/// the boot's.
const KIND: u64 = 0b11;
const ANONYMOUS: u64 = 1;
const NOT_A_BUFFER: u64 = 1 << 9 | 1 << 11 | 1 << 13;

const PAGE: u64 = 4096;

/// Why there is no output.
#[derive(Clone, Copy, Debug)]
pub enum NoOutput {
    /// The machine has none, so the root server gave no route to it.
    NoFramebuffer,
    /// A pixel's octets lie in no order that a client can use.
    Format,
    /// The kernel's numbers don't fit each other or the memory, or the
    /// framebuffer is larger than the driver has addresses for.
    Shape,
}

impl fmt::Display for NoOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoOutput::NoFramebuffer => "there is no framebuffer",
            NoOutput::Format => "the framebuffer's pixel format is not one of ours",
            NoOutput::Shape => "the framebuffer's shape can't be used",
        })
    }
}

/// The framebuffer, mapped, and who draws on it.
pub struct View {
    pub shape: Shape,
    object: BootFramebuffer,
    pixels: Rw,
    copier: RowCopier,
    /// See [`addresses`].
    page: CSlot,
}

/// A page of the driver's own, for [`addresses`].
fn a_page(p: &mut Process<'_, '_>) -> CSlot {
    let page = p.slot();
    if let Err(e) = p.start.untyped.make_memory(1, &page) {
        panic!("no page of its own: {e:?}");
    }
    page
}

/// Addresses for so many pages, with their page tables (module docs).
fn addresses(p: &mut Process<'_, '_>, pages: u64, page: &CSlot) -> Area {
    let area = p.addresses(pages);
    match area.with_tables(Memory::from(Slot(page.address))) {
        Ok(area) => area,
        Err(e) => panic!("no page tables for {pages} pages: {e:?}"),
    }
}

impl View {
    /// The machine's framebuffer. This touches no pixel, and claims nothing.
    pub fn open(p: &mut Process<'_, '_>) -> Result<View, NoOutput> {
        // `Process::named` would panic: a route to what the machine hasn't
        // is left out of CAPS (ADR 0073, rule 5).
        let there = (p.start.cap("boot_framebuffer"), p.start.cap("framebuffer"));
        let (Some(object), Some(pixels)) = there else {
            return Err(NoOutput::NoFramebuffer);
        };
        let object = BootFramebuffer::from(Slot(object));
        let pixels = Memory::from(Slot(pixels));
        let i = match boot_framebuffer::Calls::info(&object) {
            Ok(i) => i,
            Err(e) => panic!("the framebuffer's shape: {e:?}"),
        };
        let format = match i.format {
            Format::BGRX8888 => PixelFormat::BGRX8888,
            Format::RGBX8888 => PixelFormat::RGBX8888,
            _ => return Err(NoOutput::Format),
        };
        let pages = match memory::Calls::info(&pixels) {
            Ok(m) => m.pages,
            Err(e) => panic!("the framebuffer's memory: {e:?}"),
        };
        let size = (i.width, i.height, i.stride);
        let inside = i.octets <= pages.saturating_mul(PAGE) && pages <= MAX_FRAMEBUFFER / PAGE;
        let shape = Shape::new(size, format, i.offset, i.octets);
        let shape = shape.filter(|_| inside).ok_or(NoOutput::Shape)?;
        let page = a_page(p);
        match Rw::map_in(addresses(p, pages, &page), pixels, 0) {
            Ok(pixels) => Ok(View {
                shape,
                object,
                pixels,
                copier: copier::start(p),
                page,
            }),
            Err((_, e)) => panic!("can't map the framebuffer: {e:?}"),
        }
    }
}

/// A client's buffer: its memory's capability, and the mapping.
struct Held {
    memory: CSlot,
    mapping: Theirs,
}

/// The driver's side of `aspis_display`.
pub struct Screen<'c> {
    caller: &'c Calls<'c>,
    log: Log,
    view: Option<View>,
    held: [Option<Held>; BUFFERS],
    /// Addresses for the largest buffer each, for whichever place asks next. One whose
    /// mapping is in doubt never comes back.
    areas: [Option<Area>; BUFFERS],
    /// The frames that reached the screen, and those whose buffer is free
    /// again.
    pub presented: LentCount<'c>,
    pub released: LentCount<'c>,
}

impl<'c> Screen<'c> {
    pub fn new(p: &mut Process<'c, '_>, view: Option<View>) -> Screen<'c> {
        // Without an output nobody can import a buffer.
        let largest = view
            .as_ref()
            .map(|v| (v.shape.most().div_ceil(PAGE), v.page));
        let areas =
            core::array::from_fn(|_| largest.map(|(pages, page)| addresses(p, pages, &page)));
        Screen {
            caller: p.caller,
            log: p.log(),
            view,
            held: [const { None }; BUFFERS],
            areas,
            presented: LentCount::make(p),
            released: LentCount::make(p),
        }
    }

    /// Without one there is no output, and `aspis_display` asks for nothing.
    fn view(&self) -> &View {
        match &self.view {
            Some(v) => v,
            None => panic!("there is no framebuffer"),
        }
    }

    fn state(&self) -> State {
        match boot_framebuffer::Calls::state(&self.view().object) {
            Ok(state) => state,
            Err(e) => panic!("the framebuffer's state: {e:?}"),
        }
    }

    /// Who draws on the output, as the kernel has it, for the log.
    pub fn drawn_by(&self) -> &'static str {
        match self.state() {
            State::KERNEL => "the kernel draws",
            State::CLAIMED => "the kernel has stopped drawing",
            _ => "it is retired",
        }
    }

    fn give_back(&mut self, area: Area) {
        if let Some(a) = self.areas.iter_mut().find(|a| a.is_none()) {
            *a = Some(area);
        }
    }
}

impl Port for Screen<'_> {
    /// The slot that a request's capability came in. None if it was no
    /// memory at all.
    type Memory = Option<CSlot>;
    type Console = Console;

    fn claim(&mut self) -> Result<Option<Console>, Retired> {
        match boot_framebuffer::Calls::claim(&self.view().object) {
            Ok(c) => Ok(c.on_screen.then_some(c)),
            Err(e) if matches!(e.app(), Some(Error::InvalidArgument(_))) => Err(Retired),
            Err(e) => panic!("the kernel's claim: {e:?}"),
        }
    }

    fn is_retired(&mut self) -> bool {
        self.state() == State::RETIRED
    }

    fn pages(&mut self, memory: &Option<CSlot>) -> Option<u64> {
        let memory = Memory::from(Slot(memory.as_ref()?.address));
        // Not memory, or gone.
        let i = memory::Calls::info(&memory).ok()?;
        (i.flags & (KIND | NOT_A_BUFFER) == ANONYMOUS).then_some(i.pages)
    }

    fn map(&mut self, place: usize, memory: Option<CSlot>, pages: u64) -> Result<(), NotMapped> {
        let from = memory.ok_or(NotMapped::Memory)?;
        let area = self.areas.iter_mut().find_map(Option::take);
        let area = area.ok_or(NotMapped::NoMemory)?;
        let Calls { kernel, space, .. } = self.caller;
        // The runtime deletes what is left in the request's slot.
        let Ok(kept) = space.keep(kernel, from) else {
            self.give_back(area);
            return Err(NotMapped::Memory);
        };
        let object = Memory::from(Slot(kept.address));
        match Theirs::map_to_load(area, object, 0, pages) {
            Ok(mapping) => {
                if let Some(held) = self.held.get_mut(place) {
                    *held = Some(Held {
                        memory: kept,
                        mapping,
                    });
                }
                Ok(())
            }
            Err((area, e)) => {
                space.discard(kernel, kept);
                match area {
                    Some(area) => self.give_back(area),
                    None => self.log.say(format_args!("a buffer's addresses are lost")),
                }
                Err(match e {
                    CopyError::Theirs => NotMapped::Memory,
                    _ => NotMapped::NoMemory,
                })
            }
        }
    }

    fn unmap(&mut self, place: usize) -> Result<(), StillMapped> {
        let held = self.held.get_mut(place).and_then(Option::take);
        let held = held.ok_or(StillMapped)?;
        let r = held.mapping.unmap();
        self.caller.space.discard(&self.caller.kernel, held.memory);
        match r {
            Ok(area) => {
                self.give_back(area);
                Ok(())
            }
            Err(e) => {
                self.log
                    .say(format_args!("a buffer can't be unmapped: {e:?}"));
                Err(StillMapped)
            }
        }
    }

    /// An object with a page more than the buffer needs, which was never
    /// written, only costs the questions about the others.
    fn all_there(&mut self, place: usize) -> bool {
        let Some(held) = self.held.get(place).and_then(Option::as_ref) else {
            return false;
        };
        let memory = Memory::from(Slot(held.memory.address));
        memory::Calls::info(&memory).is_ok_and(|i| i.resident == i.pages)
    }

    /// A load of a page that was never written would make one, and that is
    /// no picture.
    fn is_there(&mut self, place: usize, page: u64) -> bool {
        let held = self.held.get(place).and_then(Option::as_ref);
        held.is_some_and(|h| h.mapping.is_there(page))
    }

    fn copy(&mut self, place: usize, band: &Band) -> Result<(), Unreadable> {
        let held = self.held.get(place).and_then(Option::as_ref);
        let held = held.ok_or(Unreadable)?;
        let Some(view) = &mut self.view else {
            panic!("there is no framebuffer");
        };
        let rows = Rows {
            from: band.from,
            from_stride: band.from_stride,
            to: band.to,
            to_stride: band.to_stride,
            octets: band.octets,
            count: band.rows,
        };
        match view.copier.copy(&held.mapping, &view.pixels, &rows) {
            Ok(()) => Ok(()),
            Err(Stopped::Fault(why)) => {
                match missed(why.as_slice(), |at| held.mapping.holds(at)) {
                    // The client's doing, whichever of the four it is.
                    Some(_) => Err(Unreadable),
                    None => panic!("the copier's own fault: {:02x?}", why.as_slice()),
                }
            }
            Err(e) => panic!("no copy of {rows:?}: {e:?}"),
        }
    }

    fn presented(&mut self, _: u64) {
        // Each counts every frame from the first, so each stands at its
        // number.
        self.presented.advance();
        self.released.advance();
    }
}
