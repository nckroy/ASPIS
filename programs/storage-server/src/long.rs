// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory for the messages that have a page (`aspis_storage::wire`): the
//! buffers that long answers are lent in, the room for a long request, and
//! what copies it there. All of it is there from the start, so no call waits
//! for memory.

use aspis_driver::Process;
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::Memory;
use aspis_rt::window::{Copier, Rw};
use aspis_session::{Buffer, Rt};
use aspis_storage::wire::{BUFFERS, LONG};
use idl_rt::kernel::Slot;

/// How many buffers there are.
pub const COUNT: usize = BUFFERS.total as usize;
/// The pages of each.
const PAGES: u64 = LONG as u64 / 4_096;

/// Where a request that is too long for a message is copied to.
pub static ROOM: InPlace<[u8; LONG]> = InPlace::new([0; LONG]);
/// Where the server's loop makes its answer, of any length.
pub static ANSWER: InPlace<[u8; LONG]> = InPlace::new([0; LONG]);

/// What copies a request, wherever in its first page it starts.
pub fn copier(p: &mut Process<'_, '_>) -> Copier {
    Copier::new(p.addresses(PAGES + 1))
}

/// The buffers, each in an object of its own. Each takes two slots.
pub fn buffers<'p>(p: &mut Process<'p, '_>) -> [Buffer<'p, Rt>; COUNT] {
    core::array::from_fn(|n| {
        let slot = p.slot();
        if let Err(e) = p.start.untyped.make_memory(PAGES, &slot) {
            panic!("no memory for buffer {n}: {e:?}");
        }
        let memory = Memory::from(Slot(slot.address));
        let window = match Rw::map_in(p.addresses(PAGES), memory, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("buffer {n} can't be mapped: {e:?}"),
        };
        match Buffer::new(&p.caller.kernel, p.caller.space, slot, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer {n}: {e:?}"),
        }
    })
}
