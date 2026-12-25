// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client whose buffer's rows lie as far apart as they can, in an object of
//! 128 MiB that has a page in each 2 MiB of it. The kernel makes a page table
//! for the first load in each 2 MiB, of the memory of whoever loads, and keeps
//! it when the buffer goes. So such buffers could use up the driver's memory
//! for the clients after this one (ADR 0080, rule 3).
//!
//! The driver refuses rows that are further apart than they need to be, and
//! has made the tables for all others at its start. Whatever it takes here,
//! ordinary pictures in as many buffers as there may be must show after it.
//! And its jobs hold as much as before, which the boot monitor says.

use aspis_driver::{Process, say};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::Rw;
use aspis_session::Kernel;
use idl_rt::kernel::Slot;

use crate::display::{Display, Rect, Why};
use crate::screen::{Canvas, Glass, PIXEL, Size};

/// The object, whose size is the most that a buffer may ever have.
const OCTETS: u64 = 128 * 1024 * 1024;
const PAGE: u64 = 4_096;
/// The addresses of one page table.
const TABLE: u64 = 512 * PAGE;
/// The buffers that a session may have.
const BUFFERS: usize = 4;

/// The rows of a picture with this stride: one in each 2 MiB, and more where a
/// row is longer.
fn rows(height: u32, stride: u32) -> impl Iterator<Item = u32> {
    let step = (TABLE / u64::from(stride)).max(1);
    (0..height).step_by(step as usize)
}

/// Every buffer that the driver takes with these rows, one frame of one pixel
/// for each 2 MiB of it. How many it takes.
fn spread(display: &mut Display<'_>, size: &Size, memory: &CSlot, stride: u32) -> usize {
    let mut held = [None; BUFFERS];
    for id in &mut held {
        *id = match display.import(memory, size.format, (size.width, size.height, stride)) {
            Ok(buffer) => Some(buffer),
            Err(Why::BadBuffer) => break,
            Err(e) => panic!("a stride of {stride}: {e:?}"),
        };
    }
    for buffer in held.iter().flatten() {
        for y in rows(size.height, stride) {
            let one = Rect {
                x: 0,
                y,
                width: 1,
                height: 1,
            };
            // Lost, where the driver has no table for it.
            let shown = display.present(*buffer, &[one]);
            assert!(matches!(shown, Ok(_) | Err(Why::BufferLost)), "{shown:?}");
        }
    }
    let taken = held.iter().flatten().count();
    for buffer in held.into_iter().flatten() {
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    taken
}

/// The session has the output, and no buffer. `color` is one that isn't on the
/// screen.
pub fn run(
    p: &mut Process<'_, '_>,
    display: &mut Display<'_>,
    canvas: &Canvas,
    glass: &Glass,
    color: [u8; 4],
) {
    let size = &canvas.size;
    let widest = (OCTETS / u64::from(size.height)) as u32 / PIXEL * PIXEL;
    // The widest that the driver takes: a row in pages of its own.
    let paged = (size.width * PIXEL).next_multiple_of(PAGE as u32);
    let object = p.slot();
    if let Err(e) = p.start.untyped.make_memory(OCTETS / PAGE, &object) {
        panic!("no memory: {e:?}");
    }
    let memory = Memory::from(Slot(object.address));
    let window = match Rw::map_in(p.addresses(OCTETS / PAGE), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map 128 MiB: {e:?}"),
    };
    for stride in [widest, paged] {
        for y in rows(size.height, stride) {
            assert!(window.write(u64::from(y) * u64::from(stride), &color));
        }
    }
    let taken = [widest, paged].map(|stride| spread(display, size, &object, stride));
    assert!(window.unmap().is_ok());
    let kernel = &p.caller.kernel;
    assert!(kernel.revoke(object) && kernel.delete(object));

    // What it left for the next client.
    canvas.draw(size.height, |_, _| color);
    let held: [u32; BUFFERS] = core::array::from_fn(|_| canvas.import(display, &canvas.memory));
    for buffer in held {
        let shown = display.present(buffer, &[size.whole()]);
        assert!(shown.is_ok(), "after buffers of wide rows: {shown:?}");
    }
    glass.shows("after buffers of wide rows", 1, |_, _| color);
    for buffer in held {
        assert_eq!(display.drop_buffer(buffer), Ok(()));
    }
    assert_eq!(
        taken,
        [0, BUFFERS],
        "buffers with rows {widest} and {paged} apart"
    );
    say!(p, "buffers with rows far apart cost the driver nothing");
}
