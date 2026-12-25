// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ways in which a client's page can be missing, besides a revoked
//! capability ([`crate::revoke`]): the memory was given back, or destroyed;
//! only a pager has it, which never answers; or the client's job has no page
//! left to make it of. Whichever it is, the driver must answer at once, and
//! wait for nobody (ADR 0080, rule 3).
//!
//! **Each way is tried twice.** First the page is missing before the copy,
//! and the driver finds that out with a question to the kernel. Then the
//! second thread takes it away during the copy. The driver asks no more once
//! it has begun to draw. So there the copier's load misses the page, and
//! nothing but its fault can end the frame. The damage is a single band of
//! rows, so that a frame is short.
//!
//! **What a load would wait for** if its mapping let it: the pager here has
//! an endpoint that nobody receives on, so that wait would never end. And
//! the root server would lend the job the page that it hasn't, after which
//! the frame would succeed. Neither may happen, since the driver's other
//! clients wait meanwhile, and who lends may be slow, or may ask the driver.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::{Process, now_ms, say};
use aspis_rt::interfaces::{memory::v1 as memory, pager_object::v1 as pager_object};
use aspis_rt::kernel::{Memory, PagerObject};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_session::{Kernel, Rt};
use idl_rt::kernel::Slot;
use pager_object::types::Rights;

use crate::display::{Display, Rect, Why};
use crate::screen::{Canvas, Glass, PIXEL, Size};

/// The rows of the damage: one of the driver's bands (`aspis_display::BAND`).
pub const ROWS: u32 = 64;
/// Most pages of a call to a pager's object.
const MOST: u64 = 64;
/// The most time for an answer. It takes some 20 ms on a laptop, and a client
/// gives up after 20 s.
const AT_ONCE_MS: u64 = 5_000;
/// Memory for the clones' records: two in each round.
const CLONES: u8 = 15;
/// More pages than the job may have.
const HOARD: u64 = 2_048;

/// How the page goes missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// The client gives the pages back, and its job has them free. A load
    /// finds zeros then, which is the client's own picture.
    Decommitted,
    /// The same, and the job has no free page.
    NoMemory,
    /// The buffer is a clone of what a pager has. The pager takes the pages
    /// back, and answers no request.
    NoPager,
    /// The buffer is a snapshot of an object that is destroyed, and is
    /// destroyed with it.
    Destroyed,
}

pub const WAYS: [Way; 4] = [
    Way::Decommitted,
    Way::NoMemory,
    Way::NoPager,
    Way::Destroyed,
];

/// Where the job's next free page would go, in the hoard.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// What it takes, for both threads.
#[derive(Clone, Copy)]
pub struct Means {
    /// The client's own memory, and the pages of the damage.
    canvas: CSlot,
    pages: u64,
    /// A pager's object, and its clone, which reads through to it.
    pager: CSlot,
    through: CSlot,
    /// A snapshot of the client's memory, and one of that.
    original: CSlot,
    snapshot: CSlot,
    /// What the clones are made of.
    records: CSlot,
    /// A pager's object that swallows every page that the job has free.
    hoard: CSlot,
}

fn memory(slot: &CSlot) -> Memory {
    Memory::from(Slot(slot.address))
}

fn pager(slot: &CSlot) -> PagerObject {
    PagerObject::from(Slot(slot.address))
}

/// The pages of the damage, in a buffer whose rows have nothing between them.
fn pages(size: &Size) -> u64 {
    let octets = u64::from(size.width) * u64::from(PIXEL) * u64::from(ROWS);
    octets.div_ceil(4_096)
}

/// The memory's clone, of a whole buffer's pages.
fn clone(from: &CSlot, of: u64, records: &CSlot, to: &CSlot) {
    let r = memory::Calls::clone(&memory(from), Slot(records.address), 0, of, to.address);
    if let Err(e) = r {
        panic!("no clone: {e:?}");
    }
}

impl Means {
    pub fn make(p: &mut Process<'_, '_>, canvas: &Canvas) -> Means {
        let whole = Canvas::pages(&canvas.size);
        let endpoint = p.make(Object::Endpoint);
        let records = p.make(Object::Untyped(CLONES));
        let mut object = |pages| {
            let pager = p.slot();
            let pool = &mut p.start.untyped;
            if let Err(e) = pool.make_pager(endpoint.address, pages, 0, &pager) {
                panic!("no pager: {e:?}");
            }
            pager
        };
        let (behind, hoard) = (object(whole), object(HOARD));
        let m = Means {
            canvas: canvas.memory,
            pages: pages(&canvas.size),
            pager: behind,
            through: p.slot(),
            original: p.slot(),
            snapshot: p.slot(),
            records,
            hoard,
        };
        let paged = p.slot();
        if let Err(e) = pager_object::Calls::derive(&pager(&behind), paged.address, Rights::READ) {
            panic!("no memory with a pager: {e:?}");
        }
        clone(&paged, whole, &records, &m.through);
        m
    }

    /// The buffer's memory for a round of this way. Its rows are the canvas's.
    fn ready(&self, way: Way, canvas: &Canvas) -> CSlot {
        match way {
            Way::Decommitted => self.canvas,
            Way::NoMemory => {
                self.fill();
                self.canvas
            }
            Way::NoPager => {
                // The pager supplies the pages of the damage now, before it
                // stops answering.
                assert!(self.pages <= MOST, "{} pages", self.pages);
                let (of, n) = (pager(&self.pager), self.pages);
                let marked = pager_object::Calls::read_ahead(&of, 0, n);
                let given = pager_object::Calls::supply(&of, 0, n, canvas.address());
                match (marked, given) {
                    (Ok(m), Ok(s)) if m.skipped == 0 && s.not_pending == 0 => {}
                    other => panic!("the pager supplies nothing: {other:?}"),
                }
                self.through
            }
            Way::Destroyed => {
                let whole = Canvas::pages(&canvas.size);
                clone(&self.canvas, whole, &self.records, &self.original);
                clone(&self.original, whole, &self.records, &self.snapshot);
                self.snapshot
            }
        }
    }

    /// Takes the pages of the damage away.
    pub fn take(&self, way: Way, kernel: &Rt) {
        let decommit = || match memory::Calls::decommit(&memory(&self.canvas), 0, self.pages) {
            Ok(()) => {}
            Err(e) => panic!("decommit: {e:?}"),
        };
        match way {
            Way::Decommitted => decommit(),
            Way::NoMemory => {
                decommit();
                self.fill();
            }
            Way::NoPager => {
                if let Err(e) = pager_object::Calls::evict(&pager(&self.pager), 0, self.pages) {
                    panic!("evict: {e:?}");
                }
            }
            Way::Destroyed => {
                let gone = kernel.revoke(self.original) && kernel.delete(self.original);
                assert!(gone, "the memory can't be destroyed");
            }
        }
    }

    /// Makes good what [`Means::take`] did, but for the pixels.
    fn mend(&self, way: Way, kernel: &Rt) {
        match way {
            Way::Decommitted | Way::NoPager => {}
            Way::NoMemory => {
                let all = pager_object::Calls::evict(&pager(&self.hoard), 0, HOARD);
                assert_eq!(all, Ok(()), "the hoard stays");
                NEXT.store(0, Ordering::Relaxed);
            }
            Way::Destroyed => {
                assert!(kernel.revoke(self.snapshot) && kernel.delete(self.snapshot));
            }
        }
    }

    /// Takes every page that the job has free. A read-ahead takes pages from
    /// there alone, and asks nobody for more.
    fn fill(&self) {
        let of = pager(&self.hoard);
        for first in (NEXT.load(Ordering::Relaxed)..HOARD).step_by(MOST as usize) {
            match pager_object::Calls::read_ahead(&of, first, MOST) {
                Ok(m) if m.skipped == 0 => {}
                Ok(_) => return NEXT.store(first, Ordering::Relaxed),
                Err(e) => panic!("a read-ahead: {e:?}"),
            }
        }
        panic!("the job has more than {HOARD} pages");
    }
}

/// The damage.
fn damage(size: &Size) -> [Rect; 1] {
    [size.top(ROWS)]
}

/// Presents it, and expects an answer at once.
fn present(display: &mut Display<'_>, buffer: u32, size: &Size) -> Result<u64, Why> {
    let from = now_ms();
    let answer = display.present(buffer, &damage(size));
    let after = now_ms() - from;
    assert!(after < AT_ONCE_MS, "{answer:?} after {after} ms");
    answer
}

/// Pages that are missing before the copy: nothing is drawn.
pub fn before(
    p: &mut Process<'_, '_>,
    m: &Means,
    (display, canvas): (&mut Display<'_>, &Canvas),
    color: [u8; 4],
) {
    let kernel = &p.caller.kernel;
    for way in WAYS {
        canvas.draw(ROWS, |_, _| color);
        let memory = m.ready(way, canvas);
        let buffer = canvas.import(display, &memory);
        m.take(way, kernel);
        let answer = present(display, buffer, &canvas.size);
        assert_eq!(answer, Err(Why::BufferLost), "{way:?}");
        assert_eq!(display.drop_buffer(buffer), Ok(()));
        m.mend(way, kernel);
    }
    say!(p, "pages that nobody brings draw nothing");
}

/// One frame whose pages the second thread takes away, which `watch` tells
/// to begin, and which `taken` waits for. Whether they went during the copy.
pub fn during(
    kernel: &Rt,
    m: &Means,
    way: Way,
    (display, canvas, glass): (&mut Display<'_>, &Canvas, &Glass),
    color: [u8; 4],
    (watch, taken): (impl FnOnce(), impl FnOnce()),
) -> bool {
    canvas.draw(ROWS, |_, _| color);
    let memory = m.ready(way, canvas);
    let buffer = canvas.import(display, &memory);
    watch();
    let answer = present(display, buffer, &canvas.size);
    taken();
    let last = glass.first(ROWS - 1);
    let caught = match answer {
        // It was quicker than the second thread.
        Ok(_) if last == color => false,
        // The page was made anew, for the client's own picture. Where the job
        // is to have none, the copier was quicker than the hoard.
        Ok(_) if way == Way::Decommitted && last == [0; 4] => true,
        Ok(_) if way == Way::NoMemory && last == [0; 4] => false,
        Err(Why::BufferLost) if way != Way::Decommitted => last != color,
        other => panic!("{way:?}: {other:?}, and the last row is {last:02x?}"),
    };
    assert_eq!(display.drop_buffer(buffer), Ok(()));
    m.mend(way, kernel);
    caught
}
