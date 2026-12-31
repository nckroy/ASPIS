// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The heap that is opened and given back (`aspis_rt::heap::given`).

mod common;

use std::alloc::{GlobalAlloc, Layout};

use aspis_rt::abi::memory_v1;
use aspis_rt::heap::given::{Given, InUse};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::Rw;
use common::{Answer, recorder};
use idl_rt::kernel::Slot;

const PAGES: usize = 64;

#[repr(C, align(4096))]
struct Pages([u8; PAGES * 4096]);

/// A window on memory of the test's own.
fn window(pages: &mut Pages) -> Rw {
    recorder(|c| {
        if c.interface == memory_v1::INTERFACE && c.method == memory_v1::info::INDEX {
            Answer {
                word: 0,
                output: vec![PAGES as u64, 0, 0],
            }
        } else {
            Answer::default()
        }
    });
    let at = pages.0.as_mut_ptr().expose_provenance() as u64;
    let (object, space) = (Memory::from(Slot(0x30)), AddressSpace::from(Slot(0x20)));
    // SAFETY: the pages are the test's own, and outlive the window.
    unsafe { Rw::map(object, space, at, 0, PAGES as u64) }.unwrap()
}

fn layout(size: usize) -> Layout {
    Layout::from_size_align(size, 16).unwrap()
}

#[test]
fn it_opens_and_is_given_back() {
    let mut pages = Box::new(Pages([0; PAGES * 4096]));
    let heap = Clearing::new(Given::<ThreadPointer>::new());
    let big = layout(PAGES * 4096 / 2);
    // SAFETY: blocks are used within their sizes, and freed once with their layouts.
    unsafe {
        assert!(heap.alloc(layout(1)).is_null(), "it isn't open");
        assert_eq!(heap.inner().close().unwrap_err(), InUse);
        for round in 0..3 {
            assert!(heap.inner().open(window(&mut pages)).is_ok());
            let a = heap.alloc(big);
            let b = heap.alloc(layout(100));
            assert!(!a.is_null() && !b.is_null() && heap.alloc(big).is_null());
            a.write_bytes(0xa5, big.size());
            assert_eq!(heap.inner().close().unwrap_err(), InUse, "{round}");
            heap.dealloc(a, big);
            heap.dealloc(b, layout(100));
            // Now all of it can be had again.
            let c = heap.alloc(big);
            assert!(!c.is_null());
            heap.dealloc(c, big);
            let w = heap.inner().close().unwrap();
            assert_eq!(w.len(), PAGES as u64 * 4096);
            w.unmap().unwrap();
            assert!(heap.alloc(layout(1)).is_null());
        }
    }
    assert!(!pages.0.contains(&0xa5), "what a block held is still there");
}

#[test]
fn it_is_one_threads() {
    let (mut one, mut two) = (
        Box::new(Pages([0; PAGES * 4096])),
        Box::new(Pages([0; PAGES * 4096])),
    );
    let heap = Given::<ThreadPointer>::new();
    assert!(heap.open(window(&mut one)).is_ok());
    assert!(heap.open(window(&mut two)).is_err(), "open twice");
    std::thread::scope(|s| {
        s.spawn(|| {
            // SAFETY: nothing is done with the block, which isn't there.
            assert!(unsafe { heap.alloc(layout(1)) }.is_null());
            assert_eq!(heap.close().unwrap_err(), InUse);
        });
    });
    assert!(heap.close().is_ok());
}
