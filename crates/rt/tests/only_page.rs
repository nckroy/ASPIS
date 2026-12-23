// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window onto a page that nobody else maps: what it refuses, and that a
//! process has one at a time. It is one test, since that is the process's.

mod common;

use aspis_kil_format::word::Error;
use aspis_rt::abi::memory_v1;
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::{Area, BOOT_OBJECT, IMMUTABLE, Only, WindowError};
use common::{Answer, Seen, recorder};
use idl_rt::kernel::Slot;
use std::cell::RefCell;
use std::rc::Rc;

/// The page's kind, a contiguous object's.
const CONTIGUOUS: u64 = 3;

#[repr(C, align(4096))]
struct Pages([u8; 2 * 4096]);

/// A backend whose object has `pages` pages and `flags`. Its map says what
/// `maps` does.
fn backend(pages: u64, flags: u64, maps: bool) -> Rc<RefCell<Vec<Seen>>> {
    recorder(move |c| {
        if c.interface == memory_v1::INTERFACE && c.method == memory_v1::info::INDEX {
            Answer {
                word: 0,
                output: vec![pages, flags, 0],
            }
        } else if c.interface == memory_v1::INTERFACE && !maps {
            Answer {
                word: Error::own(6).word(),
                output: vec![],
            }
        } else {
            Answer::default()
        }
    })
}

#[test]
fn one_page_that_nobody_else_has() {
    let mut mem = Box::new(Pages(core::array::from_fn(|i| (i % 251) as u8)));
    let at = mem.0.as_mut_ptr() as u64;
    let object = Memory::from(Slot(0x30));
    let area = |pages| {
        // SAFETY: `mem` is the test's own, valid for reads and writes while
        // the areas and the windows in them live. Nothing else touches it
        // meanwhile, and one area is used at a time.
        unsafe { Area::new(AddressSpace::from(Slot(0x20)), at, pages) }.unwrap()
    };
    const GOOD: u64 = BOOT_OBJECT | CONTIGUOUS;

    // Memory that others may have, or that may change: no boot object, an
    // immutable one, a pager's, and one of another size. Nothing is mapped.
    for (pages, flags) in [
        (1, CONTIGUOUS),
        (1, 0),
        (1, GOOD | IMMUTABLE),
        (1, BOOT_OBJECT | 2),
        (0, GOOD),
        (2, GOOD),
    ] {
        let seen = backend(pages, flags, true);
        let (back, e) = Only::map_in(area(1), object).unwrap_err();
        assert_eq!(e, WindowError::NotOnly, "{pages} pages, {flags:#x}");
        assert_eq!((back.base(), back.pages()), (at, 1));
        assert_eq!(seen.borrow().len(), 1, "info only");
    }
    let seen = backend(1, GOOD, true);
    let (_, e) = Only::map_in(area(2), object).unwrap_err();
    assert_eq!(e, WindowError::BadRange);
    assert_eq!(seen.borrow().len(), 1, "info only");

    // A map that fails takes nothing, so the next one may do better.
    backend(1, GOOD, false);
    let (_, e) = Only::map_in(area(1), object).unwrap_err();
    assert!(matches!(e, WindowError::Map(_)), "{e:?}");

    let seen = backend(1, GOOD, true);
    let mut page = Only::map_in(area(1), object).unwrap();
    // space, address, offset, pages, rights (read and write), fetch timeout.
    assert_eq!(
        seen.borrow().last().unwrap().input,
        vec![0x20, at, 0, 1, 3, 1 << 62]
    );
    let octets = page.octets();
    assert_eq!((octets.as_ptr() as u64, octets.len()), (at, 4096));
    assert!(
        octets
            .iter()
            .enumerate()
            .all(|(i, &b)| b == (i % 251) as u8)
    );
    octets[7] = 0xaa;
    assert_eq!(page.octets()[7], 0xaa);
    // One at a time.
    let calls = seen.borrow().len();
    let (_, e) = Only::map_in(area(1), object).unwrap_err();
    assert_eq!(e, WindowError::Taken);
    assert_eq!(seen.borrow().len(), calls + 1, "info only");

    let back = page.unmap().unwrap();
    assert_eq!((back.base(), back.pages()), (at, 1));
    let page = Only::map_in(back, object).unwrap();
    // Kept for good: what was written is there, and there is no other.
    let kept: &'static mut [u8; 4096] = page.keep();
    assert_eq!((kept[7], kept[8]), (0xaa, 8));
    kept[8] = 1;
    let (_, e) = Only::map_in(area(1), object).unwrap_err();
    assert_eq!(e, WindowError::Taken);
    // Nothing after the page was touched.
    assert_eq!(mem.0[4096], (4096 % 251) as u8);
}
