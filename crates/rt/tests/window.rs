// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Windows: the immutable check, the range check, and the copies.

mod common;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{address_space_v1, memory_v1};
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::{Area, IMMUTABLE, Ro, Rw, WindowError};
use common::{Answer, recorder};
use idl_rt::kernel::Slot;

/// Page-aligned memory of the tests' own, as a window's pages.
#[repr(C, align(4096))]
struct Pages([u8; 3 * 4096]);

/// A backend whose memory object has `pages` pages and `flags`.
fn backend(pages: u64, flags: u64) -> std::rc::Rc<std::cell::RefCell<Vec<common::Seen>>> {
    recorder(move |c| {
        if c.interface == memory_v1::INTERFACE && c.method == memory_v1::info::INDEX {
            Answer {
                word: 0,
                output: vec![pages, flags, 0],
            }
        } else {
            Answer::default()
        }
    })
}

#[test]
fn read_only_needs_an_immutable_object_and_a_range_inside_it() {
    let mem = Box::new(Pages([7; 3 * 4096]));
    let at = mem.0.as_ptr() as u64;
    let space = AddressSpace::from(Slot(0x20));
    let obj = Memory::from(Slot(0x30));

    let seen = backend(3, 0);
    // SAFETY: `mem` is the tests' own, readable and unchanged while the
    // window lives.
    let r = unsafe { Ro::map(obj, space, at, 0, 3) };
    assert_eq!(r.unwrap_err(), WindowError::NotImmutable);
    assert_eq!(seen.borrow().len(), 1, "info only: nothing mapped");

    // Immutable but pager-backed (kind 2): its pager could supply other
    // octets, so no read-only window (kernel specification, K82). A
    // contiguous object (kind 3) is taken.
    let seen = backend(3, IMMUTABLE | 2);
    // SAFETY: as above.
    let r = unsafe { Ro::map(obj, space, at, 0, 3) };
    assert_eq!(r.unwrap_err(), WindowError::PagerBacked);
    assert_eq!(seen.borrow().len(), 1, "info only: nothing mapped");
    assert!(aspis_rt::window::pager_backed(IMMUTABLE | 2));
    assert!(!aspis_rt::window::pager_backed(IMMUTABLE | 3));
    // A read-write window doesn't care: its octets are copied, never lent.
    // SAFETY: as above, and nothing else writes `mem` while it lives.
    let w = unsafe { Rw::map(obj, space, at, 0, 1) }.unwrap();
    w.unmap().unwrap();

    let seen = backend(3, IMMUTABLE | 3);
    for (offset, pages) in [(0, 4), (2, 2), (0, 0), (u64::MAX, 2)] {
        // SAFETY: as above.
        let r = unsafe { Ro::map(obj, space, at, offset, pages) };
        assert_eq!(r.unwrap_err(), WindowError::BadRange, "{offset} {pages}");
    }
    assert!(
        seen.borrow()
            .iter()
            .all(|c| c.method == memory_v1::info::INDEX)
    );

    // SAFETY: as above.
    let r = unsafe { Ro::map(obj, space, at, 1, 2) }.unwrap();
    let calls = seen.borrow().clone();
    let map = calls.last().unwrap();
    assert_eq!(map.method, memory_v1::map::INDEX);
    assert_eq!(map.target, 0x30);
    // space, address, offset, pages, rights (read), fetch timeout.
    assert_eq!(map.input, vec![0x20, at, 1, 2, 1, 1 << 62]);
    assert_eq!(r.bytes().len(), 2 * 4096);
    assert!(r.bytes().iter().all(|&b| b == 7));
    r.unmap().unwrap();
    let calls = seen.borrow().clone();
    let unmap = calls.last().unwrap();
    assert_eq!(
        (unmap.interface, unmap.method),
        (address_space_v1::INTERFACE, address_space_v1::unmap::INDEX)
    );
    assert_eq!(unmap.input, vec![at, 2]);

    // A window kept for good: the same octets, and nothing unmaps them.
    // SAFETY: as above.
    let r = unsafe { Ro::map(obj, space, at, 0, 1) }.unwrap();
    let before = seen.borrow().len();
    let octets: &'static [u8] = r.keep();
    assert_eq!((octets.as_ptr() as u64, octets.len()), (at, 4096));
    assert!(octets.iter().all(|&b| b == 7));
    assert_eq!(seen.borrow().len(), before);

    // A failed map is the map's error.
    recorder(|c| {
        if c.method == memory_v1::info::INDEX {
            Answer {
                word: 0,
                output: vec![3, IMMUTABLE, 0],
            }
        } else {
            Answer {
                word: Error::own(6).word(),
                output: vec![],
            }
        }
    });
    // SAFETY: as above.
    let r = unsafe { Ro::map(obj, space, at, 0, 1) };
    assert!(matches!(r, Err(WindowError::Map(_))));
}

#[test]
fn read_write_copies() {
    let mut mem = Box::new(Pages([0; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    let seen = backend(5, 0);
    // SAFETY: `mem` is the tests' own, valid for reads and writes while
    // the window lives, and nothing else touches it meanwhile.
    let w = unsafe {
        Rw::map(
            Memory::from(Slot(0x30)),
            AddressSpace::from(Slot(0x20)),
            at,
            2,
            3,
        )
    }
    .unwrap();
    assert_eq!(seen.borrow().last().unwrap().input[4], 3, "read and write");
    assert_eq!(w.len(), 3 * 4096);
    assert!(w.write(4090, b"0123456789"));
    let mut out = [0u8; 10];
    assert!(w.read(4090, &mut out));
    assert_eq!(&out, b"0123456789");
    assert!(w.write_word(8, 0x1122_3344_5566_7788));
    assert_eq!(w.read_word(8), Some(0x1122_3344_5566_7788));
    assert!(w.zero(4092, 4));
    assert!(w.read(4090, &mut out));
    assert_eq!(&out, b"01\0\0\0\x006789");
    // Nothing outside the window.
    assert!(!w.write(3 * 4096 - 2, b"abc"));
    assert!(!w.read(u64::MAX, &mut out));
    assert!(!w.zero(3 * 4096, 1));
    assert_eq!(w.read_word(3 * 4096 - 4), None);
    assert_eq!(mem.0[4090], b'0');
    w.unmap().unwrap();
    // Past the object's end.
    // SAFETY: as above.
    let r = unsafe {
        Rw::map(
            Memory::from(Slot(0x30)),
            AddressSpace::from(Slot(0x20)),
            at,
            3,
            3,
        )
    };
    assert_eq!(r.unwrap_err(), WindowError::BadRange);
    // SAFETY: as above.
    let r = unsafe {
        Rw::map(
            Memory::from(Slot(0x30)),
            AddressSpace::from(Slot(0x20)),
            at + 8,
            0,
            1,
        )
    };
    assert_eq!(r.unwrap_err(), WindowError::BadRange, "unaligned");
}

#[test]
fn areas_split_join_and_come_back() {
    let mut mem = Box::new(Pages([0; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    let space = AddressSpace::from(Slot(0x20));
    // SAFETY: refused: nothing is promised.
    unsafe {
        assert_eq!(Area::new(space, at + 1, 3), None);
        assert_eq!(Area::new(space, at, 0), None);
        assert_eq!(Area::new(space, !0xfff, 2), None);
    }
    // SAFETY: `mem` is the tests' own, valid for reads and writes while
    // the area and its windows live, and nothing else touches it.
    let area = unsafe { Area::new(space, at, 3) }.unwrap();
    let area = area.split(4).unwrap_err();
    let area = area.split(0).unwrap_err();
    let (first, rest) = area.split(1).unwrap();
    let rest = rest.unwrap();
    assert_eq!((first.base(), first.pages()), (at, 1));
    assert_eq!((rest.base(), rest.pages()), (at + 4096, 2));
    let (rest, first) = rest.join(first).unwrap_err();
    let whole = first.join(rest).unwrap();
    assert_eq!((whole.base(), whole.pages(), whole.space()), (at, 3, space));
    let (all, none) = whole.split(3).unwrap();
    assert!(none.is_none());

    // A window made safely in an area gives it back when unmapped, and
    // on a refusal.
    let seen = backend(2, IMMUTABLE);
    let (a, err) = Ro::map_in(all, Memory::from(Slot(0x30)), 0).unwrap_err();
    assert_eq!(err, WindowError::BadRange);
    assert_eq!(a.pages(), 3);
    let (two, rest) = a.split(2).unwrap();
    let ro = Ro::map_in(two, Memory::from(Slot(0x30)), 0).unwrap();
    assert_eq!(ro.address(), at);
    let two = ro.unmap().unwrap();
    let rw = Rw::map_in(rest.unwrap(), Memory::from(Slot(0x30)), 1).unwrap();
    assert_eq!(rw.address(), at + 2 * 4096);
    let rest = rw.unmap().unwrap();
    assert_eq!(two.join(rest).unwrap().pages(), 3);
    assert!(seen.borrow().len() >= 6);
    mem.0[0] = 1;
}
