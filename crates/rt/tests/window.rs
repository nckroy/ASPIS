// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Windows: the immutable check, the range check, and the copies.

mod common;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{address_space_v1, device_memory_v1, memory_v1};
use aspis_rt::kernel::{AddressSpace, DeviceMemory, Memory};
use aspis_rt::window::{Access, Area, Dma, IMMUTABLE, Mmio, Paged, Ro, Rw, Shared, WindowError};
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

/// A pager's own window: the caller's rights and time, 0 among them, reach
/// the kernel as they are.
#[test]
fn a_paged_objects_window_has_the_callers_time() {
    let mut mem = Box::new(Pages(core::array::from_fn(|i| (i / 4096 + i % 251) as u8)));
    let at = mem.0.as_mut_ptr() as u64;
    let obj = Memory::from(Slot(0x30));
    let seen = backend(5, 2);
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // area and the windows in it live, and nothing else touches it meanwhile.
    let area = unsafe { Area::new(AddressSpace::from(Slot(0x20)), at, 3) }.unwrap();
    let w = Paged::map_in(area, obj, 2, Access::Read, 0).unwrap();
    // space, address, offset, pages, rights (read), fetch timeout.
    let last = || seen.borrow().last().unwrap().input.clone();
    assert_eq!(last(), vec![0x20, at, 2, 3, 1, 0]);
    assert_eq!((w.address(), w.pages()), (at, 3));

    let mut page = [0u8; 4096];
    for n in 0..3 {
        assert!(w.read_page(n, &mut page));
        assert_eq!(page[..], mem.0[n as usize * 4096..][..4096], "page {n}");
    }
    let mut few = [0u8; 13];
    assert!(w.read(4091, &mut few));
    assert_eq!(few[..], mem.0[4091..4104]);
    for n in [3, 1 << 52, u64::MAX] {
        assert!(!w.read_page(n, &mut page), "page {n}");
    }
    // A window to read writes nothing: the write would fault.
    let before = mem.0;
    assert!(!w.zero(0, 8) && !w.write(0, &[1; 8]));
    assert!(mem.0 == before);

    let area = w.unmap().unwrap();
    assert_eq!(last(), vec![at, 3]);
    let w = Paged::map_in(area, obj, 0, Access::ReadWrite, 77).unwrap();
    assert_eq!(last(), vec![0x20, at, 0, 3, 3, 77]);
    // From an odd octet to its page's end, and nothing beside it.
    assert!(w.zero(4096 + 5, 4091));
    let mut wanted = before;
    wanted[4096 + 5..8192].fill(0);
    assert!(mem.0 == wanted);
    assert!(!w.zero(3 * 4096 - 1, 2));
    assert!(mem.0 == wanted);
    assert!(w.write(4096, &[7; 4096]));
    wanted[4096..8192].fill(7);
    assert!(mem.0 == wanted);
    assert!(!w.write(3 * 4096 - 1, &[1; 2]));
    assert!(mem.0 == wanted);

    // What maps nothing gives the area back.
    let area = w.unmap().unwrap();
    let mapped = seen.borrow().len();
    let (area, e) = Paged::map_in(area, obj, 3, Access::Read, 0).unwrap_err();
    assert_eq!((area.pages(), e), (3, WindowError::BadRange));
    assert_eq!(seen.borrow().len(), mapped + 1, "info only");
}

#[test]
fn shared_pages_are_only_read() {
    let mut mem = Box::new(Pages([0; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    // Neither immutable nor the process's own to write.
    let seen = backend(3, 0);
    let object = Memory::from(Slot(0x30));
    let space = AddressSpace::from(Slot(0x20));
    // SAFETY: `mem` is the test's own, valid while the windows live, and
    // nothing else touches it meanwhile but through `w`.
    let area = |at, pages| unsafe { Area::new(space, at, pages) }.unwrap();
    let w = Rw::map_in(area(at, 1), object, 0).unwrap();
    let s = Shared::map_in(area(at, 1), object, 0).unwrap();
    assert_eq!(seen.borrow().last().unwrap().input[4], 1, "read alone");
    // It sees what is written after it was mapped.
    let mut word = [0; 8];
    for v in [1u64, u64::MAX, 7] {
        assert!(w.store_word_release(8, v));
        assert!(s.read(8, &mut word));
        assert_eq!(u64::from_le_bytes(word), v);
    }
    assert!(!s.read(4089, &mut word), "past the window");
    s.unmap().unwrap();
    let r = Shared::map_in(area(at, 3), object, 1);
    assert_eq!(r.unwrap_err().1, WindowError::BadRange);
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

/// Whether `f` panics.
fn panics(f: impl FnOnce()) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err()
}

#[test]
fn a_devices_registers() {
    let mut mem = Box::new(Pages([0; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    let space = AddressSpace::from(Slot(0x20));
    let seen = recorder(|_| Answer::default());
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // window lives, and nothing else touches it meanwhile.
    let area = unsafe { Area::new(space, at, 2) }.unwrap();
    let m = Mmio::map_in(area, DeviceMemory::from(Slot(0x40)), 5).unwrap();
    let map = seen.borrow().last().unwrap().clone();
    assert_eq!(
        (map.interface, map.method, map.target),
        (
            device_memory_v1::INTERFACE,
            device_memory_v1::map::INDEX,
            0x40
        )
    );
    // space, address, offset, pages, rights (read and write), timeout.
    assert_eq!(map.input, vec![0x20, at, 5, 2, 3, 0]);
    assert_eq!((m.address(), m.len()), (at, 2 * 4096));

    m.write32(0xffc, 0x0403_0201);
    m.write16(0x1000, 0x0605);
    m.write8(0x1002, 7);
    assert_eq!(
        (0xffc..0x1003).map(|n| m.read8(n)).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(
        (m.read16(0xffe), m.read32(0x1000)),
        (0x0403, 0x0007_0605),
        "little-endian"
    );
    m.write32(0x1ffc, 9);
    m.settle();
    assert_eq!(m.read8(0x1ffc), 9, "the last word");
    // Out of place: past the end, over it, and at no multiple.
    assert!(panics(|| m.write8(0x2000, 1)));
    assert!(panics(|| _ = m.read32(0x2000)));
    assert!(panics(|| _ = m.read32(0xffe)));
    assert!(panics(|| m.write16(1, 1)));
    assert!(panics(|| _ = m.read32(u64::MAX - 3)));
    assert_eq!(m.unmap().unwrap().pages(), 2);
    assert_eq!(mem.0[0xffc..0x1003], [1, 2, 3, 4, 5, 6, 7]);
    assert!(mem.0[0x2000..].iter().all(|&b| b == 0));

    // A refusal gives the area back.
    recorder(|_| Answer {
        word: Error::own(7).word(),
        output: vec![],
    });
    // SAFETY: as above.
    let area = unsafe { Area::new(space, at, 1) }.unwrap();
    let (area, _) = Mmio::map_in(area, DeviceMemory::from(Slot(0x40)), 0).unwrap_err();
    assert_eq!(area.base(), at);
}

#[test]
fn memory_shared_with_a_device() {
    let mut mem = Box::new(Pages([0xff; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    let _seen = backend(2, 0);
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // window lives, and nothing else touches it meanwhile.
    let area = unsafe { Area::new(AddressSpace::from(Slot(0x20)), at, 2) }.unwrap();
    let w = Dma::from(Rw::map_in(area, Memory::from(Slot(0x30)), 0).unwrap());
    assert_eq!(w.len(), 2 * 4096);
    w.zero();
    w.write64(8, 0x0807_0605_0403_0201);
    w.publish();
    w.write16(16, 0x0a09);
    w.full();
    w.write8(18, 11);
    w.acquire();
    let mut out = [0; 12];
    w.copy_out(7, &mut out);
    assert_eq!(out, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    w.copy_in(0x1ffd, &[1, 2, 3]);
    assert_eq!(w.read32(0x1ffc), 0x0302_0100);
    assert_eq!((w.read8(9), w.read16(10)), (2, 0x0403));
    assert_eq!(w.read64(8), 0x0807_0605_0403_0201);
    assert!(panics(|| w.write64(0x1ffc, 0)));
    assert!(panics(|| _ = w.read64(4)));
    assert!(panics(|| w.copy_in(0x1ffe, &[1, 2, 3])));
    assert!(panics(|| w.copy_out(0x2000, &mut [0])));
    assert_eq!(w.into_window().unmap().unwrap().pages(), 2);
    assert!(mem.0[0x2000..].iter().all(|&b| b == 0xff));
}

/// A copy takes whole words where it can. Where it starts, how long it is,
/// and what lies beside it make no difference.
#[test]
fn copies_at_every_place_and_length() {
    let mut mem = Box::new(Pages([0; 3 * 4096]));
    let at = mem.0.as_mut_ptr() as u64;
    let _seen = backend(1, 0);
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // window lives, and nothing else touches it meanwhile.
    let area = unsafe { Area::new(AddressSpace::from(Slot(0x20)), at, 1) }.unwrap();
    let w = Rw::map_in(area, Memory::from(Slot(0x30)), 0).unwrap();
    let whole = |w: &Rw| {
        let mut all = [0u8; 64];
        assert!(w.read(0, &mut all));
        all
    };
    for start in 0..17 {
        for n in 0..34 {
            let there: [u8; 64] = core::array::from_fn(|i| i as u8 + 1);
            for (i, &b) in there.iter().enumerate() {
                assert!(w.write(i as u64, &[b]));
            }
            let mut out = vec![0; n];
            assert!(w.read(start, &mut out));
            let s = start as usize;
            assert_eq!(out, there[s..s + n], "{n} from {start}");

            let mut expected = there;
            let new: Vec<u8> = (0..n).map(|i| 0x80 + i as u8).collect();
            expected[s..s + n].copy_from_slice(&new);
            assert!(w.write(start, &new));
            assert_eq!(whole(&w), expected, "{n} to {start}");
            expected[s..s + n].fill(0);
            assert!(w.zero(start, n as u64));
            assert_eq!(whole(&w), expected, "{n} zeros at {start}");
        }
    }
}
