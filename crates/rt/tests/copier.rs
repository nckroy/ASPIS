// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The copier: what it asks the kernel for, what it makes of each refusal,
//! and what it leaves behind.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{address_space_v1 as space_v1, memory_v1};
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::{Area, Copier, CopyError};
use common::{Answer, Seen, TestPage, recorder};
use idl_rt::kernel::{Slot, buffer};

const PAGE: usize = 4096;
/// The copier's area, in pages.
const AREA: usize = 4;
/// The most octets it copies at once.
const LONGEST: usize = (AREA - 1) * PAGE + 1;
/// The memory object, in pages.
const PAGES: usize = 6;

const SPACE: u64 = 0x20;
const OBJECT: u64 = 0x30;

/// The kernel's error codes, of both interfaces.
const OBJECT_DESTROYED: u16 = 3;
const INVALID_CAPABILITY: u16 = 4;
const WRONG_KIND: u16 = 5;
const MISSING_RIGHT: u16 = 6;
const INVALID_ARGUMENT: u16 = 7;
const BUSY: u16 = 8;
const NOT_MAPPED: u16 = 12;
const NOT_RAM: u16 = 13;
const NOT_RESIDENT: u16 = 15;
const NO_MEMORY: u16 = 17;
const JOB_DYING: u16 = 19;
/// None that the interfaces declare.
const NO_SUCH: u16 = 60;

/// What goes wrong with a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    Code(u16),
    /// A read brings one octet less than asked, or one more.
    Short,
    Long,
}

/// The page tables of a process, as far as a copier is concerned.
struct Kernel {
    /// The area's address.
    base: u64,
    /// What is mapped in it: the address, the object's page and the pages.
    mapped: Option<(u64, u64, u64)>,
    /// Calls so far, and which one goes wrong.
    calls: usize,
    wrong: Option<(usize, Wrong)>,
}

/// The object's octet at `at`: no two pages, and no two pieces, are alike.
fn octet(at: usize) -> u8 {
    (at ^ (at >> 8) ^ (at >> 12).wrapping_mul(0x35)) as u8
}

fn contents(offset: usize, len: usize) -> Vec<u8> {
    (offset..offset + len).map(octet).collect()
}

impl Kernel {
    fn answer(&mut self, page: aspis_rt::buffer::Page, c: &Seen) -> Answer {
        let error = |code| Answer {
            word: Error::own(code).word(),
            output: Vec::new(),
        };
        let n = self.calls;
        self.calls += 1;
        let wrong = self.wrong.filter(|w| w.0 == n).map(|w| w.1);
        if let Some(Wrong::Code(code)) = wrong {
            return error(code);
        }
        match (c.interface, c.method) {
            (memory_v1::INTERFACE, memory_v1::map::INDEX) => {
                let [space, at, offset, pages, rights, timeout] = c.input[..] else {
                    panic!("{c:?}");
                };
                assert_eq!((c.target, space), (OBJECT, SPACE));
                assert_eq!((rights, timeout), (1, 1 << 62), "read-only");
                assert!(at >= self.base && at + pages * 4096 <= self.base + (AREA * PAGE) as u64);
                if self.mapped.is_some() {
                    return error(BUSY);
                }
                if offset + pages > PAGES as u64 {
                    return error(INVALID_ARGUMENT);
                }
                self.mapped = Some((at, offset, pages));
                Answer::default()
            }
            (space_v1::INTERFACE, space_v1::unmap::INDEX) => {
                let (at, _, pages) = self.mapped.take().expect("something to unmap");
                assert_eq!((c.target, &c.input[..]), (SPACE, &[at, pages][..]));
                Answer::default()
            }
            (space_v1::INTERFACE, space_v1::read_memory::INDEX) => {
                let (at, len) = (c.input[0], c.input[1] as usize);
                assert_eq!(c.target, SPACE);
                assert!((1..=512).contains(&len), "{len} octets");
                let (base, offset, pages) = self.mapped.expect("a mapping");
                assert!(at >= base && at + len as u64 <= base + pages * 4096);
                let from = (offset * 4096 + (at - base)) as usize;
                let len = match wrong {
                    Some(Wrong::Short) => len - 1,
                    Some(Wrong::Long) => len + 1,
                    _ => len,
                };
                // Whole words, the last padded with zeros.
                let mut data = contents(from, len);
                data.resize(len.next_multiple_of(8), 0);
                page.write(buffer::BUFFER_WORDS, &data);
                Answer {
                    word: 0,
                    output: vec![len as u64],
                }
            }
            _ => panic!("{c:?}"),
        }
    }
}

/// Memory for the area. Its octets are none of the object's, so a copier
/// that read its own mapping would be found out.
#[repr(C, align(4096))]
struct Pages([u8; AREA * PAGE]);

struct Rig {
    copier: Copier,
    kernel: Rc<RefCell<Kernel>>,
    seen: Rc<RefCell<Vec<Seen>>>,
    _page: TestPage,
    _area: Box<Pages>,
}

fn rig() -> Rig {
    let mut mem = Box::new(Pages([0xee; AREA * PAGE]));
    let base = mem.0.as_mut_ptr() as u64;
    let page = TestPage::install();
    let kernel = Rc::new(RefCell::new(Kernel {
        base,
        mapped: None,
        calls: 0,
        wrong: None,
    }));
    let (k, p) = (kernel.clone(), page.page());
    let seen = recorder(move |c| k.borrow_mut().answer(p, c));
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // rig, and so its copier, lives. Nothing else touches it.
    let area = unsafe { Area::new(AddressSpace::from(Slot(SPACE)), base, AREA as u64) };
    Rig {
        copier: Copier::new(area.unwrap()),
        kernel,
        seen,
        _page: page,
        _area: mem,
    }
}

impl Rig {
    /// Copies `len` octets from `offset`, into a buffer that isn't empty.
    fn copy(&mut self, offset: u64, len: usize) -> (Result<(), CopyError>, Vec<u8>) {
        self.copy_while(offset, len, || true)
    }

    fn copy_while(
        &mut self,
        offset: u64,
        len: usize,
        go_on: impl FnMut() -> bool,
    ) -> (Result<(), CopyError>, Vec<u8>) {
        self.kernel.borrow_mut().calls = 0;
        self.seen.borrow_mut().clear();
        let mut out = vec![0xaa; len];
        let r = self
            .copier
            .copy(Memory::from(Slot(OBJECT)), offset, &mut out, go_on);
        (r, out)
    }

    /// The methods of the last copy's calls.
    fn calls(&self) -> Vec<(u16, u16)> {
        let seen = self.seen.borrow();
        seen.iter().map(|c| (c.interface, c.method)).collect()
    }

    fn mapped(&self) -> bool {
        self.kernel.borrow().mapped.is_some()
    }

    /// The next copy goes well.
    fn works(&mut self) {
        self.kernel.borrow_mut().wrong = None;
        let (r, out) = self.copy(10, 1_000);
        assert_eq!((r, out), (Ok(()), contents(10, 1_000)));
        assert!(!self.mapped());
    }
}

const MAP: (u16, u16) = (memory_v1::INTERFACE, memory_v1::map::INDEX);
const READ: (u16, u16) = (space_v1::INTERFACE, space_v1::read_memory::INDEX);
const UNMAP: (u16, u16) = (space_v1::INTERFACE, space_v1::unmap::INDEX);

/// The calls of a copy that maps and reads so many times.
fn whole(reads: usize) -> Vec<(u16, u16)> {
    let mut all = vec![MAP];
    all.extend(vec![READ; reads]);
    all.push(UNMAP);
    all
}

#[test]
fn it_maps_what_it_needs_and_reads_it_in_pieces() {
    let mut r = rig();
    assert_eq!(r.copier.longest(), LONGEST as u64);
    // (offset, octets) and the pages mapped, from which.
    let cases = [
        ((0, 1), (0, 1)),
        ((0, 512), (0, 1)),
        ((0, 513), (0, 1)),
        ((0, PAGE), (0, 1)),
        ((1, PAGE), (0, 2)),
        ((PAGE - 1, 1), (0, 1)),
        ((PAGE - 1, 2), (0, 2)),
        ((PAGE, 3), (1, 1)),
        ((2 * PAGE + 100, 1_300), (2, 1)),
        // The longest there is, where it takes the whole area.
        ((PAGE - 1, LONGEST), (0, 4)),
        ((3 * PAGE - 1, LONGEST), (2, 4)),
        ((0, LONGEST), (0, 4)),
        // Up to the object's last octet.
        ((PAGES * PAGE - 5, 5), (5, 1)),
    ];
    for ((offset, len), (first, pages)) in cases {
        let (got, out) = r.copy(offset as u64, len);
        assert_eq!(got, Ok(()), "{offset} {len}");
        assert!(out == contents(offset, len), "{offset} {len}");
        assert_eq!(r.calls(), whole(len.div_ceil(512)), "{offset} {len}");
        let seen = r.seen.borrow();
        assert_eq!(seen[0].input[2..4], [first, pages], "{offset} {len}");
        // The last piece is what is left, and no octet is read twice.
        let read: u64 = seen[1..seen.len() - 1].iter().map(|c| c.input[1]).sum();
        assert_eq!(read, len as u64);
        drop(seen);
        assert!(!r.mapped());
    }
}

#[test]
fn what_needs_no_call_makes_none() {
    let mut r = rig();
    for offset in [0, 5, u64::MAX] {
        assert_eq!(r.copy(offset, 0), (Ok(()), Vec::new()));
        assert!(r.calls().is_empty());
    }
    // More than it takes, though it would fit from the start of a page.
    for offset in [0, PAGE as u64 - 1] {
        let (got, out) = r.copy(offset, LONGEST + 1);
        assert_eq!(got, Err(CopyError::Ours));
        assert!(out.iter().all(|b| *b == 0) && r.calls().is_empty());
    }
    // A range that wraps.
    for (offset, len) in [(u64::MAX, 1), (u64::MAX - 98, 100), (u64::MAX - 511, 600)] {
        let (got, out) = r.copy(offset, len);
        assert_eq!(got, Err(CopyError::Theirs), "{offset:#x} {len}");
        assert!(out.iter().all(|b| *b == 0) && r.calls().is_empty());
    }
    r.works();
}

/// A range that ends past the object, or far outside any, is for the kernel
/// to refuse.
#[test]
fn a_range_past_the_end_is_theirs() {
    let mut r = rig();
    let end = (PAGES * PAGE) as u64;
    for (offset, len) in [
        (end - 1, 2),
        (end, 1),
        (end - 4_096, 5_000),
        (u64::MAX - 99, 99),
    ] {
        let (got, out) = r.copy(offset, len);
        assert_eq!(got, Err(CopyError::Theirs), "{offset:#x} {len}");
        assert_eq!(r.calls(), [MAP]);
        assert!(out.iter().all(|b| *b == 0));
    }
    r.works();
}

#[test]
fn each_refused_map_is_somebodys() {
    let theirs = [
        OBJECT_DESTROYED,
        INVALID_CAPABILITY,
        WRONG_KIND,
        MISSING_RIGHT,
        INVALID_ARGUMENT,
        BUSY,
    ];
    let ours = [NO_MEMORY, JOB_DYING, NOT_RAM];
    let mut r = rig();
    for code in theirs.into_iter().chain(ours) {
        r.kernel.borrow_mut().wrong = Some((0, Wrong::Code(code)));
        let (got, out) = r.copy(3, 2_000);
        let want = if theirs.contains(&code) {
            CopyError::Theirs
        } else {
            CopyError::Ours
        };
        assert_eq!(got, Err(want), "{code}");
        assert_eq!(r.calls(), [MAP], "nothing was mapped");
        assert!(out.iter().all(|b| *b == 0));
        r.works();
    }
}

/// Of each code that a read may bring, at each read: the octets that came
/// before are gone, and so is the mapping.
#[test]
fn each_refused_read_is_somebodys() {
    let theirs = [NOT_MAPPED, NOT_RESIDENT, NOT_RAM, OBJECT_DESTROYED, BUSY];
    let ours = [
        INVALID_CAPABILITY,
        WRONG_KIND,
        MISSING_RIGHT,
        INVALID_ARGUMENT,
        NO_SUCH,
    ];
    let mut all: Vec<_> = theirs.map(|c| (Wrong::Code(c), CopyError::Theirs)).into();
    all.extend(ours.map(|c| (Wrong::Code(c), CopyError::Ours)));
    all.push((Wrong::Short, CopyError::Theirs));
    let mut r = rig();
    // Five pieces, the last one short.
    let (offset, len) = (4_000, 2_100);
    for (wrong, want) in all {
        for at in 1..=5 {
            r.kernel.borrow_mut().wrong = Some((at, wrong));
            let (got, out) = r.copy(offset, len);
            assert_eq!(got, Err(want), "{wrong:?} at {at}");
            assert_eq!(r.calls(), whole(at), "{wrong:?} at {at}");
            assert!(out.iter().all(|b| *b == 0), "{wrong:?} at {at}");
            assert!(!r.mapped(), "{wrong:?} at {at}");
            r.works();
        }
    }
    // One octet more than asked: only the last piece has room for it below
    // the most that a read brings.
    r.kernel.borrow_mut().wrong = Some((5, Wrong::Long));
    let (got, out) = r.copy(offset, len);
    assert_eq!(got, Err(CopyError::Theirs));
    assert!(out.iter().all(|b| *b == 0) && !r.mapped());
    r.works();
}

/// What is left mapped may be anything, so nothing maps there again. The
/// octets that came are good all the same.
#[test]
fn a_lost_unmap_loses_the_area() {
    for read_too in [false, true] {
        let mut r = rig();
        // Three reads, then the unmap; or a read that fails, then the unmap.
        let k = r.kernel.clone();
        k.borrow_mut().wrong = Some((4, Wrong::Code(BUSY)));
        let mut asked = 0;
        let (got, out) = r.copy_while(7, 1_500, || {
            asked += 1;
            if read_too && asked == 3 {
                k.borrow_mut().wrong = Some((3, Wrong::Code(INVALID_ARGUMENT)));
                return false;
            }
            true
        });
        if read_too {
            assert_eq!(got, Err(CopyError::Stopped));
            assert!(out.iter().all(|b| *b == 0));
        } else {
            assert_eq!((got, out), (Ok(()), contents(7, 1_500)));
        }
        assert_eq!(r.calls().last(), Some(&UNMAP));
        assert!(r.mapped());

        r.kernel.borrow_mut().wrong = None;
        assert_eq!(r.copier.longest(), 0);
        for len in [1, 1_500] {
            let (got, out) = r.copy(7, len);
            assert_eq!(got, Err(CopyError::Ours));
            assert!(out.iter().all(|b| *b == 0) && r.calls().is_empty());
        }
        // Nothing at all still is no trouble.
        assert_eq!(r.copy(7, 0), (Ok(()), Vec::new()));
    }
}

/// A map whose status nobody knows may have mapped something.
#[test]
fn a_map_nobody_can_tell_of_loses_the_area() {
    let mut r = rig();
    r.kernel.borrow_mut().wrong = Some((0, Wrong::Code(NO_SUCH)));
    let (got, out) = r.copy(0, 100);
    assert_eq!(got, Err(CopyError::Ours));
    assert!(out.iter().all(|b| *b == 0));
    r.kernel.borrow_mut().wrong = None;
    assert_eq!(r.copy(0, 100).0, Err(CopyError::Ours));
    assert!(r.calls().is_empty());
}

#[test]
fn it_stops_when_it_is_told_to() {
    let mut r = rig();
    // Six pieces, and it is asked before each.
    for at in 0..6 {
        let mut asked = 0;
        let (got, out) = r.copy_while(100, 6 * 512, || {
            asked += 1;
            asked <= at
        });
        assert_eq!((got, asked), (Err(CopyError::Stopped), at + 1));
        assert_eq!(r.calls(), whole(at));
        assert!(out.iter().all(|b| *b == 0) && !r.mapped());
    }
    let mut asked = 0;
    let (got, _) = r.copy_while(100, 6 * 512, || {
        asked += 1;
        true
    });
    assert_eq!((got, asked), (Ok(()), 6));
    r.works();
}
