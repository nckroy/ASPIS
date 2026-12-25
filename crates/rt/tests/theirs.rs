// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Memory of somebody else's that stays mapped: what it asks the kernel for,
//! what it makes of an error at each call, and what is left then.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{address_space_v1 as space_v1, memory_v1};
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::window::{Area, CopyError, Rows, Theirs};
use common::{Answer, Seen, TestPage, recorder};
use idl_rt::kernel::{Slot, buffer};

const PAGE: usize = 4096;
/// The area, and the mapping in it, in pages.
const AREA: usize = 5;
const MAPPED: usize = 3;
/// The mapping's first page of the object.
const FROM: usize = 2;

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

/// Memory for the area. Its octets are none of the object's, so one that read
/// its own mapping would be found out.
#[repr(C, align(4096))]
struct Pages([u8; AREA * PAGE]);

/// The object's octet at `at`.
fn octet(at: usize) -> u8 {
    (at ^ (at >> 8) ^ (at >> 12).wrapping_mul(0x35)) as u8
}

fn contents(offset: usize, len: usize) -> Vec<u8> {
    let from = FROM * PAGE + offset;
    (from..from + len).map(octet).collect()
}

struct Rig {
    base: u64,
    /// The error of the next call, once so many have gone well.
    wrong: Rc<RefCell<Option<(usize, u16)>>>,
    /// What the object says of itself: its pages, and those that are there.
    info: Rc<RefCell<[u64; 2]>>,
    seen: Rc<RefCell<Vec<Seen>>>,
    _page: TestPage,
    _area: Box<Pages>,
}

/// A kernel that maps the object at the area's start, and an area.
fn rig() -> (Rig, Area) {
    let mut mem = Box::new(Pages([0xee; AREA * PAGE]));
    let base = mem.0.as_mut_ptr() as u64;
    let page = TestPage::install();
    let wrong = Rc::new(RefCell::new(None::<(usize, u16)>));
    let info = Rc::new(RefCell::new([0; 2]));
    let (w, p, i) = (wrong.clone(), page.page(), info.clone());
    let seen = recorder(move |c| {
        let mut wrong = w.borrow_mut();
        match &mut *wrong {
            Some((0, code)) => {
                let word = Error::own(*code).word();
                *wrong = None;
                return Answer {
                    word,
                    output: Vec::new(),
                };
            }
            Some((n, _)) => *n -= 1,
            None => {}
        }
        if (c.interface, c.method) == INFO {
            let [pages, resident] = *i.borrow();
            return Answer {
                word: 0,
                output: vec![pages, 1, resident],
            };
        }
        if (c.interface, c.method) != READ {
            return Answer::default();
        }
        let (at, len) = ((c.input[0] - base) as usize, c.input[1] as usize);
        assert!((1..=512).contains(&len) && at + len <= MAPPED * PAGE);
        let mut data = contents(at, len);
        data.resize(len.next_multiple_of(8), 0);
        p.write(buffer::BUFFER_WORDS, &data);
        Answer {
            word: 0,
            output: vec![len as u64],
        }
    });
    // SAFETY: `mem` is the tests' own, valid for reads and writes while the
    // rig lives, which each test keeps to its end. Nothing else touches it.
    let area = unsafe { Area::new(AddressSpace::from(Slot(SPACE)), base, AREA as u64) };
    let rig = Rig {
        base,
        wrong,
        info,
        seen,
        _page: page,
        _area: mem,
    };
    (rig, area.unwrap())
}

const MAP: (u16, u16) = (memory_v1::INTERFACE, memory_v1::map::INDEX);
const INFO: (u16, u16) = (memory_v1::INTERFACE, memory_v1::info::INDEX);
const READ: (u16, u16) = (space_v1::INTERFACE, space_v1::read_memory::INDEX);
const UNMAP: (u16, u16) = (space_v1::INTERFACE, space_v1::unmap::INDEX);

impl Rig {
    /// The calls since the last time: which, and to what with what.
    fn calls(&self) -> Vec<((u16, u16), u64, Vec<u64>)> {
        let seen = self.seen.borrow_mut().split_off(0);
        let one = |c: Seen| ((c.interface, c.method), c.target, c.input);
        seen.into_iter().map(one).collect()
    }

    fn fails(&self, after: usize, code: u16) {
        *self.wrong.borrow_mut() = Some((after, code));
    }

    fn is_whole(&self, area: &Area) {
        assert_eq!((area.base(), area.pages()), (self.base, AREA as u64));
    }
}

fn map(area: Area) -> Result<Theirs, (Option<Area>, CopyError)> {
    let object = Memory::from(Slot(OBJECT));
    Theirs::map_in(area, object, FROM as u64, MAPPED as u64)
}

#[test]
fn it_is_mapped_once_and_read_by_the_kernel() {
    let (r, area) = rig();
    let t = map(area).unwrap();
    assert_eq!(t.octets(), (MAPPED * PAGE) as u64);
    let (from, pages) = (FROM as u64, MAPPED as u64);
    // To read, and for pages that no pager supplies.
    let input = vec![SPACE, r.base, from, pages, 1, 1 << 62];
    assert_eq!(r.calls(), [(MAP, OBJECT, input)]);
    let end = MAPPED * PAGE;
    for (offset, len) in [
        (0, 1),
        (0, 512),
        (100, 513),
        (PAGE - 5, 10),
        (3, 3_200),
        (end - 700, 700),
        (0, end),
    ] {
        let mut out = vec![0xaa; len];
        assert_eq!(t.read(offset as u64, &mut out), Ok(()));
        assert!(out == contents(offset, len), "{offset} {len}");
        // Each octet once, in order, at most 512 a call.
        let mut at = r.base + offset as u64;
        for (which, target, input) in r.calls() {
            assert_eq!((which, target, input[0]), (READ, SPACE, at));
            at += input[1];
        }
        assert_eq!(at, r.base + (offset + len) as u64);
    }
    let area = t.unmap().unwrap();
    assert_eq!(r.calls(), [(UNMAP, SPACE, vec![r.base, pages])]);
    r.is_whole(&area);
}

#[test]
fn what_is_outside_is_never_read() {
    let (r, area) = rig();
    let t = map(area).unwrap();
    r.calls();
    let end = (MAPPED * PAGE) as u64;
    for (offset, len) in [
        (end, 1),
        (end - 1, 2),
        (0, end as usize + 1),
        (u64::MAX, 1),
        (u64::MAX - 3, 8),
    ] {
        let mut out = vec![0xaa; len];
        assert_eq!(t.read(offset, &mut out), Err(CopyError::Ours));
        assert!(out.iter().all(|b| *b == 0xaa));
    }
    // Nothing at all needs no call.
    assert_eq!(t.read(end, &mut []), Ok(()));
    assert!(r.calls().is_empty());
}

#[test]
fn an_area_that_is_too_short_comes_back() {
    let (r, area) = rig();
    let object = Memory::from(Slot(OBJECT));
    let mut area = area;
    for pages in [0, AREA as u64 + 1, u64::MAX] {
        let (back, why) = Theirs::map_in(area, object, 0, pages).unwrap_err();
        assert_eq!(why, CopyError::Ours);
        area = back.expect("nothing was mapped");
        r.is_whole(&area);
    }
    assert!(r.calls().is_empty());
}

#[test]
fn a_refused_map_leaves_the_area() {
    let theirs = [
        OBJECT_DESTROYED,
        INVALID_CAPABILITY,
        WRONG_KIND,
        MISSING_RIGHT,
        INVALID_ARGUMENT,
        BUSY,
    ];
    let (r, area) = rig();
    let mut area = area;
    for code in theirs.into_iter().chain([NO_MEMORY, JOB_DYING]) {
        r.fails(0, code);
        let (back, why) = map(area).unwrap_err();
        let want = match theirs.contains(&code) {
            true => CopyError::Theirs,
            false => CopyError::Ours,
        };
        assert_eq!(why, want, "{code}");
        area = back.expect("the kernel refused, so nothing was mapped");
        r.is_whole(&area);
    }
    // Nobody can tell what this one did.
    r.fails(0, NO_SUCH);
    let (back, why) = map(area).unwrap_err();
    assert_eq!((back, why), (None, CopyError::Ours));
}

/// The owner took the memory away between two calls, or it was never there.
/// The mapping is still the holder's to end.
#[test]
fn an_error_at_any_read_is_an_answer() {
    let theirs = [NOT_MAPPED, NOT_RESIDENT, NOT_RAM, OBJECT_DESTROYED, BUSY];
    let ours = [INVALID_CAPABILITY, MISSING_RIGHT, INVALID_ARGUMENT, NO_SUCH];
    let (r, area) = rig();
    let t = map(area).unwrap();
    for code in theirs.into_iter().chain(ours) {
        for at in 0..3 {
            r.calls();
            r.fails(at, code);
            let mut out = [0xaa; 1_100];
            let want = match theirs.contains(&code) {
                true => CopyError::Theirs,
                false => CopyError::Ours,
            };
            assert_eq!(t.read(40, &mut out), Err(want), "{code} at {at}");
            assert_eq!(r.calls().len(), at + 1, "it stops there");
            assert_eq!(t.read(40, &mut out), Ok(()), "{code} at {at}");
            assert!(out[..] == contents(40, 1_100));
        }
    }
    r.is_whole(&t.unmap().unwrap());
}

#[test]
fn it_stops_when_it_is_told_to() {
    let (r, area) = rig();
    let t = map(area).unwrap();
    for at in 0..4 {
        r.calls();
        let mut asked = 0;
        let got = t.read_while(0, &mut [0; 4 * 512], || {
            asked += 1;
            asked <= at
        });
        assert_eq!((got, asked), (Err(CopyError::Stopped), at + 1));
        assert_eq!(r.calls().len(), at);
    }
}

#[test]
fn a_lost_unmap_loses_the_area() {
    let (r, area) = rig();
    let t = map(area).unwrap();
    r.fails(0, BUSY);
    assert!(t.unmap().is_err());
}

/// The pages, of the mapping, of which an octet was read.
fn asked(r: &Rig) -> Vec<u64> {
    let calls = r.calls();
    assert_eq!((calls[0].0, calls[0].1), (INFO, OBJECT));
    let one = |(which, _, input): &((u16, u16), u64, Vec<u64>)| {
        assert_eq!((*which, input[1]), (READ, 1));
        assert!((input[0] - r.base).is_multiple_of(PAGE as u64));
        (input[0] - r.base) / PAGE as u64
    };
    calls[1..].iter().map(one).collect()
}

#[test]
fn a_page_that_is_missing_is_found_before_a_load() {
    let (r, area) = rig();
    let t = map(area).unwrap();
    r.calls();
    let page = PAGE as u64;
    let rows = |from, from_stride, octets, count| Rows {
        from,
        from_stride,
        octets,
        count,
        // It says nothing of where they go.
        ..Rows::default()
    };
    let object = Memory::from(Slot(OBJECT));
    let there = |rows: &Rows| t.are_there(object, rows);
    let end = MAPPED as u64 * page;
    // An object with nothing missing takes one call.
    *r.info.borrow_mut() = [900, 900];
    assert_eq!(there(&rows(0, page, page, 3)), Ok(()));
    assert_eq!(asked(&r), [0; 0]);
    // Otherwise each page under the rows is asked for once.
    *r.info.borrow_mut() = [900, 899];
    for (rows, pages) in [
        (rows(0, page, page, 3), vec![0, 1, 2]),
        (rows(page - 1, 0, 1, 1), vec![0]),
        (rows(page - 1, 0, 2, 1), vec![0, 1]),
        (rows(page, 100, 100, 41), vec![1, 2]),
        (rows(page, 100, 96, 40), vec![1]),
        (rows(10, 2 * page, 8, 2), vec![0, 2]),
        (rows(0, 1, end, 1), vec![0, 1, 2]),
        (rows(10, page, 0, 3), vec![]),
        (rows(10, page, 8, 0), vec![]),
    ] {
        assert_eq!(there(&rows), Ok(()), "{rows:?}");
        assert_eq!(asked(&r), pages, "{rows:?}");
        // The kernel misses the last of them.
        if !pages.is_empty() {
            r.fails(pages.len(), NOT_RESIDENT);
            assert_eq!(there(&rows), Err(CopyError::Theirs), "{rows:?}");
            assert_eq!(asked(&r), pages, "{rows:?}");
        }
    }
    // An object that says nothing more of itself is read, page by page.
    r.fails(0, OBJECT_DESTROYED);
    assert_eq!(there(&rows(0, page, 1, 2)), Ok(()));
    assert_eq!(asked(&r), [0, 1]);
    // What isn't in the mapping is no question.
    for rows in [rows(0, page, page + 1, 3), rows(end, 0, 1, 1)] {
        assert_eq!(there(&rows), Err(CopyError::Ours));
        assert_eq!(r.calls(), []);
    }
}
