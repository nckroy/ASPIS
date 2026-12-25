// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The copier's owner: what it asks the kernel for, which order it gives, and
//! what it does when the thread faults or the kernel says what it never
//! should. The backend plays the thread, whose copy is the real one
//! ([`obeyed`]). That a fault comes as the kernel's message, and that the same
//! thread starts again after it, `display-panic` shows on the real kernel.

// An error is returned by value, as the runtime does.
#![allow(clippy::result_large_err)]

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::abi::{cnode_v1, endpoint_v1, memory_v1, thread_v1};
use aspis_rt::buffer::Page;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::{AddressSpace, Memory};
use aspis_rt::row_copier::{NotMade, RowCopier, Stopped, obeyed};
use aspis_rt::slots::Slots;
use aspis_rt::thread::Builder;
use aspis_rt::untyped::Pool;
use aspis_rt::window::{Area, Rows, Rw, Theirs};
use aspis_startup_block::SelfRecord;
use common::{Answer, Seen, TestPage, recorder};
use idl_rt::kernel::buffer::{BUFFER_WORDS, MSG, ROOM};
use idl_rt::kernel::{MessageInfo, Slot};

const PAGE: usize = 4096;
/// The thread's pages, the picture's and the screen's.
const THREAD: usize = 12;
const PICTURE: usize = 2;
const SCREEN: usize = 2;
const PAGES: usize = THREAD + PICTURE + SCREEN;

const DONE: u64 = 1;
const FAULTS: u64 = 2;

type Method = (u16, u16);
const MINT: Method = (cnode_v1::INTERFACE, cnode_v1::mint::INDEX);
const RECV: Method = (endpoint_v1::INTERFACE, endpoint_v1::recv::INDEX);
const REPLY_RECV: Method = (endpoint_v1::INTERFACE, endpoint_v1::reply_recv::INDEX);
const SET_ENDPOINT: Method = (thread_v1::INTERFACE, thread_v1::set_endpoint::INDEX);
const RESUME: Method = (thread_v1::INTERFACE, thread_v1::resume::INDEX);
const SUSPEND: Method = (thread_v1::INTERFACE, thread_v1::suspend::INDEX);
const WRITE_REGISTERS: Method = (thread_v1::INTERFACE, thread_v1::write_registers::INDEX);
const INFO: Method = (memory_v1::INTERFACE, memory_v1::info::INDEX);
const MAP: Method = (memory_v1::INTERFACE, memory_v1::map::INDEX);

/// What the thread does with its next order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Obeys,
    /// It copies nothing, and faults with these octets.
    Faults(&'static [u8]),
    /// The kernel refuses the call.
    Error,
    /// A message with a badge that nobody has.
    Badge(u64),
    /// A bound eventcount's advance.
    Advance,
}

/// The kernel, and the thread.
#[derive(Default)]
struct Rig {
    next: RefCell<Vec<Next>>,
    /// The thread stands at a fault, or was started again since.
    stands: Cell<bool>,
    again: Cell<bool>,
    /// The registers at each write.
    registers: RefCell<Vec<thread::plain::Registers>>,
    /// The method that fails.
    fails: Cell<Option<Method>>,
}

#[repr(C, align(4096))]
struct Memories([u8; PAGES * PAGE]);

struct World {
    rig: Rc<Rig>,
    seen: Rc<RefCell<Vec<Seen>>>,
    memory: *mut Memories,
    _page: TestPage,
}

impl Drop for World {
    fn drop(&mut self) {
        // SAFETY: made by `Box::into_raw`, and freed once. The windows on it
        // are gone or used no more.
        drop(unsafe { Box::from_raw(self.memory) });
    }
}

fn received(data: &[u8], badge: u64) -> Answer {
    let info = MessageInfo {
        label: 0,
        length: data.len() as u16,
        caps: 0,
        unwrapped: 0,
        advance: false,
    };
    Page::current().unwrap().write(MSG, data);
    Answer {
        word: 0,
        output: vec![info.for_send().unwrap(), badge],
    }
}

fn no() -> Answer {
    Answer {
        word: Error::own(7).word(),
        output: Vec::new(),
    }
}

impl Rig {
    fn answer(&self, c: &Seen) -> Answer {
        let what = (c.interface, c.method);
        if self.fails.get() == Some(what) {
            return no();
        }
        match what {
            // An anonymous object, all of it there.
            INFO => Answer {
                word: 0,
                output: vec![8, 1, 8],
            },
            // Its first "done".
            RECV => received(&[], DONE),
            WRITE_REGISTERS => {
                let mut area = [0u8; ROOM];
                Page::current().unwrap().read(BUFFER_WORDS, &mut area);
                let r = thread::buffer::decode_read_registers(&area).unwrap();
                self.registers.borrow_mut().push(r);
                self.again.set(true);
                Answer::default()
            }
            REPLY_RECV => {
                let length = c.input[1] & 0x3ff;
                let next = self.next.borrow_mut().pop();
                if self.stands.replace(false) {
                    // The answer to a fault. It carries no order, and the
                    // thread was sent to its entry before.
                    assert!(self.again.replace(false), "it runs on from its load");
                    assert_eq!(length, 0);
                    return self.does(next.unwrap_or(Next::Obeys), &[]);
                }
                assert_eq!(length, 48);
                let mut order = [0; 48];
                Page::current().unwrap().read(MSG, &mut order);
                self.does(next.unwrap_or(Next::Obeys), &order)
            }
            _ => Answer::default(),
        }
    }

    fn does(&self, next: Next, order: &[u8]) -> Answer {
        match next {
            Next::Obeys => {
                if !order.is_empty() {
                    // SAFETY: the order that this call has just brought.
                    assert!(unsafe { obeyed(order) });
                }
                received(&[], DONE)
            }
            Next::Faults(octets) => {
                self.stands.set(true);
                received(octets, FAULTS)
            }
            Next::Error => no(),
            Next::Badge(b) => received(&[], b),
            Next::Advance => Answer {
                word: 0,
                output: vec![MessageInfo::ADVANCE, 5],
            },
        }
    }
}

fn myself() -> SelfRecord {
    SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        fault_endpoint: 5,
        first_free: 128,
        ..SelfRecord::default()
    }
}

/// A world, and the areas of the thread, the picture and the screen.
fn world() -> (World, [Area; 3]) {
    let page = TestPage::install();
    let memory = Box::into_raw(Box::new(Memories([0xee; PAGES * PAGE])));
    let rig = Rc::new(Rig::default());
    let r = rig.clone();
    let seen = recorder(move |c| r.answer(c));
    let w = World {
        rig,
        seen,
        memory,
        _page: page,
    };
    let area = |from: usize, pages: usize| {
        let base = memory as u64 + (from * PAGE) as u64;
        // SAFETY: the test's own memory, which lives as long as `World`. The
        // three areas don't overlap.
        unsafe { Area::new(AddressSpace::from(Slot(2)), base, pages as u64) }.unwrap()
    };
    let areas = [
        area(0, THREAD),
        area(THREAD, PICTURE),
        area(THREAD + PICTURE, SCREEN),
    ];
    (w, areas)
}

fn builder() -> Builder {
    Builder::new(myself(), 0).priority(9, 4)
}

fn make(area: Area) -> Result<RowCopier, NotMade> {
    let mut slots = Slots::from_self(&myself()).unwrap();
    let mut pool: Pool<4> = Pool::new();
    pool.add(0x40, 20, false);
    RowCopier::make(builder(), area, &mut pool, &mut slots)
}

/// A started copier, a picture to load from and a screen.
fn ready() -> (World, RowCopier, Theirs, Rw) {
    let (w, [thread, picture, screen]) = world();
    let mut copier = make(thread).unwrap();
    copier.start().unwrap();
    let memory = Memory::from(Slot(0x70));
    let from = Theirs::map_to_load(picture, memory, 0, PICTURE as u64).unwrap();
    let to = Rw::map_in(screen, Memory::from(Slot(0x71)), 0).unwrap();
    for i in 0..(PICTURE * PAGE) as u64 {
        w.set(THREAD * PAGE + i as usize, pixel(i));
    }
    w.seen.borrow_mut().clear();
    (w, copier, from, to)
}

fn pixel(at: u64) -> u8 {
    (at ^ (at >> 7)) as u8 & 0x7f
}

impl World {
    fn set(&self, at: usize, octet: u8) {
        assert!(at < PAGES * PAGE);
        // SAFETY: inside the test's own memory, of which nobody has a
        // reference.
        unsafe { self.memory.cast::<u8>().add(at).write_volatile(octet) };
    }

    /// The screen's octets.
    fn screen(&self) -> Vec<u8> {
        let from = (THREAD + PICTURE) * PAGE;
        // SAFETY: as for `set`.
        let read = |i| unsafe { self.memory.cast::<u8>().add(from + i).read_volatile() };
        (0..SCREEN * PAGE).map(read).collect()
    }

    /// The calls since the last time.
    fn calls(&self) -> Vec<Method> {
        let seen = self.seen.borrow_mut().split_off(0);
        seen.iter().map(|c| (c.interface, c.method)).collect()
    }

    fn then(&self, next: &[Next]) {
        *self.rig.next.borrow_mut() = next.iter().rev().copied().collect();
    }
}

const ROWS: Rows = Rows {
    from: 40,
    from_stride: 1_000,
    to: 80,
    to_stride: 1_100,
    octets: 900,
    count: 7,
};

/// What the screen shows after a copy of these rows.
fn shown(rows: &Rows) -> Vec<u8> {
    let mut screen = vec![0xee; SCREEN * PAGE];
    let count = if rows.octets == 0 { 0 } else { rows.count };
    for y in 0..count {
        for x in 0..rows.octets {
            let to = rows.to + y * rows.to_stride + x;
            screen[to as usize] = pixel(rows.from + y * rows.from_stride + x);
        }
    }
    screen
}

#[test]
fn it_has_one_endpoint_with_two_badges() {
    let (w, [thread, ..]) = world();
    assert!(RowCopier::pages(builder()).unwrap() <= THREAD as u64);
    let mut copier = make(thread).unwrap();
    let seen = w.seen.borrow_mut().split_off(0);
    let of = |what: Method| -> Vec<&Seen> {
        let is = |c: &&Seen| (c.interface, c.method) == what;
        seen.iter().filter(is).collect()
    };
    // From the endpoint's slot, 128, to the two after it: write and
    // grant-reply, and nothing to receive with.
    let mints: Vec<(u64, Vec<u64>)> = of(MINT)
        .iter()
        .map(|c| (c.target, c.input.clone()))
        .collect();
    let rights = 2 | 8;
    assert_eq!(
        mints,
        [
            (1, vec![129, 64, 1, 128, 64, rights, DONE]),
            (1, vec![130, 64, 1, 128, 64, rights, FAULTS]),
        ]
    );
    // The process's own fault endpoint first, and then this one.
    let ends: Vec<Vec<u64>> = of(SET_ENDPOINT).iter().map(|c| c.input.clone()).collect();
    assert_eq!(ends, [vec![0, 5], vec![0, 130]]);
    // It doesn't run before its share is configured.
    assert!(of(RESUME).is_empty());
    assert_eq!(copier.start(), Ok(()));
    assert_eq!(w.calls().last(), Some(&RECV));
    assert_eq!(copier.start(), Err(NotMade::Silent), "a second start");
    assert_eq!(w.calls(), []);
}

#[test]
fn it_copies_rows_of_every_alignment() {
    let (w, mut copier, from, to) = ready();
    let cases = [
        ROWS,
        Rows { from: 41, ..ROWS },
        Rows { to: 84, ..ROWS },
        Rows {
            from: 44,
            to: 84,
            ..ROWS
        },
        Rows {
            from: 47,
            to: 87,
            octets: 6,
            ..ROWS
        },
        Rows {
            from: 43,
            to: 83,
            octets: 13,
            from_stride: 1_003,
            ..ROWS
        },
        Rows {
            octets: 1,
            count: 1,
            ..ROWS
        },
        // To the last octet of both, in one row and in none.
        Rows {
            from: 0,
            to: 0,
            octets: (PICTURE * PAGE) as u64,
            count: 1,
            ..ROWS
        },
        Rows {
            count: 0,
            from: u64::MAX,
            ..ROWS
        },
        // It has nothing to do, however often.
        Rows {
            octets: 0,
            count: u64::MAX,
            from_stride: 0,
            to_stride: 0,
            ..ROWS
        },
    ];
    for rows in cases {
        for i in 0..SCREEN * PAGE {
            w.set((THREAD + PICTURE) * PAGE + i, 0xee);
        }
        assert_eq!(copier.copy(&from, &to, &rows), Ok(()), "{rows:?}");
        assert!(w.screen() == shown(&rows), "{rows:?}");
        // One call to the kernel, however many rows there are.
        assert_eq!(w.calls(), [REPLY_RECV], "{rows:?}");
    }
}

#[test]
fn rows_outside_either_window_are_refused_before_anything_is_asked() {
    let (w, mut copier, from, to) = ready();
    let (picture, screen) = ((PICTURE * PAGE) as u64, (SCREEN * PAGE) as u64);
    let far = u64::MAX;
    let bad = [
        Rows {
            from: picture - 6 * 1_000 - 899,
            ..ROWS
        },
        Rows {
            to: screen - 6 * 1_100 - 899,
            ..ROWS
        },
        Rows { from: far, ..ROWS },
        Rows { to: far, ..ROWS },
        Rows {
            from_stride: far,
            ..ROWS
        },
        Rows {
            from_stride: far / 6,
            ..ROWS
        },
        Rows {
            to_stride: far / 6 + 1,
            ..ROWS
        },
        Rows {
            octets: far,
            ..ROWS
        },
        Rows {
            octets: far - 39,
            ..ROWS
        },
        Rows { count: far, ..ROWS },
        Rows { count: 9, ..ROWS },
        Rows {
            from: picture,
            octets: 1,
            count: 1,
            ..ROWS
        },
    ];
    for rows in bad {
        assert_eq!(
            copier.copy(&from, &to, &rows),
            Err(Stopped::Outside),
            "{rows:?}"
        );
    }
    assert_eq!(w.calls(), []);
    assert!(w.screen().iter().all(|o| *o == 0xee));
    // The last that is inside.
    let rows = Rows {
        from: picture - 6 * 1_000 - 900,
        to: screen - 6 * 1_100 - 900,
        ..ROWS
    };
    assert_eq!(copier.copy(&from, &to, &rows), Ok(()));
}

/// A mapping whose loads could wait for a pager is none to load from.
#[test]
fn a_mapping_that_may_wait_is_refused() {
    let (w, [thread, picture, screen]) = world();
    let mut copier = make(thread).unwrap();
    copier.start().unwrap();
    let memory = Memory::from(Slot(0x70));
    let from = Theirs::map_in(picture, memory, 0, PICTURE as u64).unwrap();
    let to = Rw::map_in(screen, Memory::from(Slot(0x71)), 0).unwrap();
    w.calls();
    assert_eq!(copier.copy(&from, &to, &ROWS), Err(Stopped::Outside));
    assert_eq!(w.calls(), []);
}

#[test]
fn a_mapping_to_load_from_never_waits() {
    let (w, _copier, from, _to) = {
        let (w, [thread, picture, screen]) = world();
        let copier = make(thread).unwrap();
        w.calls();
        let memory = Memory::from(Slot(0x70));
        let from = Theirs::map_to_load(picture, memory, 3, PICTURE as u64).unwrap();
        (w, copier, from, screen)
    };
    let base = w.memory as u64 + (THREAD * PAGE) as u64;
    let seen = w.seen.borrow();
    assert_eq!((seen[0].interface, seen[0].method), MAP);
    // To read, with a fetch timeout of 0.
    assert_eq!(seen[0].input, [2, base, 3, PICTURE as u64, 1, 0]);
    let end = from.octets();
    assert!(from.holds(base) && from.holds(base + end - 1));
    assert!(!from.holds(base - 1) && !from.holds(base + end) && !from.holds(0));
}

/// After a fault the same thread starts again: its registers are its first
/// ones, and it waits for an order before the copy returns.
#[test]
fn a_fault_ends_the_copy_and_the_same_thread_goes_on() {
    let (w, mut copier, from, to) = ready();
    let first = w.rig.registers.borrow()[0];
    assert_ne!((first.pc, first.sp), (0, 0));
    for round in 0..200 {
        w.then(&[Next::Faults(b"the kernel's words")]);
        let Err(Stopped::Fault(why)) = copier.copy(&from, &to, &ROWS) else {
            panic!("no fault");
        };
        assert_eq!(why.as_slice(), b"the kernel's words");
        let calls = [REPLY_RECV, WRITE_REGISTERS, REPLY_RECV];
        // No thread, no memory and no slot is made for it.
        assert_eq!(w.calls(), calls, "round {round}");
        assert_eq!(w.rig.registers.borrow().last(), Some(&first));
    }
    assert!(w.screen().iter().all(|o| *o == 0xee));
    assert_eq!(copier.copy(&from, &to, &ROWS), Ok(()));
    assert!(w.screen() == shown(&ROWS));
}

/// Where nothing explains what the kernel says, the thread is suspended, and
/// never gets another order.
#[test]
fn a_copier_that_nothing_explains_copies_no_more() {
    let fault = Next::Faults(b"why");
    let odd = [Next::Error, Next::Badge(0), Next::Badge(3), Next::Advance];
    let first = odd.map(|next| vec![next]);
    let second = odd.map(|next| vec![fault, next]);
    let again = vec![fault, fault];
    for next in first.into_iter().chain(second).chain([again]) {
        let (w, mut copier, from, to) = ready();
        w.then(&next);
        assert_eq!(
            copier.copy(&from, &to, &ROWS),
            Err(Stopped::Broken),
            "{next:?}"
        );
        assert_eq!(w.calls().last(), Some(&SUSPEND), "{next:?}");
        assert_eq!(copier.copy(&from, &to, &ROWS), Err(Stopped::Broken));
        assert_eq!(w.calls(), [], "{next:?}: another order");
        assert!(w.screen().iter().all(|o| *o == 0xee));
    }
    // The thread can't be sent to its entry, so it isn't answered.
    let (w, mut copier, from, to) = ready();
    w.then(&[fault]);
    w.rig.fails.set(Some(WRITE_REGISTERS));
    assert_eq!(copier.copy(&from, &to, &ROWS), Err(Stopped::Broken));
    assert_eq!(w.calls(), [REPLY_RECV, WRITE_REGISTERS, SUSPEND]);
}

#[test]
fn a_copier_that_never_says_that_it_waits_is_none() {
    for fails in [RECV, RESUME] {
        let (w, [thread, ..]) = world();
        let mut copier = make(thread).unwrap();
        w.rig.fails.set(Some(fails));
        assert!(copier.start().is_err());
    }
}

#[test]
fn what_cannot_be_made_is_said() {
    for (fails, thread_too) in [(MINT, false), (SET_ENDPOINT, true)] {
        let (w, [thread, ..]) = world();
        w.rig.fails.set(Some(fails));
        let e = make(thread).unwrap_err();
        assert_eq!(
            matches!(e, NotMade::Thread(_) | NotMade::Start(_)),
            thread_too,
            "{e:?}"
        );
        assert!(!w.calls().contains(&RESUME));
    }
}
