// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog's register logic against a model of the device, which counts
//! time in counts of its own and resets the machine as the hardware does.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::gwdt::{Gwdt, NotArmed, OutOfRange, State, WRR, control};

const EN: u32 = 1;
const WS0: u32 = 2;
const WS1: u32 = 4;

/// The device: Arm's Base System Architecture, "Generic Watchdog".
#[derive(Default)]
struct Watchdog {
    revision: u32,
    wcs: u32,
    timeout: u64,
    now: u64,
    /// When the stage that runs is over.
    due: u64,
    resets: u32,
    /// The shortest stage that ever started.
    shortest: Option<u64>,
}

impl Watchdog {
    fn refresh(&mut self) {
        self.wcs &= EN;
        self.stage();
    }

    fn stage(&mut self) {
        if self.wcs & EN != 0 {
            self.due = self.now + self.timeout;
            let s = self.shortest.get_or_insert(self.timeout);
            *s = (*s).min(self.timeout);
        }
    }

    fn pass(&mut self, counts: u64) {
        for _ in 0..counts {
            self.now += 1;
            if self.wcs & EN == 0 || self.wcs & WS1 != 0 || self.now < self.due {
                continue;
            }
            if self.wcs & WS0 == 0 {
                self.wcs |= WS0;
                self.stage();
            } else {
                self.wcs |= WS1;
                self.resets += 1;
            }
        }
    }
}

#[derive(Clone)]
struct Control(Rc<RefCell<Watchdog>>);
struct Refresh(Rc<RefCell<Watchdog>>);

impl Registers for Control {
    fn read(&self, at: u64) -> u32 {
        let w = self.0.borrow();
        match at {
            control::WCS => w.wcs,
            control::W_IIDR => w.revision << 16 | 0x43b,
            _ => panic!("reads the control frame at {at:#x}"),
        }
    }

    fn write(&self, at: u64, value: u32) {
        let mut w = self.0.borrow_mut();
        match at {
            control::WCS => w.wcs = value & EN,
            control::WOR => w.timeout = w.timeout >> 32 << 32 | u64::from(value),
            control::WOR_HIGH => {
                assert!(w.revision > 0, "revision 0 has no high half");
                assert!(value <= 0xffff, "{value:#x} is over 16 bits");
                w.timeout = u64::from(value) << 32 | w.timeout & 0xffff_ffff;
            }
            _ => panic!("writes the control frame at {at:#x}"),
        }
        w.refresh();
    }
}

impl Registers for Refresh {
    fn read(&self, at: u64) -> u32 {
        panic!("reads the refresh frame at {at:#x}");
    }

    fn write(&self, at: u64, _: u32) {
        assert_eq!(at, WRR);
        self.0.borrow_mut().refresh();
    }
}

type Device = Rc<RefCell<Watchdog>>;

fn device(revision: u32) -> Device {
    Rc::new(RefCell::new(Watchdog {
        revision,
        ..Watchdog::default()
    }))
}

fn driver(d: &Device, hz: u64) -> Gwdt<Control, Refresh> {
    Gwdt::adopt(Control(d.clone()), Refresh(d.clone()), hz)
}

fn state(armed: bool, warned: bool) -> State {
    State { armed, warned }
}

/// At 1 kHz, a count is a millisecond.
#[test]
fn it_warns_after_one_timeout_and_resets_after_the_second() {
    let d = device(1);
    let mut w = driver(&d, 1_000);
    assert_eq!(w.state(), state(false, false));
    assert_eq!(w.arm(2_000), Ok(2_000));
    d.borrow_mut().pass(1_999);
    assert_eq!(w.state(), state(true, false));
    d.borrow_mut().pass(1);
    assert_eq!(w.state(), state(true, true));
    d.borrow_mut().pass(1_999);
    assert_eq!(d.borrow().resets, 0);
    d.borrow_mut().pass(1);
    assert_eq!(d.borrow().resets, 1);
}

#[test]
fn a_pet_starts_the_first_stage_anew() {
    let d = device(1);
    let mut w = driver(&d, 1_000);
    w.arm(100).unwrap();
    for _ in 0..10 {
        d.borrow_mut().pass(150);
        assert_eq!(w.state(), state(true, true));
        assert_eq!(w.pet(), Ok(()));
        assert_eq!(w.state(), state(true, false));
    }
    // An arm of an armed one does too, with a timeout of its own.
    d.borrow_mut().pass(150);
    assert_eq!(w.arm(300), Ok(300));
    d.borrow_mut().pass(299);
    assert_eq!(w.state(), state(true, false));
    assert_eq!(d.borrow().resets, 0);
}

#[test]
fn a_disarmed_one_never_resets() {
    let d = device(1);
    let mut w = driver(&d, 1_000);
    w.disarm();
    assert_eq!(w.pet(), Err(NotArmed));
    w.arm(100).unwrap();
    d.borrow_mut().pass(150);
    w.disarm();
    assert_eq!(w.state(), state(false, false));
    assert_eq!(w.pet(), Err(NotArmed));
    d.borrow_mut().pass(10_000);
    assert_eq!(d.borrow().resets, 0);
}

/// A driver that starts again leaves the watch as it is: it doesn't stop it,
/// and doesn't pet it either.
#[test]
fn a_new_driver_adopts_a_running_watchdog() {
    let d = device(1);
    driver(&d, 1_000).arm(100).unwrap();
    d.borrow_mut().pass(60);
    let mut w = driver(&d, 1_000);
    assert_eq!(w.state(), state(true, false));
    d.borrow_mut().pass(40);
    assert_eq!(w.state(), state(true, true));
    w.pet().unwrap();
    // The timeout is still the old driver's.
    d.borrow_mut().pass(99);
    assert_eq!(w.state(), state(true, false));
}

/// The timeout in the registers, at the rates of real counters and at one
/// that no millisecond divides.
#[test]
fn a_timeout_is_never_shorter_than_asked() {
    for hz in [1, 32_768, 54_000_000, 62_500_000, 1_000_000_000] {
        let d = device(1);
        let mut w = driver(&d, hz);
        for ms in [1, 2, 7, 999, 1_000, 2_000, 60_000, 200_000] {
            let actual = w.arm(ms).unwrap();
            let counts = u128::from(d.borrow().timeout);
            let hz = u128::from(hz);
            assert!(counts * 1_000 >= u128::from(ms) * hz, "{ms} ms at {hz}");
            // And no more than a count longer.
            assert!((counts - 1) * 1_000 < u128::from(ms) * hz);
            assert_eq!(u128::from(actual), counts * 1_000 / hz);
            assert!(actual >= ms);
        }
    }
}

#[test]
fn what_is_out_of_range_changes_nothing() {
    // 32 bits of 1 GHz are 4,294.967295 ms.
    let old = device(0);
    let mut w = driver(&old, 1_000_000_000);
    assert_eq!(w.arm(4_294), Ok(4_294));
    assert_eq!(w.arm(4_295), Err(OutOfRange));
    assert_eq!(w.arm(0), Err(OutOfRange));
    assert_eq!(old.borrow().timeout, 4_294_000_000);
    assert_eq!(w.state(), state(true, false));

    // 48 bits of it are 281,474,976.710655 ms.
    let new = device(1);
    let mut w = driver(&new, 1_000_000_000);
    assert_eq!(w.arm(281_474_976), Ok(281_474_976));
    assert_eq!(new.borrow().timeout, 281_474_976_000_000);
    assert_eq!(w.arm(281_474_977), Err(OutOfRange));
    assert_eq!(w.arm(u32::MAX), Err(OutOfRange));
    // A count of a second: what counts at that rate fits in no answer.
    let mut slow = driver(&device(1), 1);
    assert_eq!(slow.arm(u32::MAX), Err(OutOfRange));
}

/// No stage ever starts with half of a new timeout and half of the old one.
#[test]
fn a_new_timeout_is_never_seen_half_written() {
    let hz = 1_000_000_000;
    let d = device(1);
    let mut w = driver(&d, hz);
    for ms in [8_589_935, 10, 4_294, 4_295, 20, 100_000, 30] {
        d.borrow_mut().shortest = None;
        w.arm(ms).unwrap();
        let whole = u64::from(ms) * hz / 1_000;
        assert_eq!(d.borrow().shortest, Some(whole), "{ms} ms");
    }
}
