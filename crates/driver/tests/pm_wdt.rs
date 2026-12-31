// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's watchdog against a model of its registers, which resets
//! the board when the count runs out.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::gwdt::{NotArmed, OutOfRange, State};
use aspis_driver::pm_wdt::*;

/// The system's counter, as on the board.
const HZ: u64 = 54_000_000;
/// What else is in RSTC, which nobody may change.
const OTHERS: u32 = 0x102;

/// The same in RSTS, whose bit 5 says that the watchdog has reset the board.
const OTHER_STATUS: u32 = 0x1020;

struct Board {
    rstc: u32,
    rsts: u32,
    ticks: u64,
    now_ms: u64,
    reset_at: Option<u64>,
}

#[derive(Clone)]
struct Shared(Rc<RefCell<Board>>);

impl Registers for Shared {
    fn read(&self, at: u64) -> u32 {
        match at {
            RSTC => self.0.borrow().rstc,
            RSTS => self.0.borrow().rsts,
            _ => panic!("reads {at:#x}"),
        }
    }

    fn write(&self, at: u64, value: u32) {
        assert_eq!(value & 0xff << 24, PASSWORD, "a write without the password");
        let value = value & 0xff_ffff;
        let mut b = self.0.borrow_mut();
        match at {
            RSTC => {
                assert_eq!(value & !WHAT, OTHERS, "changes other bits");
                b.rstc = value;
            }
            RSTS => {
                assert_eq!(value & !PARTITION, OTHER_STATUS, "changes other bits");
                b.rsts = value;
            }
            WDOG => {
                assert!(value > 0 && value < 1 << 20, "{value:#x} ticks");
                b.ticks = value.into();
            }
            _ => panic!("writes {at:#x}"),
        }
    }
}

struct Bench {
    board: Shared,
    device: PmWdt<Shared>,
    /// When the driver looks again.
    looks: Option<u64>,
}

fn counts(ms: u64) -> u64 {
    ms * HZ / 1_000
}

impl Bench {
    fn new(armed: bool) -> Bench {
        let board = Shared(Rc::new(RefCell::new(Board {
            rstc: OTHERS | if armed { FULL_RESET } else { 0 },
            rsts: OTHER_STATUS,
            ticks: 5 * TICKS,
            now_ms: 0,
            reset_at: None,
        })));
        let device = PmWdt::adopt(board.clone(), HZ);
        let looks = Some(0);
        Bench {
            board,
            device,
            looks,
        }
    }

    fn now(&self) -> u64 {
        counts(self.board.0.borrow().now_ms)
    }

    /// Time passes. The driver looks when it asked to, if it runs.
    fn pass(&mut self, ms: u64, runs: bool) {
        for _ in 0..ms {
            {
                let mut b = self.board.0.borrow_mut();
                b.now_ms += 1;
                // 65.536 ticks in a millisecond.
                b.ticks = b
                    .ticks
                    .saturating_sub(if b.now_ms.is_multiple_of(2) { 66 } else { 65 });
                if b.rstc & WHAT == FULL_RESET && b.ticks == 0 && b.reset_at.is_none() {
                    b.reset_at = Some(b.now_ms);
                }
            }
            if runs && self.looks.is_some_and(|at| self.now() >= at) {
                self.look();
            }
        }
    }

    /// As after each call that the driver serves.
    fn look(&mut self) {
        self.looks = self.device.look(self.now());
    }

    fn arm(&mut self, ms: u32) {
        assert_eq!(self.device.arm(ms, self.now()), Ok(ms));
        self.look();
    }

    fn reset_at(&self) -> Option<u64> {
        self.board.0.borrow().reset_at
    }
}

/// The reset comes after two stages, however long they are.
#[test]
fn two_stages_and_then_a_reset() {
    for ms in [1_000, 5_000, 7_500, 9_000, 60_000, 100_000_u32] {
        let mut b = Bench::new(false);
        b.pass(100, true);
        b.arm(ms);
        let ms = u64::from(ms);
        b.pass(ms - 1, true);
        let state = |b: &Bench| b.device.state(b.now());
        let (armed, warned) = (true, false);
        assert_eq!(state(&b), State { armed, warned }, "{ms}");
        b.pass(2, true);
        assert_eq!(
            state(&b),
            State {
                armed,
                warned: true
            },
            "{ms}"
        );
        b.pass(ms + 3_000, true);
        let at = b.reset_at().expect("no reset") - 100;
        assert!(at.abs_diff(2 * ms) <= 2 * ms / 50 + 5, "{ms}: at {at}");
    }
}

#[test]
fn pets_keep_the_board_up() {
    let mut b = Bench::new(false);
    b.arm(60_000);
    for _ in 0..20 {
        b.pass(75_000, true);
        b.device.pet(b.now()).unwrap();
        b.look();
    }
    assert_eq!(b.reset_at(), None);
    assert!(!b.device.state(b.now()).warned);
}

/// When the driver doesn't run any more, the board doesn't wait for the stages.
#[test]
fn a_driver_that_hangs() {
    let mut b = Bench::new(false);
    b.arm(60_000);
    b.pass(20_000, true);
    b.pass(HARDWARE_S * 1_000 + 500, false);
    assert!(b.reset_at().is_some());
}

/// A new run leaves an armed watchdog armed, and doesn't feed it by itself.
#[test]
fn a_new_run_adopts_it() {
    let mut b = Bench::new(true);
    assert!(b.device.state(0).armed);
    b.pass(3_000, true);
    assert_eq!((b.looks, b.reset_at()), (None, None));
    b.arm(60_000);
    b.pass(100_000, true);
    assert_eq!(b.reset_at(), None);

    let mut b = Bench::new(true);
    b.pass(5_500, true);
    assert!(b.reset_at().is_some());

    // A pet gives it as long as the hardware counts.
    let mut b = Bench::new(true);
    b.pass(3_000, true);
    b.device.pet(b.now()).unwrap();
    b.pass(14_000, true);
    assert_eq!(b.reset_at(), None);
    b.pass(2_000, true);
    assert!(b.reset_at().is_some());
}

#[test]
fn one_that_is_not_armed() {
    let mut b = Bench::new(false);
    assert_eq!(b.device.pet(0), Err(NotArmed));
    assert_eq!(b.device.arm(0, 0), Err(OutOfRange));
    assert_eq!(b.device.look(0), None);
    b.arm(1_000);
    b.pass(500, true);
    b.device.disarm();
    b.look();
    b.pass(200_000, true);
    assert_eq!((b.looks, b.reset_at()), (None, None));
    let (armed, warned) = (false, false);
    assert_eq!(b.device.state(b.now()), State { armed, warned });
    assert_eq!(b.device.pet(b.now()), Err(NotArmed));
    // The longest there is.
    b.arm(u32::MAX);
    b.pass(100_000, true);
    assert_eq!(b.reset_at(), None);
}

/// The next start is asked for and taken back without a change to anything else, whether
/// the watchdog runs or not.
#[test]
fn a_start_from_a_computer_is_a_number_in_the_reset_status() {
    for armed in [false, true] {
        let b = Bench::new(armed);
        let before = b.board.0.borrow().rstc;
        for (yes, number) in [(true, COMPUTER), (true, COMPUTER), (false, 0)] {
            b.device.start_from_computer(yes);
            assert_eq!(b.board.0.borrow().rsts, OTHER_STATUS | number);
        }
        assert_eq!(b.board.0.borrow().rstc, before);
    }
    // 62, as the bootloader reads it: from every second bit.
    let number = (0..6).fold(0, |n, i| n | (COMPUTER >> (2 * i) & 1) << i);
    assert_eq!((number, COMPUTER & !PARTITION), (62, 0));
}
