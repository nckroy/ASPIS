// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key's logic against a model of the PL061.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::pl061::{Key, LET_GO_MS, PINS, reg};

mod common;

const PIN: u32 = 3;

/// The controller: ARM DDI 0190, "Interrupt control" and "Interrupt
/// operation".
#[derive(Clone, Default)]
struct Pl061 {
    level: u8,
    dir: u8,
    is: u8,
    ibe: u8,
    /// The rising edge alone, where not both interrupt.
    iev: u8,
    ie: u8,
    /// Edges seen, enabled or not.
    ris: u8,
}

impl Pl061 {
    fn set(&mut self, pin: u32, high: bool) {
        let bit = 1 << pin;
        let was = self.level & bit != 0;
        if was == high {
            return;
        }
        self.level ^= bit;
        let wanted = self.ibe & bit != 0 || (self.iev & bit != 0) == high;
        if self.is & bit == 0 && wanted {
            self.ris |= bit;
        }
    }

    fn raw(&self) -> u8 {
        let by_level = !(self.level ^ self.iev) & self.is;
        by_level | self.ris & !self.is
    }
}

#[derive(Clone, Default)]
struct Regs(Rc<RefCell<Pl061>>);

impl Registers for Regs {
    fn read(&self, at: u64) -> u32 {
        let d = self.0.borrow();
        u32::from(match at {
            reg::DIR => d.dir,
            reg::IS => d.is,
            reg::IBE => d.ibe,
            _ if at == reg::data(1 << PIN) => d.level & 1 << PIN,
            reg::IE => d.ie,
            reg::MIS => d.raw() & d.ie,
            _ => panic!("reads {at:#x}"),
        })
    }

    fn write(&self, at: u64, value: u32) {
        let mut d = self.0.borrow_mut();
        let value = u8::try_from(value).expect("8 bits");
        match at {
            reg::DIR => d.dir = value,
            reg::IS => d.is = value,
            reg::IBE => d.ibe = value,
            reg::IE => d.ie = value,
            reg::IC => d.ris &= !value,
            _ => panic!("writes {at:#x}"),
        }
    }
}

impl Regs {
    fn set(&self, high: bool) {
        self.0.borrow_mut().set(PIN, high);
    }

    /// Whether the controller's interrupt is raised.
    fn raised(&self) -> bool {
        self.read(reg::MIS) != 0
    }
}

/// A key and its driver, which looks at once when it has a reason to.
struct Bench {
    regs: Regs,
    key: Key<Regs>,
    now: u64,
    presses: Vec<u64>,
}

impl Bench {
    /// At 0, with the key up, or held.
    fn new(held: bool) -> Bench {
        let regs = Regs::default();
        regs.set(held);
        Bench {
            key: Key::new(regs.clone(), PIN, || 0),
            regs,
            now: 0,
            presses: Vec::new(),
        }
    }

    /// Lets the time pass up to `at`, and then sets the key.
    fn at(&mut self, at: u64, down: bool) {
        while self.now < at {
            self.now += 1;
            if self.key.look_in(self.now) == Some(0) {
                self.look();
            }
        }
        self.regs.set(down);
        if self.regs.raised() {
            self.look();
        }
    }

    fn look(&mut self) {
        let now = self.now;
        if self.key.look(|| now) {
            self.presses.push(now);
        }
        assert!(!self.regs.raised(), "it lets go of the interrupt");
    }

    /// The key goes down at `from`, bouncing for 10 ms, and is let go at
    /// `to`, bouncing for as long.
    fn hold(&mut self, from: u64, to: u64) {
        for (start, last) in [(from, true), (to, false)] {
            for (n, ms) in [0, 1, 3, 4, 7, 8, 10].into_iter().enumerate() {
                self.at(start + ms, last == (n % 2 == 0));
            }
        }
    }
}

#[test]
fn a_held_key_is_one_press() {
    let mut b = Bench::new(false);
    b.hold(1_000, 2_200);
    b.at(5_000, false);
    assert_eq!(b.presses, [1_000]);
    // However long it is.
    b.hold(6_000, 66_000);
    b.at(70_000, false);
    assert_eq!(b.presses, [1_000, 6_000]);
}

#[test]
fn two_presses_are_two() {
    let mut b = Bench::new(false);
    b.hold(1_000, 1_100);
    b.hold(2_200, 2_300);
    assert_eq!(b.presses, [1_000, 2_200]);
    // Quick ones too: the root server says which are the same.
    for n in 0..10 {
        b.hold(10_000 + n * 300, 10_100 + n * 300);
    }
    assert_eq!(b.presses.len(), 12);
}

#[test]
fn the_key_must_have_been_up_for_long_enough() {
    let mut b = Bench::new(false);
    // Just after the driver's start, nothing is known yet.
    b.at(LET_GO_MS - 1, true);
    b.at(200, false);
    // Not long enough, and then just so.
    b.at(200 + LET_GO_MS - 1, true);
    b.at(300, false);
    b.at(300 + LET_GO_MS, true);
    assert_eq!(b.presses, [300 + LET_GO_MS]);
    assert!(!b.key.is_up());
}

#[test]
fn a_key_held_from_the_start_is_no_press() {
    let mut b = Bench::new(true);
    assert_eq!(b.key.look_in(0), None);
    b.at(3_000, false);
    b.at(3_004, true);
    b.at(3_005, false);
    b.at(4_000, false);
    assert!(b.presses.is_empty() && b.key.is_up());
    b.at(5_000, true);
    assert_eq!(b.presses, [5_000]);
}

/// The driver runs late: the key bounced as it was let go, and more than
/// [`LET_GO_MS`] later the edge is still there to find.
#[test]
fn an_edge_that_is_found_late_is_no_press() {
    let r = Regs::default();
    let mut k = Key::new(r.clone(), PIN, || 0);
    assert!(!k.look(|| 100) && k.is_up());
    r.set(true);
    assert!(k.look(|| 1_000));
    r.set(false);
    assert!(!k.look(|| 2_000));
    r.set(true);
    r.set(false);
    assert!(!k.look(|| 2_200), "a bounce");
    assert_eq!(k.look_in(2_200), Some(LET_GO_MS), "it starts again");
    assert!(!k.look(|| 2_250) && k.is_up());
}

/// The driver stands still while it looks: the time that it was given before
/// says nothing of a key that was let go only just.
#[test]
fn the_time_up_starts_after_the_level_was_read() {
    let r = Regs::default();
    r.set(true);
    let mut k = Key::new(r.clone(), PIN, || 0);
    r.set(false);
    let clock = Cell::new(1_000);
    // Each reading of the clock is 90 ms after the one before.
    let late = || clock.replace(clock.get() + 90);
    assert!(!k.look(late));
    assert!(!k.look(|| 1_110) && !k.is_up());
    r.set(true);
    assert!(!k.look(|| 1_111), "a bounce");
}

/// Whatever the key does and however late the driver looks, it says a press
/// only if the key was up for [`LET_GO_MS`] before an edge that it hadn't
/// seen; and one that looks in time misses none of those.
#[test]
fn a_press_is_always_one() {
    common::each(2_000, |rng| {
        let mut b = Bench::new(rng.once_in(2));
        let latest = [0, 0, 20, 150][rng.below(4) as usize];
        // Until the driver sees what there is.
        let mut wakes = None;
        let mut down = b.regs.0.borrow().level != 0;
        // Since when the key hasn't moved, and the edges down after long
        // enough up, which no look has come to yet.
        let (mut since, mut good) = (0, 0);
        // Those that came a millisecond later still: a driver that looks in
        // time has seen the key up before them.
        let mut sure = 0;
        let mut change = rng.below(400);
        for now in 1..6_000 {
            b.now = now;
            if change == 0 {
                down = !down;
                good += usize::from(down && now - since >= LET_GO_MS);
                sure += usize::from(down && now - since > LET_GO_MS);
                since = now;
                b.regs.set(down);
                change = if rng.once_in(2) {
                    rng.below(12)
                } else {
                    rng.below(400)
                };
            }
            change = change.saturating_sub(1);
            let wants = b.regs.raised() || b.key.look_in(now) == Some(0);
            if wants && wakes.is_none() {
                wakes = Some(now + rng.below(latest + 1));
            }
            if wakes.is_some_and(|at| at <= now) {
                wakes = None;
                let before = b.presses.len();
                b.look();
                let new = b.presses.len() - before;
                assert!(new <= good, "at {now}");
                assert!(latest > 0 || new >= sure, "at {now}");
                (good, sure) = (0, 0);
            }
        }
    });
}

/// Whatever the firmware left there, the key's pin alone interrupts, and an
/// old press isn't a new one.
#[test]
fn it_starts_from_whatever_is_there() {
    for left in [0x00, 0xff, 0xa5, 0x08, 0xf7] {
        for level in [0x00, 0xff] {
            let r = Regs(Rc::new(RefCell::new(Pl061 {
                level,
                dir: left,
                is: left,
                ibe: left,
                iev: !left,
                ie: left,
                ris: left,
            })));
            let mut k = Key::new(r.clone(), PIN, || 0);
            assert!(!r.raised(), "{left:#x}");
            r.set(false);
            assert_eq!(r.raised(), level != 0);
            assert!(!k.look(|| 100));
            assert!(!k.look(|| 200) && k.is_up());
            for pin in 0..PINS {
                let high = r.0.borrow().level & 1 << pin != 0;
                r.0.borrow_mut().set(pin, !high);
                r.0.borrow_mut().set(pin, high);
                assert_eq!(r.raised(), pin == PIN, "{left:#x}: the pin {pin}");
                assert_eq!(k.look(|| 1_000), pin == PIN);
            }
            // The other pins are as they were.
            let others = !(1 << PIN);
            let d = r.0.borrow();
            assert_eq!(d.dir & others, left & others);
            assert_eq!(d.dir & !others, 0, "the key's pin is an input");
        }
    }
}

#[test]
#[should_panic(expected = "a pin 8")]
fn there_is_no_ninth_pin() {
    let _ = Key::new(Regs::default(), PINS, || 0);
}
