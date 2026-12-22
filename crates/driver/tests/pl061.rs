// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key's logic against a model of the PL061.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::pl061::{Key, PINS, SAME_PRESS_MS, reg};

const PIN: u32 = 3;

/// The controller: ARM DDI 0190, "Interrupt control" and "Interrupt
/// operation".
#[derive(Clone, Default)]
struct Pl061 {
    level: u8,
    dir: u8,
    is: u8,
    ibe: u8,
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
            reg::IEV => d.iev,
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
            reg::IEV => d.iev = value,
            reg::IE => d.ie = value,
            reg::IC => d.ris &= !value,
            _ => panic!("writes {at:#x}"),
        }
    }
}

impl Regs {
    fn press(&self) {
        self.0.borrow_mut().set(PIN, true);
        self.0.borrow_mut().set(PIN, false);
    }

    /// Whether the controller's interrupt is raised.
    fn raised(&self) -> bool {
        self.read(reg::MIS) != 0
    }
}

#[test]
fn a_press_is_seen_once() {
    let r = Regs::default();
    let mut k = Key::new(r.clone(), PIN);
    assert!(!r.raised() && !k.pressed(0));
    r.0.borrow_mut().set(PIN, true);
    assert!(r.raised());
    assert!(k.pressed(1_000));
    // It lets go of the interrupt while the key is still down.
    assert!(!r.raised() && !k.pressed(5_000));
    // Letting go of the key is nothing.
    r.0.borrow_mut().set(PIN, false);
    assert!(!r.raised() && !k.pressed(9_000));
    r.press();
    assert!(k.pressed(10_000));
}

#[test]
fn a_bounce_is_the_same_press() {
    let r = Regs::default();
    let mut k = Key::new(r.clone(), PIN);
    let mut press = |at| {
        r.press();
        let new = k.pressed(at);
        assert!(!r.raised(), "at {at}");
        new
    };
    // The first press may come at any time, 0 included.
    assert!(press(0));
    assert!(!press(1));
    assert!(!press(SAME_PRESS_MS - 1));
    // Each edge counts from the one before.
    assert!(!press(2 * SAME_PRESS_MS - 2));
    assert!(press(3 * SAME_PRESS_MS - 2));
    assert!(press(10_000));
}

/// Whatever the firmware left there, the key's pin alone interrupts, at its
/// rising edge, and an old press isn't a new one.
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
            let mut k = Key::new(r.clone(), PIN);
            assert!(!r.raised(), "{left:#x}");
            for pin in 0..PINS {
                let high = r.0.borrow().level & 1 << pin != 0;
                r.0.borrow_mut().set(pin, !high);
                r.0.borrow_mut().set(pin, high);
                assert_eq!(r.raised(), pin == PIN, "{left:#x}: the pin {pin}");
                assert_eq!(k.pressed(u64::from(pin) * 10_000), pin == PIN);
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
    let _ = Key::new(Regs::default(), PINS);
}
