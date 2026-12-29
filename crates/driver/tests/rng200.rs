// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's random number generator against a model of it, which
//! does what a Raspberry Pi 400's did on 2026-12-28. Each word of the model
//! says how many bits were made before it.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::rng200::{
    CONTROL, COUNT, FIRST_BITS, Failed, GENERATE, LEFT_OUT, LOCKED, OCTETS, PAUSES, RATE, RESET,
    RESET_BITS, Rng200, STATUS, TEST_FAILED, WORD,
};

/// The bits of a millisecond, and the words that it holds.
const BITS: u32 = 32 * 23;
const HOLDS: usize = 16;

#[derive(Default)]
struct Device {
    control: u32,
    reset: u32,
    reset_bits: u32,
    left_out: u32,
    status: u32,
    /// The bits since the last reset, and the words that wait.
    bits: u32,
    words: VecDeque<u32>,
    /// It fails once it has made so many bits.
    fails: Option<(u32, u32)>,
    /// It makes nothing.
    dead: bool,
    pauses: u32,
}

impl Device {
    /// As the firmware leaves it.
    fn new() -> Device {
        Device {
            control: RATE | GENERATE,
            left_out: 0x9000,
            bits: 0x8b_4500,
            words: (0..HOLDS as u32).map(|n| 0xdead_0000 | n).collect(),
            status: 0x2_0005,
            ..Device::default()
        }
    }

    fn pass(&mut self, bits: u32) {
        if self.dead || self.reset | self.reset_bits != 0 || self.status & LOCKED != 0 {
            return;
        }
        for _ in 0..bits / 32 {
            self.bits += 32;
            if let Some((at, status)) = self.fails
                && self.bits >= at
            {
                self.status |= status;
            }
            if self.bits > self.left_out && self.words.len() < HOLDS {
                self.words.push_back(self.bits);
            }
        }
    }
}

#[derive(Clone)]
struct Shared(Rc<RefCell<Device>>);

impl Registers for Shared {
    fn read(&self, at: u64) -> u32 {
        let mut d = self.0.borrow_mut();
        match at {
            STATUS => d.status,
            // The rest of the register says other things.
            COUNT => d.words.len() as u32 | 0x4000_1000,
            WORD => d.words.pop_front().expect("a word that isn't there"),
            _ => panic!("reads {at:#x}"),
        }
    }

    fn write(&self, at: u64, value: u32) {
        let mut d = self.0.borrow_mut();
        match at {
            CONTROL => d.control = value,
            RESET => d.reset = value,
            RESET_BITS => d.reset_bits = value,
            LEFT_OUT => d.left_out = value,
            STATUS => d.status &= !value,
            _ => panic!("writes {at:#x}"),
        }
        if d.reset | d.reset_bits != 0 {
            d.bits = 0;
            d.words.clear();
        }
        // A driver may be stopped for long after any write.
        d.pass(200 * BITS);
    }
}

fn pair(device: Device) -> (Rng200<Shared>, Rc<RefCell<Device>>) {
    let device = Rc::new(RefCell::new(device));
    (Rng200::new(Shared(device.clone())), device)
}

fn read(rng: &mut Rng200<Shared>, d: &Rc<RefCell<Device>>) -> Result<Vec<u32>, Failed> {
    let mut out = [0xa5; OCTETS];
    let done = rng.read(&mut out, || {
        let mut d = d.borrow_mut();
        d.pauses += 1;
        d.pass(BITS);
    });
    if done.is_err() {
        assert_eq!(out, [0; OCTETS], "a read that fails leaves nothing");
    }
    let (words, _) = out.as_chunks();
    done.map(|()| words.iter().map(|&w| u32::from_le_bytes(w)).collect())
}

/// Nothing of what the firmware left comes, nor of the first bits, however long
/// the driver waits between two writes. Then every word comes once.
#[test]
fn a_start_and_what_comes_after() {
    let (mut rng, d) = pair(Device::new());
    rng.start();
    assert_eq!(d.borrow().control, RATE | GENERATE);
    let mut all = Vec::new();
    for _ in 0..10 {
        all.extend(read(&mut rng, &d).unwrap());
    }
    assert_eq!(all.len(), 10 * OCTETS / 4);
    assert!(all[0] > FIRST_BITS && all[0] <= FIRST_BITS + 32);
    assert!(all.is_sorted_by(|a, b| a < b));
    // The first bits, and then a millisecond for each 16 words.
    let least = (FIRST_BITS / BITS).saturating_sub(5 * 200);
    let pauses = d.borrow().pauses;
    assert!(pauses >= least && pauses < 600, "{pauses}");
}

/// The device's own test fails before the first word, between two, and with the
/// last. Each time the read gives nothing, and a start helps.
#[test]
fn its_own_test_fails() {
    for status in [TEST_FAILED, LOCKED, TEST_FAILED | LOCKED] {
        for at in [32, FIRST_BITS + 64 * 32, FIRST_BITS + 128 * 32] {
            let (mut rng, d) = pair(Device::new());
            rng.start();
            {
                let mut d = d.borrow_mut();
                d.bits = 0;
                d.words.clear();
                d.fails = Some((at, status));
            }
            let failed = read(&mut rng, &d).unwrap_err();
            let Failed::Test(said) = failed else {
                panic!("{failed}");
            };
            assert_eq!(said & (TEST_FAILED | LOCKED), status);
            // It isn't over until a start.
            assert!(read(&mut rng, &d).is_err());
            d.borrow_mut().fails = None;
            rng.start();
            assert!(read(&mut rng, &d).unwrap()[0] > FIRST_BITS);
        }
    }
}

/// A device that makes nothing ends the wait, and one that is only slow doesn't.
#[test]
fn a_device_without_words() {
    let (mut rng, d) = pair(Device::new());
    d.borrow_mut().dead = true;
    rng.start();
    assert_eq!(read(&mut rng, &d), Err(Failed::Late));
    assert_eq!(d.borrow().pauses, PAUSES);

    // A word at the last moment, each time.
    let (mut rng, d) = pair(Device::new());
    d.borrow_mut().dead = true;
    rng.start();
    let mut waited = 0;
    let mut out = [0; OCTETS];
    let done = rng.read(&mut out, || {
        waited += 1;
        if waited % PAUSES == 0 {
            d.borrow_mut().words.push_back(waited);
        }
    });
    assert_eq!((done, waited), (Ok(()), PAUSES * OCTETS as u32 / 4));
}
