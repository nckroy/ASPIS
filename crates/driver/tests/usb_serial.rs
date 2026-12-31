// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's USB-C port as a serial port, against a model of its
//! controller and of the computer at the other end (`usb/mod.rs`).

use aspis_driver::usb_serial::*;

mod usb;
use usb::{Device, Got, Shared};

type Bench = usb::Bench<Serial<Shared>>;

fn new(device: Device) -> Bench {
    Bench::new(device, |serial| serial)
}

/// Started, and the computer has reset the bus.
fn there() -> Bench {
    let mut b = new(Device::new());
    b.start().unwrap();
    b.reset();
    b
}

/// One that a program on the computer has open.
fn open() -> Bench {
    let mut b = there();
    b.enumerate();
    b.open(0, true);
    assert!(b.serial.is_open(0));
    b
}

#[test]
fn a_start_puts_it_on_the_bus_without_dma() {
    let mut b = new(Device::new());
    b.start().unwrap();
    let d = b.device.borrow();
    assert_eq!((d.resets, d.at(GAHBCFG)), (1, INTERRUPTS));
    assert_eq!(d.at(DCTL) & DISCONNECTED, 0);
    assert!(d.pauses >= OFF_MS);
    // The FIFOs lie one after the other in the controller's 4080 words.
    let mut end = d.at(GRXFSIZ);
    for ep in 0..=notice_ep(PORTS - 1) {
        let v = d.at(tx_fifo(ep));
        assert_eq!(v & 0xffff, end, "{ep}");
        end += v >> 16;
    }
    assert!(end <= 4080);
}

#[test]
fn a_start_that_fails_says_why() {
    let start = |change: fn(&mut Device)| {
        let mut d = Device::new();
        change(&mut d);
        let mut b = new(d);
        let why = b.start().unwrap_err();
        // It is off the bus, or was never touched.
        assert!(!b.serial.has_room(0));
        why
    };
    let none = start(|d| {
        d.plain.insert(GSNPSID, 0);
    });
    assert_eq!(none, Failed::Unknown(0));
    for change in [
        (|d| d.stuck = IDLE) as fn(&mut Device),
        |d| d.stuck = CORE_RESET,
        |d| d.stuck = FLUSH_TX,
        |d| d.stuck = FLUSH_RX,
        |d| d.stays_host = true,
    ] {
        let why = start(change);
        assert!(matches!(why, Failed::Late(_)), "{why}");
    }
}

#[test]
fn a_computer_finds_a_serial_port() {
    let mut b = there();
    b.enumerate();
    let device = b.descriptor(1, 0, 18).unwrap();
    assert_eq!(device[8..12], TEST_ID);
    // The descriptions within the configuration, by their lengths.
    let whole = b.descriptor(2, 0, 0xffff).unwrap();
    let mut rest = &whole[..];
    let mut kinds = Vec::new();
    while let Some(&len) = rest.first() {
        let (one, more) = rest.split_at(len.into());
        kinds.push(one[1]);
        rest = more;
        if one[1] == 5 {
            assert!(one[4] as usize <= PACKET && one[2] & 0x7f <= 4);
        }
    }
    let port = [11, 4, 0x24, 0x24, 0x24, 0x24, 5, 4, 5, 5];
    assert_eq!(kinds, [&[2][..], &port, &port].concat());

    assert_eq!(b.descriptor(3, 0, 255).unwrap(), [4, 3, 9, 4]);
    for (which, text) in [(1, "ASPIS"), (2, "ASPIS console"), (3, "aspis")] {
        let got = b.descriptor(3, which, 255).unwrap();
        assert_eq!((got[0] as usize, got[1]), (got.len(), 3));
        let units: Vec<u16> = got[2..]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), text);
    }
    // As many octets as were asked for, and none.
    assert_eq!(b.descriptor(3, 2, 5).unwrap().len(), 5);
    assert_eq!(b.descriptor(3, 2, 0).unwrap(), []);
}

#[test]
fn what_is_not_known_is_refused() {
    let mut b = open();
    for setup in [
        [0x80, 6, 0, 6, 0, 0, 10, 0], // what it would be at high speed
        [0x80, 6, 4, 3, 0, 0, 255, 0],
        [0x80, 6, 255, 3, 0, 0, 255, 0],
        [0, 9, 2, 0, 0, 0, 0, 0],
        [1, 11, 1, 0, 1, 0, 0, 0],
        [0x21, 0x20, 0, 0, 0, 0, 8, 0], // a line's settings that aren't 7 octets
        [0x21, 0x22, 1, 0, 1, 0, 0, 0], // the state of a data interface, and of a third port
        [0x21, 0x22, 1, 0, 4, 0, 0, 0],
        [0xc0, 1, 0, 0, 0, 0, 4, 0],
        [0xff; 8],
    ] {
        assert_eq!(b.ask(setup), None, "{setup:x?}");
        // The next is answered.
        assert_eq!(b.ask([0x80, 0, 0, 0, 0, 0, 2, 0]).unwrap(), [1, 0]);
    }
    assert!(b.serial.is_open(0));
}

#[test]
fn the_lines_settings_are_kept() {
    let mut b = open();
    let get = [0xa1, 0x21, 0, 0, 0, 0, 7, 0];
    assert_eq!(b.ask(get).unwrap(), [0x00, 0xc2, 0x01, 0, 0, 0, 8]);
    let set = |b: &mut Bench, line: &[u8]| {
        b.request([0x21, 0x20, 0, 0, 0, 0, 7, 0]);
        b.poll();
        assert!(b.send(0, line));
        b.poll();
        assert_eq!(b.fetch(0), Got::Packet(vec![]));
        b.poll();
    };
    set(&mut b, &[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(b.ask(get).unwrap(), [1, 2, 3, 4, 5, 6, 7]);
    // Fewer or more than were announced change nothing.
    set(&mut b, &[9, 9, 9]);
    set(&mut b, &[9; 64]);
    assert_eq!(b.ask(get).unwrap(), [1, 2, 3, 4, 5, 6, 7]);
}

/// The ports have nothing in common but the cable.
#[test]
fn two_ports() {
    let mut b = there();
    b.enumerate();
    b.open(1, true);
    assert!(!b.serial.is_open(0) && !b.serial.has_room(0));
    b.says(1, b"second");
    b.hears(1, b"two");
    b.open(0, true);
    // A packet that waits at one holds up nothing at the other.
    assert_eq!(b.serial.send(0, b"nobody fetches it"), 17);
    assert!(b.send(data_ep(0), b"one"));
    b.poll();
    b.says(1, b"second");
    b.hears(1, b"two");
    assert_eq!(b.typed(0).unwrap(), b"one");
    // Each has settings of its own.
    let get = |port: u8| [0xa1, 0x21, 0, 0, 2 * port, 0, 7, 0];
    b.request([0x21, 0x20, 0, 0, 2, 0, 7, 0]);
    b.poll();
    assert!(b.send(0, &[1, 2, 3, 4, 5, 6, 7]));
    b.poll();
    assert_eq!(b.fetch(0), Got::Packet(vec![]));
    b.poll();
    assert_eq!(b.ask(get(1)).unwrap(), [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(b.ask(get(0)).unwrap(), [0x00, 0xc2, 0x01, 0, 0, 0, 8]);
    b.open(1, false);
    assert!(b.serial.is_open(0));
    // There is no third.
    assert_eq!(b.serial.send(PORTS, b"x"), 0);
    assert_eq!(b.typed(PORTS), None);
}

/// A production build's cable has one port, and no trace of another.
#[test]
fn one_port() {
    let device = std::rc::Rc::new(std::cell::RefCell::new(Device::new()));
    let mut b = Bench {
        serial: Serial::new(Shared(device.clone()), 1),
        device,
    };
    b.start().unwrap();
    b.reset();
    b.enumerate();
    let whole = b.descriptor(2, 0, 0xffff).unwrap();
    assert_eq!((whole.len(), whole[4]), (75, 2));
    assert_eq!(b.ask([0x21, 0x22, 1, 0, 2, 0, 0, 0]), None);
    b.open(0, true);
    b.says(0, b"one");
    b.hears(0, b"one");
    assert_eq!(b.serial.send(1, b"x"), 0);
    assert!(!b.send(data_ep(1), b"x"));
}

#[test]
fn it_sends_only_to_an_open_port() {
    let mut b = there();
    assert_eq!(b.serial.send(0, b"nobody"), 0);
    // A port that isn't configured can't be opened.
    b.ask([0x21, 0x22, 1, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open(0));
    b.enumerate();
    assert_eq!(b.serial.send(0, b"nobody"), 0);
    b.ask([0x21, 0x22, 3, 0, 0, 0, 0, 0]).unwrap();
    assert!(b.serial.has_room(0));

    let long: Vec<u8> = (0..200).collect();
    let mut sent = 0;
    let mut got = Vec::new();
    while sent < long.len() {
        let n = b.serial.send(0, &long[sent..]);
        assert!(n > 0 && n <= SENDS);
        // One at a time.
        assert_eq!(b.serial.send(0, b"more"), 0);
        sent += n;
        let Got::Packet(p) = b.fetch(data_ep(0)) else {
            panic!("no packet");
        };
        got.extend(p);
        b.poll();
    }
    assert_eq!(got, long);
    assert_eq!(b.serial.send(0, &[]), 0);
    assert!(b.serial.has_room(0));

    b.ask([0x21, 0x22, 2, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open(0));
    assert_eq!(b.serial.send(0, b"nobody"), 0);
}

/// What is typed comes whole, a packet at a time.
#[test]
fn what_is_typed_arrives() {
    let mut b = open();
    assert_eq!(b.typed(0), None);
    for len in [1, 3, 4, 63, 64, 0, 7] {
        let packet: Vec<u8> = (0..len).collect();
        assert!(b.send(data_ep(0), &packet), "{len}");
        b.poll();
        // The next one waits until this one is taken.
        assert!(!b.send(data_ep(0), b"more"));
        assert_eq!(b.typed(0).unwrap(), packet);
        assert_eq!(b.typed(0), None);
    }
    // It isn't taken for the line's settings.
    let get = [0xa1, 0x21, 0, 0, 0, 0, 7, 0];
    assert_eq!(b.ask(get).unwrap(), [0x00, 0xc2, 0x01, 0, 0, 0, 8]);
}

#[test]
fn a_new_request_ends_the_last_answer() {
    let mut b = open();
    b.request([0x80, 6, 0, 2, 0, 0, 67, 0]);
    b.poll();
    // It fetches one packet of two, and then asks something else.
    assert!(matches!(b.fetch(0), Got::Packet(p) if p.len() == PACKET));
    b.poll();
    assert_eq!(b.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [1]);

    // An answer that can't be ended is a failure, and a start helps.
    b.request([0x80, 6, 0, 2, 0, 0, 67, 0]);
    b.poll();
    b.device.borrow_mut().no_nak = true;
    b.request([0x80, 8, 0, 0, 0, 0, 1, 0]);
    assert!(matches!(b.serial.poll(), Err(Failed::Late(_))));
    b.device.borrow_mut().no_nak = false;
    b.start().unwrap();
    b.reset();
    b.enumerate();
}

/// What was typed before it is gone too, and more can come after.
#[test]
fn a_bus_reset_forgets_what_was_typed() {
    let again: [fn(&mut Bench); 2] = [
        |b| {
            b.reset();
            assert!(!b.send(data_ep(0), b"too early"));
            b.enumerate();
        },
        |b| {
            b.ask([0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
        },
    ];
    for again in again {
        let mut b = open();
        assert!(b.send(data_ep(0), b"poweroff"));
        b.poll();
        again(&mut b);
        assert_eq!(b.typed(0), None);
        assert!(b.send(data_ep(0), b"help"));
        b.poll();
        assert_eq!(b.typed(0).unwrap(), b"help");
    }
}

#[test]
fn a_bus_reset_closes_the_port() {
    let mut b = open();
    assert!(b.serial.send(0, b"lost") > 0);
    b.reset();
    assert!(!b.serial.is_open(0) && !b.serial.has_room(0));
    assert_eq!(b.device.borrow().at(DCFG) & ADDRESS_BITS, 0);
    b.enumerate();
    b.open(0, true);
    b.says(0, b"there");
}

/// The packet that was on its way isn't mixed with the next.
#[test]
fn the_same_configuration_again() {
    let mut b = open();
    assert_eq!(b.serial.send(0, b"lost, and longer"), 16);
    b.ask([0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(b.serial.send(0, b"next"), 4);
    assert_eq!(b.fetch(data_ep(0)), Got::Packet(b"next".to_vec()));
    // And none, which closes the port.
    b.ask([0, 9, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(!b.serial.is_open(0));
    assert_eq!(b.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [0]);
}

/// One poll ends, however much the computer sends.
#[test]
fn a_flood_waits_for_the_next_poll() {
    let mut b = open();
    for _ in 0..100 {
        b.receive(data_ep(0), GOT_DATA, &[b'x'; PACKET]);
    }
    b.serial.poll().unwrap();
    assert_eq!(b.device.borrow().received.len(), 100 - AT_ONCE);
}

/// Requests, packets, fetches and resets by chance: nothing panics, in the driver
/// or in the model, and after a reset of the bus all is as at first.
#[test]
fn a_computer_that_does_anything() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    const KNOWN: [[u8; 2]; 14] = [
        [0x80, 6],
        [0, 5],
        [0, 9],
        [0x80, 8],
        [0x80, 0],
        [0x81, 0],
        [0x82, 0],
        [2, 1],
        [0x81, 10],
        [1, 11],
        [0x21, 0x20],
        [0xa1, 0x21],
        [0x21, 0x22],
        [0x21, 0x23],
    ];
    for _ in 0..200 {
        let mut b = open();
        for _ in 0..200 {
            match chance(8) {
                0..=2 => {
                    let mut setup = [0; 8].map(|_: u8| chance(256) as u8);
                    if chance(8) > 0 {
                        let known = KNOWN[chance(KNOWN.len() as u64) as usize];
                        setup[..2].copy_from_slice(&known);
                        for at in [2, 3, 4, 6] {
                            setup[at] = [0, 1, 2, 3, 7, 0x81, 0x82, 255][chance(8) as usize];
                        }
                        (setup[5], setup[7]) = (0, 0);
                    }
                    b.request(setup);
                }
                3 => {
                    let packet = vec![chance(256) as u8; chance(65) as usize];
                    b.send(chance(2), &packet);
                }
                4 | 5 => {
                    b.fetch(chance(2));
                }
                6 => {
                    b.serial.send(0, &[b'l'; 100][..chance(100) as usize]);
                }
                _ if chance(20) == 0 => b.reset(),
                _ => {}
            }
            if chance(3) > 0 {
                b.serial.poll().unwrap();
            }
            if chance(3) > 0 {
                b.typed(0);
            }
        }
        b.reset();
        b.enumerate();
        b.open(0, true);
        b.says(0, b"still there");
        b.hears(0, b"help");
    }
}

#[test]
fn a_record_is_a_line_as_on_the_kernels_port() {
    let mut line = Line::new();
    assert_eq!(line.left(), b"");
    line.record(false, "boot", "first light");
    assert_eq!(line.left(), b"boot: first light\r\n");
    line.went(6);
    assert_eq!(line.left(), b"first light\r\n");
    line.went(usize::MAX);
    assert_eq!(line.left(), b"");

    line.clear();
    line.record(true, "user:2", "one\ntwo");
    let want = b"usb-console: lines were lost here\r\nuser:2: one\r\ntwo\r\n";
    assert_eq!(line.left(), want);
    // The longest there is, all of line ends.
    line.clear();
    line.push("\r\x1b[K");
    line.record(true, "0123456789abcdef", &"\n".repeat(1024));
    assert_eq!(line.left().len(), 4 + 35 + 18 + 2048 + 2);
    assert!(line.left().ends_with(b"\r\n"));
}
