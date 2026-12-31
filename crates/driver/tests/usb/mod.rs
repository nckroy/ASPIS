// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A model of the Raspberry Pi 4's USB controller, and of the computer at the
//! other end, for the tests of `aspis_driver::usb_serial` and for the fuzz target
//! `usb-requests`, which includes this file by its path.
//!
//! It is of what the driver relies on. It panics where the driver does what the
//! controller has no answer for: a word that isn't in a FIFO, one too many for a
//! packet, a packet on top of another, or DMA.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use aspis_driver::Registers;
use aspis_driver::usb_serial::*;

/// The driver, or a wrong one, by which a test sees that a check holds.
pub trait Port {
    fn start(&mut self, pause: &mut dyn FnMut()) -> Result<(), Failed>;
    fn poll(&mut self) -> Result<(), Failed>;
    fn is_open(&self, port: usize) -> bool;
    fn has_room(&self, port: usize) -> bool;
    fn send(&mut self, port: usize, octets: &[u8]) -> usize;
    fn typed(&mut self, port: usize) -> Option<Vec<u8>>;
}

impl Port for Serial<Shared> {
    fn start(&mut self, pause: &mut dyn FnMut()) -> Result<(), Failed> {
        Serial::start(self, pause)
    }

    fn poll(&mut self) -> Result<(), Failed> {
        Serial::poll(self)
    }

    fn is_open(&self, port: usize) -> bool {
        Serial::is_open(self, port)
    }

    fn has_room(&self, port: usize) -> bool {
        Serial::has_room(self, port)
    }

    fn send(&mut self, port: usize, octets: &[u8]) -> usize {
        Serial::send(self, port, octets)
    }

    fn typed(&mut self, port: usize) -> Option<Vec<u8>> {
        let mut got = None;
        let any = Serial::typed(self, port, |octets| got = Some(octets.to_vec()));
        assert_eq!(any, got.is_some());
        got
    }
}

/// What the computer gets from an endpoint.
#[derive(Debug, PartialEq)]
pub enum Got {
    Packet(Vec<u8>),
    Nothing,
    Stalled,
}

#[derive(Default)]
pub struct Device {
    pub plain: HashMap<u64, u32>,
    /// What was received: an entry of GRXSTSP and its words.
    pub received: VecDeque<(u32, Vec<u32>)>,
    /// The words of the entry that was taken last.
    reading: VecDeque<u32>,
    /// What the driver wrote for each IN endpoint, in octets with the padding.
    written: HashMap<u64, Vec<u8>>,
    events: HashMap<u64, u32>,
    happened: u32,
    pub pauses: u32,
    pub resets: u32,
    /// Bits of GRSTCTL that stay as they are written, or IDLE, which never comes.
    pub stuck: u32,
    pub stays_host: bool,
    /// An IN endpoint never says that its NAK works.
    pub no_nak: bool,
}

impl Device {
    /// As the firmware leaves it after it has power.
    pub fn new() -> Device {
        Device {
            plain: HashMap::from([
                (GSNPSID, 0x4f54_280a),
                (GAHBCFG, DMA | INTERRUPTS),
                (ep_in(0), ENABLE | ACTIVE),
            ]),
            ..Device::default()
        }
    }

    pub fn at(&self, at: u64) -> u32 {
        self.plain.get(&at).copied().unwrap_or(0)
    }

    fn read(&mut self, at: u64) -> u32 {
        match at {
            GRSTCTL => (IDLE & !self.stuck) | (self.at(GRSTCTL) & self.stuck & !IDLE),
            GINTSTS => {
                let forced = self.at(GUSBCFG) & FORCE_DEVICE != 0 && self.pauses >= 25;
                let host = if forced && !self.stays_host {
                    0
                } else {
                    HOST_MODE
                };
                let received = if self.received.is_empty() {
                    0
                } else {
                    RECEIVED
                };
                host | received | self.happened
            }
            GRXSTSP => {
                assert!(self.reading.is_empty(), "words are left in the FIFO");
                let (entry, words) = self.received.pop_front().expect("nothing was received");
                self.reading = words.into();
                entry
            }
            _ if at == fifo(0) => self.reading.pop_front().expect("no word in the FIFO"),
            _ if at >= 0x1000 => panic!("reads the FIFO at {at:#x}"),
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == EVENTS => {
                self.events.get(&at).copied().unwrap_or(0)
            }
            _ => self.at(at),
        }
    }

    fn write(&mut self, at: u64, value: u32) {
        match at {
            GAHBCFG => {
                assert_eq!(value & DMA, 0, "turns DMA on");
                self.plain.insert(at, value);
            }
            GRSTCTL => {
                if value & CORE_RESET != 0 {
                    assert_eq!(self.at(GAHBCFG), 0, "resets it with DMA on");
                    *self = Device {
                        plain: HashMap::from([(GSNPSID, 0x4f54_280a)]),
                        stuck: self.stuck,
                        stays_host: self.stays_host,
                        no_nak: self.no_nak,
                        resets: self.resets + 1,
                        ..Device::default()
                    };
                }
                if value & FLUSH_TX != 0 && value & ALL_TX != 0 {
                    self.written.clear();
                } else if value & FLUSH_TX != 0 {
                    self.written.remove(&u64::from(value >> 6 & 0x1f));
                }
                if value & FLUSH_RX != 0 {
                    self.received.clear();
                    self.reading.clear();
                }
                self.plain.insert(at, value);
            }
            GINTSTS => self.happened &= !value,
            GRXSTSP | GSNPSID => panic!("writes {at:#x}"),
            _ if at >= 0x1000 => {
                let ep = at / 0x1000 - 1;
                assert_eq!(at, fifo(ep));
                assert_ne!(self.at(ep_in(ep)) & ENABLE, 0, "a word for no packet");
                let to = self.written.entry(ep).or_default();
                to.extend(value.to_le_bytes());
                let size = (self.plain[&(ep_in(ep) + SIZE)] & 0x7f) as usize;
                assert!(to.len() < size + 4, "a word too many for {ep}");
            }
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == EVENTS => {
                *self.events.entry(at).or_default() &= !value;
            }
            _ if (0x900..0xd00).contains(&at) && at & 0x1f == 0 => self.control(at, value),
            _ => {
                self.plain.insert(at, value);
            }
        }
    }

    /// An endpoint's control register.
    fn control(&mut self, at: u64, value: u32) {
        let was = self.at(at);
        let mut now = value & !(CLEAR_NAK | SET_NAK | DATA0 | DISABLE) | was & ENABLE;
        let events = self.events.entry(at + EVENTS).or_default();
        if value & SET_NAK != 0 && now & ENABLE != 0 && !self.no_nak {
            *events |= NAK_WORKS;
        }
        if value & CLEAR_NAK != 0 {
            *events &= !NAK_WORKS;
        }
        if value & DISABLE != 0 {
            now &= !ENABLE;
            *events |= DISABLED;
        }
        self.plain.insert(at, now);
    }
}

#[derive(Clone)]
pub struct Shared(pub Rc<RefCell<Device>>);

impl Registers for Shared {
    fn read(&self, at: u64) -> u32 {
        self.0.borrow_mut().read(at)
    }

    fn write(&self, at: u64, value: u32) {
        self.0.borrow_mut().write(at, value);
    }
}

/// The driver, and the computer that it is plugged into.
pub struct Bench<P> {
    pub serial: P,
    pub device: Rc<RefCell<Device>>,
}

fn words(octets: &[u8]) -> Vec<u32> {
    octets
        .chunks(4)
        .map(|c| {
            let mut word = [0; 4];
            word[..c.len()].copy_from_slice(c);
            u32::from_le_bytes(word)
        })
        .collect()
}

impl<P: Port> Bench<P> {
    pub fn new(device: Device, make: impl FnOnce(Serial<Shared>) -> P) -> Bench<P> {
        let device = Rc::new(RefCell::new(device));
        Bench {
            serial: make(Serial::new(Shared(device.clone()), PORTS)),
            device,
        }
    }

    pub fn start(&mut self) -> Result<(), Failed> {
        let device = self.device.clone();
        self.serial.start(&mut || device.borrow_mut().pauses += 1)
    }

    pub fn reset(&mut self) {
        self.device.borrow_mut().happened |= BUS_RESET | SPEED_KNOWN;
        self.poll();
    }

    /// As the interrupt has it called: as long as there is something.
    pub fn poll(&mut self) {
        while self.device.borrow_mut().read(GINTSTS) & (RECEIVED | BUS_RESET) != 0 {
            self.serial.poll().unwrap();
        }
        self.serial.poll().unwrap();
    }

    pub fn receive(&self, ep: u64, kind: u32, octets: &[u8]) {
        let entry = ep as u32 | (octets.len() as u32) << 4 | kind << 17;
        let mut d = self.device.borrow_mut();
        d.received.push_back((entry, words(octets)));
    }

    /// The controller takes a request always, and ends a stall with it.
    pub fn request(&mut self, setup: [u8; 8]) {
        self.receive(0, GOT_SETUP, &setup);
        self.receive(0, SETUP_DONE, &[]);
        let mut d = self.device.borrow_mut();
        for at in [ep_in(0), ep_out(0)] {
            let now = d.at(at) & !STALL;
            d.plain.insert(at, now);
        }
    }

    /// Sends a packet, if the driver lets one come.
    pub fn send(&mut self, ep: u64, octets: &[u8]) -> bool {
        let control = self.device.borrow().at(ep_out(ep));
        if control & STALL != 0 || control & ENABLE == 0 {
            return false;
        }
        let mut d = self.device.borrow_mut();
        d.plain.insert(ep_out(ep), control & !ENABLE);
        drop(d);
        self.receive(ep, GOT_DATA, octets);
        self.receive(ep, GOT_ALL, &[]);
        true
    }

    pub fn fetch(&mut self, ep: u64) -> Got {
        let mut d = self.device.borrow_mut();
        let control = d.at(ep_in(ep));
        if control & STALL != 0 {
            return Got::Stalled;
        }
        if control & ENABLE == 0 {
            return Got::Nothing;
        }
        let size = d.at(ep_in(ep) + SIZE);
        assert_eq!(size >> 19, 1, "one packet at a time");
        let len = (size & 0x7f) as usize;
        let mut packet = d.written.remove(&ep).unwrap_or_default();
        assert_eq!(packet.len(), len.next_multiple_of(4), "words of a packet");
        packet.truncate(len);
        d.plain.insert(ep_in(ep), control & !ENABLE);
        *d.events.entry(ep_in(ep) + EVENTS).or_default() |= DONE;
        Got::Packet(packet)
    }

    /// A request without data of the computer's, up to its end. `None` if it is
    /// refused.
    pub fn ask(&mut self, setup: [u8; 8]) -> Option<Vec<u8>> {
        self.request(setup);
        self.poll();
        let wanted = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
        let mut answer = Vec::new();
        while setup[0] & 0x80 != 0 && answer.len() < wanted {
            match self.fetch(0) {
                Got::Packet(p) => {
                    let last = p.len() < PACKET;
                    answer.extend(p);
                    self.poll();
                    if last {
                        break;
                    }
                }
                Got::Stalled => return None,
                Got::Nothing => panic!("no answer to {setup:x?}"),
            }
        }
        if setup[0] & 0x80 != 0 && wanted > 0 {
            assert!(self.send(0, &[]), "it doesn't take the end of {setup:x?}");
        } else {
            match self.fetch(0) {
                Got::Stalled => return None,
                got => assert_eq!(got, Got::Packet(vec![]), "{setup:x?}"),
            }
        }
        self.poll();
        Some(answer)
    }

    pub fn descriptor(&mut self, kind: u8, which: u8, len: u16) -> Option<Vec<u8>> {
        let [low, high] = len.to_le_bytes();
        self.ask([0x80, 6, which, kind, 0, 0, low, high])
    }

    /// What a computer does with a new device.
    pub fn enumerate(&mut self) {
        assert_eq!(self.descriptor(1, 0, 8).unwrap().len(), 8);
        self.ask([0, 5, 9, 0, 0, 0, 0, 0]).unwrap();
        let address = self.device.borrow().at(DCFG) & ADDRESS_BITS;
        assert_eq!(address, 9 << 4);
        assert_eq!(self.descriptor(1, 0, 18).unwrap().len(), 18);
        let head = self.descriptor(2, 0, 9).unwrap();
        let whole = u16::from_le_bytes([head[2], head[3]]);
        let len = self.descriptor(2, 0, whole).unwrap().len();
        assert_eq!(len, usize::from(whole));
        self.ask([0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(self.ask([0x80, 8, 0, 0, 0, 0, 1, 0]).unwrap(), [1]);
    }

    /// A program there opens a port, or closes it.
    pub fn open(&mut self, port: usize, yes: bool) {
        let control = 2 * port as u8;
        self.ask([0x21, 0x22, yes.into(), 0, control, 0, 0, 0])
            .unwrap();
        assert_eq!(self.serial.is_open(port), yes);
    }

    /// What the driver hands on of what was typed.
    pub fn typed(&mut self, port: usize) -> Option<Vec<u8>> {
        self.serial.typed(port)
    }

    /// Somebody types a packet, and the driver hands it on.
    pub fn hears(&mut self, port: usize, octets: &[u8]) {
        assert!(self.send(data_ep(port), octets));
        self.poll();
        assert_eq!(self.serial.typed(port), Some(octets.to_vec()));
    }

    /// The driver sends one packet, and the computer gets it.
    pub fn says(&mut self, port: usize, octets: &[u8]) {
        assert!(self.serial.has_room(port));
        assert_eq!(self.serial.send(port, octets), octets.len());
        assert_eq!(self.fetch(data_ep(port)), Got::Packet(octets.to_vec()));
        self.poll();
    }
}
