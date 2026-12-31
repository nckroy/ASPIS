// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The controller of the Raspberry Pi 4's USB-C port (`brcm,bcm2708-usb` in the
//! device tree) as one or two serial ports of the computer that it is plugged into.
//!
//! The controller is Synopsys's DWC2, version 2.80a, which has no public manual.
//! Its registers and the order of its start are from TinyUSB
//! (`src/portable/synopsys/dwc2`, MIT), which runs on this chip, and were tried
//! on a Raspberry Pi 400 on 2026-12-29. Only facts are from there, and no code. The serial port is a "CDC ACM" device
//! (USB CDC 1.2 and PSTN 1.2), for which every system has a driver.
//!
//! **It uses no DMA.** The processor copies each word to and from the
//! controller's FIFOs. The controller could reach all memory by itself, and
//! nothing on this board would hold it back: [`Serial::start`] turns that off
//! before it does anything else, and nothing here turns it on.
//!
//! **What the computer sends is not trusted.** It chooses every request, their
//! order, and how much it sends. An answer comes from the tables here and from
//! seven octets that it may set, a request that isn't known is refused, and one
//! [`Serial::poll`] looks at [`AT_ONCE`] packets at the most. What is typed comes a
//! packet at a time, and the next one is let in once [`Serial::typed`] took it.
//!
//! It runs at full speed, 12 Mbit/s, though the controller could do 480: a log
//! needs no more, and a device at high speed has more to describe.

use core::fmt;

use zeroize::Zeroize;

use crate::Registers;

pub const GOTGCTL: u64 = 0x000;
pub const GAHBCFG: u64 = 0x008;
pub const GUSBCFG: u64 = 0x00c;
pub const GRSTCTL: u64 = 0x010;
pub const GINTSTS: u64 = 0x014;
pub const GINTMSK: u64 = 0x018;
/// What is next in the receive FIFO. Reading takes it out.
pub const GRXSTSP: u64 = 0x020;
pub const GRXFSIZ: u64 = 0x024;
pub const GSNPSID: u64 = 0x040;
pub const DCFG: u64 = 0x800;
pub const DCTL: u64 = 0x804;
pub const DIEPMSK: u64 = 0x810;
pub const DOEPMSK: u64 = 0x814;
pub const DAINTMSK: u64 = 0x81c;
pub const PCGCCTL: u64 = 0xe00;

/// The size and place of the FIFO of an IN endpoint.
pub const fn tx_fifo(ep: u64) -> u64 {
    if ep == 0 { 0x028 } else { 0x100 + 4 * ep }
}
/// The control register of an endpoint towards the computer.
pub const fn ep_in(ep: u64) -> u64 {
    0x900 + 0x20 * ep
}
/// The same of one from the computer.
pub const fn ep_out(ep: u64) -> u64 {
    0xb00 + 0x20 * ep
}
/// From an endpoint's control register to what happened there, and to its size.
pub const EVENTS: u64 = 0x08;
pub const SIZE: u64 = 0x10;
/// Where an endpoint's FIFO is written, and the first where all is read.
pub const fn fifo(ep: u64) -> u64 {
    0x1000 * (ep + 1)
}

/// GAHBCFG: interrupts, and DMA.
pub const INTERRUPTS: u32 = 1;
pub const DMA: u32 = 1 << 5;
/// GINTSTS.
pub const HOST_MODE: u32 = 1;
pub const RECEIVED: u32 = 1 << 4;
pub const BUS_RESET: u32 = 1 << 12;
pub const SPEED_KNOWN: u32 = 1 << 13;
pub const IN_EVENT: u32 = 1 << 18;
/// GRSTCTL.
pub const CORE_RESET: u32 = 1;
pub const FLUSH_RX: u32 = 1 << 4;
pub const FLUSH_TX: u32 = 1 << 5;
pub const ALL_TX: u32 = 0x10 << 6;
pub const IDLE: u32 = 1 << 31;
/// GUSBCFG.
const DELAYS: u32 = 9 << 10 | 7;
const DELAY_BITS: u32 = 15 << 10 | 7;
const FORCE_HOST: u32 = 1 << 29;
pub const FORCE_DEVICE: u32 = 1 << 30;
/// PHYSEL, ULPI and the 16-bit interface: this chip's PHY is none of these.
const OTHER_PHYS: u32 = 1 << 6 | 1 << 4 | 1 << 3;
/// DCTL: off the bus.
pub const DISCONNECTED: u32 = 1 << 1;
/// DCFG.
const FULL_SPEED: u32 = 1;
const SPEED_BITS: u32 = 3;
const STALL_BAD_STATUS: u32 = 1 << 2;
const ADDRESS_AT: u32 = 4;
pub const ADDRESS_BITS: u32 = 0x7f << ADDRESS_AT;

/// An endpoint's control register.
pub const ACTIVE: u32 = 1 << 15;
const BULK: u32 = 2 << 18;
const INTERRUPT: u32 = 3 << 18;
pub const STALL: u32 = 1 << 21;
const FIFO_AT: u32 = 22;
pub const CLEAR_NAK: u32 = 1 << 26;
pub const SET_NAK: u32 = 1 << 27;
pub const DATA0: u32 = 1 << 28;
pub const DISABLE: u32 = 1 << 30;
pub const ENABLE: u32 = 1 << 31;
/// What happened at one.
pub const DONE: u32 = 1;
pub const DISABLED: u32 = 1 << 1;
pub const NAK_WORKS: u32 = 1 << 6;
/// Its size register.
pub const ONE_PACKET: u32 = 1 << 19;
pub const SETUPS: u32 = 3 << 29;

/// The kinds of what is in the receive FIFO, in bits 17 to 20 of GRXSTSP.
pub const GOT_DATA: u32 = 2;
pub const GOT_ALL: u32 = 3;
pub const SETUP_DONE: u32 = 4;
pub const GOT_SETUP: u32 = 6;

/// The longest packet.
pub const PACKET: usize = 64;
/// The longest that [`Serial::send`] takes. It is less than a full packet: after
/// one of those the computer waits for more before it hands on what it has.
pub const SENDS: usize = PACKET - 1;
/// The most ports.
pub const PORTS: usize = 2;
/// The endpoint of a port's data, both ways.
pub const fn data_ep(port: usize) -> u64 {
    2 * port as u64 + 1
}
/// The one that would tell of its modem lines, which never happens.
pub const fn notice_ep(port: usize) -> u64 {
    2 * port as u64 + 2
}

/// The most entries of the receive FIFO that one [`Serial::poll`] takes. The
/// interrupt stays on for the others.
pub const AT_ONCE: usize = 16;
/// How often a wait looks that has no pause: for what takes the controller some
/// of its own clocks.
pub const LOOKS: u32 = 10_000;
/// How many milliseconds a device may be off the bus before its next start, and
/// how long the controller takes to become a device: 25 ms, says TinyUSB.
pub const OFF_MS: u32 = 50;

/// `1209:0001`, which pid.codes sets aside for private tests: nothing that ships
/// may have it.
pub const TEST_ID: [u8; 4] = [0x09, 0x12, 0x01, 0x00];

#[rustfmt::skip]
static DEVICE: [u8; 18] = [
    18, 1, 0x00, 0x02,  // USB 2.0
    0xef, 2, 1, PACKET as u8, // functions that say themselves what they are
    TEST_ID[0], TEST_ID[1], TEST_ID[2], TEST_ID[3],
    0x00, 0x01, 1, 2, 3, 1, // version 1.0, its three texts, one configuration
];

const HEAD_LEN: usize = 9;
const FUNCTION_LEN: usize = 66;
const LONGEST_ANSWER: usize = HEAD_LEN + PORTS * FUNCTION_LEN;

/// The head of the description of a configuration with so many ports. What it
/// draws is USB-C's to settle, not this table's: it says that it has power of its
/// own.
#[rustfmt::skip]
const fn head(ports: usize) -> [u8; HEAD_LEN] {
    [9, 2, (HEAD_LEN + ports * FUNCTION_LEN) as u8, 0, 2 * ports as u8, 1, 0, 0xc0, 0]
}

/// The description of one port: two interfaces that belong together.
#[rustfmt::skip]
const fn function(port: usize) -> [u8; FUNCTION_LEN] {
    let (control, data) = (2 * port as u8, 2 * port as u8 + 1);
    let (data_ep, notice_ep) = (data_ep(port) as u8, notice_ep(port) as u8);
    [
        8, 11, control, 2, 2, 2, 0, 0,
        9, 4, control, 0, 1, 2, 2, 0, 0,  // control, of the kind ACM
        5, 0x24, 0, 0x20, 0x01,           // CDC 1.2
        5, 0x24, 1, 0, data,              // no calls
        4, 0x24, 2, 0x02,                 // it takes the line's settings and state
        5, 0x24, 6, control, data,
        7, 5, 0x80 | notice_ep, 3, 16, 0, 16,
        9, 4, data, 0, 2, 10, 0, 0, 0,
        7, 5, data_ep, 2, PACKET as u8, 0, 0,
        7, 5, 0x80 | data_ep, 2, PACKET as u8, 0, 0,
    ]
}

/// Its maker, its name and its number, by which the computer names the port.
const TEXTS: [&str; 3] = ["ASPIS", "ASPIS console", "aspis"];

/// Why the controller is of no use. A start may help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// GSNPSID isn't a DWC2's: another device, or one without power.
    Unknown(u32),
    /// It didn't do in time what the text says.
    Late(&'static str),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Unknown(id) => write!(f, "it says that it is {id:#x}, which is no DWC2"),
            Failed::Late(what) => write!(f, "it doesn't {what}"),
        }
    }
}

/// What the endpoint for requests is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    /// Nothing, or the last thing that a request takes.
    Nothing,
    /// It sends `answer[at..len]`.
    Answers { at: usize, len: usize },
    /// The settings of this port's line are to come.
    WantsLine(usize),
}

/// The serial ports of one cable.
#[derive(Debug)]
pub struct Serial<R> {
    registers: R,
    /// The last request.
    setup: [u32; 2],
    asked: Asked,
    answer: [u8; LONGEST_ANSWER],
    configured: bool,
    ports: [Port; PORTS],
    /// How many of them there are.
    count: usize,
}

/// One serial port.
#[derive(Clone, Copy, Debug)]
struct Port {
    /// The settings of the line, which nothing here heeds: 115200 8N1.
    line: [u8; 7],
    /// A program on the computer has the port open.
    open: bool,
    /// A packet of data is on its way.
    sending: bool,
    /// The last packet that was typed, and whether it waits to be taken.
    typed: Typed,
    waits: bool,
}

impl Port {
    const NEW: Port = Port {
        line: [0x00, 0xc2, 0x01, 0x00, 0, 0, 8],
        open: false,
        sending: false,
        typed: Typed::NONE,
        waits: false,
    };

    /// All but the line's settings is as at first.
    fn begin(&mut self) {
        self.typed.octets.zeroize();
        *self = Port {
            line: self.line,
            ..Port::NEW
        };
    }
}

/// A packet of what was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Typed {
    octets: [u8; PACKET],
    len: usize,
}

impl Typed {
    const NONE: Typed = Typed {
        octets: [0; PACKET],
        len: 0,
    };

    fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or(&self.octets)
    }

    /// Puts a word in its place, of `len` octets in all.
    fn put(&mut self, at: usize, word: u32, len: usize) {
        for (to, from) in self.octets.iter_mut().skip(at).zip(word.to_le_bytes()) {
            *to = from;
        }
        self.len = len.min(PACKET);
    }
}

impl<R: Registers> Serial<R> {
    /// Takes the controller as it is, for `ports` serial ports, of which there are
    /// [`PORTS`] at the most. [`Serial::start`] makes it ready.
    pub fn new(registers: R, ports: usize) -> Self {
        Serial {
            registers,
            setup: [0; 2],
            asked: Asked::Nothing,
            answer: [0; LONGEST_ANSWER],
            configured: false,
            ports: [Port::NEW; PORTS],
            count: ports.clamp(1, PORTS),
        }
    }

    /// The ports there are.
    fn all(&self) -> core::ops::Range<usize> {
        0..self.count
    }

    /// The port whose data this endpoint has.
    fn port_of(&self, ep: u64) -> Option<usize> {
        self.all().find(|&p| data_ep(p) == ep)
    }

    fn port(&mut self, port: usize) -> Option<&mut Port> {
        self.ports.get_mut(..self.count)?.get_mut(port)
    }

    fn get(&self, at: u64) -> u32 {
        self.registers.read(at)
    }

    fn set(&self, at: u64, value: u32) {
        self.registers.write(at, value);
    }

    /// Clears some bits and then sets some.
    fn change(&self, at: u64, clear: u32, set: u32) {
        self.set(at, self.get(at) & !clear | set);
    }

    /// Waits until `bits` of a register are `want`.
    fn until(&self, at: u64, bits: u32, want: u32, what: &'static str) -> Result<(), Failed> {
        for _ in 0..LOOKS {
            if self.get(at) & bits == want {
                return Ok(());
            }
        }
        Err(Failed::Late(what))
    }

    /// Starts the controller anew, whatever the firmware or the last run did with
    /// it, and goes on the bus. The computer sees a device leave and another come.
    /// `pause` takes a millisecond or longer.
    pub fn start(&mut self, mut pause: impl FnMut()) -> Result<(), Failed> {
        let id = self.get(GSNPSID);
        if id >> 16 != 0x4f54 {
            return Err(Failed::Unknown(id));
        }
        // No DMA and no interrupts, and off the bus.
        self.set(GAHBCFG, 0);
        self.set(GINTMSK, 0);
        self.change(DCTL, 0, DISCONNECTED);
        // Its clocks run.
        self.set(PCGCCTL, 0);
        self.change(GUSBCFG, OTHER_PHYS, 0);
        self.until(GRSTCTL, IDLE, IDLE, "come to rest")?;
        self.change(GRSTCTL, 0, CORE_RESET);
        self.until(GRSTCTL, CORE_RESET, 0, "end its reset")?;
        self.until(GRSTCTL, IDLE, IDLE, "come to rest after its reset")?;

        // The reset put all of it back.
        self.set(GAHBCFG, 0);
        self.change(DCTL, 0, DISCONNECTED);
        // A device, whatever the cable says.
        self.change(GUSBCFG, FORCE_HOST | DELAY_BITS, FORCE_DEVICE | DELAYS);
        for _ in 0..OFF_MS {
            pause();
        }
        if self.get(GINTSTS) & HOST_MODE != 0 {
            return Err(Failed::Late("become a device"));
        }
        self.change(DCFG, SPEED_BITS, STALL_BAD_STATUS | FULL_SPEED);
        // The cable's power is taken as given: this board runs on it.
        self.change(GOTGCTL, 1 << 4, 1 << 7 | 1 << 6);
        self.begin()?;
        self.set(DOEPMSK, 0);
        self.set(DIEPMSK, DONE);
        let data = self.all().fold(0, |bits, p| bits | 1 << data_ep(p));
        self.set(DAINTMSK, data | 1);
        self.set(GINTSTS, u32::MAX);
        self.set(GINTMSK, RECEIVED | BUS_RESET | SPEED_KNOWN | IN_EVENT);
        self.set(GAHBCFG, INTERRUPTS);
        self.change(DCTL, DISCONNECTED, 0);
        Ok(())
    }

    /// The computer resets the bus before it asks a device anything: all begins
    /// anew, at address 0.
    fn begin(&mut self) -> Result<(), Failed> {
        self.configured = false;
        self.ports.iter_mut().for_each(Port::begin);
        self.asked = Asked::Nothing;
        for ep in 0..=notice_ep(PORTS - 1) {
            self.change(ep_out(ep), 0, SET_NAK);
            if self.get(ep_in(ep)) & ENABLE != 0 {
                self.change(ep_in(ep), 0, SET_NAK | DISABLE);
            }
        }
        // The controller's 4080 words of memory: first what is received, then a
        // FIFO for each IN endpoint, as size and place.
        self.set(GRXFSIZ, 256);
        self.set(tx_fifo(0), 64 << 16 | 256);
        for port in 0..PORTS {
            let at = 320 + 272 * port as u32;
            self.set(tx_fifo(data_ep(port)), 256 << 16 | at);
            self.set(tx_fifo(notice_ep(port)), 16 << 16 | (at + 256));
        }
        self.set(GRSTCTL, FLUSH_TX | ALL_TX);
        self.until(GRSTCTL, FLUSH_TX, 0, "empty its transmit FIFOs")?;
        self.set(GRSTCTL, FLUSH_RX);
        self.until(GRSTCTL, FLUSH_RX, 0, "empty its receive FIFO")?;
        self.change(DCFG, ADDRESS_BITS, 0);
        self.set(ep_out(0) + SIZE, SETUPS);
        Ok(())
    }

    /// Sees to what happened since the last time, and answers the computer. Call it
    /// after each interrupt.
    pub fn poll(&mut self) -> Result<(), Failed> {
        let happened = self.get(GINTSTS);
        if happened & BUS_RESET != 0 {
            self.set(GINTSTS, BUS_RESET);
            self.begin()?;
        }
        if happened & SPEED_KNOWN != 0 {
            self.set(GINTSTS, SPEED_KNOWN);
        }
        for _ in 0..AT_ONCE {
            if self.get(GINTSTS) & RECEIVED == 0 {
                break;
            }
            self.receive()?;
        }
        if self.get(ep_in(0) + EVENTS) & DONE != 0 {
            self.set(ep_in(0) + EVENTS, DONE);
            self.answer_on();
        }
        for port in self.all() {
            let events = ep_in(data_ep(port)) + EVENTS;
            if self.get(events) & DONE != 0 {
                self.set(events, DONE);
                if let Some(p) = self.port(port) {
                    p.sending = false;
                }
            }
        }
        Ok(())
    }

    /// Whether a program on the computer has the port open.
    pub fn is_open(&self, port: usize) -> bool {
        self.ports.get(port).is_some_and(|p| p.open)
    }

    /// Hands `take` what was typed at the port since the last call, if anything was,
    /// clears it, and lets more come. Whether there was something. **Call it for
    /// each port after each [`Serial::poll`],** also when nobody wants it: the
    /// computer waits meanwhile, and a program there can't close the port.
    pub fn typed(&mut self, port: usize, take: impl FnOnce(&[u8])) -> bool {
        let Some(p) = self.port(port) else {
            return false;
        };
        if !core::mem::take(&mut p.waits) {
            return false;
        }
        take(p.typed.octets());
        p.typed.octets.zeroize();
        p.typed.len = 0;
        self.listen(data_ep(port));
        true
    }

    /// Whether [`Serial::send`] would take something now.
    pub fn has_room(&self, port: usize) -> bool {
        self.configured && self.ports.get(port).is_some_and(|p| p.open && !p.sending)
    }

    /// Sends the first [`SENDS`] octets, or what there is, and returns how many
    /// that were: none without [`Serial::has_room`].
    pub fn send(&mut self, port: usize, octets: &[u8]) -> usize {
        if !self.has_room(port) || octets.is_empty() {
            return 0;
        }
        let packet = octets.get(..SENDS).unwrap_or(octets);
        if let Some(p) = self.port(port) {
            p.sending = true;
        }
        self.put(data_ep(port), packet);
        packet.len()
    }

    /// One packet of at most [`PACKET`] octets.
    fn put(&self, ep: u64, packet: &[u8]) {
        self.set(ep_in(ep) + SIZE, ONE_PACKET | packet.len() as u32);
        self.change(ep_in(ep), 0, ENABLE | CLEAR_NAK);
        for four in packet.chunks(4) {
            let mut word = [0; 4];
            for (to, from) in word.iter_mut().zip(four) {
                *to = *from;
            }
            self.set(fifo(ep), u32::from_le_bytes(word));
        }
    }

    /// Lets one packet come.
    fn listen(&self, ep: u64) {
        let setups = if ep == 0 { SETUPS } else { 0 };
        self.set(ep_out(ep) + SIZE, setups | ONE_PACKET | PACKET as u32);
        self.change(ep_out(ep), 0, ENABLE | CLEAR_NAK);
    }

    /// Takes one entry out of the receive FIFO.
    fn receive(&mut self) -> Result<(), Failed> {
        let entry = self.get(GRXSTSP);
        let (ep, octets) = (u64::from(entry & 15), entry >> 4 & 0x7ff);
        match entry >> 17 & 15 {
            // If more than one comes, the last counts.
            GOT_SETUP => self.setup = [self.get(fifo(0)), self.get(fifo(0))],
            SETUP_DONE => {
                self.change(ep_out(0) + SIZE, 0, SETUPS);
                // That the request is there, in both of its bits.
                self.set(ep_out(0) + EVENTS, 1 << 3 | 1 << 15);
                self.obey()?;
            }
            GOT_DATA => {
                // What was typed may be a passphrase, so it goes straight to its place.
                let typed_at = self.port_of(ep);
                let mut got = Typed::NONE;
                for i in 0..octets.div_ceil(4) as usize {
                    let word = self.get(fifo(0));
                    let to = match typed_at.and_then(|p| self.port(p)) {
                        Some(p) => &mut p.typed,
                        None => &mut got,
                    };
                    to.put(4 * i, word, octets as usize);
                }
                if typed_at.is_none()
                    && ep == 0
                    && let Asked::WantsLine(port) = self.asked
                    && let Ok(line) = got.octets().try_into()
                    && let Some(p) = self.port(port)
                {
                    p.line = line;
                }
            }
            GOT_ALL if ep == 0 => {
                self.set(ep_out(0) + EVENTS, DONE);
                if matches!(self.asked, Asked::WantsLine(_)) {
                    self.accept();
                }
            }
            GOT_ALL => {
                let configured = self.configured;
                if let Some(port) = self.port_of(ep) {
                    self.set(ep_out(ep) + EVENTS, DONE);
                    if let Some(p) = self.port(port) {
                        p.waits = configured;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The answer's last packet has arrived: the next one, or an end.
    fn answer_on(&mut self) {
        let Asked::Answers { at, len } = self.asked else {
            return;
        };
        if at == len {
            // The computer says that it has all of it, with an empty packet.
            self.asked = Asked::Nothing;
            self.listen(0);
            return;
        }
        let end = len.min(at + PACKET);
        self.asked = Asked::Answers { at: end, len };
        self.put(0, self.answer.get(at..end).unwrap_or(&[]));
    }

    /// Answers with the octets, or as many as were asked for. None of the answers
    /// here ends with a full packet, after which an empty one would have to come.
    fn answer(&mut self, octets: &[u8]) {
        let wanted = (self.setup[1] >> 16) as usize;
        let mut len = 0;
        for (to, from) in self.answer.iter_mut().zip(octets).take(wanted) {
            *to = *from;
            len += 1;
        }
        self.asked = Asked::Answers { at: 0, len };
        if len == 0 {
            // Nothing was asked for, so there is only the end of it.
            self.asked = Asked::Nothing;
            return self.accept();
        }
        self.answer_on();
    }

    /// Done, and there is nothing to say.
    fn accept(&mut self) {
        self.asked = Asked::Nothing;
        self.put(0, &[]);
    }

    fn answer_text(&mut self, which: u32) -> bool {
        let mut out = [0; PACKET - 2];
        let mut len = 2;
        match which.checked_sub(1).map(|n| TEXTS.get(n as usize)) {
            // The languages: American English.
            None => {
                out[2] = 0x09;
                out[3] = 0x04;
                len = 4;
            }
            Some(Some(text)) => {
                let (units, _) = out.as_chunks_mut::<2>();
                for (to, from) in units.iter_mut().skip(1).zip(text.encode_utf16()) {
                    *to = from.to_le_bytes();
                    len += 2;
                }
            }
            Some(None) => return false,
        }
        out[0] = len as u8;
        out[1] = 3;
        self.answer(out.get(..len).unwrap_or(&[]));
        true
    }

    fn configure(&mut self, yes: bool) -> Result<(), Failed> {
        self.configured = yes;
        let active = |kind| if yes { kind | ACTIVE | DATA0 } else { 0 } | SET_NAK;
        let bulk = PACKET as u32 | BULK;
        let uses = |ep: u64| (ep as u32) << FIFO_AT;
        for port in self.all() {
            let (data, notice) = (data_ep(port), notice_ep(port));
            // It may choose the same one again, with a packet still on its way.
            self.drop_packet(data)?;
            if let Some(p) = self.port(port) {
                let open = p.open && yes;
                p.begin();
                p.open = open;
            }
            self.set(ep_in(data), active(bulk | uses(data)));
            self.set(ep_out(data), active(bulk));
            self.set(ep_in(notice), active(16 | INTERRUPT | uses(notice)));
            if yes {
                self.listen(data);
            }
        }
        Ok(())
    }

    /// Answers with the description of the configuration.
    fn answer_configuration(&mut self) {
        let mut out = [0; LONGEST_ANSWER];
        let functions = (0..PORTS)
            .flat_map(function)
            .take(self.count * FUNCTION_LEN);
        let mut len = 0;
        for (to, from) in out
            .iter_mut()
            .zip(head(self.count).into_iter().chain(functions))
        {
            *to = from;
            len += 1;
        }
        self.answer(out.get(..len).unwrap_or(&[]));
    }

    /// The port whose control interface a request names, if it is one.
    fn asked_port(&self, index: u32) -> Option<usize> {
        self.all().find(|&p| index == 2 * p as u32)
    }

    /// Takes back a packet that the computer didn't fetch, if there is one: the
    /// next would mix with it in the FIFO.
    fn drop_packet(&self, ep: u64) -> Result<(), Failed> {
        let (control, events) = (ep_in(ep), ep_in(ep) + EVENTS);
        if self.get(control) & ENABLE != 0 {
            self.change(control, 0, SET_NAK);
            self.until(events, NAK_WORKS, NAK_WORKS, "hold a packet")?;
            self.change(control, 0, DISABLE);
            self.until(events, DISABLED, DISABLED, "drop a packet")?;
            self.set(GRSTCTL, FLUSH_TX | (ep as u32) << 6);
            self.until(GRSTCTL, FLUSH_TX, 0, "empty a transmit FIFO")?;
        }
        self.set(events, DONE | DISABLED);
        Ok(())
    }

    /// Does what the computer asks of one port. Whether that is known.
    fn obey_port(&mut self, class: u32, port: usize) -> bool {
        let [first, second] = self.setup;
        let Some(line) = self.port(port).map(|p| p.line) else {
            return false;
        };
        match class {
            // SET_LINE_CODING.
            0x2021 => {
                let good = second >> 16 == line.len() as u32;
                if good {
                    self.asked = Asked::WantsLine(port);
                    self.listen(0);
                }
                good
            }
            // GET_LINE_CODING.
            0x21a1 => {
                self.answer(&line);
                true
            }
            // SET_CONTROL_LINE_STATE: bit 0 is DTR, "data terminal ready", which is
            // on while a program has the port open.
            _ => {
                let open = self.configured && first >> 16 & 1 != 0;
                if let Some(p) = self.port(port) {
                    p.open = open;
                }
                self.accept();
                true
            }
        }
    }

    /// Does what the computer asks, or refuses it with a stall, which its next
    /// request ends.
    fn obey(&mut self) -> Result<(), Failed> {
        // It ends the last one, whose answer may still wait.
        self.asked = Asked::Nothing;
        self.drop_packet(0)?;
        let [first, second] = self.setup;
        let (value, index) = (first >> 16, second & 0xffff);
        let done = match first & 0xffff {
            // GET_DESCRIPTOR.
            0x0680 => match value >> 8 {
                1 => {
                    self.answer(&DEVICE);
                    true
                }
                2 => {
                    self.answer_configuration();
                    true
                }
                3 => self.answer_text(value & 0xff),
                _ => false,
            },
            // SET_ADDRESS, which the controller heeds once the answer has gone.
            0x0500 => {
                self.change(DCFG, ADDRESS_BITS, (value & 0x7f) << ADDRESS_AT);
                self.accept();
                true
            }
            // SET_CONFIGURATION: the one there is, or none.
            0x0900 if value <= 1 => {
                self.configure(value == 1)?;
                self.accept();
                true
            }
            // GET_CONFIGURATION.
            0x0880 => {
                self.answer(&[self.configured.into()]);
                true
            }
            // GET_STATUS of the device, which has power of its own, of an
            // interface and of an endpoint.
            0x0080 => {
                self.answer(&[1, 0]);
                true
            }
            0x0081 | 0x0082 => {
                self.answer(&[0, 0]);
                true
            }
            // CLEAR_FEATURE of an endpoint, which begins with DATA0 again.
            0x0102 => {
                let ep = u64::from(index & 0x7f);
                let to_computer = index & 0x80 != 0;
                let known = self
                    .all()
                    .any(|p| ep == data_ep(p) || to_computer && ep == notice_ep(p));
                if self.configured && known {
                    let at = if to_computer { ep_in(ep) } else { ep_out(ep) };
                    self.change(at, STALL, DATA0);
                }
                self.accept();
                true
            }
            // GET_INTERFACE and SET_INTERFACE: each has one form.
            0x0a81 => {
                self.answer(&[0]);
                true
            }
            0x0b01 if value == 0 => {
                self.accept();
                true
            }
            // The line's settings and its state, of the port that `index` names.
            class @ (0x2021 | 0x21a1 | 0x2221) => match self.asked_port(index) {
                None => false,
                Some(port) => self.obey_port(class, port),
            },
            _ => false,
        };
        if !done {
            self.change(ep_in(0), 0, STALL);
            self.change(ep_out(0), 0, STALL);
        }
        Ok(())
    }
}

/// The longest line: a record's tag and its text, each octet of which may be a
/// line end that takes two, and what stands around them.
const LONGEST: usize = 72 + 16 + 2 + 2 * 1024 + 2;

/// One record as the serial port shows it, while it goes out in packets.
#[derive(Debug)]
pub struct Line {
    octets: [u8; LONGEST],
    at: usize,
    len: usize,
}

impl Default for Line {
    fn default() -> Self {
        Line::new()
    }
}

impl Line {
    pub const fn new() -> Line {
        Line {
            octets: [0; LONGEST],
            at: 0,
            len: 0,
        }
    }

    /// What is still to go.
    pub fn left(&self) -> &[u8] {
        self.octets.get(self.at..self.len).unwrap_or(&[])
    }

    /// `n` octets have gone.
    pub fn went(&mut self, n: usize) {
        self.at = self.len.min(self.at.saturating_add(n));
    }

    /// Nothing is to go any more.
    pub fn clear(&mut self) {
        (self.at, self.len) = (0, 0);
    }

    /// Adds a record, as the kernel writes it on its own serial port. `lost` says
    /// that others before it were overwritten.
    pub fn record(&mut self, lost: bool, tag: &str, text: &str) {
        if lost {
            self.push("usb-console: lines were lost here\n");
        }
        for part in [tag, ": ", text, "\n"] {
            self.push(part);
        }
    }

    /// Adds a text, of which what has no room is dropped.
    pub fn push(&mut self, text: &str) {
        for &octet in text.as_bytes() {
            if octet == b'\n' {
                self.octet(b'\r');
            }
            self.octet(octet);
        }
    }

    fn octet(&mut self, octet: u8) {
        if let Some(to) = self.octets.get_mut(self.len) {
            *to = octet;
            self.len += 1;
        }
    }
}
