// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The USB port's target: `usb-requests`, for `aspis_driver::usb_serial`, by which
//! a Raspberry Pi 4 is a serial port of the computer that powers it (ADR 0068,
//! rules 1, 4 and 5: whoever has the other end of the cable sends what they like).
//!
//! **An input** is a script of up to [`STEPS`] steps. What it lacks at its end
//! reads as 0. A step's first octet has what is done in its low three bits
//! ([`op`]), and with [`LATER`] the driver doesn't look yet, so that things pile up.
//!
//! | Step | Octets after it | What |
//! |---|---|---|
//! | [`op::REQUEST`] | 8 | A request, as it is on the cable, whose answer nobody fetches |
//! | [`op::ASK`] | 8 | A request up to its end, whose answer is checked |
//! | [`op::FETCH`] | 1 | A packet is fetched: of an answer, or if the octet is odd, of what a port says: the second's with bit 1 |
//! | [`op::PACKET`] | 2 | A packet is sent: for a request, or with bit 7 as what is typed. The low bits are its length, modulo 65, and past that it is typed at the second port. The second octet fills it |
//! | [`op::SAY`] | 1 | The driver is given so many octets to send: at the second port from 128 on |
//! | [`op::RESET`] | 0 | The bus is reset |
//! | others | 0 | The driver looks |
//!
//! **Only the computer lies.** The controller is a part of the chip, and does as
//! the model of the crate's own tests has it (`crates/driver/tests/usb`).
//!
//! **What is checked:**
//!
//! - all that the model watches: no DMA, no word too many or too few in a FIFO, no
//!   packet on top of another;
//! - the driver never gives up, since a computer can't make an honest controller
//!   fail;
//! - whether the port is open, whether it takes more, the address and the answers
//!   are what a second reader, [`Known`], says, written from the standards (USB 2.0,
//!   chapter 9; PSTN 1.2, 6.3);
//! - what is typed arrives as it was sent, a packet at a time, or not at all if the
//!   bus was reset, the configuration chosen again or none chosen, and the lines made
//!   of it are of printable ASCII and no longer than the boot monitor takes;
//! - each packet of the log arrives as it was given, once, or not at all if the bus
//!   was reset or the configuration chosen again;
//! - after all of it a computer finds the port, opens it, gets what is said, and
//!   types.

use std::collections::BTreeSet;

use aspis_boot::command::MAX_LINE;
use aspis_driver::typing::Screen;
use aspis_driver::usb_serial::{ADDRESS_BITS, DCFG, PACKET, PORTS, SENDS, Serial, data_ep};

#[path = "../../../crates/driver/tests/usb/mod.rs"]
pub mod model;

use model::{Bench, Device, Got, Port, Shared};

/// The most steps of a script.
pub const STEPS: usize = 64;
/// The longest input that is read in full.
pub const INPUT_MAX: usize = STEPS * 9;

/// The driver doesn't look after this step.
pub const LATER: u8 = 0x80;

/// What a step does.
pub mod op {
    pub const REQUEST: u8 = 0;
    pub const ASK: u8 = 1;
    pub const FETCH: u8 = 2;
    pub const PACKET: u8 = 3;
    pub const SAY: u8 = 4;
    pub const RESET: u8 = 5;
    pub const LOOK: u8 = 6;
}

/// The kinds `usb-requests` reaches.
pub const USB_KINDS: &[&str] = &[
    "answered", "refused", "line-set", "opened", "closed", "typed", "entered", "arrived",
    "dropped", "reset",
];

/// The requests that are known, by their first two octets.
mod request {
    pub const STATUS: [u8; 2] = [0x80, 0];
    pub const INTERFACE_STATUS: [u8; 2] = [0x81, 0];
    pub const ENDPOINT_STATUS: [u8; 2] = [0x82, 0];
    pub const CLEAR_ENDPOINT: [u8; 2] = [2, 1];
    pub const ADDRESS: [u8; 2] = [0, 5];
    pub const DESCRIPTOR: [u8; 2] = [0x80, 6];
    pub const CONFIGURATION: [u8; 2] = [0x80, 8];
    pub const CONFIGURE: [u8; 2] = [0, 9];
    pub const FORM: [u8; 2] = [0x81, 10];
    pub const SET_FORM: [u8; 2] = [1, 11];
    pub const SET_LINE: [u8; 2] = [0x21, 0x20];
    pub const LINE: [u8; 2] = [0xa1, 0x21];
    pub const LINE_STATE: [u8; 2] = [0x21, 0x22];
}

fn kind(setup: [u8; 8]) -> [u8; 2] {
    [setup[0], setup[1]]
}

fn value(setup: [u8; 8]) -> u16 {
    u16::from_le_bytes([setup[2], setup[3]])
}

fn length(setup: [u8; 8]) -> usize {
    u16::from_le_bytes([setup[6], setup[7]]).into()
}

/// The port that a request to an interface is for: its first interface is that of
/// its settings.
fn port(setup: [u8; 8]) -> Option<usize> {
    let index = usize::from(u16::from_le_bytes([setup[4], setup[5]]));
    (0..PORTS).find(|p| 2 * p == index)
}

/// Whether the request is one with data of the computer's that is taken.
fn sets_line(setup: [u8; 8]) -> bool {
    kind(setup) == request::SET_LINE && length(setup) == 7 && port(setup).is_some()
}

/// What was sent, and the driver hasn't looked at.
enum Sent {
    Request([u8; 8]),
    Data(Vec<u8>),
    Typed(usize, Vec<u8>),
}

/// What the port must be, by what was sent to it.
struct Known {
    configured: bool,
    address: u8,
    /// The port whose line's settings are to come.
    wants_line: Option<usize>,
    ports: [KnownPort; PORTS],
    /// The descriptions, by their kind and number: what a computer that asks
    /// nothing else gets.
    texts: Vec<((u8, u8), Vec<u8>)>,
}

/// What one of the ports must be.
struct KnownPort {
    open: bool,
    line: [u8; 7],
    /// The packet that is on its way to the computer.
    said: Option<Vec<u8>>,
    /// What was typed, and the driver hasn't handed on.
    typed: Option<Vec<u8>>,
    /// What makes lines of it.
    screen: Screen,
}

impl KnownPort {
    fn new() -> KnownPort {
        KnownPort {
            open: false,
            line: [0x00, 0xc2, 0x01, 0x00, 0, 0, 8],
            said: None,
            typed: None,
            screen: Screen::new(),
        }
    }
}

impl Known {
    fn reset(&mut self) {
        self.configured = false;
        self.address = 0;
        self.wants_line = None;
        for p in &mut self.ports {
            (p.open, p.said, p.typed) = (false, None, None);
        }
    }

    /// What a request does.
    fn heeds(&mut self, sent: Sent, kinds: &mut BTreeSet<&'static str>) {
        let setup = match sent {
            Sent::Request(setup) => setup,
            Sent::Typed(port, octets) => {
                // Without a configuration nobody may use the endpoint (USB 2.0, 5.3.1).
                // The model lets the packet through all the same.
                self.ports[port].typed = self.configured.then_some(octets);
                return;
            }
            Sent::Data(octets) => {
                if let Some(port) = self.wants_line.take()
                    && let Ok(line) = octets.try_into()
                {
                    self.ports[port].line = line;
                    kinds.insert("line-set");
                }
                return;
            }
        };
        self.wants_line = port(setup).filter(|_| sets_line(setup));
        match (kind(setup), value(setup)) {
            (request::ADDRESS, address) => self.address = address as u8 & 0x7f,
            (request::CONFIGURE, to @ (0 | 1)) => {
                self.configured = to == 1;
                for p in &mut self.ports {
                    p.open &= self.configured;
                    p.typed = None;
                    if p.said.take().is_some() {
                        kinds.insert("dropped");
                    }
                }
            }
            (request::LINE_STATE, state) => {
                let Some(p) = port(setup).map(|p| &mut self.ports[p]) else {
                    return;
                };
                let open = self.configured && state & 1 == 1;
                if open != p.open {
                    kinds.insert(if open { "opened" } else { "closed" });
                }
                p.open = open;
            }
            _ => {}
        }
    }

    /// The answer to a request that was heeded, or `None` if it is refused.
    fn answers(&self, setup: [u8; 8]) -> Option<Vec<u8>> {
        let value = value(setup);
        let mut answer = match kind(setup) {
            request::STATUS => vec![1, 0],
            request::INTERFACE_STATUS | request::ENDPOINT_STATUS => vec![0, 0],
            request::DESCRIPTOR => {
                let [which, what] = value.to_le_bytes();
                // The device and the configuration are the only ones.
                let which = if what == 3 { which } else { 0 };
                let mut texts = self.texts.iter();
                texts.find(|t| t.0 == (what, which))?.1.clone()
            }
            request::CONFIGURATION => vec![self.configured.into()],
            request::FORM => vec![0],
            request::LINE => self.ports[port(setup)?].line.to_vec(),
            request::LINE_STATE => port(setup).map(|_| vec![])?,
            request::CLEAR_ENDPOINT | request::ADDRESS => vec![],
            request::CONFIGURE if value <= 1 => vec![],
            request::SET_FORM if value == 0 => vec![],
            _ => return None,
        };
        answer.truncate(length(setup));
        Some(answer)
    }
}

/// The input, from the front, with zeros after its end.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (now, rest) = self.0.split_at(N.min(self.0.len()));
        self.0 = rest;
        let mut octets = [0; N];
        octets[..now.len()].copy_from_slice(now);
        octets
    }
}

/// The driver looks, and then is as it must be.
fn look<P: Port>(
    bench: &mut Bench<P>,
    known: &mut Known,
    sent: &mut Vec<Sent>,
    kinds: &mut BTreeSet<&'static str>,
) {
    bench.poll();
    for s in sent.drain(..) {
        known.heeds(s, kinds);
    }
    let address = bench.device.borrow().at(DCFG) & ADDRESS_BITS;
    assert_eq!(address >> 4, u32::from(known.address), "address");
    for (n, port) in known.ports.iter_mut().enumerate() {
        assert_eq!(bench.serial.is_open(n), port.open, "open: {n}");
        let room = port.open && port.said.is_none();
        assert_eq!(bench.serial.has_room(n), room, "room: {n}");
        let typed = bench.serial.typed(n);
        assert_eq!(typed, port.typed.take(), "typed: {n}");
        port.screen.typed(&typed.unwrap_or_default(), |line| {
            let printable = line.iter().all(|c| matches!(c, b' '..=b'~'));
            assert!(printable && line.len() <= MAX_LINE, "a line: {line:x?}");
            kinds.insert("entered");
        });
    }
}

/// Runs a script with a driver, and returns the kinds that it reached.
pub fn run<P: Port>(data: &[u8], make: impl FnOnce(Serial<Shared>) -> P) -> Vec<&'static str> {
    let mut kinds = BTreeSet::new();
    let mut bench = Bench::new(Device::new(), make);
    bench.start().expect("an honest controller starts");
    bench.reset();
    let texts = [(1, 0), (2, 0), (3, 0), (3, 1), (3, 2), (3, 3)];
    let mut known = Known {
        configured: false,
        address: 0,
        wants_line: None,
        ports: [KnownPort::new(), KnownPort::new()],
        texts: texts
            .map(|(what, which)| {
                let text = bench.descriptor(what, which, u16::MAX);
                ((what, which), text.expect("a description"))
            })
            .into(),
    };
    let mut sent = Vec::new();
    let mut input = Reader(data);
    for _ in 0..STEPS {
        if input.0.is_empty() {
            break;
        }
        let [what] = input.take();
        match what & 7 {
            op::REQUEST => {
                let setup = input.take();
                bench.request(setup);
                sent.push(Sent::Request(setup));
            }
            op::ASK => {
                let setup = input.take();
                look(&mut bench, &mut known, &mut sent, &mut kinds);
                known.heeds(Sent::Request(setup), &mut kinds);
                if sets_line(setup) {
                    // Its end comes after the data, which is another step.
                    bench.request(setup);
                } else {
                    let answer = bench.ask(setup);
                    assert_eq!(answer, known.answers(setup), "{setup:x?}");
                    kinds.insert(if answer.is_some() {
                        "answered"
                    } else {
                        "refused"
                    });
                }
            }
            op::FETCH => {
                let [from] = input.take();
                let log = from & 1 == 1;
                let port = usize::from(from >> 1 & 1);
                let said = &mut known.ports[port].said;
                match bench.fetch(if log { data_ep(port) } else { 0 }) {
                    Got::Packet(p) if log => {
                        assert_eq!(Some(p), said.take(), "what is said");
                        kinds.insert("arrived");
                    }
                    Got::Packet(p) => assert!(p.len() <= PACKET),
                    Got::Nothing if log => assert_eq!(*said, None, "a packet is lost"),
                    _ => {}
                }
            }
            op::PACKET => {
                let [how, fill] = input.take();
                let octets = vec![fill; usize::from(how & 0x7f) % (PACKET + 1)];
                if how & 0x80 == 0 {
                    if bench.send(0, &octets) {
                        sent.push(Sent::Data(octets));
                    }
                } else if let port = usize::from(usize::from(how & 0x7f) > PACKET)
                    && bench.send(data_ep(port), &octets)
                {
                    sent.push(Sent::Typed(port, octets));
                    kinds.insert("typed");
                }
            }
            op::SAY => {
                let [len] = input.take();
                let octets: Vec<u8> = (0..len).collect();
                look(&mut bench, &mut known, &mut sent, &mut kinds);
                let n = usize::from(len >> 7);
                let went = bench.serial.send(n, &octets);
                let port = &mut known.ports[n];
                let fits = if port.open && port.said.is_none() {
                    octets.len().min(SENDS)
                } else {
                    0
                };
                assert_eq!(went, fits, "what the port takes");
                if went > 0 {
                    port.said = Some(octets[..went].to_vec());
                }
            }
            op::RESET => {
                // What was sent before it, and nobody looked at, is gone.
                sent.clear();
                bench.reset();
                known.reset();
                kinds.insert("reset");
            }
            _ => {}
        }
        if what & LATER == 0 {
            look(&mut bench, &mut known, &mut sent, &mut kinds);
        }
    }
    bench.reset();
    bench.enumerate();
    for port in 0..PORTS {
        bench.open(port, true);
        bench.says(port, b"still there");
        bench.hears(port, b"help");
    }
    kinds.into_iter().collect()
}

/// The `usb-requests` entry.
pub fn requests(data: &[u8]) {
    run(data, |serial| serial);
}

/// The kinds that an input reaches.
pub fn requests_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data, |serial| serial)
}

/// A step with a request.
pub fn asks(what: u8, setup: [u8; 8]) -> Vec<u8> {
    let mut step = vec![what];
    step.extend(setup);
    step
}

/// The seeds: a computer that does as it should, and scripts by what they do.
pub fn requests_seeds() -> Vec<(String, Vec<u8>)> {
    let ask = |setup| asks(op::ASK, setup);
    let configure = |to| ask([0, 9, to, 0, 0, 0, 0, 0]);
    let line_state = |state| ask([0x21, 0x22, state, 0, 0, 0, 0, 0]);
    let whole = [0x80, 6, 0, 2, 0, 0, 0xff, 0];
    let open = || [configure(1), line_state(1)].concat();
    let say = |len| vec![op::SAY, len, op::FETCH, 1];
    let set_line = |len| {
        let mut s = ask([0x21, 0x20, 0, 0, 0, 0, 7, 0]);
        s.extend([op::PACKET, len, 9, op::FETCH, 0]);
        s.extend(ask([0xa1, 0x21, 0, 0, 0, 0, 7, 0]));
        s
    };
    let seeds: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("nothing", vec![vec![op::LOOK]]),
        (
            "honest",
            vec![
                ask([0x80, 6, 0, 1, 0, 0, 18, 0]),
                ask([0, 5, 9, 0, 0, 0, 0, 0]),
                ask(whole),
                ask([0x80, 6, 2, 3, 9, 4, 0xff, 0]),
                open(),
                say(20),
                say(100),
                line_state(0),
            ],
        ),
        ("high-speed", vec![ask([0x80, 6, 0, 6, 0, 0, 10, 0])]),
        ("no-such-text", vec![ask([0x80, 6, 4, 3, 0, 0, 0xff, 0])]),
        ("no-length", vec![ask([0x80, 6, 0, 1, 0, 0, 0, 0])]),
        ("no-such-configuration", vec![configure(2)]),
        (
            "statuses",
            vec![
                ask([0x80, 0, 0, 0, 0, 0, 2, 0]),
                ask([0x81, 0, 0, 0, 1, 0, 2, 0]),
                ask([0x82, 0, 0, 0, 0x81, 0, 2, 0]),
                ask([0x81, 10, 0, 0, 1, 0, 1, 0]),
                ask([1, 11, 0, 0, 1, 0, 0, 0]),
            ],
        ),
        ("line", vec![set_line(7)]),
        ("line-short", vec![set_line(3)]),
        ("line-long", vec![set_line(64)]),
        (
            "line-other-length",
            vec![ask([0x21, 0x20, 0, 0, 0, 0, 8, 0])],
        ),
        ("open-too-early", vec![line_state(1), configure(1)]),
        // An answer of two packets, of which one is fetched, or none.
        (
            "half-an-answer",
            vec![
                asks(op::REQUEST, whole),
                vec![op::FETCH, 0],
                ask([0x80, 8, 0, 0, 0, 0, 1, 0]),
            ],
        ),
        ("no-answer", vec![asks(op::REQUEST, whole), ask(whole)]),
        // Requests that pile up, and packets in between.
        (
            "piles-up",
            vec![
                [asks(op::REQUEST | LATER, whole)].concat().repeat(12),
                vec![op::PACKET | LATER, 7, 1, op::LOOK],
            ],
        ),
        // A packet on its way when the configuration is chosen again, when the
        // port is closed, and when the bus is reset.
        (
            "configured-again",
            vec![open(), vec![op::SAY, 60], configure(1), say(5)],
        ),
        (
            "closed-with-a-packet",
            vec![open(), vec![op::SAY, 60], line_state(0), vec![op::FETCH, 1]],
        ),
        (
            "reset-with-a-packet",
            vec![open(), vec![op::SAY, 60, op::RESET], open(), say(5)],
        ),
        (
            "reset-with-a-request",
            vec![
                asks(op::REQUEST | LATER, [0, 5, 7, 0, 0, 0, 0, 0]),
                vec![op::RESET],
            ],
        ),
        (
            "types",
            vec![
                open(),
                vec![op::PACKET, 0x80 | 64, b'x', op::PACKET, 0x80, 0],
            ],
        ),
        (
            "enters",
            vec![
                open(),
                [op::PACKET, 0x80 | 64, b'x'].repeat(2),
                vec![op::PACKET, 0x80 | 2, b'\r', op::PACKET, 0x80 | 3, 0x1b],
            ],
        ),
        // The second port alone, and then both.
        (
            "second-port",
            vec![
                configure(1),
                ask([0x21, 0x22, 1, 0, 2, 0, 0, 0]),
                vec![op::SAY, 200, op::FETCH, 3, op::PACKET, 0x80 | 70, b'x'],
                line_state(1),
                vec![op::SAY, 9, op::SAY, 137, op::FETCH, 3, op::FETCH, 1],
            ],
        ),
        // The configuration is chosen again behind what is typed.
        (
            "types-and-configures",
            vec![
                open(),
                vec![op::PACKET | LATER, 0x80 | 9, b'x'],
                configure(1),
                vec![op::PACKET, 0x80 | 5, b'y'],
            ],
        ),
        (
            "clears-a-halt",
            vec![
                open(),
                vec![op::SAY, 9],
                ask([2, 1, 0, 0, 0x81, 0, 0, 0]),
                ask([2, 1, 0, 0, 1, 0, 0, 0]),
                vec![op::FETCH, 1],
            ],
        ),
    ];
    let named = |(name, steps): (&str, Vec<Vec<u8>>)| (name.to_string(), steps.concat());
    seeds.into_iter().map(named).collect()
}
