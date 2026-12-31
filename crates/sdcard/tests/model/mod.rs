// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! A model of the Raspberry Pi 4's controller with a card in it, which starts and
//! answers as a card of 128 GB did in a Raspberry Pi 400 on 2026-12-28, and which
//! goes silent, refuses, fails or lies when a test says so. `aspis-driver`'s tests
//! and the fuzz target `sdcard-answers` take it from here too.
//!
//! **It holds the crate to the rules of controller and card,** and panics if one is
//! broken: no DMA, no command while the line is busy, none that the card's place in
//! its life doesn't allow, no faster clock than it said it takes. A card that lies
//! is held to what it said: its place, its address and its size are what its
//! answers gave.

use std::collections::{BTreeMap, VecDeque};

use aspis_sdcard::register::*;
use aspis_sdcard::{Host, RESET, RESET_PARTS, SECTOR, status};

pub type Sector = [u8; SECTOR];

pub const SECTORS: u64 = 250_347_520;
pub const ADDRESS: u32 = 0xaaaa_0000;
pub const IDENTITY: [u8; 15] = *b"\x1bSMGD2S5\x30\x12\x34\x56\x78\x01\x9a";

/// What goes wrong with a command, or with one of its blocks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// The card doesn't answer.
    NoAnswer,
    /// The controller sees this.
    Status(u32),
    /// Nothing ever comes.
    Silent,
    /// The card's state has these bits.
    State(u32),
}

/// What a card does that an honest one doesn't, at one command.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Lie {
    /// These bits of this word of the answer are changed, of four.
    Answer(usize, u32),
    /// It fails, at the command or at one of its blocks. The one after the last is
    /// the transfer's end.
    Fault(Option<u32>, Fault),
    /// It keeps the line for data busy for so many microseconds.
    Holds(u64),
    /// Each block, and the transfer's end, comes so many microseconds later.
    Slow(u64),
    /// These bits of this word are changed in each block that it sends.
    Data(usize, u32),
    /// It is taken out before the command, or put in again.
    Gone(bool),
    /// These bits of its answer to the command that ends the transfer are changed.
    Ends(u32),
}

/// What the controller waits to say, and when.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub at: u64,
    pub bits: u32,
}

pub struct Model {
    /// In nanoseconds.
    pub now: u64,
    /// How long a look at the clock takes. The crate's short waits are nothing but
    /// such looks, so a longer one makes a run faster.
    pub look_ns: u64,
    pub registers: BTreeMap<u32, u32>,
    pub written_at: BTreeMap<u32, u64>,
    pub status: u32,
    pub events: VecDeque<Event>,
    /// Whether there is a card, and what it is like.
    pub present: bool,
    pub identity: [u8; 15],
    pub knows_voltage: bool,
    pub large: bool,
    pub format: u8,
    pub fast: bool,
    pub switches: bool,
    pub locked: bool,
    pub protected: bool,
    pub ready_after_us: u64,
    /// Where it is in its life (PLS 4.1), and what it was told.
    pub place: u32,
    pub started_at: Option<u64>,
    pub announced: bool,
    pub high_speed: bool,
    pub kept: BTreeMap<u64, Sector>,
    /// It is busy with what was written until then.
    pub busy_until: u64,
    pub busy_us: u64,
    /// The transfer under way: from where, blocks left, and whether it reads.
    pub data: Option<(u64, u32, bool)>,
    /// A failure leaves the controller busy until its parts are reset.
    pub stuck: bool,
    pub said: VecDeque<u32>,
    pub taken: Vec<u8>,
    /// What goes wrong: the command's number, the block's or none, and how.
    pub fault: Option<(u32, Option<u32>, Fault)>,
    /// The lies, each at the command after so many others.
    pub lies: Vec<(usize, Lie)>,
    /// Those of the command under way.
    pub now_lies: Vec<Lie>,
    /// The line for data is busy until then.
    pub held_until: u64,
    /// What the last answer to each command was, and what is known of the card by
    /// them: its address and its sectors.
    pub told: BTreeMap<u32, [u32; 4]>,
    pub address: u32,
    pub sectors: u64,
    pub commands: Vec<u32>,
    /// The transfers of sectors: the command, the first sector and how many.
    pub moved: Vec<(u32, u64, u32)>,
    /// The sectors that it sent, as it sent them.
    pub sent: Vec<Sector>,
    pub waits: u32,
}

impl Model {
    pub fn new() -> Model {
        Model {
            now: 5_000_000_000,
            look_ns: 50,
            registers: BTreeMap::from([(CAPABILITIES, 0x45ee_6432)]),
            written_at: BTreeMap::new(),
            // As the bootloader may leave it.
            status: 0x1_8000,
            events: VecDeque::new(),
            present: true,
            identity: IDENTITY,
            knows_voltage: true,
            large: true,
            format: 0x40,
            fast: true,
            switches: true,
            locked: false,
            protected: false,
            ready_after_us: 171_000,
            place: 4,
            started_at: None,
            announced: false,
            high_speed: false,
            kept: BTreeMap::new(),
            busy_until: 0,
            busy_us: 2_500,
            data: None,
            stuck: false,
            said: VecDeque::new(),
            taken: Vec::new(),
            fault: None,
            lies: Vec::new(),
            now_lies: Vec::new(),
            held_until: 0,
            told: BTreeMap::new(),
            address: ADDRESS,
            sectors: 0,
            commands: Vec::new(),
            moved: Vec::new(),
            sent: Vec::new(),
            waits: 0,
        }
    }

    fn register(&self, at: u32) -> u32 {
        self.registers.get(&at).copied().unwrap_or(0)
    }

    /// The card's clock, if it has one.
    pub fn hz(&self) -> Option<u64> {
        let c = self.register(CLOCK);
        let half = u64::from(c >> 8 & 0xff | (c >> 6 & 3) << 8);
        (c & 5 == 5).then(|| 100_000_000 / (2 * half).max(1))
    }

    fn pass(&mut self, ns: u64) {
        self.now += ns;
        while let Some(e) = self.events.front().copied()
            && e.at <= self.now
        {
            self.events.pop_front();
            self.status |= e.bits;
            self.stuck |= e.bits & status::FAILED != 0;
        }
    }

    fn later(&mut self, us: u64, bits: u32) {
        let last = self.events.back().map_or(self.now, |e| e.at);
        let at = last.max(self.now) + us * 1_000;
        self.events.push_back(Event { at, bits });
    }

    /// The fault for this command, or this block of it, once.
    fn fault(&mut self, index: u32, block: Option<u32>) -> Option<Fault> {
        let (i, b, f) = self.fault?;
        ((i, b) == (index, block)).then(|| {
            self.fault = None;
            f
        })
    }

    /// Takes up the lies that are for this command.
    fn lie(&mut self, index: u32) {
        let nth = self.commands.len();
        let now = self.lies.iter().filter(|(n, _)| *n == nth);
        self.now_lies = now.map(|(_, lie)| *lie).collect();
        for lie in &self.now_lies {
            match *lie {
                Lie::Fault(block, fault) => self.fault = Some((index, block, fault)),
                Lie::Gone(gone) => self.present = !gone,
                _ => {}
            }
        }
    }

    /// How much later the blocks of this command come, in microseconds.
    fn slow(&self) -> u64 {
        let slow = self.now_lies.iter().map(|l| match l {
            Lie::Slow(us) => *us,
            _ => 0,
        });
        slow.sum()
    }

    /// Puts a block where the controller gives it out, and gives what it became.
    fn send(&mut self, octets: &[u8]) -> Vec<u8> {
        let words = octets.as_chunks::<4>().0.iter();
        let mut words: Vec<_> = words.map(|w| u32::from_le_bytes(*w)).collect();
        for lie in &self.now_lies {
            if let Lie::Data(n, bits) = *lie {
                let n = n % words.len();
                words[n] ^= bits;
            }
        }
        self.said.extend(&words);
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    /// Answers the last command, and gives what the answer became.
    fn answer(&mut self, mut words: [u32; 4]) -> [u32; 4] {
        let mut held = 0;
        for lie in &self.now_lies {
            match *lie {
                Lie::Answer(n, bits) => words[n % 4] ^= bits,
                Lie::Holds(us) => held += us,
                _ => {}
            }
        }
        for (n, w) in words.into_iter().enumerate() {
            self.registers.insert(ANSWER + 4 * n as u32, w);
        }
        self.held_until = self.now + held * 1_000;
        self.told.insert(*self.commands.last().unwrap(), words);
        self.later(5, status::ANSWERED);
        words
    }

    fn long(&mut self, octets: [u8; 15]) -> [u32; 4] {
        let mut all = [0xee; 16];
        all[1..].copy_from_slice(&octets);
        let mut w = all
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_be_bytes(*w));
        let [d, c, b, a] = [(); 4].map(|()| w.next().unwrap());
        self.answer([a, b, c, d])
    }

    /// The controller ended the transfer before the sector `at`, by a command of its
    /// own, whose answer is the last word (CMD12). The card's place is still
    /// "sending" or "receiving", as on a Raspberry Pi 400 on 2026-12-30. One that is
    /// read to its end says that it was asked for more (PLS 4.3.3).
    fn ended(&mut self, at: u64, reads: bool) {
        let mut state = if reads { 5 << 9 | 1 << 8 } else { 6 << 9 };
        if reads && at == self.sectors {
            state |= 1 << 31;
        }
        for lie in &self.now_lies {
            if let Lie::Ends(bits) = *lie {
                state ^= bits;
            }
        }
        self.registers.insert(ENDED, state);
        self.told.insert(12, [state, 0, 0, 0]);
    }

    /// The next block of a read is there, or the controller has room for one.
    fn next_block(&mut self) {
        let Some((at, left, reads)) = self.data else {
            return;
        };
        let index = *self.commands.last().unwrap();
        let after = 20 + self.slow();
        let total = self.register(BLOCKS) >> 16;
        match self.fault(index, Some(total - left)) {
            Some(Fault::Status(s)) => return self.later(after, s | status::FAILED),
            Some(_) => return,
            None => {}
        }
        if left == 0 {
            if index == 18 || index == 25 {
                self.ended(at, reads);
            }
            self.data = None;
            self.later(after, status::TRANSFERRED);
            return;
        }
        if reads && index != 6 {
            let block = self.kept.get(&at).copied().unwrap_or([0; SECTOR]);
            let sent = self.send(&block);
            self.sent.push(sent.try_into().unwrap());
        }
        let bit = if reads {
            status::HAS_BLOCK
        } else {
            status::TAKES_BLOCK
        };
        self.later(after, bit);
    }

    fn command(&mut self, word: u32) {
        let (index, kind) = (word >> 24, word >> 16 & 0xff);
        let argument = self.register(ARGUMENT);
        assert!(self.hz().is_some(), "a command without a clock");
        assert_eq!(self.register(CONTROL) & 0xf00, 0xf00, "without power");
        assert_eq!(self.present_state() & 3, 0, "a command while it is busy");
        assert_eq!(word & 1, 0, "it asks for DMA");
        self.lie(index);
        self.commands.push(index);
        let announced = std::mem::take(&mut self.announced);
        let mut state = self.place << 9 | u32::from(self.now >= self.busy_until) << 8;
        match self.fault(index, None) {
            Some(Fault::NoAnswer) => {
                return self.later(100, status::NO_ANSWER | status::FAILED);
            }
            Some(Fault::Status(s)) => return self.later(5, s | status::FAILED),
            Some(Fault::Silent) => return,
            Some(Fault::State(s)) => state |= s,
            None => {}
        }
        if index == 0 {
            assert_eq!(kind, 0);
            (self.place, self.high_speed, self.data) = (0, false, None);
            self.started_at = None;
            return self.later(5, status::ANSWERED);
        }
        if !self.present || index == 8 && !self.knows_voltage {
            return self.later(160, status::NO_ANSWER | status::FAILED);
        }
        let with_data = kind & 0x20 != 0;
        let address = self.address;
        let addressed = || assert_eq!(argument & 0xffff_0000, address, "command {index}");
        match index {
            8 => _ = self.answer([argument, 0, 0, 0]),
            55 => {
                self.announced = true;
                self.answer([state | 1 << 5, 0, 0, 0]);
            }
            41 => {
                assert!(announced && argument & 0x30_0000 != 0);
                assert_eq!(argument >> 24 & 1, 0, "it asks for 1.8 V");
                let start = *self.started_at.get_or_insert(self.now);
                let ready = self.now - start >= self.ready_after_us * 1_000;
                let large = u32::from(self.large) << 30;
                let ocr = u32::from(ready) << 31 | large | 0xff_8000;
                let [told, ..] = self.answer([ocr, 0, 0, 0]);
                if told >> 31 != 0 {
                    self.place = 1;
                }
            }
            2 => {
                assert_eq!(self.place, 1);
                self.place = 2;
                self.long(self.identity);
            }
            3 => {
                assert_eq!(self.place, 2);
                self.place = 3;
                let [told, ..] = self.answer([ADDRESS | 0x500, 0, 0, 0]);
                self.address = told & 0xffff_0000;
            }
            9 => {
                addressed();
                assert_eq!(self.place, 3);
                let mut about = [0x5a; 15];
                about[0] = self.format;
                let size = (SECTORS / 1024 - 1) as u32 | 0xffc0_0000;
                about[7..10].copy_from_slice(&size.to_be_bytes()[1..]);
                about[14] = if self.protected { 0x10 } else { 0 };
                let told = self.long(about);
                self.sectors = (field(told, 69, 48) as u64 + 1) * 1024;
            }
            7 => {
                addressed();
                self.place = 4;
                self.answer([state | u32::from(self.locked) << 25, 0, 0, 0]);
            }
            6 if announced => {
                assert_eq!(argument, 2);
                self.answer([state, 0, 0, 0]);
            }
            6 => {
                assert!(with_data && self.register(BLOCKS) == 1 << 16 | 64);
                let mut said = [0; 64];
                said[13] = if self.fast { 3 } else { 1 };
                let switch = argument >> 31 != 0;
                said[16] = match (self.fast, switch && !self.switches) {
                    (true, false) => 1,
                    _ => 0xf,
                };
                let told = self.send(&said);
                self.high_speed |= switch && told[16] & 0xf == 1;
                self.answer([state, 0, 0, 0]);
                self.data = Some((0, 1, true));
                self.next_block();
            }
            13 => {
                addressed();
                self.answer([state, 0, 0, 0]);
            }
            17 | 18 | 24 | 25 => {
                assert_eq!(self.place, 4, "the card isn't at rest");
                assert!(with_data && self.register(CONTROL) & 2 != 0);
                let blocks = self.register(BLOCKS);
                let (size, count) = (blocks & 0xffff, blocks >> 16);
                assert_eq!(size as usize, SECTOR);
                let many = index == 18 || index == 25;
                assert_eq!(many, count > 1);
                // Counted, and ended by the controller.
                assert_eq!(word & 0x26 == 0x26, many);
                let reads = index < 20;
                assert_eq!(word >> 4 & 1 != 0, reads);
                assert!(u64::from(argument) + u64::from(count) <= self.sectors);
                self.moved.push((index, argument.into(), count));
                self.answer([state, 0, 0, 0]);
                self.data = Some((argument.into(), count, reads));
                self.next_block();
            }
            _ => panic!("command {index}"),
        }
    }

    fn present_state(&self) -> u32 {
        let busy = self.data.is_some() || self.now < self.held_until;
        0x1fff_0000 | u32::from(busy) << 1 | u32::from(self.stuck)
    }
}

/// These bits of a long answer, by the numbers that the card's specification gives
/// them. The controller leaves out the lowest eight.
pub fn field(answer: [u32; 4], high: u32, low: u32) -> u128 {
    let all = answer.iter().rev().fold(0, |v, w| v << 32 | u128::from(*w)) << 8;
    all >> low & ((1 << (high - low + 1)) - 1)
}

impl Host for Model {
    fn read(&mut self, at: u32) -> u32 {
        self.pass(131);
        match at {
            STATUS => self.status,
            PRESENT => self.present_state(),
            DATA => {
                let word = self.said.pop_front().expect("no data is there");
                if self.said.is_empty() {
                    if let Some((at, left, _)) = &mut self.data {
                        (*at, *left) = (*at + 1, *left - 1);
                    }
                    self.next_block();
                }
                word
            }
            _ => self.register(at),
        }
    }

    fn write(&mut self, at: u32, value: u32) {
        self.pass(20);
        if at == DATA {
            assert_ne!(self.data, None, "nobody takes data");
            self.taken.extend(value.to_le_bytes());
            if self.taken.len() == SECTOR {
                let block: Sector = std::mem::take(&mut self.taken).try_into().unwrap();
                let (sector, left, _) = self.data.unwrap();
                self.kept.insert(sector, block);
                self.data = Some((sector + 1, left - 1, false));
                self.busy_until = self.now + self.busy_us * 1_000;
                self.next_block();
            }
            return;
        }
        // Four card clocks between two writes to a register.
        if let (Some(hz), Some(last)) = (self.hz(), self.written_at.get(&at)) {
            let clocks = (self.now - last) * hz / 1_000_000_000;
            assert!(clocks >= 4, "{at:#x} written again after {clocks} clocks");
        }
        self.written_at.insert(at, self.now);
        match at {
            STATUS => self.status &= !value,
            CLOCK => {
                let mut v = value & !(RESET | RESET_PARTS);
                if value & RESET != 0 {
                    self.registers.insert(CONTROL, 0);
                    self.registers.insert(SHOWN, 0);
                    v = 0;
                }
                if value & (RESET | RESET_PARTS) != 0 {
                    self.events.clear();
                    self.said.clear();
                    self.taken.clear();
                    self.data = None;
                    self.stuck = false;
                    self.held_until = 0;
                }
                v |= (v & 1) << 1;
                self.registers.insert(CLOCK, v);
                if let Some(hz) = self.hz() {
                    let most = match (self.place, self.high_speed) {
                        (4, true) => 50_000_000,
                        (4, false) => 25_000_000,
                        _ => 400_000,
                    };
                    assert!((200_000..=most).contains(&hz), "{hz} Hz");
                }
            }
            COMMAND => {
                self.registers.insert(at, value);
                self.command(value);
            }
            _ => _ = self.registers.insert(at, value),
        }
    }

    fn now_us(&mut self) -> u64 {
        self.pass(self.look_ns);
        self.now / 1_000
    }

    fn wait(&mut self, us: u64) {
        self.waits += 1;
        let end = self.now + us * 1_000;
        let wanted = self.register(INTERRUPTS);
        let event = self.events.iter().find(|e| e.bits & wanted != 0);
        let at = event.map_or(end, |e| e.at.min(end)).max(self.now);
        self.pass(at - self.now);
    }
}
