// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! An SD card behind an SD Host Controller, the Raspberry Pi 4's
//! (`brcm,bcm2711-emmc2` in the device tree).
//!
//! The controller is as the SD Association's Host Controller Simplified
//! Specification 3.00 has it, and a card is started and used as the Physical
//! Layer Simplified Specification 3.01 says ("PLS" below).
//!
//! **The processor copies every word.** The controller could reach all memory by
//! itself, and nothing on this board could stop it (ADR 0007, Consequences). So
//! it is never told to.
//!
//! **A write that answered ok is on the card.** Each one waits until the card
//! says that it has finished and found no error. It says some errors only once,
//! so each of its answers is looked at, also the one to the command with which
//! the controller ends a transfer. The card's own cache, which newer ones have,
//! is off until somebody turns it on, and nothing here does.
//!
//! **After a failure only [`Card::start`] helps,** which starts controller and
//! card anew.
//!
//! What is this controller's own, by Raspberry Pi's Linux (`sdhci-iproc.c`), from
//! which only facts are taken and no code, and by a Raspberry Pi 400 on 2026-12-28:
//!
//! - registers take accesses of 32 bits alone, and one of two quick writes to a
//!   register may get lost;
//! - a card clock under 200 kHz can hang it when there is no card;
//! - it says that a card is there whether or not one is. A card is there if it
//!   answers;
//! - the card's supply and its voltage are the firmware's to switch. It stays at
//!   3.3 V, and so at 50 MHz at the most.

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

/// What the card is reached by.
pub trait Host {
    /// The controller's register at this offset.
    fn read(&mut self, at: u32) -> u32;
    fn write(&mut self, at: u32, value: u32);
    /// Microseconds since some moment. It never goes back.
    fn now_us(&mut self) -> u64;
    /// Waits for the controller's interrupt, for `us` microseconds at the most.
    /// It may return for nothing.
    fn wait(&mut self, us: u64);
}

/// The registers, by their offsets. Where the specification has two of 16 bits,
/// the one at the lower offset is in the lower half.
pub mod register {
    /// The size of a block, and how many.
    pub const BLOCKS: u32 = 0x04;
    pub const ARGUMENT: u32 = 0x08;
    /// The transfer's mode, and the command, whose write sends it.
    pub const COMMAND: u32 = 0x0c;
    /// The answer, of up to four words.
    pub const ANSWER: u32 = 0x10;
    /// The last of these words. After a transfer of more than one block it has the
    /// answer to the command with which the controller ended that (CMD12).
    pub const ENDED: u32 = 0x1c;
    pub const DATA: u32 = 0x20;
    pub const PRESENT: u32 = 0x24;
    /// The bus's width and speed, and its power.
    pub const CONTROL: u32 = 0x28;
    /// The card's clock, the limit for data, and the resets.
    pub const CLOCK: u32 = 0x2c;
    /// What happened. A bit is cleared by writing it.
    pub const STATUS: u32 = 0x30;
    /// Which bits STATUS shows, and which of them interrupt.
    pub const SHOWN: u32 = 0x34;
    pub const INTERRUPTS: u32 = 0x38;
    pub const CAPABILITIES: u32 = 0x40;
}
use register::*;

/// The bits of STATUS.
pub mod status {
    pub const ANSWERED: u32 = 1;
    pub const TRANSFERRED: u32 = 1 << 1;
    pub const TAKES_BLOCK: u32 = 1 << 4;
    pub const HAS_BLOCK: u32 = 1 << 5;
    /// Something failed. The upper half says what.
    pub const FAILED: u32 = 1 << 15;
    pub const NO_ANSWER: u32 = 1 << 16;
    pub const WHAT: u32 = 0xffff_0000;
}

/// CLOCK: resets of all, and of the parts for commands and data.
pub const RESET: u32 = 1 << 24;
pub const RESET_PARTS: u32 = 3 << 25;
/// CLOCK: the longest limit for data, the clock's own start, that it is steady,
/// and that the card gets it.
const LIMIT: u32 = 0xe << 16;
const RUNS: u32 = 1;
const STEADY: u32 = 1 << 1;
const TO_CARD: u32 = 1 << 2;
/// CONTROL: 3.3 V and on; four wires; high speed.
const POWER: u32 = 0xf00;
const FOUR_WIRES: u32 = 1 << 1;
const FAST: u32 = 1 << 2;
/// PRESENT: a command, or data, is under way.
const BUSY: u32 = 3;

/// COMMAND: the kinds of answer.
mod kind {
    pub const NONE: u32 = 0x00;
    /// A word, checked. Also for the kinds R6 and R7.
    pub const WORD: u32 = 0x1a;
    /// The same, and then the card may be busy.
    pub const THEN_BUSY: u32 = 0x1b;
    pub const LONG: u32 = 0x09;
    /// A word without a check.
    pub const BARE: u32 = 0x02;
    pub const WITH_DATA: u32 = 0x20;
}
/// COMMAND: the transfer's mode. More than one block is counted, and the
/// controller sends the command that ends it.
const FROM_CARD: u32 = 1 << 4;
const COUNTED: u32 = 1 << 5 | 1 << 2 | 1 << 1;

/// A sector, in octets.
pub const SECTOR: usize = 512;
/// The most sectors of one request.
pub const MOST: u32 = 0xffff;

/// The card's clock while it starts, then for every card, and then for one with
/// high speed.
const START_HZ: u32 = 400_000;
const SLOW_HZ: u32 = 25_000_000;
const FAST_HZ: u32 = 50_000_000;

/// How long all of a start may take: a card has a second of it to get ready
/// (PLS 4.2.3).
pub const START_US: u64 = 2_500_000;
/// How long a request may take.
pub const REQUEST_US: u64 = 5_000_000;
/// How long the card may be silent, or keep the line for data busy, within the
/// time that the start or the request has left.
pub const SILENCE_US: u64 = 1_000_000;
/// How long the controller may take for a reset or for a steady clock, which no
/// card can delay. Linux waits as long for the clock, and 100 ms for a reset
/// (`sdhci.c`).
const CONTROLLER_US: u64 = 150_000;
/// How long is looked for an event before the wait for the interrupt: about a
/// block's time on the wires.
const LOOK_US: u64 = 30;

/// The card's state: what went wrong (PLS 4.10.1).
pub const CARD_ERRORS: u32 = 0xfdf9_0008;
const OUT_OF_RANGE: u32 = 1 << 31;
const LOCKED: u32 = 1 << 25;
/// Its place in its life, "transfer", and that it takes data.
const AT_REST: u32 = 4 << 9 | 1 << 8;
const PLACE: u32 = 0xf << 9 | 1 << 8;

/// Why a card can't be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// It has less than 4 GB, or more than 2 TB, and is addressed in another way.
    Size,
    /// It doesn't answer the question for its voltage as it must.
    Voltage,
    /// It is locked with a password.
    Locked,
    /// It didn't get ready.
    NeverReady,
    /// The controller doesn't say how fast its clock is.
    NoClock,
}

/// Why a start or a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// Nothing answers.
    NoCard,
    Unusable(Unusable),
    /// The sectors aren't on the card, or are none or too many. Nothing was
    /// sent.
    OutOfRange,
    /// The card doesn't answer a command.
    NoAnswer,
    /// The controller found a fault: STATUS.
    Controller(u32),
    /// The card says that something went wrong: its state.
    Card(u32),
    /// Nothing came in time.
    Late,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Failed::NoCard => "there is no card",
            Failed::Unusable(Unusable::Size) => "the card has less than 4 GB or more than 2 TB",
            Failed::Unusable(Unusable::Voltage) => "the card doesn't take 3.3 V",
            Failed::Unusable(Unusable::Locked) => "the card is locked with a password",
            Failed::Unusable(Unusable::NeverReady) => "the card doesn't get ready",
            Failed::Unusable(Unusable::NoClock) => "the controller doesn't say its clock",
            Failed::OutOfRange => "the card has no such sectors",
            Failed::NoAnswer => "the card doesn't answer",
            Failed::Controller(s) => return write!(f, "a transfer failed, with status {s:#x}"),
            Failed::Card(s) => return write!(f, "the card reports an error, with state {s:#x}"),
            Failed::Late => "the card didn't finish in time",
        })
    }
}

/// What a card is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub sectors: u64,
    /// It says that it can't be written.
    pub read_only: bool,
    /// Its maker, name, serial number and date, as it gives them (PLS 5.2). No
    /// two cards should have the same.
    pub identity: [u8; 15],
    /// It runs at 50 MHz, and not at 25.
    pub fast: bool,
}

/// A command.
#[derive(Clone, Copy)]
struct Command {
    index: u32,
    argument: u32,
    kind: u32,
}

const fn command(index: u32, argument: u32, kind: u32) -> Command {
    Command {
        index,
        argument,
        kind,
    }
}

/// The controller, with the card in it.
#[derive(Debug)]
pub struct Card<H> {
    host: H,
    sectors: u64,
    /// The card's address, in the upper half.
    address: u32,
    /// How long a write to a register is left alone, in microseconds.
    gap_us: u64,
    /// When the start or the request has to be over.
    until: u64,
    interrupts: u32,
}

impl<H: Host> Card<H> {
    /// Takes the controller as it is. [`Card::start`] makes it ready.
    pub fn new(host: H) -> Self {
        Card {
            host,
            sectors: 0,
            address: 0,
            gap_us: 0,
            until: 0,
            interrupts: 0,
        }
    }

    pub fn host(&mut self) -> &mut H {
        &mut self.host
    }

    /// Starts the controller and the card anew, whatever they did before, and
    /// says what the card is.
    pub fn start(&mut self) -> Result<Facts, Failed> {
        self.sectors = 0;
        self.address = 0;
        self.limit(START_US);
        self.gap_us = 4_000_000 / u64::from(START_HZ) + 1;
        self.set(CLOCK, RESET);
        self.clears(CLOCK, RESET)?;
        self.interrupts = 0;
        self.set(INTERRUPTS, 0);
        self.set(SHOWN, u32::MAX);
        self.set(CONTROL, POWER);
        self.pause(10_000);
        self.clock(START_HZ)?;
        // 74 clocks at the least (PLS 6.4.1).
        self.pause(1_000);

        self.send(command(0, 0, kind::NONE))?;
        // 2.7 to 3.6 V, and any eight bits, which come back.
        let new = match self.send(command(8, 0x1aa, kind::WORD)) {
            Ok(said) if said & 0xfff == 0x1aa => true,
            Ok(_) => return Err(Failed::Unusable(Unusable::Voltage)),
            Err(Failed::NoAnswer) => false,
            Err(e) => return Err(e),
        };
        self.gets_ready(new)?;

        self.send(command(2, 0, kind::LONG))?;
        let identity = self.long();
        self.address = self.send(command(3, 0, kind::WORD))? & 0xffff_0000;
        self.send(command(9, self.address, kind::LONG))?;
        let about = self.long();
        let state = self.send(command(7, self.address, kind::THEN_BUSY))?;
        if state & LOCKED != 0 {
            return Err(Failed::Unusable(Unusable::Locked));
        }
        self.asked(command(6, 2, kind::WORD))?;
        self.set(CONTROL, POWER | FOUR_WIRES);
        self.clock(SLOW_HZ)?;
        let fast = self.takes_high_speed()?;
        if fast {
            self.set(CONTROL, POWER | FOUR_WIRES | FAST);
            self.clock(FAST_HZ)?;
        }
        self.rests()?;

        // Bits 69 to 48, in units of 512 KiB, and bits 13 and 12 (PLS 5.3.3).
        let [format, .., s2, s1, s0, _, _, _, _, protection] = about;
        if format >> 6 != 1 {
            return Err(Failed::Unusable(Unusable::Size));
        }
        let size = u32::from_be_bytes([0, s2, s1, s0]) & 0x3f_ffff;
        self.sectors = (u64::from(size) + 1) * 1024;
        Ok(Facts {
            sectors: self.sectors,
            read_only: protection & 0x30 != 0,
            identity,
            fast,
        })
    }

    /// Reads `count` sectors from `sector`, and hands each to `give` with its
    /// number, from 0. After a failure some may have been handed over.
    pub fn read(
        &mut self,
        sector: u64,
        count: u32,
        mut give: impl FnMut(usize, &[u8; SECTOR]),
    ) -> Result<(), Failed> {
        let first = self.place(sector, count)?;
        let (index, mode) = match count {
            1 => (17, FROM_CARD),
            _ => (18, FROM_CARD | COUNTED),
        };
        self.transfer(command(index, first, kind::WORD), mode, count, SECTOR)?;
        for n in 0..count as usize {
            let mut block = [0; SECTOR];
            self.block(&mut block)?;
            give(n, &block);
        }
        self.event(status::TRANSFERRED)?;
        // A card may look past its last sector before it is told to end, and that
        // is no error (PLS 4.3.3).
        let to_the_end = sector + u64::from(count) == self.sectors;
        self.ended(count, if to_the_end { OUT_OF_RANGE } else { 0 })?;
        // Nothing has asked the card since the command for one block: an error that it
        // only marked would fail the next request, which may be a good write.
        match count {
            1 => self.rests(),
            _ => Ok(()),
        }
    }

    /// Writes `count` sectors from `sector`, each as `take` fills it, and waits
    /// until the card has them. After a failure nobody knows what they hold.
    pub fn write(
        &mut self,
        sector: u64,
        count: u32,
        mut take: impl FnMut(usize, &mut [u8; SECTOR]),
    ) -> Result<(), Failed> {
        let first = self.place(sector, count)?;
        let (index, mode) = match count {
            1 => (24, 0),
            _ => (25, COUNTED),
        };
        self.transfer(command(index, first, kind::WORD), mode, count, SECTOR)?;
        for n in 0..count as usize {
            let mut block = [0; SECTOR];
            take(n, &mut block);
            self.event(status::TAKES_BLOCK)?;
            for word in block.as_chunks::<4>().0 {
                self.host.write(DATA, u32::from_le_bytes(*word));
            }
        }
        self.event(status::TRANSFERRED)?;
        self.ended(count, 0)?;
        self.rests()
    }

    /// Whether the card found no error in a transfer of `count` blocks until the
    /// controller ended it, but for these bits. One block ends by itself.
    ///
    /// The answer is there once the transfer's end is. After a write the card is busy
    /// until then. For a read it was measured: on a Raspberry Pi 400, 2026-12-31, the
    /// first look had it 300 times of 300, where a write's answer was before.
    fn ended(&mut self, count: u32, but: u32) -> Result<(), Failed> {
        if count == 1 {
            return Ok(());
        }
        let state = self.host.read(ENDED);
        match state & CARD_ERRORS & !but {
            0 => Ok(()),
            _ => Err(Failed::Card(state)),
        }
    }

    /// Asks the card whether it is there and has finished all that it was given.
    pub fn check(&mut self) -> Result<(), Failed> {
        self.limit(REQUEST_US);
        self.rests()
    }

    /// The first sector as a command has it, once the request may be made.
    fn place(&mut self, sector: u64, count: u32) -> Result<u32, Failed> {
        let end = sector.checked_add(count.into());
        if count == 0 || count > MOST || end.is_none_or(|e| e > self.sectors) {
            return Err(Failed::OutOfRange);
        }
        self.limit(REQUEST_US);
        u32::try_from(sector).map_err(|_| Failed::OutOfRange)
    }

    fn limit(&mut self, us: u64) {
        self.until = self.host.now_us().saturating_add(us);
    }

    /// Has the card start, for as long as it needs.
    fn gets_ready(&mut self, new: bool) -> Result<(), Failed> {
        // 3.2 to 3.4 V and more; and, for one that knows of it, large cards and
        // the current that they want.
        let wants = if new { 0x50ff_8000 } else { 0x00ff_8000 };
        loop {
            let said = match self.asked(command(41, wants, kind::BARE)) {
                // One that knew the question for its voltage is there.
                Err(Failed::NoAnswer) if !new => return Err(Failed::NoCard),
                r => r?,
            };
            if said >> 31 != 0 {
                let large = new && said >> 30 & 1 != 0;
                return large.then_some(()).ok_or(Failed::Unusable(Unusable::Size));
            }
            if self.host.now_us() >= self.until {
                return Err(Failed::Unusable(Unusable::NeverReady));
            }
            self.pause(1_000);
        }
    }

    /// Switches the card to high speed, if it has that (PLS 4.3.10).
    fn takes_high_speed(&mut self) -> Result<bool, Failed> {
        let mut said = [0; 64];
        // The question first, whose answer has a bit for it, and then the switch,
        // which gives the function that the card has now: 1, or 15 if it can't.
        for (argument, at, mask, yes) in [(0x00ff_fff1, 13, 2, 2), (0x80ff_fff1, 16, 0xf, 1)] {
            self.transfer(command(6, argument, kind::WORD), FROM_CARD, 1, said.len())?;
            self.block(&mut said)?;
            self.event(status::TRANSFERRED)?;
            if said.get(at).is_none_or(|o| o & mask != yes) {
                return Ok(false);
            }
        }
        // The card needs eight clocks for it.
        self.pause(10);
        Ok(true)
    }

    /// Waits until the card is at rest. An error that it found on the way is
    /// said once.
    fn rests(&mut self) -> Result<(), Failed> {
        loop {
            let state = self.send(command(13, self.address, kind::WORD))?;
            if state & CARD_ERRORS != 0 {
                return Err(Failed::Card(state));
            }
            if state & PLACE == AT_REST {
                return Ok(());
            }
            if self.host.now_us() >= self.until {
                return Err(Failed::Late);
            }
            self.pause(500);
        }
    }

    /// A command of the second set, which another one announces.
    fn asked(&mut self, c: Command) -> Result<u32, Failed> {
        self.send(command(55, self.address, kind::WORD))?;
        self.send(c)
    }

    fn send(&mut self, c: Command) -> Result<u32, Failed> {
        self.order(c, 0)
    }

    /// Sends a command with `count` blocks of `size` octets.
    fn transfer(&mut self, c: Command, mode: u32, count: u32, size: usize) -> Result<(), Failed> {
        self.is_free()?;
        self.set(BLOCKS, count << 16 | size as u32);
        let c = Command {
            kind: c.kind | kind::WITH_DATA,
            ..c
        };
        let state = self.order(c, mode)?;
        match state & CARD_ERRORS {
            0 => Ok(()),
            _ => {
                self.recover();
                Err(Failed::Card(state))
            }
        }
    }

    /// The first word of the answer.
    fn order(&mut self, c: Command, mode: u32) -> Result<u32, Failed> {
        self.is_free()?;
        self.set(STATUS, u32::MAX);
        self.set(ARGUMENT, c.argument);
        self.set(COMMAND, c.index << 24 | c.kind << 16 | mode);
        self.event(status::ANSWERED)?;
        Ok(self.host.read(ANSWER))
    }

    /// A long answer, without its last octet, a checksum. It lies eight bits
    /// lower than the card's specification numbers it.
    fn long(&mut self) -> [u8; 15] {
        let mut all = [0; 16];
        for (n, word) in (0..4).rev().zip(all.as_chunks_mut::<4>().0) {
            *word = self.host.read(ANSWER + 4 * n).to_be_bytes();
        }
        let [_, rest @ ..] = all;
        rest
    }

    /// Takes a block out of the controller.
    fn block(&mut self, to: &mut [u8]) -> Result<(), Failed> {
        self.event(status::HAS_BLOCK)?;
        for word in to.as_chunks_mut::<4>().0 {
            *word = self.host.read(DATA).to_le_bytes();
        }
        Ok(())
    }

    /// Waits for this bit of STATUS, and clears it.
    fn event(&mut self, bit: u32) -> Result<(), Failed> {
        let start = self.host.now_us();
        let until = self.until.min(start.saturating_add(SILENCE_US));
        loop {
            // The clock first: what is there counts, however late the look.
            let now = self.host.now_us();
            let s = self.host.read(STATUS);
            if s & (status::FAILED | status::WHAT) != 0 {
                self.recover();
                return Err(match s & status::NO_ANSWER {
                    0 => Failed::Controller(s),
                    _ => Failed::NoAnswer,
                });
            }
            if s & bit != 0 {
                self.set(STATUS, bit);
                return Ok(());
            }
            if now >= until {
                self.recover();
                return Err(Failed::Late);
            }
            if now - start >= LOOK_US {
                let wanted = bit | status::WHAT;
                if self.interrupts != wanted {
                    self.set(INTERRUPTS, wanted);
                    self.interrupts = wanted;
                }
                self.host.wait(until - now);
            }
        }
    }

    /// Resets the controller's parts for commands and data, so that the next
    /// command can be sent. What comes after it says if that didn't help.
    fn recover(&mut self) {
        let v = self.host.read(CLOCK);
        self.set(CLOCK, v | RESET_PARTS);
        let _ = self.clears(CLOCK, RESET_PARTS);
        self.set(STATUS, u32::MAX);
    }

    /// Waits until a command can be sent. The card can delay that, so this waits
    /// no longer than the start or the request may still take: a card that does
    /// it at each command can't add these waits up.
    fn is_free(&mut self) -> Result<(), Failed> {
        let left = self.until.saturating_sub(self.host.now_us());
        self.becomes(PRESENT, BUSY, 0, left.min(SILENCE_US))
    }

    /// Waits until the controller has cleared these bits of a register.
    fn clears(&mut self, at: u32, bits: u32) -> Result<(), Failed> {
        self.becomes(at, bits, 0, CONTROLLER_US)
    }

    /// Waits for these bits of a register, for `us` microseconds at the most.
    fn becomes(&mut self, at: u32, bits: u32, value: u32, us: u64) -> Result<(), Failed> {
        let start = self.host.now_us();
        loop {
            let now = self.host.now_us();
            if self.host.read(at) & bits == value {
                return Ok(());
            }
            if now - start >= us {
                return Err(Failed::Late);
            }
            if now - start >= LOOK_US {
                self.pause(100);
            }
        }
    }

    /// Gives the card a clock of `hz` at the most.
    fn clock(&mut self, hz: u32) -> Result<(), Failed> {
        let base = (self.host.read(CAPABILITIES) >> 8 & 0xff) * 1_000_000;
        if base == 0 {
            return Err(Failed::Unusable(Unusable::NoClock));
        }
        // The controller divides by twice this number, of ten bits.
        let half = base.div_ceil(2 * hz);
        let v = LIMIT | (half & 0xff) << 8 | (half >> 8 & 3) << 6 | RUNS;
        self.set(CLOCK, LIMIT);
        self.set(CLOCK, v);
        self.becomes(CLOCK, STEADY, STEADY, CONTROLLER_US)?;
        self.set(CLOCK, v | TO_CARD);
        // Four of its clocks. A read of a register takes longer than that at the
        // higher speeds.
        self.gap_us = if hz > START_HZ {
            0
        } else {
            4_000_000 / u64::from(hz) + 1
        };
        Ok(())
    }

    /// Writes a register, and leaves the controller the time to take it.
    fn set(&mut self, at: u32, value: u32) {
        self.host.write(at, value);
        self.host.read(PRESENT);
        if self.gap_us > 0 {
            let start = self.host.now_us();
            while self.host.now_us() - start < self.gap_us {}
        }
    }

    /// Lets `us` microseconds pass.
    fn pause(&mut self, us: u64) {
        let start = self.host.now_us();
        loop {
            let passed = self.host.now_us() - start;
            if passed >= us {
                return;
            }
            self.host.wait(us - passed);
        }
    }
}
