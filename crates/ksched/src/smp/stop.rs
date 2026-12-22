// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why every core stops, and what each then does (C72; ADR 0081, rule 2;
//! kernel specification, "Starting secondary cores", "Reset and power-off").
//!
//! - **A stop has a reason**, [`State`]: a panic, or a take-down of the
//!   machine before a power-off or reset. [`Stop`] is the one word that holds
//!   it. A take-down claims it only if nobody has; a panic overrides it.
//! - **A stopped core** ([`leave`]) halts for a panic, as it always has, and
//!   turns itself off for a take-down.
//! - **The core that takes the machine down** ([`TakeDown`]) works through a
//!   fixed list of steps, and looks for a panic before each one that waits,
//!   logs or calls the firmware.
//!
//! **Why it has to look.** Its exceptions are masked, so a panicking core's
//! stop interrupt never reaches it. And the state alone says so too late: the
//! panic path sets it only after its report is out. So a look also asks
//! whether a core is panicking at all, which the panic path says before it
//! prints anything. If one is, this core stops as for a panic, and the report
//! isn't cut short by the power.
//!
//! **What is left.** Once every other core is counted as stopped, none can
//! panic any more. Only a core that missed the wait can, and only between the
//! last look and the firmware call, which follow each other directly.
//!
//! The kernel's part is [`Machine`]: this module holds the order and the
//! decisions, and `tests/stop.rs` tries every order in which a panic and a
//! take-down can meet.

use core::sync::atomic::{AtomicU8, Ordering};

/// Why the cores stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum State {
    /// They don't.
    None = 0,
    /// A core panicked. It stays so for good.
    Panic = 1,
    /// A core takes the machine down.
    Power = 2,
}

/// The word that holds the [`State`]. The core that sets it does so with
/// release, before it sends the stop interrupt, and every spin reads it with
/// acquire.
pub struct Stop(AtomicU8);

impl Default for Stop {
    fn default() -> Self {
        Self::new()
    }
}

impl Stop {
    pub const fn new() -> Stop {
        Stop(AtomicU8::new(State::None as u8))
    }

    pub fn state(&self) -> State {
        match self.0.load(Ordering::Acquire) {
            0 => State::None,
            2 => State::Power,
            // Nothing else is ever stored.
            _ => State::Panic,
        }
    }

    /// A panic's: it overrides a take-down.
    pub fn panic(&self) {
        self.0.store(State::Panic as u8, Ordering::Release);
    }

    /// A take-down's: true if nobody had stopped the cores before.
    pub fn claim_power(&self) -> bool {
        self.0
            .compare_exchange(
                State::None as u8,
                State::Power as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// What a core does once it is counted as stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leave {
    /// It halts, with every exception masked.
    Halt,
    /// It calls PSCI `CPU_OFF`, and halts if that returns.
    CpuOff,
}

/// What a stopped core does, with `panicked` read after it was counted. A
/// panic comes first, whatever `state` says, since a panicking core sets the
/// state only after its report: so no core turns itself off once a panic has
/// begun. Without PSCI there is nothing to call (K21).
pub fn leave(panicked: bool, state: State, psci: bool) -> Leave {
    if !panicked && state == State::Power && psci {
        Leave::CpuOff
    } else {
        Leave::Halt
    }
}

/// What the core that takes the machine down writes to the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Say {
    /// So many of the others had stopped when the wait for them ended.
    Missed { stopped: usize, others: usize },
    /// What is about to happen, and the caller's reason.
    Going,
    /// The firmware has no PSCI, so the machine only halts (K21).
    NoPsci,
    /// The firmware's call returned.
    Returned,
}

/// What a take-down works on: the kernel, or a test's model of it.
pub trait Machine {
    /// Claims the stop ([`Stop::claim_power`]).
    fn claim(&mut self) -> bool;
    /// Sends the stop interrupt to every other core.
    fn send_stop(&mut self);
    /// Whether a core is panicking, or has panicked.
    fn panicked(&mut self) -> bool;
    /// How many other cores have stopped, for good.
    fn stopped(&mut self) -> usize;
    /// The counter that the waits are measured by.
    fn now(&mut self) -> u64;
    /// Whether the UART still has something to send.
    fn uart_busy(&mut self) -> bool;
    /// Logs a line. It must end in a bounded time even if the UART has
    /// stopped sending: [`TakeDown`] has no limit on it.
    fn say(&mut self, what: Say);
    /// Calls the firmware, which doesn't return if it does as asked.
    fn firmware(&mut self);
}

/// What a step does. Each is reached only by a look that found no panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Act {
    /// One turn of the wait for the other cores.
    Cores,
    Missed,
    Going,
    /// One turn of the wait for the UART.
    Uart,
    Firmware,
    Returned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum At {
    Claim,
    Send,
    /// Look for a panic, then go on to the act.
    Look(Act),
    Do(Act),
}

/// How a take-down ends, if the machine doesn't first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum End {
    /// There is a panic: this core stops as every other does for one.
    Panicked,
    /// The machine is as far down as it goes: this core halts.
    Halt,
}

/// The core that takes the machine down, between two of its steps (module
/// docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TakeDown {
    at: At,
    others: usize,
    psci: bool,
    /// The longest each of its two waits lasts, by [`Machine::now`]. What a
    /// line may take is [`Machine::say`]'s.
    wait: u64,
    since: u64,
}

impl TakeDown {
    /// A take-down with `others` other cores online, whose two waits last at
    /// most `wait` each.
    pub const fn new(others: usize, psci: bool, wait: u64) -> TakeDown {
        TakeDown {
            at: At::Claim,
            others,
            psci,
            wait,
            since: 0,
        }
    }

    /// Takes one step on `m`, and returns the end if this was the last.
    pub fn step(&mut self, m: &mut impl Machine) -> Option<End> {
        self.at = match self.at {
            At::Claim if m.claim() => At::Send,
            At::Claim => return Some(End::Panicked),
            At::Send => {
                self.since = m.now();
                m.send_stop();
                At::Look(Act::Cores)
            }
            At::Look(_) if m.panicked() => return Some(End::Panicked),
            At::Look(act) => At::Do(act),
            At::Do(act) => At::Look(match act {
                Act::Cores if m.stopped() >= self.others => Act::Going,
                Act::Cores if self.waited(m) => Act::Missed,
                Act::Cores => Act::Cores,
                Act::Missed => {
                    let stopped = m.stopped();
                    let others = self.others;
                    m.say(Say::Missed { stopped, others });
                    Act::Going
                }
                Act::Going => {
                    m.say(Say::Going);
                    self.since = m.now();
                    Act::Uart
                }
                Act::Uart if !m.uart_busy() || self.waited(m) => Act::Firmware,
                Act::Uart => Act::Uart,
                Act::Firmware if self.psci => {
                    m.firmware();
                    Act::Returned
                }
                Act::Firmware => {
                    m.say(Say::NoPsci);
                    return Some(End::Halt);
                }
                Act::Returned => {
                    m.say(Say::Returned);
                    return Some(End::Halt);
                }
            }),
        };
        None
    }

    /// Whether the wait that began at `since` is over.
    fn waited(&self, m: &mut impl Machine) -> bool {
        m.now().wrapping_sub(self.since) >= self.wait
    }
}
