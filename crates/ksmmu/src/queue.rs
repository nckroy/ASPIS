// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The command and event queues' positions (Arm IHI 0070 H.a, 3.5.1), and
//! one step of the wait for a `CMD_SYNC` (K87).
//!
//! A queue of 2^n entries has two positions, the producer's and the
//! consumer's. Each is n bits of index, then a wrap bit, which toggles each
//! time the index passes the end. Equal positions are an empty queue; equal
//! indexes with different wrap bits are a full one, so every entry is
//! usable. A position is what the registers hold in bits 19:0.

use crate::regs::{BASE_ALLOCATE, GERROR_CMDQ, GERROR_SERVICE_FAILURE, gerror_active};
use crate::{address, cmd, event};

/// The command queue's entries, in bits: 256, one page.
pub const COMMAND_BITS: u8 = 8;
/// The event queue's entries, in bits: 128, one page.
pub const EVENT_BITS: u8 = 7;

/// The most reads of `CMDQ_CONS` a wait makes, as K39 bounds the ITS's
/// (K87).
pub const WAIT_BOUND: u32 = 1 << 20;

/// The arithmetic of one queue's positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queue {
    bits: u8,
    entry: u64,
}

/// The command queue: the kernel produces, and the SMMU consumes.
pub const COMMANDS: Queue = Queue {
    bits: COMMAND_BITS,
    entry: cmd::BYTES,
};

/// The event queue: the SMMU produces, and the kernel consumes.
pub const EVENTS: Queue = Queue {
    bits: EVENT_BITS,
    entry: event::BYTES,
};

impl Queue {
    /// How many entries the queue holds.
    pub const fn entries(&self) -> u32 {
        1 << self.bits
    }

    /// The queue's size in octets, which is also its alignment.
    pub const fn bytes(&self) -> u64 {
        self.entry << self.bits
    }

    /// `CMDQ_BASE` or `EVENTQ_BASE` for the queue at `pa`: `LOG2SIZE` in
    /// bits 4:0, `ADDR` in 55:5 and the allocation hint in 62 (6.3.26,
    /// 6.3.29). `None` where `pa` isn't aligned to the queue's size, which
    /// the SMMU would round down silently, or doesn't lie below 2^48.
    pub const fn base(&self, pa: u64) -> Option<u64> {
        match address(pa, self.bytes()) {
            Some(pa) => Some(BASE_ALLOCATE | pa | self.bits as u64),
            None => None,
        }
    }

    /// The bits of a register that are a position: the index and the wrap
    /// bit. The bits above are the event queue's overflow flag, the command
    /// queue's error code, and bits that read as unknown.
    const fn mask(&self) -> u32 {
        (2 << self.bits) - 1
    }

    /// The position a register's value holds.
    pub const fn position(&self, register: u32) -> u32 {
        register & self.mask()
    }

    /// The offset in octets of the entry at `position`.
    pub const fn offset(&self, position: u32) -> u64 {
        (position & (self.entries() - 1)) as u64 * self.entry
    }

    /// The position `n` entries after `position`, its wrap bit toggled each
    /// time it passes the end.
    pub const fn advance(&self, position: u32, n: u32) -> u32 {
        self.position(position.wrapping_add(n))
    }

    /// The entries between the consumer and the producer, or `None` for two
    /// positions no queue reaches: a register the hardware got wrong.
    pub const fn used(&self, producer: u32, consumer: u32) -> Option<u32> {
        let n = self.position(producer.wrapping_sub(consumer));
        if n > self.entries() { None } else { Some(n) }
    }

    /// The entries free for the producer, or `None` as [`used`](Self::used).
    pub const fn free(&self, producer: u32, consumer: u32) -> Option<u32> {
        match self.used(producer, consumer) {
            Some(n) => Some(self.entries() - n),
            None => None,
        }
    }
}

/// `CMDQ_CONS.ERR`, bits 30:24: why the command queue stopped (7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// `CERROR_ILL`, 1: a command the SMMU doesn't know, or can't accept.
    Illegal,
    /// `CERROR_ABT`, 2: reading the queue aborted.
    Abort,
    /// `CERROR_ATC_INV_SYNC`, 3: a device didn't confirm that it forgot its
    /// own copies of translations. The kernel never asks for that.
    DeviceInvalidation,
    /// Any other code.
    Other(u8),
}

impl CommandError {
    const fn of(cons: u32) -> CommandError {
        match (cons >> 24) as u8 & 0x7f {
            1 => CommandError::Illegal,
            2 => CommandError::Abort,
            3 => CommandError::DeviceInvalidation,
            other => CommandError::Other(other),
        }
    }
}

/// Why a wait can't end well (K87).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The command queue stopped at a command.
    Command(CommandError),
    /// The SMMU has entered service failure mode, and has stopped.
    ServiceFailure,
    /// `CMDQ_CONS` holds a position past the last command sent, or further
    /// behind it than the queue is long.
    Position,
}

/// What one look at the registers says about a wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStep {
    /// The SMMU has consumed every command before the target, so the
    /// `CMD_SYNC` at its end is complete.
    Done,
    /// Not yet.
    Again,
    Failed(Failure),
}

/// One step of the wait for the command queue to reach `target`, the
/// position after a batch's `CMD_SYNC`, which is the last command sent.
///
/// The kernel reads `GERROR` before `CMDQ_CONS`: the SMMU writes the error
/// code before it makes the error active (7.1), so the code read after it
/// is the error's. An active error decides over the position, though a
/// queue that has reached the target can't have one: the wait fails closed.
pub const fn wait_step(cons: u32, target: u32, gerror: u32, gerrorn: u32) -> WaitStep {
    let active = gerror_active(gerror, gerrorn);
    if active & GERROR_CMDQ != 0 {
        return WaitStep::Failed(Failure::Command(CommandError::of(cons)));
    }
    if active & GERROR_SERVICE_FAILURE != 0 {
        return WaitStep::Failed(Failure::ServiceFailure);
    }
    match COMMANDS.used(target, cons) {
        Some(0) => WaitStep::Done,
        Some(_) => WaitStep::Again,
        None => WaitStep::Failed(Failure::Position),
    }
}

/// `EVENTQ_PROD.OVFLG` and `EVENTQ_CONS.OVACKFLG`, bit 31 (6.3.130,
/// 6.3.131).
const OVERFLOW: u32 = 1 << 31;

/// Whether the event queue has lost events since the kernel last
/// acknowledged a loss: `OVFLG` and `OVACKFLG` differ (7.4).
pub const fn overflowed(prod: u32, cons: u32) -> bool {
    (prod ^ cons) & OVERFLOW != 0
}

/// `EVENTQ_CONS`'s value once the kernel has read up to `position`, given
/// what `EVENTQ_PROD` read: it also acknowledges a loss which that read
/// showed.
pub const fn events_read(position: u32, prod: u32) -> u32 {
    EVENTS.position(position) | prod & OVERFLOW
}
