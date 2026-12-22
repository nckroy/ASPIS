// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The block device a volume is on: the store partition, as the storage
//! server's block driver session shows it.

use core::fmt;

use crate::Block;

/// Why a device didn't do what it was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IoError {
    /// The device, or the way to it, failed.
    Device,
    /// The block is past the device's end. The store checks every address
    /// first, so this is a bug or a device that shrank.
    OutOfRange,
}

impl IoError {
    /// The error's name, for logs and tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::OutOfRange => "out-of-range",
        }
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Device => "the device failed",
            Self::OutOfRange => "the block is past the device's end",
        })
    }
}

/// A device of 4 KiB blocks, numbered from 0, for one thread.
///
/// Every call is synchronous for its caller, but a write is durable only
/// once a later [`flush`](Self::flush) has returned `Ok`.
pub trait BlockDevice {
    /// How many blocks the device has. It never changes.
    fn blocks(&self) -> u64;

    /// Reads a block, as the last write to it left it, durable or not.
    ///
    /// After an error, `into` holds anything.
    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError>;

    /// Writes a block, or queues it to be written.
    ///
    /// - The octets are copied before this returns, so the caller may
    ///   change `from` at once.
    /// - Writes to one block land in the order they were made. Writes to
    ///   different blocks may land in any order.
    /// - Until a flush, a crash may keep the write, lose it, or keep some
    ///   of its 512-octet sectors.
    /// - An error may show here or at a later `write`, and at the latest at
    ///   the next `flush`. A `read` never reports it: the store goes on
    ///   after a failed read, but not after a failed write. A failed write
    ///   may still land.
    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError>;

    /// Makes every earlier write durable. After an error, nobody knows
    /// which are.
    fn flush(&mut self) -> Result<(), IoError>;
}

impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {
    fn blocks(&self) -> u64 {
        (**self).blocks()
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        (**self).read(block, into)
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        (**self).write(block, from)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        (**self).flush()
    }
}
