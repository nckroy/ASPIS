// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the library needs of its process: mapped memory, and a log. The
//! program gives it the real ones, and a test its own.

use aspis_rt::slots::CSlot;

use crate::log::Line;

/// The slots of one flow, mapped to read and write.
///
/// **They belong to the network server's run.** When that ends they go, and
/// a touch then ends the process. So the library touches them only right
/// after a call that the server answered. That makes the gap short, and
/// nothing can close it.
pub trait Memory {
    /// Copies the octets from `at` on into `to`. False when they don't lie
    /// inside.
    fn read(&self, at: usize, to: &mut [u8]) -> bool;
    /// The other way.
    fn write(&self, at: usize, from: &[u8]) -> bool;
}

/// The process.
pub trait Machine {
    /// See [`Memory`].
    type Memory: Memory;

    /// Maps the first `octets` of a memory object to read and write. The
    /// capability stays where it is until [`Machine::unmap`] has returned. At
    /// most two are mapped at once, each with [`MOST_MAPPED`] octets at most.
    ///
    /// [`MOST_MAPPED`]: crate::MOST_MAPPED
    fn map(&mut self, object: CSlot, octets: usize) -> Option<Self::Memory>;
    /// Ends the mapping.
    fn unmap(&mut self, memory: Self::Memory);
    /// Something for the log. The library says how often it comes ([`Line`]).
    fn log(&mut self, line: &Line<'_>);
}
