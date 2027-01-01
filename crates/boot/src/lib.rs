// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's boot logic, tested on the host (ADR 0073; C19).
//!
//! - [`manifest`]: the boot manifest's types, generated from
//!   `interfaces/aspis/boot/manifest/v1.idl`, and [`decode`] and
//!   [`encoded_len`] and [`encode`] for the record in the initial image;
//! - [`check`]: the checks a manifest must pass, which `cargo xtask build`
//!   runs on what it writes and the root server on what it reads (ADR
//!   0073, rule 8);
//! - [`env`](mod@env): an entry's environment, its writer and its reader;
//! - [`plan`]: the boot's state machine, which says what to do next;
//! - [`supervise`]: what an entry's end means: a restart, a reboot, or
//!   nothing;
//! - [`settled`]: when a boot has gone well for long enough;
//! - [`last_boot`]: what is said of the boot before;
//! - [`last_words`]: what is said of a process that panicked;
//! - [`reboots`]: the counts of the boots that went wrong, and whether this
//!   one may restart the node by itself;
//! - [`watchdog`]: when the watchdog is armed and petted;
//! - [`cells`]: how the root server's threads tell each other things;
//! - [`shown`]: what B shows of each entry;
//! - [`status`]: what `aspis.status` says of them;
//! - [`badge`]: the badges the root server chooses;
//! - [`devices`]: what a driver's entry gets of the hardware;
//! - [`prefixes`]: which request-ID prefix each new process gets;
//! - [`programs`]: the job for the programs that the process manager starts;
//! - [`shutdown`]: the order of an orderly shutdown;
//! - [`originals`]: which of the node's memory goes where;
//! - [`command`]: the boot monitor's input and commands, in test builds.
//!
//! Nothing here calls the kernel, allocates, or panics on a manifest's
//! content.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod again;
pub mod badge;
pub mod cells;
pub mod check;
pub mod command;
pub mod devices;
pub mod env;
pub mod guard;
pub mod last_boot;
pub mod last_words;
pub mod originals;
pub mod plan;
pub mod prefixes;
pub mod programs;
pub mod reboots;
pub mod settled;
pub mod shown;
pub mod shutdown;
mod silence;
pub mod status;
pub mod supervise;
pub mod watchdog;

pub use aspis_interfaces::aspis::boot::manifest::v1 as manifest;

use idl_rt::wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Writer, decode_all};
use manifest::consts::MAX_ENTRIES;
use manifest::types::Manifest;

/// The most entries, as a table's length.
pub const ENTRIES: usize = MAX_ENTRIES as usize;

/// One of something for each entry, by its place in the manifest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct PerEntry<T>([T; ENTRIES]);

impl<T> PerEntry<T> {
    fn get_mut(&mut self, entry: usize) -> Option<&mut T> {
        self.0.get_mut(entry)
    }
}

/// Every index is one of [`ENTRIES`], so nothing here can panic. The
/// places the crate uses come from a manifest's own entries, which pass
/// none; one that did would be taken modulo their number.
#[allow(clippy::indexing_slicing)]
impl<T> core::ops::Index<usize> for PerEntry<T> {
    type Output = T;

    fn index(&self, entry: usize) -> &T {
        &self.0[entry % ENTRIES]
    }
}

#[allow(clippy::indexing_slicing)]
impl<T> core::ops::IndexMut<usize> for PerEntry<T> {
    fn index_mut(&mut self, entry: usize) -> &mut T {
        &mut self.0[entry % ENTRIES]
    }
}

/// Decodes a manifest strictly: every octet is read, and a field this
/// build doesn't know is refused, since the root server and the manifest
/// come from one build. What it returns borrows `octets`.
pub fn decode(octets: &[u8]) -> Result<Manifest<'_>, DecodeError> {
    let mut cx = DecodeCx::new(manifest::MINOR, Mode::Strict, 0);
    decode_all(octets, &mut cx, Manifest::decode)
}

/// The octets [`encode`] writes for `m`.
pub fn encoded_len(m: &Manifest<'_>) -> Result<usize, EncodeError> {
    let mut w = Writer::measure();
    m.encode(&mut w, &EncodeCx::at(manifest::MINOR))?;
    Ok(w.len())
}

/// Encodes `m` into `buf`, and returns the octets written.
pub fn encode<'b>(m: &Manifest<'_>, buf: &'b mut [u8]) -> Result<&'b [u8], EncodeError> {
    let len = {
        let mut w = Writer::new(buf);
        m.encode(&mut w, &EncodeCx::at(manifest::MINOR))?;
        w.len()
    };
    buf.get(..len).ok_or(EncodeError::Overflow)
}
