// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's placeholder (C17b; kernel specification K80).
//!
//! Production images carry it as the initial image's `root-server` entry
//! until C19 builds the real root server. The boot stub places it and the
//! kernel builds its address space and first thread, which production
//! never resumes. It exits at once.
//!
//! It starts through `aspis-rt`'s [`entry!`](aspis_rt::entry), which reads
//! the startup block and installs the library (K65), and formats a value
//! with `{:?}` so that its link pulls in `core::fmt`'s constants: those
//! are what a plain `-z text` link refuses, and what the `user` profile's
//! fat LTO makes position-independent (ADR 0035, rule 5; K79). `main`'s
//! status is the process's exit status (K81).

#![no_std]
#![no_main]

use core::fmt::{self, Write as _};
use core::hint::black_box;

use aspis_rt::start::Start;

/// A fixed buffer on the stack that `core::fmt` writes into.
struct Buf {
    bytes: [u8; 64],
    len: usize,
}

impl fmt::Write for Buf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let dst = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The root server's work, for now none: it formats one value and ends.
fn main(start: &mut Start<'_>) -> u64 {
    // A tuple's and an option's `Debug` go through `core::fmt`'s builders.
    let boot: (Option<u64>, &str) = (
        black_box(Some(start.block.self_.first_free)),
        black_box("root server"),
    );
    let mut buf = Buf {
        bytes: [0; 64],
        len: 0,
    };
    // Keep the formatted text alive, so the formatting isn't optimized out.
    let status = match write!(buf, "{boot:?}") {
        Ok(()) => 0,
        Err(_) => 1,
    };
    black_box(buf.bytes.get(..buf.len));
    status
}

aspis_rt::entry!(main);
