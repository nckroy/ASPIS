// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pages of a job's memory that a spawn writes, counted from the
//! executable before anything is made (C19).
//!
//! The engine writes a process's first pages through the spawner's own
//! windows, and the process's job pays for each one as it is touched. A
//! job short of them would fault the spawner's thread, not the process. So
//! whoever sizes the job counts first: the build, which refuses a boot
//! manifest that reserves too little, and the root server, which lends
//! what a job lacks before the spawn begins.
//!
//! [`count`] is one computation for both of its users.
//! [`Pages::windows`] is what the engine's own check of its window area
//! reads, so the count can't drift from what the engine maps.
//! [`Pages::written`] adds the one page it writes outside that area, the
//! startup block's. It is an upper bound: a clone's page that no
//! relocation and no tail reaches keeps sharing the executable's frame.
//!
//! **The process's capability table isn't among them**, whatever its size
//! ([`Session::set_table_bits`](crate::Session::set_table_bits)). Its octets
//! are the spawn memory's, which was the job's before, and the kernel clears
//! them. So a larger table needs a larger piece, not more pages.

use aspis_elf::{MAX_LOADS, Plan};

use crate::skeleton::Load;
use crate::{PAGE, SpawnError};

/// The pages added to the count for what the kernel makes of the job's own
/// memory as the spawn runs: page tables, mapping records and page-index
/// nodes. It is a guess until the root server's boot test measures it.
pub const KERNEL_PAGES: u64 = 16;

/// What a spawn of one executable writes (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pages {
    /// The segments' clones, whole, and the zero-filled parts a relocation
    /// writes into, whole.
    pub segments: u64,
    /// The thread-pointer area.
    pub tp: u64,
    /// Which segments' zero-filled pages a relocation writes into, by the
    /// segment's index in the plan: each needs a window.
    pub zero_windows: [bool; MAX_LOADS],
}

impl Pages {
    /// The pages of the session's windows past the executable's: the
    /// segments', the thread-pointer area, the IPC buffer, and an
    /// environment of `environment` octets.
    pub fn windows(&self, environment: u64) -> u64 {
        self.segments
            .saturating_add(self.tp)
            .saturating_add(1)
            .saturating_add(environment_pages(environment))
    }

    /// The pages the engine writes, at most: the windows', and the startup
    /// block, whose window is the spawner's for the process's life.
    pub fn written(&self, environment: u64) -> u64 {
        self.windows(environment).saturating_add(1)
    }

    /// The free pages a job needs before a spawn into it begins:
    /// [`Pages::written`] and [`KERNEL_PAGES`].
    pub fn needed(&self, environment: u64) -> u64 {
        self.written(environment).saturating_add(KERNEL_PAGES)
    }
}

/// The pages of an environment of `octets` octets.
pub fn environment_pages(octets: u64) -> u64 {
    octets.div_ceil(PAGE)
}

/// Counts what a spawn of `file` writes, `plan` being its plan. It fails as
/// a session's begin does, on a relocation `aspis-elf` refuses or a TLS
/// block that doesn't fit its area.
pub fn count(plan: &Plan, file: &[u8]) -> Result<Pages, SpawnError> {
    let tls_end = plan
        .tls()
        .map_or(Some(0), |t| t.offset().checked_add(t.memsz));
    let tp = tls_end
        .and_then(aspis_startup_block::layout::tp_pages)
        .ok_or(SpawnError::BadExecutable(aspis_elf::Error::BadTls))?;
    let mut zero_windows = [false; MAX_LOADS];
    for r in aspis_elf::relocations(plan, file) {
        let r = r.map_err(SpawnError::BadExecutable)?;
        for (s, z) in plan.segments().iter().zip(zero_windows.iter_mut()) {
            let l = Load::of(s);
            let end = l.zero_start() + l.zero * PAGE;
            if l.zero > 0 && r.offset.saturating_add(8) > l.zero_start() && r.offset < end {
                *z = true;
            }
        }
    }
    let mut segments = 0;
    for (s, z) in plan.segments().iter().zip(zero_windows) {
        let l = Load::of(s);
        segments += l.clone;
        if z {
            segments += l.zero;
        }
    }
    Ok(Pages {
        segments,
        tp,
        zero_windows,
    })
}
