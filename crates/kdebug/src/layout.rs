// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The words of the debugger calls' values in the IPC buffer (C70; ADR
//! 0061, rule 3; kernel specification, "Debugger access to threads and
//! memory"): `thread/read_debug`'s `debug_state`, and the FP register
//! calls' `fp_registers`. Each is `aspis.kernel.thread`'s struct in the
//! kernel codec's layout, one word a field in declaration order, an array
//! with no count. The kernel writes and reads exactly these words, and
//! `crates/interfaces/tests/kernel.rs` checks them against the generated
//! codecs, as the kernel specification's "The private ABI" asks of a
//! layout the kernel writes itself.

use crate::compose::{Kind, describe};
use crate::counts::Counts;
use crate::state::ThreadDebug;

/// The slots `read_debug` reports, in `debug_state.slots`' order:
/// breakpoint slots 0 to 5, then watchpoint slots 0 to 3.
pub const SLOTS: [(Kind, u8); 10] = [
    (Kind::Breakpoint, 0),
    (Kind::Breakpoint, 1),
    (Kind::Breakpoint, 2),
    (Kind::Breakpoint, 3),
    (Kind::Breakpoint, 4),
    (Kind::Breakpoint, 5),
    (Kind::Watchpoint, 0),
    (Kind::Watchpoint, 1),
    (Kind::Watchpoint, 2),
    (Kind::Watchpoint, 3),
];

/// The words of one `debug_slot`: kind, number, enabled, address, size
/// and access.
pub const SLOT_WORDS: usize = 6;

/// The words of `debug_state`: the two counts, the step interval and the
/// steps left, then [`SLOTS`]' slots, [`SLOT_WORDS`] each.
pub const DEBUG_STATE_WORDS: usize = 64;

/// The words of `fp_registers`: `v0` to `v31`, each its low word then its
/// high one, then `FPSR` and `FPCR`.
pub const FP_WORDS: usize = 66;

/// `read_debug`'s words for a thread's state `d`, under the published
/// `counts`. A slot that isn't enabled is reported with every field but
/// its kind and number 0. An enabled slot's pair is always safe to load
/// ([`crate::compose::is_safe`]), so it describes back; one that didn't
/// would be reported as not enabled.
pub fn debug_state_words(d: &ThreadDebug, counts: Counts) -> [u64; DEBUG_STATE_WORDS] {
    let mut words = [0u64; DEBUG_STATE_WORDS];
    let mut out = words.iter_mut();
    let header = [
        u64::from(counts.breakpoints),
        u64::from(counts.watchpoints),
        d.step_interval,
        d.steps_left,
    ];
    // The values first: `zip` takes from its first iterator before it
    // finds the second ended, so `out` must be the second.
    for (v, o) in header.into_iter().zip(out.by_ref()) {
        *o = v;
    }
    for &(kind, n) in &SLOTS {
        let seen = d
            .is_enabled(kind, usize::from(n))
            .then(|| d.slot(kind, usize::from(n)))
            .flatten()
            .and_then(|p| describe(kind, p));
        let [enabled, address, size, access] = match seen {
            Some(s) => [1, s.address, u64::from(s.size), u64::from(s.access)],
            None => [0; 4],
        };
        let slot = [kind as u64, u64::from(n), enabled, address, size, access];
        for (v, o) in slot.into_iter().zip(out.by_ref()) {
            *o = v;
        }
    }
    words
}

/// `read_fp_registers`' words for the registers `q`, `fpsr` and `fpcr`.
pub fn fp_words(q: &[u128; 32], fpsr: u64, fpcr: u64) -> [u64; FP_WORDS] {
    let mut words = [0u64; FP_WORDS];
    let halves = q.iter().flat_map(|&q| [q as u64, (q >> 64) as u64]);
    for (o, v) in words.iter_mut().zip(halves.chain([fpsr, fpcr])) {
        *o = v;
    }
    words
}

/// The registers `write_fp_registers`' words give, as [`fp_words`] lays
/// them out: `q`, `fpsr` and `fpcr`.
pub fn fp_from_words(words: &[u64; FP_WORDS]) -> ([u128; 32], u64, u64) {
    let mut it = words.iter().copied();
    let mut q = [0u128; 32];
    for r in &mut q {
        let lo = it.next().unwrap_or(0);
        let hi = it.next().unwrap_or(0);
        *r = u128::from(lo) | u128::from(hi) << 64;
    }
    let fpsr = it.next().unwrap_or(0);
    let fpcr = it.next().unwrap_or(0);
    (q, fpsr, fpcr)
}
