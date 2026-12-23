// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much stack is left, for Cedar (C26a). This is ASPIS's own crate in
//! the place of the published one of this name, with the two functions that
//! Cedar calls. The published crate moves to a new stack when the old one
//! runs out. This one never does: a program has one stack, with one limit
//! and a guard page below it.

#![no_std]
#![forbid(unsafe_code)]

use aspis_rt::thread::stack_left;

/// The octets left of the calling thread's stack. None if nobody knows, which
/// Cedar takes for "enough". In an ASPIS program that is a thread other than
/// the main one, and only the main one uses Cedar.
pub fn remaining_stack() -> Option<usize> {
    stack_left().map(|n| n as usize)
}

/// Runs `callback`, if `red_zone` octets of stack are left.
///
/// # Panics
///
/// If fewer are left, or, in an ASPIS program, if nobody knows how many. The
/// limits on what reaches Cedar are there so that it never comes to this.
pub fn maybe_grow<R, F: FnOnce() -> R>(red_zone: usize, _stack_size: usize, callback: F) -> R {
    run(remaining_stack(), red_zone, callback)
}

fn run<R>(left: Option<usize>, red_zone: usize, callback: impl FnOnce() -> R) -> R {
    assert!(
        enough(left, red_zone),
        "the stack is full: fewer than {red_zone} octets are left"
    );
    callback()
}

/// Whether `red_zone` octets are left, of which `left` says how many there
/// are. On a host the tests' threads have stacks that nobody recorded.
fn enough(left: Option<usize>, red_zone: usize) -> bool {
    match left {
        Some(left) => left >= red_zone,
        None => cfg!(not(target_os = "none")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_rt::thread::install_main_stack;

    #[test]
    fn exactly_enough_and_one_too_few() {
        assert!(enough(Some(100), 100));
        assert!(!enough(Some(99), 100));
        assert!(enough(Some(0), 0));
        // A host's thread that nobody knows of.
        assert!(enough(None, usize::MAX));
    }

    /// The one test that records a stack: the record is the process's.
    #[test]
    fn cedars_two_functions() {
        assert_eq!(remaining_stack(), None);
        assert_eq!(maybe_grow(1 << 40, 0, || 7), 7);

        let here = 0u8;
        let here = core::ptr::from_ref(&here).addr() as u64;
        // As if this thread's stack ended 64 KiB further down.
        install_main_stack(here - 0x10000, 0x20000);
        let left = remaining_stack().unwrap();
        assert!((0xf000..0x11000).contains(&left), "{left:#x}");
        assert_eq!(maybe_grow(0x8000, 1 << 20, || 7), 7);
        // A pointer outside the bounds is another thread's.
        install_main_stack(here + 0x10000, 0x20000);
        assert_eq!(remaining_stack(), None);
    }

    /// The closure doesn't run.
    #[test]
    #[should_panic(expected = "the stack is full: fewer than 32768")]
    fn one_too_few_ends_the_process() {
        run(Some(0x7fff), 0x8000, || unreachable!())
    }

    #[test]
    fn exactly_enough_runs_in_place() {
        assert_eq!(run(Some(0x8000), 0x8000, || 7), 7);
    }
}
