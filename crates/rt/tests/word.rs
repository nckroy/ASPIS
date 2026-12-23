// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Waits on words of 32 bits (`aspis_rt::word`), and what is left of the
//! main thread's stack.

mod common;

use aspis_kil_format::word::{Error, rpc};
use aspis_rt::thread;
use aspis_rt::time::Deadline;
use aspis_rt::word::{Waited, wait, wake};
use common::{Answer, recorder};

const SPACE: u16 = 0x0109;
/// The interface's own errors, by their numbers.
const VALUE_CHANGED: Error = Error::own(18);
const NOT_MAPPED: Error = Error::own(12);

#[test]
fn what_a_waits_answer_means() {
    let word = 7u32;
    for (answer, until, want) in [
        (0, None, Waited::Woken),
        (VALUE_CHANGED.word(), None, Waited::Changed),
        (
            Error::rpc(rpc::DEADLINE_PASSED).word(),
            Some(9),
            Waited::Late,
        ),
        (Error::rpc(rpc::CANCELED).word(), None, Waited::Failed),
        (NOT_MAPPED.word(), None, Waited::Failed),
    ] {
        let seen = recorder(move |_| Answer {
            word: answer,
            output: vec![],
        });
        assert_eq!(wait(&word, 7, until.map(Deadline::at)), want);
        let s = seen.borrow();
        assert_eq!((s.len(), s[0].interface, s[0].method), (1, SPACE, 3));
        let at = std::ptr::from_ref(&word).addr() as u64;
        assert_eq!(s[0].input, [at, 4, 7, until.unwrap_or(0)]);
    }
}

#[test]
fn a_wake_says_how_many() {
    let word = 0u32;
    for (answer, output, want) in [(0, vec![3], 3), (NOT_MAPPED.word(), vec![0], 0)] {
        let seen = recorder(move |_| Answer {
            word: answer,
            output: output.clone(),
        });
        assert_eq!(wake(&word, u64::MAX), want);
        let at = std::ptr::from_ref(&word).addr() as u64;
        assert_eq!(seen.borrow()[0].input, [at, u64::MAX]);
        assert_eq!(seen.borrow()[0].method, 4);
    }
}

/// The one test that records a stack: the record is the process's.
#[test]
fn what_is_left_of_the_main_threads_stack() {
    assert_eq!(thread::stack_left(), None);
    let here = 0u8;
    let here = std::ptr::from_ref(&here).addr() as u64;
    // As if this thread's stack went 64 KiB further down.
    thread::install_main_stack(here - 0x10000, 0x20000);
    let left = thread::stack_left().unwrap();
    assert!((0xf000..0x11000).contains(&left), "{left:#x}");
    // Another thread's stack is elsewhere.
    let other = std::thread::spawn(thread::stack_left).join().unwrap();
    assert_eq!(other, None);
    // Past the end, and below the start.
    thread::install_main_stack(here + 0x10000, 0x20000);
    assert_eq!(thread::stack_left(), None);
    thread::install_main_stack(here - 0x20000, 0x10000);
    assert_eq!(thread::stack_left(), None);
}
