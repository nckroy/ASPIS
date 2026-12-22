// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sleeping is a word wait on the runtime's own word with a deadline
//! (kernel specification K19; ADR 0053, rule 6): a timeout ends it; a wake or a changed
//! word before the deadline waits again; cancellation ends it early.

mod common;

use std::cell::Cell;
use std::rc::Rc;

use aspis_kil_format::word::{DELIVERED, Error, rpc};
use aspis_rt::buffer::Serving;
use aspis_rt::time::{self, Deadline, SleepError};
use common::{Answer, TestPage, recorder};
use idl_rt::kernel::buffer;
use idl_rt::rpc::v1::errors::Error as RpcError;

const CLOCK: u16 = 0x0114;
const SPACE: u16 = 0x0109;

/// A host clock that advances 10 counts a read, and a word wait that
/// answers from `waits` in turn.
fn host(waits: Vec<u64>) -> (Rc<Cell<u64>>, Rc<std::cell::RefCell<Vec<common::Seen>>>) {
    let now = Rc::new(Cell::new(100));
    let n = now.clone();
    let mut waits = waits.into_iter();
    let seen = recorder(move |s| match (s.interface, s.method) {
        (CLOCK, 1) => {
            n.set(n.get() + 10);
            Answer {
                word: 0,
                output: vec![n.get()],
            }
        }
        (CLOCK, 5) => Answer {
            word: 0,
            output: vec![n.get() + s.input[0] / 2],
        },
        (SPACE, 3) => Answer {
            word: waits.next().expect("a wait answer"),
            output: vec![],
        },
        other => panic!("{other:?}"),
    });
    (now, seen)
}

#[test]
fn deadlines() {
    assert_eq!(Deadline::at(0).counts(), 1);
    assert_eq!(Deadline::at(7).counts(), 7);
    let _h = host(vec![]);
    assert_eq!(Deadline::after(100).unwrap().counts(), 150);
    assert!(Deadline::at(1).has_passed().unwrap());
    assert!(!Deadline::at(1 << 40).has_passed().unwrap());
    assert_eq!(time::now().unwrap(), 130);
}

#[test]
fn a_timeout_ends_the_sleep() {
    let p = TestPage::install();
    p.page().write_word(buffer::USER_DATA, 42);
    let (_, seen) = host(vec![Error::rpc(rpc::DEADLINE_PASSED).word()]);
    time::sleep_until(Deadline::at(500)).unwrap();
    let s = seen.borrow();
    let w = s.iter().find(|c| c.interface == SPACE).unwrap();
    assert_eq!(w.target, 0, "word_wait is static");
    assert_eq!(
        w.input,
        [p.page().address() + buffer::USER_DATA as u64, 8, 42, 500]
    );
}

/// The word that a sleep waits on is the served request's deadline's too.
#[test]
fn a_thread_that_serves_a_request_can_sleep() {
    let p = TestPage::install();
    let (_, seen) = host(vec![Error::rpc(rpc::DEADLINE_PASSED).word()]);
    let _s = Serving::new(Some(700)).unwrap();
    time::sleep_until(Deadline::at(500)).unwrap();
    let s = seen.borrow();
    let w = s.iter().find(|c| c.interface == SPACE).unwrap();
    assert_eq!(w.input[2..], [700, 500]);
    assert_eq!(p.page().read_word(buffer::USER_DATA), 700);
}

#[test]
fn early_wakes_wait_again() {
    let _p = TestPage::install();
    // A wake, a changed word, then the deadline.
    let (_, seen) = host(vec![
        0,
        Error::own(18).word(),
        Error::rpc(rpc::DEADLINE_PASSED).word(),
    ]);
    time::sleep_until(Deadline::at(1 << 40)).unwrap();
    assert_eq!(
        seen.borrow()
            .iter()
            .filter(|c| c.interface == SPACE)
            .count(),
        3
    );
}

#[test]
fn a_wake_past_the_deadline_ends_it() {
    let _p = TestPage::install();
    let (_, seen) = host(vec![0]);
    time::sleep(10).unwrap();
    assert_eq!(
        seen.borrow()
            .iter()
            .filter(|c| c.interface == SPACE)
            .count(),
        1
    );
}

#[test]
fn cancellation_ends_it_early() {
    let _p = TestPage::install();
    let _h = host(vec![Error::rpc(rpc::CANCELED).word() | DELIVERED]);
    match time::sleep_until(Deadline::at(1 << 40)) {
        Err(SleepError::Wait(e)) => assert!(matches!(e.rpc(), Some(RpcError::Canceled(_)))),
        other => panic!("{other:?}"),
    }
}

#[test]
fn no_buffer_no_sleep() {
    let _h = host(vec![]);
    assert!(matches!(
        time::sleep_until(Deadline::at(5)),
        Err(SleepError::Wait(_))
    ));
}
