// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A listing is followed page by page until its cursor comes back 0
//! (K41), and an error ends it.

mod common;

use aspis_rt::kernel::{Job, JobMemory};
use aspis_rt::listing;
use common::{Answer, TestPage, recorder};
use idl_rt::kernel::{Slot, buffer};

#[test]
fn pages_until_the_cursor_is_zero() {
    let p = TestPage::install();
    let page = p.page();
    // Three pages of pieces: two, two, one.
    let seen = recorder(move |s| {
        let cursor = s.input[0];
        let (bases, next): (&[u64], u64) = match cursor {
            0 => (&[0x1000, 0x2000], 2),
            2 => (&[0x3000, 0x4000], 4),
            4 => (&[0x5000], 0),
            c => panic!("cursor {c}"),
        };
        for (i, b) in bases.iter().enumerate() {
            page.write_word(buffer::BUFFER_WORDS + 16 * i, *b);
            page.write_word(buffer::BUFFER_WORDS + 16 * i + 8, 12);
        }
        Answer {
            word: 0,
            output: vec![bases.len() as u64, next],
        }
    });
    let all: Vec<u64> = listing::pieces(Job::from(Slot(3)))
        .flat_map(|r| r.unwrap().pieces.as_slice().to_vec())
        .map(|p| p.base)
        .collect();
    assert_eq!(all, [0x1000, 0x2000, 0x3000, 0x4000, 0x5000]);
    let cursors: Vec<u64> = seen.borrow().iter().map(|s| s.input[0]).collect();
    assert_eq!(cursors, [0, 2, 4]);
    // The same through a job's memory.
    seen.borrow_mut().clear();
    assert_eq!(listing::memory_pieces(JobMemory::from(Slot(4))).count(), 3);
    assert!(seen.borrow().iter().all(|s| s.interface == 0x0113));
}

#[test]
fn an_error_ends_the_listing() {
    let _p = TestPage::install();
    let n = std::rc::Rc::new(std::cell::Cell::new(0));
    let k = n.clone();
    recorder(move |_| {
        k.set(k.get() + 1);
        if k.get() == 2 {
            Answer {
                word: aspis_kil_format::word::Error::own(1).word(),
                output: vec![],
            }
        } else {
            Answer {
                word: 0,
                output: vec![0, 5, 0],
            }
        }
    });
    let r: Vec<bool> = listing::children(Job::from(Slot(3)), 0, &[])
        .map(|r| r.is_ok())
        .collect();
    assert_eq!(r, [true, false]);
    assert_eq!(n.get(), 2);
}

#[test]
fn a_cursor_that_stands_still_ends_the_listing() {
    // A page whose next cursor is the one it was called with would repeat
    // for ever: the listing yields it, then ends with an internal error.
    let _p = TestPage::install();
    let seen = recorder(move |_| Answer {
        word: 0,
        output: vec![0, 3, 0],
    });
    let r: Vec<_> = listing::children(Job::from(Slot(3)), 0, &[])
        .take(5)
        .collect();
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r[0].is_ok() && r[1].is_ok());
    let e = r[2].as_ref().unwrap_err();
    assert!(
        matches!(e.rpc(), Some(idl_rt::error::RpcError::Internal(_))),
        "{e:?}"
    );
    let cursors: Vec<u64> = seen.borrow().iter().map(|s| s.input[0]).collect();
    assert_eq!(cursors, [0, 3]);
}

#[test]
fn a_cursor_that_goes_back_ends_the_listing() {
    // Every kernel cursor only moves on, so a next cursor behind the one
    // passed, here 0 then 5 then 3, could cycle for ever: the listing
    // yields that page, then ends with an internal error.
    let _p = TestPage::install();
    let next = std::cell::Cell::new(0usize);
    let seen = recorder(move |_| {
        let n = [5u64, 3, 5][next.get().min(2)];
        next.set(next.get() + 1);
        Answer {
            word: 0,
            output: vec![0, n, 0],
        }
    });
    let r: Vec<_> = listing::children(Job::from(Slot(3)), 0, &[])
        .take(5)
        .collect();
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r[0].is_ok() && r[1].is_ok());
    let e = r[2].as_ref().unwrap_err();
    assert!(
        matches!(e.rpc(), Some(idl_rt::error::RpcError::Internal(_))),
        "{e:?}"
    );
    let cursors: Vec<u64> = seen.borrow().iter().map(|s| s.input[0]).collect();
    assert_eq!(cursors, [0, 5]);
}
