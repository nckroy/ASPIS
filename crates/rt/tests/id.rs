// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's ID, read from the mapped block's ID record (K67): absent,
//! then written by the manager, and the wait on the ID eventcount.

mod common;

use std::cell::Cell;
use std::rc::Rc;

use aspis_rt::abi::eventcount_v1;
use aspis_rt::id::{self, WaitError};
use aspis_startup_block::{ID_EVENTCOUNT, ID_OCTETS, ID_PRESENT};
use common::{Answer, recorder};

/// An ID record, 8-aligned: present, the ID, the eventcount.
#[repr(C, align(8))]
struct Record([u8; 48]);

/// The manager's write, in K67's order: the octets, then the present word.
fn write(r: *mut Record, id: [u8; 32]) {
    // SAFETY: `r` is the test's own record, which nothing else uses
    // meanwhile.
    unsafe {
        let p = r.cast::<u8>();
        std::ptr::copy_nonoverlapping(id.as_ptr(), p.add(ID_OCTETS), 32);
        std::ptr::copy_nonoverlapping(1u64.to_le_bytes().as_ptr(), p.add(ID_PRESENT), 8);
    }
}

#[test]
fn absent_then_written() {
    let mut rec = Box::new(Record([0; 48]));
    rec.0[ID_EVENTCOUNT..ID_EVENTCOUNT + 8].copy_from_slice(&0x77u64.to_le_bytes());
    // Octets already there while absent are not an ID (K67's race).
    rec.0[ID_OCTETS] = 9;
    let r: *mut Record = &mut *rec;
    // SAFETY: the record lives to the end of the test, 8-aligned, and only
    // the test's "manager" writes it; uninstalled before it is freed.
    unsafe { id::install(r.cast::<u8>()) };
    assert_eq!(id::id(), None);
    assert_eq!(id::eventcount().unwrap().address(), 0x77);

    // The manager writes it during the wait, then advances.
    let id_octets: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    let calls = Rc::new(Cell::new(0));
    let c2 = calls.clone();
    let seen = recorder(move |c| {
        assert_eq!(c.interface, eventcount_v1::INTERFACE);
        assert_eq!(c.method, eventcount_v1::wait::INDEX);
        if c2.get() == 0 {
            write(r, id_octets);
        }
        c2.set(c2.get() + 1);
        Answer {
            word: 0,
            output: vec![1],
        }
    });
    assert_eq!(id::wait_id(), Ok(id_octets));
    assert_eq!(calls.get(), 1);
    let s = seen.borrow();
    assert_eq!(s[0].target, 0x77);
    // Target 1, no deadline.
    assert_eq!(s[0].input, vec![1, 0]);
    drop(s);
    assert_eq!(id::id(), Some(id_octets));
    // Present now: no wait.
    assert_eq!(id::wait_id(), Ok(id_octets));
    assert_eq!(calls.get(), 1);

    // An advance with nothing written is the manager's fault.
    let mut rec2 = Box::new(Record([0; 48]));
    rec2.0[ID_EVENTCOUNT] = 5;
    // SAFETY: as above.
    unsafe { id::install((&mut *rec2 as *mut Record).cast::<u8>()) };
    assert_eq!(id::wait_id(), Err(WaitError::NotWritten));

    // No eventcount, no ID.
    let mut rec3 = Box::new(Record([0; 48]));
    // SAFETY: as above.
    unsafe { id::install((&mut *rec3 as *mut Record).cast::<u8>()) };
    assert_eq!(id::wait_id(), Err(WaitError::NoEventcount));
    // A present word other than 1 isn't present.
    rec3.0[ID_PRESENT] = 2;
    assert_eq!(id::id(), None);
    // SAFETY: uninstalls.
    unsafe { id::install(core::ptr::null()) };
    assert_eq!(id::id(), None);
    drop((rec, rec2, rec3));
}
