// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's ID, read from the mapped block's ID record (K67): absent,
//! then written by the manager, and the wait on the ID eventcount. And its
//! request-ID prefix (K91): absent, present, and written again with the
//! ID.

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use aspis_rt::abi::eventcount_v1;
use aspis_rt::id::{self, WaitError};
use aspis_startup_block::{ID_EVENTCOUNT, ID_OCTETS, ID_PRESENT};
use common::{Answer, recorder};

/// `install`'s record is the process's, so the tests take turns.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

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
    let _turn = turn();
    let mut rec = Box::new(Record([0; 48]));
    rec.0[ID_EVENTCOUNT..ID_EVENTCOUNT + 8].copy_from_slice(&0x77u64.to_le_bytes());
    // Octets already there while absent are not an ID (K67's race).
    rec.0[ID_OCTETS] = 9;
    let r: *mut Record = &mut *rec;
    // SAFETY: the record lives to the end of the test, 8-aligned, and only
    // the test's "manager" writes it; uninstalled before it is freed.
    unsafe { id::install(r.cast::<u8>(), core::ptr::null()) };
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
    unsafe { id::install((&mut *rec2 as *mut Record).cast::<u8>(), core::ptr::null()) };
    assert_eq!(id::wait_id(), Err(WaitError::NotWritten));

    // No eventcount, no ID.
    let mut rec3 = Box::new(Record([0; 48]));
    // SAFETY: as above.
    unsafe { id::install((&mut *rec3 as *mut Record).cast::<u8>(), core::ptr::null()) };
    assert_eq!(id::wait_id(), Err(WaitError::NoEventcount));
    // A present word other than 1 isn't present.
    rec3.0[ID_PRESENT] = 2;
    assert_eq!(id::id(), None);
    // SAFETY: uninstalls.
    unsafe { id::install(core::ptr::null(), core::ptr::null()) };
    assert_eq!(id::id(), None);
    drop((rec, rec2, rec3));
}

/// The two words the manager writes and the ID's octets, as atomics, so
/// the test's own threads don't race: the ID record, then the prefix.
#[repr(C)]
struct Shared {
    record: [AtomicU64; 6],
    prefix: AtomicU64,
}

impl Shared {
    fn new(prefix: [u8; 8]) -> Shared {
        Shared {
            record: [const { AtomicU64::new(0) }; 6],
            prefix: AtomicU64::new(u64::from_ne_bytes(prefix)),
        }
    }

    /// The manager's stores, in K67's order.
    fn write(&self, id: [u8; 32], prefix: [u8; 8]) {
        for (w, o) in self.record[ID_OCTETS / 8..].iter().zip(id.chunks(8)) {
            w.store(u64::from_ne_bytes(o.try_into().unwrap()), Ordering::Relaxed);
        }
        self.prefix
            .store(u64::from_ne_bytes(prefix), Ordering::Relaxed);
        self.record[ID_PRESENT / 8].store(1u64.to_le(), Ordering::Release);
    }

    fn install(&self, with_prefix: bool) {
        let prefix = if with_prefix {
            self.prefix.as_ptr().cast::<u8>().cast_const()
        } else {
            core::ptr::null()
        };
        // SAFETY: the caller keeps `self` until it uninstalls; both are
        // 8-aligned, and only `write` changes them.
        unsafe { id::install(self.record.as_ptr().cast::<u8>(), prefix) };
    }
}

fn uninstall() {
    // SAFETY: uninstalls.
    unsafe { id::install(core::ptr::null(), core::ptr::null()) };
}

#[test]
fn the_request_id_prefix() {
    let _turn = turn();
    // Before the start.
    uninstall();
    assert_eq!(id::request_prefix(), None);

    // A prefix with no ID record isn't read: the present word is always
    // looked at first (K67's order).
    let s = Shared::new(*b"SPWN\0\0\0\x05");
    // SAFETY: as for `Shared::install`.
    unsafe {
        id::install(
            core::ptr::null(),
            s.prefix.as_ptr().cast::<u8>().cast_const(),
        )
    };
    assert_eq!(id::request_prefix(), None);

    // A block with none, as a 1.0 block: no prefix, whatever the ID says.
    let s = Shared::new(*b"SPWN\0\0\0\x05");
    s.install(false);
    assert_eq!(id::request_prefix(), None);
    s.write([7; 32], *b"SPWN\0\0\0\x05");
    assert_eq!(id::id(), Some([7; 32]));
    assert_eq!(id::request_prefix(), None);

    // The spawner's, before any ID; then the manager's, with the ID. Each
    // is read from the mapped words, not remembered.
    let s = Shared::new(*b"SPWN\0\0\0\x05");
    s.install(true);
    assert_eq!(id::id(), None);
    assert_eq!(id::request_prefix(), Some(*b"SPWN\0\0\0\x05"));
    s.write([9; 32], *b"\x91random\x17");
    assert_eq!(id::request_prefix(), Some(*b"\x91random\x17"));
    assert_eq!(id::id(), Some([9; 32]));
    uninstall();
}

/// A thread that reads while the manager writes: the prefix is the old one
/// or the new one, never a mix, and once the ID is there it is the new one.
#[test]
fn the_prefix_is_never_torn_and_follows_the_id() {
    let _turn = turn();
    const OLD: [u8; 8] = [0x11; 8];
    const NEW: [u8; 8] = [0xee; 8];
    for round in 0..300 {
        let s = Shared::new(OLD);
        s.install(true);
        std::thread::scope(|t| {
            t.spawn(|| {
                for _ in 0..round {
                    core::hint::spin_loop();
                }
                s.write([3; 32], NEW);
            });
            // Bounded: a write that never shows fails the test.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                let before = id::request_prefix().expect("a prefix");
                assert!(before == OLD || before == NEW, "torn: {before:x?}");
                if let Some(id) = id::id() {
                    assert_eq!(id, [3; 32]);
                    assert_eq!(id::request_prefix(), Some(NEW));
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "never written");
            }
        });
        uninstall();
    }
}
