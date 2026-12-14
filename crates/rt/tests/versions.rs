// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! With a library installed, a call the library can't take is refused
//! before any call (ADR 0065, rule 6; kernel specification K59): a missing interface
//! or major is `version_unsupported`, listing what it serves, and a method
//! past the entry's functions, or whose slot is 0, is `no_such_method`.
//! What it has goes through, on a host to the backend.
//!
//! A library installs once per process, so this file is its own test
//! binary, and its one test installs it.

mod common;

use aspis_kil_format::{Spec, write};
use aspis_rt::interfaces::{
    endpoint::v1 as endpoint, eventcount::v1 as eventcount, thread::v1 as thread,
};
use aspis_rt::kernel::{Endpoint, Eventcount, Thread};
use aspis_rt::library::{self, InstallError};
use common::{TestPage, scripted};
use idl_rt::error::Outcome;
use idl_rt::kernel::{Bounded, Bytes, Slot};
use idl_rt::rpc::v1::errors::Error as RpcError;

#[test]
fn the_library_decides_what_is_called() {
    let mut b = vec![0u8; 0x2000];
    let specs = [
        Spec {
            interface: 0x0100,
            major: 2,
            minor: 4,
            flags: 0,
            functions: &[0, 0x1000],
        },
        Spec {
            interface: 0x0100,
            major: 3,
            minor: 0,
            flags: 0,
            functions: &[0, 0x1000],
        },
        Spec {
            interface: 0x0103,
            major: 1,
            minor: 2,
            flags: 0,
            // advance only; wait's slot is 0; read is past the count.
            functions: &[0, 0x1000, 0],
        },
    ];
    write(&mut b, &specs, 0x1000, 0x2000).expect("write");
    let lib: &'static [u8] = Vec::leak(b);
    // A wrong table is refused, and installs nothing.
    let bad: &'static [u8] = Vec::leak(vec![0u8; 64]);
    // SAFETY: readable for the process's life, never changed.
    let r = unsafe { library::install(bad.as_ptr()) };
    assert!(matches!(r, Err(InstallError::Table(_))));
    assert!(!library::installed());
    // SAFETY: as above.
    unsafe { library::install(lib.as_ptr()) }.expect("install");
    assert!(library::installed());
    assert_eq!(library::base(), Some(lib.as_ptr()));
    assert_eq!(library::minor(0x0103, 1), Some(2));
    assert_eq!(library::minor(0x0100, 1), None);
    // SAFETY: as above.
    assert_eq!(
        unsafe { library::install(lib.as_ptr()) },
        Err(InstallError::Twice)
    );

    let _p = TestPage::install();
    let seen = scripted();
    let ec = Eventcount::from(Slot(1));
    assert!(eventcount::Calls::advance(&ec).is_ok());
    assert_eq!(seen.borrow().len(), 1);

    for e in [
        eventcount::Calls::wait(&ec, 0, None).map(|_| ()),
        eventcount::Calls::read(&ec).map(|_| ()),
    ] {
        let e = e.expect_err("no such method");
        assert_eq!(e.outcome, Outcome::Refused);
        match e.rpc() {
            Some(RpcError::NoSuchMethod(d)) => assert_eq!(d.session_minor, 2),
            other => panic!("{other:?}"),
        }
    }

    // The library serves endpoint 2 and 3, not 1.
    let m = endpoint::plain::Message {
        label: 0,
        data: Bytes::from_slice(&[]).expect("fits"),
        caps: Bounded::new(),
    };
    let e = endpoint::Calls::nb_send(&Endpoint::from(Slot(1)), &m).expect_err("unsupported");
    assert_eq!(e.outcome, Outcome::Refused);
    match e.rpc() {
        Some(RpcError::VersionUnsupported(d)) => {
            let served: Vec<(u16, u16)> = d
                .served
                .iter()
                .map(|v| (v.major, v.highest_minor))
                .collect();
            assert_eq!(served, [(2, 4), (3, 0)]);
        }
        other => panic!("{other:?}"),
    }
    // No thread interface at all: an empty list.
    let e = thread::Calls::suspend(&Thread::from(Slot(1))).expect_err("unsupported");
    match e.rpc() {
        Some(RpcError::VersionUnsupported(d)) => assert_eq!(d.served.iter().count(), 0),
        other => panic!("{other:?}"),
    }
    // None of those reached the backend.
    assert_eq!(seen.borrow().len(), 1);
}
