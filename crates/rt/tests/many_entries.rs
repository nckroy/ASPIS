// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A library with more entries than the runtime records versions of
//! (`library::MAX_ENTRIES`) installs, and a call through an entry past
//! them reaches its function: a later library stays readable while it
//! carries the majors a program uses (ADR 0059, rule 6).
//!
//! A library installs once per process, so this file is its own test
//! binary.

mod common;

use aspis_kil_format::{Spec, write};
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use aspis_rt::library::{self, MAX_ENTRIES};
use common::{TestPage, scripted};
use idl_rt::kernel::Slot;

#[test]
fn a_library_past_the_recorded_entries_installs() {
    let mut b = vec![0u8; 0x4000];
    // MAX_ENTRIES interfaces before the eventcount's, which is the last.
    let filler: Vec<Spec<'_>> = (0..MAX_ENTRIES as u16)
        .map(|i| Spec {
            interface: 0x0001 + i,
            major: 1,
            minor: 0,
            flags: 0,
            functions: &[0, 0x3000],
        })
        .collect();
    let mut specs = filler;
    specs.push(Spec {
        interface: 0x0103,
        major: 1,
        minor: 0,
        flags: 0,
        // advance only.
        functions: &[0, 0x3000],
    });
    assert_eq!(specs.len(), MAX_ENTRIES + 1);
    write(&mut b, &specs, 0x3000, 0x4000).expect("write");
    let lib: &'static [u8] = Vec::leak(b);
    // SAFETY: readable for the process's life, never changed.
    unsafe { library::install(lib.as_ptr()) }.expect("install");
    assert_eq!(library::minor(0x0103, 1), Some(0));

    let _p = TestPage::install();
    let seen = scripted();
    let ec = Eventcount::from(Slot(1));
    assert!(eventcount::Calls::advance(&ec).is_ok());
    assert_eq!(seen.borrow().len(), 1);
    assert_eq!(seen.borrow()[0].interface, 0x0103);
}
