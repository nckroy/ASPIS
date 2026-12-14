// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A later library's longer header and build ID install, and a call
//! reaches its function past them (`aspis_kil_format`, "Extending the
//! table"; ADR 0059, rule 6): the runtime finds the entries where the
//! header says, not at 32 octets.
//!
//! A library installs once per process, so this file is its own test
//! binary.

mod common;

use aspis_kil_format::{HEADER_SIZE, Spec, write};
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use aspis_rt::library;
use common::{TestPage, scripted};
use idl_rt::kernel::Slot;

const CODE: usize = 0x3000;

#[test]
fn a_header_of_48_octets_and_a_build_id_install() {
    let mut b = vec![0u8; 0x4000];
    let specs = [Spec {
        interface: 0x0103,
        major: 1,
        minor: 2,
        flags: 0,
        // advance only.
        functions: &[0, 0x3000],
    }];
    write(&mut b, &specs, CODE as u32, 0x4000).expect("write");
    // A header of 48 octets, its last 16 nonzero, and a build ID of 8:
    // the entry and its function table move 24 octets on.
    let (size, id) = (48u16, 8u16);
    let shift = usize::from(size + id) - HEADER_SIZE;
    b.copy_within(HEADER_SIZE..CODE - shift, HEADER_SIZE + shift);
    b[HEADER_SIZE..HEADER_SIZE + shift].fill(0x5a);
    b[10..12].copy_from_slice(&size.to_le_bytes());
    b[30..32].copy_from_slice(&id.to_le_bytes());
    let entries = HEADER_SIZE + shift;
    b[16..20].copy_from_slice(&(entries as u32).to_le_bytes());
    let at = entries + 12;
    let table = u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) + shift as u32;
    b[at..at + 4].copy_from_slice(&table.to_le_bytes());
    let lib: &'static [u8] = Vec::leak(b);
    // SAFETY: readable for the process's life, never changed.
    unsafe { library::install(lib.as_ptr()) }.expect("install");
    assert_eq!(library::minor(0x0103, 1), Some(2));

    let _p = TestPage::install();
    let seen = scripted();
    let ec = Eventcount::from(Slot(1));
    assert!(eventcount::Calls::advance(&ec).is_ok());
    assert_eq!(seen.borrow().len(), 1);
    assert_eq!(seen.borrow()[0].interface, 0x0103);
}
