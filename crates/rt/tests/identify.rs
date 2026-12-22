// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What identify says of a capability, and a capability type's check on
//! it (K75; ADR 0066, rule 1): kinds by their interface names, rights
//! as reported, and immutable from a memory object's info. The slot is
//! named at the depth an invocation of the address stops at: identify asks
//! at depth 64 first, which the kernel refuses here, where every root slot
//! holds a capability that isn't a CNode with bits left over, and then at
//! the root's level (`cspace::resolve`; `aspis_rt::identify::reached`).

mod common;

use aspis_rt::cspace;
use aspis_rt::identify::{CheckError, check_cap, identify, kind_of};
use common::{Answer, recorder};
use idl_rt::cap::Rights;
use idl_rt::error::Outcome;
use idl_rt::kernel::Slot;
use idl_rt::meta::{CapType, Identity, Kind};

const ROOT: u64 = 0x10;

/// The address of root slot `i`: a root of radix 12 and no guard resolves
/// an address's top 12 bits.
const fn at(i: u64) -> u64 {
    i << 52
}

/// Capability address -> (public kind, rights, memory flags).
fn backend() -> std::rc::Rc<std::cell::RefCell<Vec<common::Seen>>> {
    recorder(|s| match (s.interface, s.method) {
        (0x0107, 7) if s.input[1] == 64 => Answer {
            // A depth mismatch, as `kcap::lookup::lookup_slot` gives it.
            word: aspis_kil_format::word::Error::own(4).word(),
            output: vec![],
        },
        (0x0107, 7) => {
            assert_eq!(s.target, ROOT, "resolved from the root");
            assert_eq!(
                s.input[1], 12,
                "the root's level, where an invocation stops"
            );
            let (kind, rights) = match s.input[0] {
                1 => (0x0100, 0xb),
                2 => (0x010a, 1),
                3 => (0x010a, 3),
                4 => (0, 0),
                5 => (0x0111, 0),
                6 => (0x0042, 3),
                _ => {
                    return Answer {
                        word: aspis_kil_format::word::Error::own(1).word(),
                        output: vec![],
                    };
                }
            };
            Answer {
                word: 0,
                output: vec![kind, rights],
            }
        }
        (0x010a, 4) => Answer {
            word: 0,
            output: vec![1, if s.target == at(2) { 1 << 8 } else { 0 }, 1],
        },
        other => panic!("{other:?}"),
    })
}

#[test]
fn kinds_by_interface() {
    assert_eq!(kind_of(0), None);
    assert_eq!(kind_of(0x0100), Some(Kind::Endpoint));
    assert_eq!(kind_of(0x010a), Some(Kind::Object("aspis.kernel.memory")));
    assert_eq!(kind_of(0x0114), Some(Kind::Object("aspis.kernel.clock")));
    assert_eq!(kind_of(0x0115), Some(Kind::Object("aspis.kernel.device")));
    // A number that names no kernel interface.
    assert_eq!(kind_of(0x0042), None);
    assert_eq!(kind_of(0xffff), None);
}

#[test]
fn identify_and_check() {
    // No root yet: internal, unreachable, no call.
    let seen = backend();
    let e = identify(at(1)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Unreachable);
    assert!(seen.borrow().is_empty());
    cspace::install_root(Slot(ROOT), 12, 0, 0).unwrap();

    assert_eq!(
        identify(at(1)).unwrap(),
        Some(Identity {
            kind: Kind::Endpoint,
            rights: Rights(0xb),
            immutable: false
        })
    );
    let imm = identify(at(2)).unwrap().unwrap();
    assert_eq!(imm.kind, Kind::Object("aspis.kernel.memory"));
    assert!(imm.immutable);
    assert!(!identify(at(3)).unwrap().unwrap().immutable);
    assert_eq!(identify(at(4)).unwrap(), None);
    // The boot framebuffer has a number: identify names it.
    assert_eq!(
        identify(at(5)).unwrap().unwrap().kind,
        Kind::Object("aspis.kernel.boot_framebuffer")
    );
    assert_eq!(identify(at(6)).unwrap(), None);
    assert!(identify(at(99)).is_err());

    let session = CapType {
        interface: "aspis.catalog",
        major: 1,
        minor: 0,
        kernel_object: false,
        rights: Rights::NONE,
        immutable: false,
    };
    let frozen = CapType {
        interface: "aspis.kernel.memory",
        major: 1,
        minor: 0,
        kernel_object: true,
        rights: Rights::READ,
        immutable: true,
    };
    assert_eq!(check_cap(&session, at(1)), Ok(()));
    assert!(matches!(
        check_cap(&session, at(2)),
        Err(CheckError::Mismatch(_))
    ));
    assert_eq!(check_cap(&frozen, at(2)), Ok(()));
    assert!(matches!(
        check_cap(&frozen, at(3)),
        Err(CheckError::Mismatch(_))
    ));
    assert!(matches!(
        check_cap(&frozen, at(4)),
        Err(CheckError::Mismatch(_))
    ));
    assert!(matches!(
        check_cap(&frozen, at(99)),
        Err(CheckError::Identify(_))
    ));
}
