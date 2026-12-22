// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The private ABI's tables (C17a; ADR 0059, rule 2; kernel specification
//! K28 and K75): every call number is in range, unique and in its
//! interface's block, with one home method; the method table names each
//! interface ADR 0070 binds; the kind codes are kcap's tags; and the
//! declared-status table has a row for each call and interface (K30).

use std::collections::{BTreeMap, BTreeSet};

use aspis_object_id::well_known;
use kabi::{
    DECLARED, FAULT_FROM, Impl, METHODS, REAL_FIRST, REAL_LAST, SPARE_FIRST, SPARE_LAST,
    TEST_UART_READ, TRAP, block, call, declared, iface, is_call, kind, number, op,
};
use kcap::cap::Kind;

#[test]
fn the_ranges_follow_each_other_and_the_trap_lies_past_them() {
    assert_eq!(REAL_FIRST, 1);
    assert_eq!(SPARE_FIRST, REAL_LAST + 1);
    assert_eq!(FAULT_FROM, SPARE_LAST + 1);
    // The real blocks end with the device's, and the spare ones begin with
    // the one held for the power object (C72). The clock's, among the real
    // ones, makes no call.
    assert_eq!(block(REAL_LAST), iface::DEVICE as u8);
    assert_eq!(block(SPARE_FIRST), well_known::KERNEL_POWER as u8);
    assert!(call::ALL.iter().all(|&n| block(n) != iface::CLOCK as u8));
    // A production kernel faults on the trap's immediate.
    const { assert!(TRAP >= FAULT_FROM) };
    assert!(!is_call(TRAP));
    // Nor is the test builds' UART read a call: it is spare, in the last
    // block, whose interface number no interface has.
    assert!((SPARE_FIRST..=SPARE_LAST).contains(&TEST_UART_READ));
    assert_eq!((block(TEST_UART_READ), op(TEST_UART_READ)), (0x1f, 1));
    assert!(iface::ALL.iter().all(|&(i, _)| i != 0x011f));
    assert!(!is_call(TEST_UART_READ));
}

#[test]
fn every_call_number_is_unique_in_range_and_never_op_0() {
    let mut last = 0;
    for &n in &call::ALL {
        assert!(n > last, "{n:#06x} out of order or twice");
        last = n;
        assert!((REAL_FIRST..=REAL_LAST).contains(&n), "{n:#06x}");
        assert_ne!(op(n), 0, "{n:#06x}");
        assert_eq!(number(0x0100 | u16::from(block(n)), op(n)), n);
        assert!(
            iface::ALL
                .iter()
                .any(|&(i, _)| i as u8 == block(n) && i >> 8 == 1),
            "{n:#06x} is in no interface's block"
        );
    }
    // is_call agrees with the list, over every immediate.
    let all: BTreeSet<u16> = call::ALL.iter().copied().collect();
    for n in 0..=u16::MAX {
        assert_eq!(is_call(n), all.contains(&n), "{n:#06x}");
    }
}

#[test]
fn each_call_has_one_home_method_and_every_row_names_a_call() {
    let mut home: BTreeMap<u16, Vec<(u16, u16)>> = BTreeMap::new();
    let mut named = BTreeSet::new();
    for r in METHODS {
        if let Impl::Call(n) = r.implementation {
            assert!(is_call(n), "{r:?} names no call");
            named.insert(n);
            if r.interface as u8 == block(n) && r.method == u16::from(op(n)) {
                home.entry(n).or_default().push((r.interface, r.method));
            }
        }
    }
    for &n in &call::ALL {
        assert!(named.contains(&n), "{n:#06x} is no method's");
        assert_eq!(
            home.get(&n).map(Vec::len),
            Some(1),
            "{n:#06x}: one method of its block's interface, numbered as its op"
        );
    }
}

#[test]
fn methods_are_unique_numbered_from_1_and_in_order() {
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut last = (0, 0, 0);
    for r in METHODS {
        let key = (r.interface, r.major, r.method);
        assert!(key > last, "{r:?} out of order or twice");
        last = key;
        assert!(seen.insert(key));
        assert!(names.insert((r.interface, r.major, r.name)), "{r:?}");
        assert_eq!(r.major, 1, "{r:?}");
        assert_ne!(r.method, 0, "{r:?}");
        // Methods are numbered from 1 with no gap.
        assert!(
            r.method == 1 || seen.contains(&(r.interface, r.major, r.method - 1)),
            "{r:?} leaves a gap"
        );
        assert_eq!(kabi::method(r.interface, r.major, r.method), Some(r));
    }
    assert_eq!(kabi::method(iface::ITS_DEVICE, 1, 1), None);
    assert_eq!(kabi::method(iface::CNODE, 2, 1), None);
}

#[test]
fn only_the_library_s_and_c24_s_methods_make_no_call() {
    for r in METHODS {
        match r.implementation {
            Impl::Call(_) => {}
            Impl::Library => assert!(
                r.interface == iface::CLOCK
                    || (r.interface, r.name) == (iface::CNODE, "copy_table"),
                "{r:?}"
            ),
            Impl::Unbuilt(owner) => {
                assert_eq!(
                    (r.interface, owner),
                    (iface::BOOT_FRAMEBUFFER, "C24"),
                    "{r:?}"
                );
            }
        }
    }
    // Every clock and boot framebuffer method is the library's or unbuilt.
    for r in METHODS {
        if r.interface == iface::CLOCK {
            assert_eq!(r.implementation, Impl::Library);
        }
        if r.interface == iface::BOOT_FRAMEBUFFER {
            assert!(matches!(r.implementation, Impl::Unbuilt(_)));
        }
    }
}

#[test]
fn every_interface_is_bound_in_adr_0070_s_table() {
    let mut last = 0;
    for &(n, name) in &iface::ALL {
        assert!(n > last);
        last = n;
        assert_eq!(
            well_known::name_of(n),
            Some(format!("aspis.kernel.{name}").as_str()),
            "{n:#06x}"
        );
    }
    assert_eq!(iface::ALL.first().map(|i| i.0), Some(0x0100));
    assert_eq!(iface::ALL.last().map(|i| i.0), Some(0x0115));
    // Every method is of one of them, and each but the ITS device's has
    // methods.
    let numbers: BTreeSet<u16> = iface::ALL.iter().map(|i| i.0).collect();
    let with_methods: BTreeSet<u16> = METHODS.iter().map(|r| r.interface).collect();
    assert!(with_methods.is_subset(&numbers));
    let without: Vec<u16> = numbers.difference(&with_methods).copied().collect();
    assert_eq!(without, [iface::ITS_DEVICE]);
}

#[test]
fn kind_codes_are_kcap_s_tags() {
    let kinds = [
        (kind::NULL, Kind::Null),
        (kind::UNTYPED, Kind::Untyped),
        (kind::CNODE, Kind::CNode),
        (kind::FRAME, Kind::Frame),
        (kind::ADDRESS_SPACE, Kind::AddressSpace),
        (kind::ENDPOINT, Kind::Endpoint),
        (kind::THREAD, Kind::Thread),
        (kind::SCHED_CONTEXT, Kind::SchedContext),
        (kind::SCHED_CONTROL, Kind::SchedControl),
        (kind::REPLY, Kind::Reply),
        (kind::EVENTCOUNT, Kind::Eventcount),
        (kind::WAIT_SET, Kind::WaitSet),
        (kind::MEMORY_OBJECT, Kind::MemoryObject),
        (kind::PAGER, Kind::Pager),
        (kind::DEVICE_MEMORY, Kind::DeviceMemory),
        (kind::JOB, Kind::Job),
        (kind::JOB_MEMORY, Kind::JobMemory),
        (kind::LOG_RING, Kind::LogRing),
        (kind::IRQ_CONTROL, Kind::IrqControl),
        (kind::IRQ_HANDLER, Kind::IrqHandler),
        (kind::ITS_DEVICE, Kind::ItsDevice),
        (kind::DEVICE_CONTROL, Kind::DeviceControl),
        (kind::DEVICE, Kind::Device),
    ];
    assert_eq!(kinds.len(), kind::ALL.len());
    for ((code, k), all) in kinds.iter().zip(kind::ALL) {
        assert_eq!(k.code(), *code, "{k:?}");
        assert_eq!(*code, all, "{k:?}");
    }
    let mut sorted = kind::ALL;
    sorted.sort_unstable();
    sorted.windows(2).for_each(|w| assert!(w[0] < w[1]));
    assert_eq!(sorted, kind::ALL);
}

#[test]
fn the_declared_table_has_a_row_for_each_call_and_interface_it_serves() {
    // In order, once each (`kabi::declared` relies on it).
    for w in DECLARED.windows(2) {
        assert!(
            (w[0].call, w[0].interface) < (w[1].call, w[1].interface),
            "{:#06x}/{:#06x} out of order or twice",
            w[1].call,
            w[1].interface
        );
    }
    // A row for each call and interface METHODS gives, and no other.
    let mut want = BTreeSet::new();
    for m in METHODS {
        if let Impl::Call(n) = m.implementation {
            want.insert((n, m.interface));
        }
    }
    let have: BTreeSet<_> = DECLARED.iter().map(|d| (d.call, d.interface)).collect();
    assert_eq!(have, want);
    for &n in &call::ALL {
        let rows = declared(n);
        assert!(!rows.is_empty(), "{n:#06x}");
        assert!(rows.iter().all(|d| d.call == n));
    }
    assert!(declared(TRAP).is_empty());
    assert!(declared(TEST_UART_READ).is_empty());
    // Statuses 0 to 2 are never an interface's own (K30).
    assert!(DECLARED.iter().all(|d| d.errors & 0b111 == 0));
}
