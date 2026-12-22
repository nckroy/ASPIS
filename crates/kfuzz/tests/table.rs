// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The generated table and the hand-written rows, against the kernel's own
//! method table, its rights and its declared errors (`kabi`). A chunk that
//! adds a call fails here until the call has a row.

use std::collections::BTreeSet;

use aspis_kfuzz::rows::{self, Class, ROWS, Role};
use aspis_kfuzz::table::{MAX_WORDS, METHODS, Method, MethodId, Shape, Type, kind};
use kabi::Impl;

fn at(m: &Method) -> String {
    format!("{}/{}", m.interface_name, m.name)
}

/// The table holds `kabi::METHODS`, each with the same numbers, name and
/// rights.
#[test]
fn every_method_is_in_the_table() {
    let ours: Vec<_> = METHODS
        .iter()
        .map(|m| (m.interface, m.major, m.index, m.name))
        .collect();
    let kernels: Vec<_> = kabi::METHODS
        .iter()
        .map(|m| (m.interface, m.major, m.method, m.name))
        .collect();
    assert_eq!(ours, kernels);
    for m in METHODS {
        assert_eq!(m.needs, kabi::needs(m.interface, m.name), "{}", at(m));
        assert!(m.words.len() <= MAX_WORDS, "{}", at(m));
        let id = MethodId::find(m.interface, m.major, m.index).unwrap();
        assert!(std::ptr::eq(id.get(), m));
        assert_eq!(MethodId::named(m.interface_name, m.name), Some(id));
    }
    let names: Vec<_> = kabi::iface::ALL.to_vec();
    assert_eq!(kind::ALL, names);
}

/// The declared errors, and which methods wait, are what the kernel checks
/// each status against.
#[test]
fn the_errors_and_waits_are_the_kernels() {
    for (m, k) in METHODS.iter().zip(kabi::METHODS) {
        let Impl::Call(n) = k.implementation else {
            continue;
        };
        let d = kabi::declared(n)
            .iter()
            .find(|d| d.interface == m.interface)
            .unwrap_or_else(|| panic!("{}: call {n:#x} has no row", at(m)));
        // The row is the AND of every method the call serves here.
        assert_eq!(m.errors & d.errors, d.errors, "{}", at(m));
        let waits = m.words.iter().any(|w| w.ty == Type::Deadline);
        assert_eq!(waits, d.waits, "{}", at(m));
    }
}

/// Each method has one row, at its own place, and each row a method.
#[test]
fn every_method_has_a_row() {
    for (i, m) in METHODS.iter().enumerate() {
        assert_eq!(m.place as usize, i);
        let n = ROWS
            .iter()
            .filter(|r| r.interface == m.interface && r.name == m.name)
            .count();
        assert_eq!(n, 1, "{} has {n} rows in src/rows.rs, not one", at(m));
        assert!(
            rows::of(m).is_some(),
            "{}'s row belongs at place {i}, as in the IDL",
            at(m)
        );
    }
    assert_eq!(ROWS.len(), METHODS.len(), "a row names no method");
}

/// The class says which methods have no call yet, and which only the
/// supervisor makes. Every other method is called.
#[test]
fn the_classes_fit_the_kernel() {
    let mut global = Vec::new();
    for (m, k) in METHODS.iter().zip(kabi::METHODS) {
        let r = rows::of(m).unwrap();
        assert_eq!(
            r.class == Class::Unbuilt,
            matches!(k.implementation, Impl::Unbuilt(_)),
            "{}",
            at(m)
        );
        if r.class == Class::Global {
            global.push(at(m));
        }
        assert_eq!(
            r.weight == 0,
            matches!(r.class, Class::Global | Class::Unbuilt),
            "{}",
            at(m)
        );
    }
    assert_eq!(
        global,
        [
            "untyped/make_device_memory",
            "job/give_device",
            "job/give_root",
            "interrupt_control/get",
            "interrupt_control/msi_alloc",
            "interrupt_control/its_setup",
            "boot_framebuffer/claim",
            "boot_framebuffer/retire",
            "device_memory/map",
            "job_memory/give_root",
            "device/setup",
            "device/make_device",
            "device/narrow",
            "power/system_off",
            "power/system_reset",
        ]
    );
}

/// The names of a buffer value's plain numbers.
fn numbers(name: &'static str, s: &Shape, out: &mut BTreeSet<&'static str>) {
    match s {
        Shape::Word(Type::Uint(_)) => {
            out.insert(name);
        }
        Shape::Word(_) | Shape::Octets(_) | Shape::Text(_) => {}
        Shape::Seq(e, _) | Shape::Array(e, _) => numbers(name, e, out),
        Shape::Struct(fields) => {
            for (n, f) in *fields {
                numbers(n, f, out);
            }
        }
    }
}

/// Every plain number has a role, and every role is for a word or a field
/// the method has. The type says nothing about a number, so a missing role
/// would leave it to chance.
#[test]
fn every_number_has_a_role() {
    for m in METHODS {
        let r = rows::of(m).unwrap();
        if r.class == Class::Unbuilt {
            continue;
        }
        let mut need = BTreeSet::new();
        let mut may = BTreeSet::new();
        for w in m.words {
            may.insert(w.name);
            // A stream's position comes with a word that says whether it
            // is there.
            if matches!(w.ty, Type::Uint(_)) {
                need.insert(w.name);
            }
        }
        if let Some((name, s)) = &m.value {
            numbers(name, s, &mut need);
            may.insert(name);
        }
        may.extend(&need);
        for n in need {
            assert!(r.role(n).is_some(), "{}: {n} has no role", at(m));
        }
        let mut seen = BTreeSet::new();
        for (n, role) in r.roles {
            assert!(may.contains(n), "{}: it has no {n}", at(m));
            assert!(seen.insert(n), "{}: {n} has two roles", at(m));
            if let Role::Range(lo, hi) = role {
                assert!(lo <= hi, "{}: {n}", at(m));
            }
        }
    }
}

/// The operands are the target, then the request's words.
#[test]
fn operands_are_the_target_then_the_words() {
    let m = MethodId::named("thread", "set_priority").unwrap().get();
    let (name, ty) = m.operand(0).unwrap();
    assert_eq!(name, "target");
    assert_eq!(
        ty,
        Type::Slot {
            kind: kind::THREAD,
            rights: kabi::rights::WRITE,
            optional: false
        }
    );
    assert_eq!(m.operand(2), Some(("priority", Type::Uint(0xff))));
    assert_eq!(m.operand(3), None);
    assert_eq!(m.operand_of("priority"), Some(2));
    let m = MethodId::named("thread", "yield").unwrap().get();
    assert_eq!(m.operand(0), None, "a static method has no target");
}

/// What each call returns is checked against its type.
#[test]
fn a_result_its_type_cannot_hold_is_found() {
    let m = |i, n| MethodId::named(i, n).unwrap().get();
    let identify = m("cnode", "identify");
    assert_eq!(identify.misfit(&[0x0104, 0xf]), None);
    assert_eq!(identify.misfit(&[0x0114, 0xf]), Some("kind"));
    assert_eq!(identify.misfit(&[0x0104, 0x10]), Some("rights"));
    assert_eq!(identify.misfit(&[0x0115, 0]), None);
    assert_eq!(identify.misfit(&[0x0116, 0]), None);
    // At most 16 threads a listing.
    let list = m("job", "list_threads");
    assert_eq!(list.misfit(&[16, 0, 0]), None);
    assert_eq!(list.misfit(&[17, 0, 0]), Some("entries_count"));
    assert_eq!(m("job", "owns").misfit(&[2]), Some("result"));
    // A delivery's info word: a message longer than 960 octets.
    let recv = m("endpoint", "recv");
    assert_eq!(recv.misfit(&[960, 7]), None);
    assert_eq!(recv.misfit(&[961, 7]), Some("result_info"));
    // An error's detail means nothing when the call succeeds.
    assert_eq!(
        m("interrupt_control", "its_setup").misfit(&[u64::MAX]),
        None
    );
}

/// Each exception to a night's coverage names a method of the table or a
/// kind of fault, once, and a method that no call makes is one the
/// generator never picks.
#[test]
fn coverage_exceptions_name_what_there_is() {
    use aspis_kfuzz::coverage::{EXCEPTIONS, FAULT_KINDS, Never, fault_name};
    for (i, e) in EXCEPTIONS.iter().enumerate() {
        assert!(!e.why.is_empty(), "{} has no reason", e.what);
        assert!(
            EXCEPTIONS[..i].iter().all(|f| f.what != e.what),
            "{} twice",
            e.what
        );
        match e.never {
            Never::Arrives => assert!(FAULT_KINDS.contains(&e.what), "{}", e.what),
            Never::Made | Never::Ok => {
                let (i, n) = e.what.split_once('/').unwrap();
                let m = MethodId::named(i, n).unwrap_or_else(|| panic!("{}", e.what));
                if e.never == Never::Made {
                    assert_eq!(rows::class(m.get()), Class::Unbuilt, "{}", e.what);
                }
            }
        }
    }
    assert_eq!(fault_name(1), Some("capability"));
    assert_eq!(fault_name(10), Some("debug"));
    assert_eq!((fault_name(0), fault_name(11)), (None, None));
}
