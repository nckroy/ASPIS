// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the interfaces of devices (C20b) and of the entropy service (C21)
//! declare: each method's errors, and the rights of each capability it
//! passes.
//!
//! The bindings don't hold a method to its own errors, since an interface has
//! one error type for all of its methods, and nothing locks a minor before it
//! is published. So a client could lose an error that it must handle, or get
//! a right that it must not have, and no other test would notice. Whoever
//! changes one of these files on purpose changes the table here with it.

mod common;

use common::{check, repo};
use idl::ast::{BaseType, CapQual, Field, MemberKind, ResultsKind, has_attr};

/// One line for each error, `error`, with an exclamation mark where the
/// method did nothing (`[refused]`); then one for each method: its name, its
/// errors, and its capabilities, with `<` before a parameter and `>` before a
/// result.
fn declared(interface: &str) -> Vec<String> {
    let path = format!("interfaces/{}/v1.idl", interface.replace('.', "/"));
    let checked = check(&repo().join(path));
    let members = &checked.file().interface.members;
    let mut out = Vec::new();
    for m in members {
        if let MemberKind::Error { name, .. } = &m.kind {
            let refused = if has_attr(&m.attrs, "refused") {
                "!"
            } else {
                ""
            };
            out.push(format!("error {}{refused}", name.name));
        }
    }
    for m in members {
        let MemberKind::Method(m) = &m.kind else {
            continue;
        };
        let mut line = m.name.name.clone();
        for e in &m.errors {
            line += &format!(" {}", e.name);
        }
        for p in &m.params {
            line += &capability('<', p);
        }
        match m.results.as_ref().map(|r| &r.kind) {
            Some(ResultsKind::Fields(fields)) => {
                line.extend(fields.iter().map(|f| capability('>', f)));
            }
            Some(_) => panic!("{interface}: {line} has a result this test doesn't read"),
            None => {}
        }
        out.push(line);
    }
    out
}

/// A field's capability, if it is one.
fn capability(way: char, f: &Field) -> String {
    let BaseType::Cap(object, rights) = &f.ty.base else {
        return String::new();
    };
    let rights: Vec<&str> = rights
        .iter()
        .map(|(r, _): &(CapQual, _)| r.word())
        .collect();
    format!(
        " {way}{}:{}({})",
        f.name.name,
        object.name,
        rights.join(",")
    )
}

#[test]
fn what_each_device_interface_declares() {
    let want: [(&str, &[&str]); 9] = [
        (
            "aspis.block",
            &[
                "error out_of_range!",
                "error read_only!",
                "error not_open!",
                "error device_failed",
                "info",
                "open >buffer:aspis.kernel.memory(read,write)",
                "read out_of_range not_open device_failed",
                "write out_of_range read_only not_open device_failed",
                "flush not_open device_failed",
                "serial device_failed",
            ],
        ),
        (
            "aspis.net.link",
            &[
                "error bad_slot!",
                "error bad_length!",
                "error not_open!",
                "info",
                "open >frames:aspis.kernel.memory(read,write) >events:aspis.kernel.eventcount(read)",
                "receive bad_slot not_open",
                "send bad_slot bad_length not_open",
                "sent not_open",
            ],
        ),
        (
            "aspis.pci",
            &[
                "error no_function!",
                "error not_open!",
                "error no_bar!",
                "error no_vector!",
                "error function_failed",
                "error bad_offset!",
                "info no_function",
                "open no_function function_failed >device:aspis.kernel.device()",
                "bar not_open no_bar >registers:aspis.kernel.device_memory(read,write)",
                "vector not_open no_vector >handler:aspis.kernel.interrupt_handler()",
                "read_config no_function bad_offset",
                "bus_master not_open",
            ],
        ),
        (
            "aspis.devices",
            &[
                "error too_many!",
                "error no_bridge!",
                "bridge no_bridge",
                "function too_many",
                "scanned",
            ],
        ),
        (
            "aspis.device_authority",
            &[
                "error no_such_entry!",
                "error bad_region!",
                "error bad_interrupt!",
                "error different!",
                "error bad_requesters!",
                "start no_such_entry bad_region bad_interrupt different bad_requesters",
            ],
        ),
        (
            "aspis.watchdog",
            &[
                "error out_of_range!",
                "error not_armed!",
                "error unsupported!",
                "arm out_of_range",
                "pet not_armed",
                "disarm",
                "state",
                "start_from unsupported",
            ],
        ),
        (
            "aspis.entropy",
            &[
                "error not_yet!",
                "error bad_length!",
                "generate not_yet bad_length",
                "generate_pr not_yet bad_length",
                "instantiate_child not_yet",
                "status",
                "wait_points >gate:aspis.kernel.eventcount(read) \
                 >physical:aspis.kernel.eventcount(read) >reseeded:aspis.kernel.eventcount(read)",
                "watch_points >restore:aspis.kernel.eventcount(read) \
                 >generation:aspis.kernel.memory(read)",
            ],
        ),
        (
            "aspis.entropy.source",
            &[
                "error not_wanted!",
                "error stopped!",
                "submit not_wanted stopped",
                "demand >wanted:aspis.kernel.eventcount(read)",
            ],
        ),
        (
            "aspis.display",
            &[
                "error no_such_output!",
                "error already_claimed!",
                "error not_claimed!",
                "error bad_buffer!",
                "error too_many_buffers!",
                "error no_such_buffer!",
                "error bad_damage!",
                "error not_supported!",
                "error output_gone",
                "error buffer_lost",
                "error no_memory!",
                "outputs",
                "claim no_such_output already_claimed output_gone",
                "import_buffer not_claimed bad_buffer too_many_buffers no_memory \
                 <memory:aspis.kernel.memory(read)",
                "drop_buffer no_such_buffer",
                "present no_such_output not_claimed no_such_buffer bad_damage output_gone \
                 buffer_lost",
                "points no_such_output >released:aspis.kernel.eventcount(read) \
                 >presented:aspis.kernel.eventcount(read)",
                "set_mode no_such_output not_claimed not_supported",
                "flip no_such_output not_claimed no_such_buffer bad_buffer not_supported",
            ],
        ),
    ];
    for (interface, want) in want {
        assert_eq!(declared(interface), want, "{interface}");
    }
}

/// `LOCAL` has every interface that no other node can have a session of, and
/// no other. What may cross is listed here, so that one that loses its
/// `[local]` is noticed.
#[test]
fn which_interfaces_are_local() {
    use aspis_interfaces::{LOCAL, aspis};
    for id in [
        aspis::bind::v1::ID,
        aspis::base::v1::ID,
        aspis::collection::v1::ID,
        aspis::directory::v1::ID,
        aspis::rpc::node::v1::ID,
    ] {
        assert!(!LOCAL.contains(&id));
    }
    for id in [
        aspis::kernel::thread::v1::ID,
        aspis::kernel::fault::v1::ID,
        aspis::bind::grants::v1::ID,
        aspis::manager::v1::ID,
        aspis::rpc::peers::v1::ID,
        aspis::net::udp::v1::ID,
        aspis::lifecycle::v1::ID,
    ] {
        assert!(LOCAL.contains(&id));
    }
    let local = aspis_interfaces::MODULES
        .iter()
        .filter(|m| {
            let path = format!("interfaces/{}/v{}.idl", m.name.replace('.', "/"), m.major);
            let checked = check(&repo().join(path));
            checked.unit().is_local() || checked.unit().is_kernel()
        })
        .count();
    assert_eq!(LOCAL.len(), local);
}
