// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The class registry and the well-known table hold together (ADR 0070,
//! rules 3 to 6). Whether they match the record's tables is `cargo xtask
//! idl`'s check.

use std::collections::BTreeSet;

use aspis_object_id::{
    Class, ObjectId, Random, Uuid,
    class::REGISTRY,
    well_known::{self, Authority, TABLE, Use},
};

fn v8() -> Uuid {
    "34f23246-5b0d-8c23-8276-172c1e4d02b9".parse().unwrap()
}

#[test]
fn classes_are_unique_sorted_and_in_their_ranges() {
    let mut names = BTreeSet::new();
    for pair in REGISTRY.windows(2) {
        assert!(pair[0].0 < pair[1].0, "{:?} then {:?}", pair[0], pair[1]);
    }
    for &(class, name) in REGISTRY {
        assert_ne!(class, Class(0), "0x0000 is never assigned");
        assert!(class.is_system() || class.is_platform(), "{name}");
        assert!(names.insert(name), "{name} twice");
        assert_eq!(class.name(), Some(name));
        assert_eq!(Class::from_name(name), Some(class));
        assert!(
            name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{name}"
        );
    }
    // A group isn't a principal (ADR 0084, rule 9).
    assert_eq!(Class::GROUP, Class(0x000d));
    assert_eq!(Class::from_name("group"), Some(Class::GROUP));
    // 0x000e is kept for a trust registration (C36).
    assert_eq!(Class(0x000e).name(), None);
    assert_eq!(Class::KEY, Class(0x000f));
    assert_eq!(Class::from_name("key"), Some(Class::KEY));
    assert_eq!(Class(0).name(), None);
    assert_eq!(Class(0x0200).name(), None);
    assert_eq!(Class::from_name("nothing"), None);
}

#[test]
fn the_table_covers_every_number_once() {
    let mut next: u32 = 0;
    for a in TABLE {
        assert_eq!(
            u32::from(a.first),
            next,
            "a gap or overlap at {:#06x}",
            a.first
        );
        assert!(a.first <= a.last);
        next = u32::from(a.last) + 1;
    }
    assert_eq!(next, 1 << 16);
    for n in 0..=u16::MAX {
        let a = well_known::lookup(n);
        assert!(a.first <= n && n <= a.last);
    }
}

#[test]
fn rows_are_consistent() {
    let mut names = BTreeSet::new();
    for a in TABLE {
        let what = format!("{:#06x}", a.first);
        // Only bound interfaces have names, each once.
        assert_eq!(a.name.is_some(), a.usage == Use::Interface, "{what}");
        if let Some(name) = a.name {
            assert!(names.insert(name), "{name} twice");
            assert_eq!(a.first, a.last, "{what}");
            assert!(name.starts_with("aspis."), "{name}");
            assert_eq!(well_known::number_of(name), Some(a.first));
            assert_eq!(well_known::name_of(a.first), Some(name));
        }
        // Each row's class is registered, and its use fits its class.
        if let Some(class) = a.class {
            assert!(class.name().is_some(), "{what}");
        }
        match a.usage {
            Use::Interface | Use::Held => {
                assert_eq!(a.authority, Some(Authority::Reserved), "{what}");
                assert_eq!(a.class, Some(Class::INTERFACE), "{what}");
                assert_eq!(a.first, a.last, "{what}");
            }
            Use::Type => assert_eq!(a.class, Some(Class::TYPE), "{what}"),
            Use::NodeService => assert_eq!(a.class, Some(Class::NODE_SERVICE), "{what}"),
            Use::NodeObject => assert_eq!(a.authority, Some(Authority::Node), "{what}"),
            Use::Spare => {
                // The authority is fixed; the class is too in every
                // range of the reserved authority.
                assert!(a.authority.is_some(), "{what}");
                if a.authority == Some(Authority::Reserved) {
                    assert!(a.class.is_some(), "{what}");
                }
            }
            Use::Unassigned | Use::Never => {
                assert_eq!((a.authority, a.class), (None, None), "{what}");
            }
        }
        // Interfaces sit in 0x0001-0x0fff, and nothing else does.
        let interface = a.class == Some(Class::INTERFACE);
        assert_eq!(
            interface,
            well_known::is_interface_number(a.first) && well_known::is_interface_number(a.last),
            "{what}"
        );
    }
    // The numbers kept for C16, and those already published.
    assert_eq!(
        well_known::name_of(0x0122),
        Some("aspis.kernel.memory_request")
    );
    // C17a binds the kernel's interfaces, 0x0100 to 0x0114, C20a 0x0115,
    // and C72 0x0116. 0x0117 to 0x011f are spare.
    assert_eq!(well_known::name_of(0x010c), Some("aspis.kernel.job"));
    assert_eq!(well_known::name_of(0x0107), Some("aspis.kernel.cnode"));
    assert_eq!(well_known::name_of(0x0113), Some("aspis.kernel.job_memory"));
    assert_eq!(well_known::name_of(0x0114), Some("aspis.kernel.clock"));
    assert_eq!(well_known::name_of(0x0115), Some("aspis.kernel.device"));
    assert_eq!(well_known::name_of(0x0116), Some("aspis.kernel.power"));
    for n in 0x0100..=0x0116 {
        assert_eq!(well_known::lookup(n).usage, Use::Interface, "{n:#06x}");
    }
    assert_eq!(well_known::lookup(0x0117).usage, Use::Spare);
    assert_eq!(well_known::lookup(0x011f).last, 0x011f);
    // The M3 records hold the name service's node-service number, 0x8004. Of
    // those they held, C18 binds 0x0003 and 0x0206, C20b 0x0207,
    // 0x0208, 0x020d and 0x020e, C83 0x0209 to 0x020b, C22 0x020c, 0x0212 and
    // 0x0213, C72 0x0205 and 0x0211, and C23 0x020f and 0x0210. C18 binds
    // 0x0214 too, C19 0x0215, C20b four spare ones, and C23 0x022b. C21 binds
    // 0x0203, which was held before M3.
    assert_eq!(well_known::name_of(0x0003), Some("aspis.bind"));
    assert_eq!(well_known::name_of(0x0206), Some("aspis.manager"));
    assert_eq!(well_known::name_of(0x0214), Some("aspis.bind.grants"));
    for (n, name) in [
        (0x0203, "aspis.entropy"),
        (0x0205, "aspis.root"),
        (0x0207, "aspis.entropy.source"),
        (0x0208, "aspis.device_authority"),
        (0x0209, "aspis.memory.manage"),
        (0x020a, "aspis.memory.pager"),
        (0x020b, "aspis.memory.reclaim"),
        (0x020c, "aspis.page_error"),
        (0x020d, "aspis.pci"),
        (0x020e, "aspis.display"),
        (0x0211, "aspis.lifecycle"),
        (0x0212, "aspis.store"),
        (0x0213, "aspis.sequence"),
        (0x0219, "aspis.net.link"),
        (0x0225, "aspis.block"),
        (0x0226, "aspis.devices"),
        (0x0227, "aspis.watchdog"),
    ] {
        assert_eq!(well_known::name_of(n), Some(name), "{n:#06x}");
    }
    assert_eq!(well_known::lookup(0x0005).usage, Use::Spare);
    assert_eq!(well_known::name_of(0x0215), Some("aspis.boot.manifest"));
    assert_eq!(well_known::name_of(0x0002), Some("aspis.base"));
    assert_eq!(well_known::name_of(0x020f), Some("aspis.collection"));
    assert_eq!(well_known::name_of(0x0210), Some("aspis.directory"));
    assert_eq!(well_known::name_of(0x022b), Some("aspis.directory.record"));
    // The type has the interface's name, so its row has none, and the name
    // finds the interface.
    let ty = well_known::lookup(well_known::DIRECTORY_TYPE);
    assert_eq!((ty.first, ty.last, ty.usage), (0x1001, 0x1001, Use::Type));
    assert_eq!(ty.name, None);
    assert_eq!(well_known::number_of("aspis.directory"), Some(0x0210));
    let ty = well_known::lookup(well_known::POLICY_TYPE);
    assert_eq!((ty.first, ty.last, ty.usage), (0x1002, 0x1002, Use::Type));
    assert_eq!(ty.name, None);
    assert_eq!(well_known::number_of("aspis.policy"), Some(0x021f));
    for (ty, number, id, name, interface) in [
        (
            well_known::CA_TYPE,
            0x1003,
            well_known::ca_type(),
            "aspis.ca",
            0x0220,
        ),
        (
            well_known::REGISTRY_TYPE,
            0x1004,
            well_known::registry_type(),
            "aspis.registry",
            0x0221,
        ),
        (
            well_known::NODE_TYPE,
            0x1005,
            well_known::node_type(),
            "aspis.node",
            0x0238,
        ),
        (
            well_known::PEOPLE_TYPE,
            0x1006,
            well_known::people_type(),
            "aspis.people",
            0x0237,
        ),
        (
            well_known::SETTINGS_TYPE,
            0x1007,
            well_known::settings_type(),
            "aspis.settings",
            0x023c,
        ),
    ] {
        let row = well_known::lookup(ty);
        assert_eq!(
            (row.first, row.last, row.usage),
            (number, number, Use::Type)
        );
        assert_eq!(row.name, None);
        assert_eq!(well_known::number_of(name), Some(interface));
        assert_eq!(well_known::reserved(number), Some(id));
    }
    // M4's records take numbers of their own, past those that M3's take. C27
    // binds the authorization tree's records, C31 the policy decision point,
    // C34a the time service's three, C25 the key service's, with the genesis
    // slot, C75 a node's UDP, C35 the root key's session and the record of
    // the realm ceremony, and C30a the authorization service's three. C29
    // binds 0x0004, which M3 held, and one of its own. C33 binds the policy
    // service. C36 binds the certificate authority's, the registry's and a
    // node's identity's. C38 binds the provider's two. C45a binds a surface
    // of Display SVG and the screen, C86 the input drivers' interface, and
    // C46a a pad of dm's. The process manager's interface with dm has the
    // number after two that other branches take.
    assert_eq!(well_known::name_of(0x021f), Some("aspis.policy"));
    assert_eq!(well_known::name_of(0x0220), Some("aspis.ca"));
    assert_eq!(well_known::name_of(0x0221), Some("aspis.registry"));
    assert_eq!(well_known::name_of(0x0231), Some("aspis.identity"));
    assert_eq!(well_known::name_of(0x0232), Some("aspis.surface"));
    assert_eq!(well_known::name_of(0x0233), Some("aspis.screen"));
    assert_eq!(well_known::name_of(0x0234), Some("aspis.input.source"));
    assert_eq!(well_known::name_of(0x0235), Some("aspis.pad"));
    assert_eq!(well_known::name_of(0x0236), Some("aspis.login"));
    assert_eq!(well_known::name_of(0x0237), Some("aspis.people"));
    assert_eq!(well_known::name_of(0x0238), Some("aspis.node"));
    assert_eq!(well_known::name_of(0x023a), Some("aspis.font"));
    assert_eq!(well_known::lookup(0x0239).usage, Use::Held);
    assert_eq!(well_known::lookup(0x0239).last, 0x0239);
    assert_eq!(well_known::name_of(0x023c), Some("aspis.settings"));
    assert_eq!(well_known::name_of(0x023b), Some("aspis.pad.programs"));
    assert_eq!(well_known::name_of(0x0004), Some("aspis.rpc.node"));
    assert_eq!(well_known::name_of(0x022c), Some("aspis.rpc.peers"));
    assert_eq!(well_known::name_of(0x022d), Some("aspis.keys.root"));
    assert_eq!(well_known::name_of(0x022e), Some("aspis.ceremony.record"));
    assert_eq!(well_known::name_of(0x022f), Some("aspis.crash.record"));
    assert_eq!(well_known::name_of(0x0222), Some("aspis.log"));
    assert_eq!(well_known::name_of(0x0223), Some("aspis.status"));
    assert_eq!(well_known::name_of(0x0204), Some("aspis.keys"));
    assert_eq!(well_known::name_of(0x0216), Some("aspis.keys.manage"));
    assert_eq!(well_known::name_of(0x0217), Some("aspis.store.genesis"));
    assert_eq!(well_known::name_of(0x022a), Some("aspis.keys.record"));
    assert_eq!(well_known::name_of(0x0218), Some("aspis.time"));
    assert_eq!(well_known::name_of(0x021a), Some("aspis.net.udp"));
    assert_eq!(well_known::name_of(0x021b), Some("aspis.tree"));
    assert_eq!(well_known::name_of(0x021c), Some("aspis.authz"));
    assert_eq!(well_known::name_of(0x021d), Some("aspis.audit"));
    assert_eq!(well_known::name_of(0x021e), Some("aspis.pdp"));
    assert_eq!(well_known::name_of(0x021f), Some("aspis.policy"));
    assert_eq!(well_known::name_of(0x0224), Some("aspis.tree.record"));
    assert_eq!(well_known::name_of(0x0228), Some("aspis.time.control"));
    assert_eq!(well_known::name_of(0x0229), Some("aspis.time.date"));
    for (first, last) in [(0x0230, 0x0230), (0x023d, 0x0fff)] {
        assert_eq!(well_known::lookup(first).usage, Use::Spare, "{first:#06x}");
        assert_eq!(well_known::lookup(first).last, last);
    }
    assert_eq!(well_known::lookup(0x8004).usage, Use::NodeService);
    assert_eq!(well_known::lookup(0x8005).usage, Use::Spare);
    assert_eq!(well_known::name_of(0x0001), Some("aspis.rpc"));
    assert_eq!(well_known::name_of(0x0120), Some("aspis.kernel.fault"));
    assert_eq!(well_known::name_of(0x0121), Some("aspis.kernel.pager"));
    assert_eq!(well_known::name_of(0x0103), Some("aspis.kernel.eventcount"));
    assert_eq!(well_known::name_of(0x0201), Some("aspis.catalog"));
    assert_eq!(well_known::name_of(0x0202), Some("aspis.memory"));
    assert_eq!(well_known::number_of("aspis.nothing"), None);
}

#[test]
fn reserved_and_node_ids_follow_the_table() {
    let mut ids = BTreeSet::new();
    for n in 0..=u16::MAX {
        let a = well_known::lookup(n);
        let interface = well_known::interface(n);
        let reserved = well_known::reserved(n);
        let node = well_known::node(v8(), n);
        // interface(n) exactly for interface numbers, as the IDL's
        // reserved(n) is.
        assert_eq!(interface.is_some(), well_known::is_interface_number(n));
        if let Some(id) = interface {
            assert_eq!(reserved, Some(id));
        }
        // reserved(n) exactly where the row is under the reserved
        // authority with a class; node(a, n) where under a node's.
        assert_eq!(
            reserved.is_some(),
            a.authority == Some(Authority::Reserved) && a.class.is_some(),
            "{n:#06x}"
        );
        assert_eq!(
            node.is_some(),
            a.authority == Some(Authority::Node) && a.class.is_some(),
            "{n:#06x}"
        );
        for (id, auth) in [(reserved, well_known::RESERVED_AUTHORITY), (node, v8())] {
            let Some(id) = id else { continue };
            assert_eq!(id.authority(), auth);
            assert_eq!(id.sequence(), u64::from(n));
            assert_eq!(id.version(), ObjectId::VERSION_1);
            assert_eq!(Some(id.class()), a.class);
            assert_eq!(id.random(), Random::ZERO, "ADR 0070, rule 6");
            assert!(id.is_well_known());
            // One number gives one ID, and no two numbers the same one.
            assert!(ids.insert(id), "{n:#06x}");
        }
    }
    // A node ID needs a node's authority, a version 8 UUID.
    assert_eq!(well_known::node(Uuid::MAX, well_known::NODE), None);
    assert_eq!(well_known::node(Uuid::NIL, well_known::NODE), None);
    // Spare node numbers have no class yet, so no ID.
    assert_eq!(well_known::node(v8(), 0xf006), None);
}

#[test]
fn named_constructors() {
    let reserved = |n| well_known::reserved(n).unwrap();
    assert_eq!(well_known::rpc(), reserved(well_known::RPC));
    assert_eq!(well_known::rpc().class(), Class::INTERFACE);
    let ty = well_known::directory_type();
    assert_eq!(ty, reserved(well_known::DIRECTORY_TYPE));
    assert_eq!(ty.class(), Class::TYPE);
    assert_ne!(ty, reserved(well_known::DIRECTORY_INTERFACE));
    let ty = well_known::policy_type();
    assert_eq!(ty, reserved(well_known::POLICY_TYPE));
    assert_eq!(ty.class(), Class::TYPE);
    assert_ne!(ty, reserved(well_known::POLICY));
    let ty = well_known::people_type();
    assert_eq!(ty, reserved(well_known::PEOPLE_TYPE));
    assert_eq!(ty.class(), Class::TYPE);
    assert_ne!(ty, reserved(well_known::PEOPLE));
    let ty = well_known::settings_type();
    assert_eq!(ty, reserved(well_known::SETTINGS_TYPE));
    assert_eq!(ty.class(), Class::TYPE);
    assert_ne!(ty, reserved(well_known::SETTINGS));
    assert_eq!(well_known::catalog(), reserved(well_known::CATALOG));
    assert_eq!(well_known::catalog().class(), Class::NODE_SERVICE);
    assert_ne!(
        well_known::catalog(),
        reserved(well_known::CATALOG_INTERFACE),
        "the catalog object isn't the aspis.catalog interface"
    );
    assert_eq!(
        well_known::entropy_service(),
        reserved(well_known::ENTROPY_SERVICE)
    );
    assert_eq!(
        well_known::memory_server(),
        reserved(well_known::MEMORY_SERVER)
    );
    assert_eq!(well_known::key_service(), reserved(well_known::KEY_SERVICE));
    let node = well_known::node_object(v8()).unwrap();
    assert_eq!(node, well_known::node(v8(), well_known::NODE).unwrap());
    assert_eq!(node.class(), Class::NODE);
    let root = well_known::root_directory(v8()).unwrap();
    assert_eq!(root.class(), Class::DIRECTORY);
    assert_eq!(root.sequence(), 0xf001);
    let clock = well_known::clock_record(v8()).unwrap();
    assert_eq!(clock.class(), Class::GENERAL);
    assert_eq!(clock.sequence(), 0xf002);
    let state = well_known::authz_state(v8()).unwrap();
    assert_eq!(state.class(), Class::GENERAL);
    assert_eq!(state.sequence(), 0xf003);
    let log = well_known::node_log(v8()).unwrap();
    assert_eq!(log.class(), Class::GENERAL);
    assert_eq!(log.sequence(), 0xf004);
    let logins = well_known::provider_state(v8()).unwrap();
    assert_eq!(logins.class(), Class::GENERAL);
    assert_eq!(logins.sequence(), 0xf005);
    assert_eq!(well_known::provider_state(Uuid::MAX), None);
    assert_eq!(well_known::node_object(Uuid::MAX), None);
    // Reserved IDs sort after every derived authority's (ADR 0070,
    // Consequences).
    assert!(node < well_known::rpc());
}
