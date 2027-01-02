// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table of roles: what ships, and which tables aren't taken.

use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known};
use aspis_policy::roles::{
    CERTIFICATE_AUTHORITY, LAST, Managed, NAME_SERVICE, NODE_MANAGER, POLICY_SERVICE, PROVIDER,
    REGISTRY, Role, Roles, SHIPPED, TYPES,
};
use idl_rt::names::is_name;

const fn row<'a>(number: u32, types: &'a [Managed<'a>]) -> Role<'a> {
    Role {
        number,
        types,
        may_search: false,
        may_place: false,
    }
}

const fn unnumbered(name: &str) -> Managed<'_> {
    Managed { name, id: None }
}

fn id(n: u64, class: Class) -> Option<ObjectId> {
    let random = Random::from_octets([0; 5]);
    Some(ObjectId::from_parts(Uuid::MAX, n, 0, class, random))
}

/// **Six rows ship, and no test's.** Whoever adds one changes this test.
#[test]
fn what_ships() {
    let one = |name, id| [Managed { name, id: Some(id) }];
    let policy = one("aspis.policy", well_known::policy_type());
    let ca = one("aspis.ca", well_known::ca_type());
    let registry = one("aspis.registry", well_known::registry_type());
    let node = one("aspis.node", well_known::node_type());
    // What administrators set is the provider's to change, for a node too.
    let provider = [
        one("aspis.people", well_known::people_type())[0],
        one("aspis.settings", well_known::settings_type())[0],
        node[0],
    ];
    let directory = one("aspis.directory", well_known::directory_type());
    let rows = [
        row(POLICY_SERVICE, &policy),
        row(CERTIFICATE_AUTHORITY, &ca),
        row(REGISTRY, &registry),
        row(PROVIDER, &provider),
        // It alone says where directories are.
        Role {
            may_place: true,
            ..row(NAME_SERVICE, &directory)
        },
        row(NODE_MANAGER, &node),
    ];
    assert_eq!(SHIPPED.rows(), rows);
    assert_eq!(rows.map(|row| row.number), [1, 2, 3, 4, 5, 6]);
    // It is a table that `new` takes, and each type is a name.
    assert_eq!(Roles::new(SHIPPED.rows()), Some(SHIPPED));
    let mut types = SHIPPED.rows().iter().flat_map(|row| row.types);
    assert!(types.all(|one| is_name(one.name.as_bytes())));
}

#[test]
fn a_role_manages_its_types_alone() {
    let directory = Managed {
        name: "org.b",
        id: Some(well_known::directory_type()),
    };
    let (policy, both) = (
        [unnumbered("aspis.policy")],
        [unnumbered("org.a"), directory],
    );
    let rows = [row(1, &policy), row(LAST, &both)];
    let roles = Roles::new(&rows).unwrap();
    for (role, name, want) in [
        (1, "aspis.policy", Some(&policy[0])),
        (1, "org.a", None),
        (LAST, "org.a", Some(&both[0])),
        (LAST, "org.b", Some(&directory)),
        (LAST, "aspis.policy", None),
        (LAST, "org", None),
        (LAST, "", None),
    ] {
        let role = roles.get(Some(role)).unwrap();
        assert_eq!(role.manages(name), want, "{role:?} {name}");
    }
    // No role, and one that isn't there.
    for role in [None, Some(0), Some(2), Some(LAST + 1), Some(u32::MAX)] {
        assert_eq!(roles.get(role), None, "{role:?}");
    }
    assert_eq!(Roles::new(&[]).unwrap().get(Some(1)), None);
}

#[test]
fn a_table_at_its_limits() {
    let names: Vec<_> = (0..=TYPES).map(|n| format!("org.t{n}")).collect();
    let names: Vec<_> = names.iter().map(|n| unnumbered(n)).collect();
    let a = &[unnumbered("org.a")][..];
    let of = |name, id| Managed { name, id };
    let (first, second) = (id(0x1001, Class::TYPE), id(0x1002, Class::TYPE));
    let twice = [unnumbered("org.a"), unnumbered("b"), of("org.a", first)];
    let two = [of("a", first), of("b", second), unnumbered("c")];
    let one_id = [of("a", first), of("b", second), of("c", first)];
    let no_type = [of("a", id(0x0210, Class::INTERFACE))];
    for (what, rows, want) in [
        ("16 types", vec![row(1, &names[..TYPES])], true),
        ("17", vec![row(1, &names)], false),
        ("no type", vec![row(1, &[])], false),
        ("a type twice", vec![row(1, &twice)], false),
        ("types with IDs", vec![row(1, &two)], true),
        ("an ID twice", vec![row(1, &one_id)], false),
        ("the ID of something else", vec![row(1, &no_type)], false),
        ("number 0", vec![row(0, a)], false),
        ("the last", vec![row(LAST, a)], true),
        ("one more", vec![row(LAST + 1, a)], false),
        ("one type, two roles", vec![row(1, a), row(2, a)], true),
        (
            "a number twice",
            vec![row(1, a), row(2, a), row(1, a)],
            false,
        ),
    ] {
        assert_eq!(Roles::new(&rows).is_some(), want, "{what}");
    }
}
