// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table of roles: what ships, and which tables aren't taken.

use aspis_policy::roles::{LAST, POLICY_SERVICE, Role, Roles, SHIPPED, TYPES};
use idl_rt::names::is_name;

const fn row<'a>(number: u32, types: &'a [&'a str]) -> Role<'a> {
    Role {
        number,
        types,
        may_search: false,
    }
}

/// **One row ships, and no test's.** Whoever adds one changes this test.
#[test]
fn what_ships() {
    assert_eq!(SHIPPED.rows(), [row(POLICY_SERVICE, &["aspis.policy"])]);
    // It is a table that `new` takes, and each type is a name.
    assert_eq!(Roles::new(SHIPPED.rows()), Some(SHIPPED));
    let mut types = SHIPPED.rows().iter().flat_map(|row| row.types);
    assert!(types.all(|kind| is_name(kind.as_bytes())));
}

#[test]
fn a_role_manages_its_types_alone() {
    let rows = [row(1, &["aspis.policy"]), row(LAST, &["org.a", "org.b"])];
    let roles = Roles::new(&rows).unwrap();
    for (role, kind, want) in [
        (1, "aspis.policy", true),
        (1, "org.a", false),
        (LAST, "org.a", true),
        (LAST, "org.b", true),
        (LAST, "aspis.policy", false),
        (LAST, "org", false),
        (LAST, "", false),
    ] {
        let role = roles.get(Some(role)).unwrap();
        assert_eq!(role.manages(kind), want, "{role:?} {kind}");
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
    let names: Vec<_> = names.iter().map(|n| &**n).collect();
    let a: &[&str] = &["org.a"];
    for (what, rows, want) in [
        ("16 types", vec![row(1, &names[..TYPES])], true),
        ("17", vec![row(1, &names)], false),
        ("no type", vec![row(1, &[])], false),
        (
            "a type twice",
            vec![row(1, &["org.a", "b", "org.a"])],
            false,
        ),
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
