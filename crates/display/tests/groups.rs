// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a session may call, by its grant's groups: the call protocol refuses
//! the rest before the driver sees it, so a method that lost its group, or
//! got another, must fail here.

use aspis_call::{grants::Groups, session::MethodSet};
use aspis_interfaces::aspis::display::v1::{META, MINOR};

fn may_call(groups: &[&str]) -> Vec<&'static str> {
    let groups = Groups::named(&META, groups.iter().copied()).expect("a group it declares");
    let set = MethodSet::of(&META, MINOR, groups);
    (META.methods.iter().enumerate())
        .filter(|(i, _)| set.contains(*i))
        .map(|(_, m)| m.name)
        .collect()
}

#[test]
fn a_grant_holds_what_its_groups_say() {
    let draw = [
        "claim",
        "import_buffer",
        "drop_buffer",
        "present",
        "points",
        "flip",
    ];
    assert_eq!(may_call(&["read"]), ["outputs"]);
    assert_eq!(may_call(&["draw"]), draw);
    assert_eq!(may_call(&["mode"]), ["set_mode"]);
    assert_eq!(may_call(&[]), [""; 0]);
    // Every method is in one of them.
    let all = may_call(&["read", "draw", "mode"]);
    assert_eq!(all.len(), META.methods.len());
    assert!(Groups::named(&META, ["write"]).is_none());
}
