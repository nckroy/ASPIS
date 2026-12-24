// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build knows of the realm that `programs/test-tree` makes: the
//! enterprise number of its certificates, and the roles of the clients that the
//! boot tests have. None of these roles ships.

use aspis_policy::roles::{Managed, Role, Roles};
use aspis_test_tree::{largest, who};
use aspis_x509::EnterpriseNumber;

/// In every program that has this realm. `check-production` refuses an image
/// that holds it.
static MARKER: [u8; 20] = *b"ASPIS-PDP-TEST-REALM";

const ITEMS: &[Managed<'static>] = &[
    Managed {
        name: who::ITEM,
        id: Some(who::ITEM_TYPE),
    },
    Managed {
        name: largest::THING,
        id: Some(who::THING_TYPE),
    },
];

static ROLES: [Role<'static>; 2] = [
    Role {
        number: who::MAY_SEARCH,
        types: ITEMS,
        may_search: true,
    },
    Role {
        number: who::MAY_NOT_SEARCH,
        types: ITEMS,
        may_search: false,
    },
];

pub fn roles() -> Roles<'static> {
    core::hint::black_box(&MARKER);
    Roles::new(&ROLES).expect("the roles")
}

pub fn number() -> Option<EnterpriseNumber> {
    Some(EnterpriseNumber::example())
}
