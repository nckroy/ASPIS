// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a realm is founded, from a new node to its results.

mod common;
mod node;

use aspis_ceremony::run::End;
use node::{Node, person::Person};

#[test]
fn a_new_node_founds_a_realm() {
    let mut node = Node::new(1);
    let mut person = Person::new();
    let end = person.attend(&mut node);
    let End::Founded { realm, .. } = end else {
        panic!("{end}");
    };
    assert_eq!(node::watch::realm(&node), Some(realm));
    // Two of the questions name the realm, and wait for its name.
    assert_eq!(person.asked, [1, 2, 3, 4, 5]);
    // Each step has its line, and the run says how it ended.
    for step in 1..=10 {
        assert!(node.logged(&format!("ceremony: step {step}: ")), "{step}");
    }
    assert!(node.log.last().unwrap().contains("was founded"));
}
