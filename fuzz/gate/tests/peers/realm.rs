// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! More nodes of the test realm than the golden certificates are for.

use std::sync::LazyLock;

use aspis_object_id::Uuid;
use aspis_x509::issue::NodeSpec;
use aspis_x509::time::life;

use crate::common::pki::{PKI, dates, octets, public, serial, sign};
use crate::nodes::{Who, key};

/// How many nodes there are.
const NODES: usize = 14;

static MADE: LazyLock<Vec<&'static Who>> = LazyLock::new(|| {
    let make = |n: usize| {
        let label = format!("node {n}");
        let spec = NodeSpec {
            ca: &PKI.rpc,
            node: Uuid::v8_from_hash(&octets(&label)),
            // One key does for all of them: nothing compares the nodes'.
            key: public("peer"),
            validity: dates(life::NODE),
        };
        let leaf = sign(&spec.unsigned(serial(&label)).unwrap(), "rpc-ca");
        let chain = vec![leaf.as_der().to_vec(), PKI.rpc_ca.as_der().to_vec()];
        Who::with(chain, key("peer")).kept()
    };
    (0..NODES).map(make).collect()
});

/// The node with this number.
pub fn node(n: usize) -> &'static Who {
    MADE[n]
}
