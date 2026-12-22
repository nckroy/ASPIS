// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! aspis-quic with ASPIS's quinn at one end, and with the published quinn at
//! the other, both ways round.

#![expect(clippy::duplicate_mod, reason = "node.rs is for each quinn in turn")]

mod common;

use std::time::Duration;

use common::net::{CLIENT, End, Net, Peer, Plan, Reply, SERVER, lock};
use common::{ours, published};

/// Runs the same connection with ASPIS's quinn as the client, and then as
/// the server.
fn both_ways(client: Plan, server: Plan, drop_every: Option<usize>) {
    let _lock = lock();
    let [a, b] = Peer::pair();
    let mut net = Net::new(
        ours::Node::new("client", &a, &b, client, |_| {}),
        published::Node::new("server", &b, &a, server, |_| {}),
    );
    net.drop_every = drop_every;
    net.round_trip().expect("ASPIS's quinn dials");
    check(&net, server.retry);

    let mut net = Net::new(
        published::Node::new("client", &a, &b, client, |_| {}),
        ours::Node::new("server", &b, &a, server, |_| {}),
    );
    net.drop_every = drop_every;
    net.round_trip().expect("the published quinn dials");
    check(&net, server.retry);
}

fn check(net: &Net<impl End, impl End>, retry: bool) {
    assert!(net.both_connected() && net.client.log().echoed);
    assert_eq!(net.server.log().retried, retry);
}

const BIG: Plan = Plan {
    payload: 1 << 20,
    ..CLIENT
};
const RETRY: Plan = Plan {
    retry: true,
    ..SERVER
};

#[test]
fn a_round_trip() {
    both_ways(CLIENT, SERVER, None);
}

#[test]
fn with_retry() {
    both_ways(CLIENT, RETRY, None);
}

#[test]
fn a_mebibyte_with_a_key_update_of_the_client() {
    let update = Plan {
        key_update: true,
        ..BIG
    };
    both_ways(update, SERVER, None);
}

#[test]
fn a_mebibyte_with_a_key_update_of_the_server() {
    let update = Plan {
        key_update: true,
        ..SERVER
    };
    both_ways(BIG, update, None);
}

#[test]
fn a_mebibyte_with_loss_and_retry() {
    both_ways(BIG, RETRY, Some(9));
}

/// The end that has ASPIS's quinn answers late. The other's never does.
#[test]
fn late_answers() {
    let late = |plan: Plan| Plan {
        sign: Reply::After(Duration::from_secs(3)),
        verdict: Reply::After(Duration::from_secs(3)),
        ..plan
    };
    both_ways(late(CLIENT), late(RETRY), None);
    both_ways(late(CLIENT), late(RETRY), Some(9));
}
