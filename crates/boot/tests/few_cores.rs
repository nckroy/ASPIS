// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node with fewer cores than an entry needs: the boot goes on without the
//! entry, and the log says why.

mod common;

use aspis_boot::cells::Want;
use common::boot::*;
use common::*;

const LEFT_OUT: &str = "not started large: it needs 2 cores, and this node has fewer";

/// An entry that needs two cores, a client of its that does too, and one that
/// only waits for it, on `cores` cores.
fn node(cores: usize) -> Boot {
    let mut large = after("large", &[]);
    large.fewest_cores = 2;
    large.serves = seq(vec![served("main", 100)]);
    let mut client = after("client", &["large"]);
    client.fewest_cores = 2;
    client.grants = seq(vec![grant("g", "large", "main")]);
    let mut b = Boot::new(vec![large, client, after("last", &["large"])]);
    b.plan.on_cores(cores);
    b
}

fn count(b: &Boot, line: &str) -> usize {
    b.log.iter().filter(|l| l.contains(line)).count()
}

#[test]
fn a_node_with_one_core_goes_on_without_it() {
    let mut b = node(1);
    b.go();
    assert_eq!(b.run_of("last"), 1, "nothing holds it up");
    b.ready("last");
    b.pass(60_000);
    assert_eq!(count(&b, LEFT_OUT), 1, "{:?}", b.log);
    assert_eq!(count(&b, "not started client: it needs 2 cores"), 1);
    assert_eq!(count(&b, "boot complete: 1 entries"), 1, "{:?}", b.log);
    assert_eq!((b.run_of("large"), b.run_of("client")), (0, 0));

    // Somebody who asks for it gets the same answer.
    b.ask("large", Want::Restart);
    b.pass(60_000);
    assert_eq!(b.run_of("large"), 0);
    assert_eq!(count(&b, LEFT_OUT), 2, "{:?}", b.log);
}

#[test]
fn a_node_with_enough_starts_it() {
    let mut b = node(2);
    b.go();
    b.ready("large");
    b.ready("client");
    b.ready("last");
    b.pass(60_000);
    assert_eq!(count(&b, "this node has fewer"), 0);
    assert_eq!(count(&b, "boot complete: 3 entries"), 1, "{:?}", b.log);
}
