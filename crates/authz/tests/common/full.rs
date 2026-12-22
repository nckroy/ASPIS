// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A tree near its limit, whose free slots are as scattered as they can be.

use std::collections::BTreeMap;

use aspis_authz::{bitmap::Bitmap, limits::*, world::SECOND};
use aspis_tree::{Addr, Link, Node};

use super::{model::*, records::*, sim::*};

/// How many slots of nodes the tree uses.
pub const USED: u32 = 30_000;
/// The weeks of certificates, each of which is a chain of this many nodes.
pub const WEEKS: u32 = 64;
const DEEP: u64 = 30;

/// The certificate at the end of a week's chain. Each of the others differs
/// from it in one bit, so it lies beneath as many branches as there are
/// others.
pub fn deep(week: u32) -> (aspis_tree::Path, Vec<u8>) {
    let week = 3_000 + week;
    let path = certificate_path(issuer(1), week, 0);
    (path, certificate(issuer(1), week, 0))
}

fn name(n: u32) -> String {
    format!("policy-{n}")
}

/// The `n`th policy of the full tree.
pub fn small(n: u32) -> (aspis_tree::Path, Vec<u8>) {
    (policy_path(&name(n)), policy(&name(n), 10))
}

/// The same policy with a text of this length.
pub fn longer(n: u32, len: usize) -> Vec<u8> {
    policy(&name(n), len)
}

/// A realm with a full tree, and how many policies are in it.
pub fn full<S: aspis_authz::Scheme>(signer: Signer) -> (Life<S>, u32) {
    let mut life = Life::<S>::founded(1, signer);
    for week in 0..WEEKS {
        let others = (0..DEEP).map(|bit| 1 << bit);
        let all = others.chain([0]).map(|n| {
            let week = 3_000 + week;
            let record = certificate(issuer(1), week, n);
            Ask::put(certificate_path(issuer(1), week, n), record, None)
        });
        life.make(&CA, &Asks::new(all));
    }
    let used = |life: &Life<S>| life.service.state().unwrap().nodes.used();
    let mut policies = 0;
    // Each leaf brings a branch.
    while used(&life) < USED {
        let more = ((USED - used(&life)) / 2).clamp(1, 64);
        let new = (policies..policies + more).map(|n| {
            let (path, record) = small(n);
            Ask::put(path, record, None)
        });
        life.make(&POLICY, &Asks::new(new));
        policies += more;
        assert!(policies < 20_000, "the tree never fills");
    }
    life.check();
    scatter(&mut life);
    life.check();
    (life, policies)
}

/// Moves every node, so that the free slots are spread evenly over the pages
/// and a branch's nodes lie far apart. A node's hash has no address in it, so
/// the tree stays the same.
fn scatter<S: aspis_authz::Scheme>(life: &mut Life<S>) {
    let mut sim = life.machine.sim();
    let state = sim.durable_state().unwrap();
    let nodes = &sim.durable[&state.ids.nodes];
    let mut old: Vec<u32> = (0..NODES).filter(|n| state.nodes.is_used(*n)).collect();
    // The order in which a seeded shuffle leaves them.
    let mut rng = super::Rng::new(1);
    for i in (1..old.len()).rev() {
        old.swap(i, rng.below(i as u64 + 1) as usize);
    }
    // The `n`th of the free ones is at n * NODES / free.
    let free = u64::from(NODES) - old.len() as u64;
    let is_free = |slot: u64| {
        (slot * free).is_multiple_of(NODES.into())
            || slot * free / u64::from(NODES) != (slot.wrapping_sub(1)) * free / u64::from(NODES)
    };
    let mut new = (0..NODES).filter(|slot| !is_free((*slot).into()));
    let moved: BTreeMap<u32, u32> = old.iter().map(|o| (*o, new.next().unwrap())).collect();
    assert!(new.next().is_none(), "the free slots aren't counted right");
    let there = |link: Link| Link {
        at: Addr(moved[&(link.at.0 as u32)].into()),
        ..link
    };
    let mut octets = vec![0; NODES as usize * Node::STORED_LEN];
    let mut used = Bitmap::new();
    for (from, to) in &moved {
        let stored = nodes.get(u64::from(*from) * 128, 128);
        let mut node = Node::decode(&stored.try_into().unwrap()).unwrap();
        if let Node::Branch { left, right, .. } = &mut node {
            (*left, *right) = (there(*left), there(*right));
        }
        let at = *to as usize * 128;
        octets[at..at + 128].copy_from_slice(&node.encode().unwrap());
        assert!(used.set(*to, true));
    }
    let id = state.ids.nodes;
    sim.rewrite(&id, &octets);
    sim.change_state(|state| {
        state.nodes = used;
        let realm = state.realm.as_mut().unwrap();
        realm.top = realm.top.map(there);
        assert!(state.sweeps.is_empty());
    });
    drop(sim);
    life.restart(true);
    life.recover();
    life.machine.sim().now += 3_600 * SECOND;
}
