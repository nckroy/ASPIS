// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who the node is in a test build with the feature `test-identity` (C29): a
//! node of the test realm, whose certificates `tools/rpc-peer` issued for this
//! build. It is in the place of `identity.rs`.
//!
//! - **The key is in the program,** and the asker signs with it itself. The
//!   key service does that in production.
//! - **The tree lists this realm's certificates and no other.**
//! - **It knows where one other node is,** from the argument
//!   `root.network-server.peer=[ADDRESS]:PORT,NODE` of the kernel's command
//!   line. A value that isn't that ends the program.
//! - **Other nodes may bind the test's manager,** through the grants `peer_0`
//!   to `peer_7` of the boot manifest's table `rpc`.
//!
//! `check-production` refuses an image that holds [`MARKER`], the realm's
//! enterprise number, or this key's public half.

use alloc::vec::Vec;
use core::net::SocketAddrV6;

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, PRIVATE_KEY_LEN, RANDOMNESS_LEN,
};
use aspis_crypto::hash::sha3_256;
use aspis_driver::{Calls, Process};
use aspis_net::locator::Location;
use aspis_network_server::serving::{Share, TEST_ASKER};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rpc::calls::Served;
use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::peers::{Credentials, Identity, Tree};
use aspis_rpc_trial::v1;
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use aspis_x509::path::{Lookup, TreeStatus, TreeStatuses};
use aspis_x509::{Certificate, RealmDomain, TrustAnchor};

#[cfg(not(aspis_test_build))]
compile_error!("the feature `test-identity` is for test builds");

/// In every program that holds a test identity.
static MARKER: [u8; 16] = *b"ASPIS-TEST-IDENT";

/// Signing takes far more of both than a call does: 335 KiB of the stack, and
/// 187 of the heap.
pub const STACK: u64 = 512 << 10;
pub const HEAP: usize = 512 << 10;
pub const SHARE: Share = TEST_ASKER;

/// For how long the tree's answers stand.
const STANDS: u64 = 600 * SECOND;

const REALM: &str = "realm.test";

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!(env!("ASPIS_TEST_IDENTITY_DIR"), "/", $name))
    };
}

const ROOT: &[u8] = file!("root.cer");
const CA: &[u8] = file!("rpc-ca.cer");
const NODE: &[u8] = file!("node.cer");
/// The other certificates of the realm's nodes.
const OTHERS: [&[u8]; 2] = [file!("peer.cer"), file!("bad-node.cer")];
const KEY: &[u8] = file!("node.key");

fn certificate(der: &[u8]) -> Certificate {
    match Certificate::decode(der) {
        Ok(c) => c,
        Err(e) => panic!("a certificate of the test realm: {e:?}"),
    }
}

pub fn credentials() -> Option<Credentials> {
    core::hint::black_box(&MARKER);
    let realm = RealmDomain::parse(REALM).ok()?;
    let root = TrustAnchor::from_root(&certificate(ROOT), &realm).ok()?;
    let chain = [NODE, CA].map(<[u8]>::to_vec).to_vec();
    Some(Credentials {
        realm,
        root,
        chain,
        first_calls: None,
    })
}

pub fn is_there() -> bool {
    true
}

struct Node(CompositeSigningKey);

/// Whoever has this node's key.
pub fn node() -> impl Identity {
    let parts = KEY.split_first_chunk::<PRIVATE_KEY_LEN>();
    let key = parts.and_then(|(private, public)| {
        let public = CompositeVerifyingKey::from_bytes(public).ok()?;
        CompositeSigningKey::from_bytes(private, &public).ok()
    });
    match key {
        Some(key) => Node(key),
        None => panic!("the key of the test node can't be read"),
    }
}

impl Identity for Node {
    fn credentials(&mut self) -> Option<Credentials> {
        credentials()
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Option<Vec<u8>> {
        // From the digest, as everything of this realm is made from fixed
        // octets. Nothing rests on this key.
        let mut random = [0; RANDOMNESS_LEN];
        for (i, part) in (0u8..).zip(random.chunks_mut(32)) {
            let mut seed = [i; PREHASH_LEN + 1];
            seed[1..].copy_from_slice(digest);
            part.copy_from_slice(&sha3_256(&seed)[..part.len()]);
        }
        let signature = self.0.sign_prehashed(digest, b"", &random).ok()?;
        Some(signature.to_bytes().to_vec())
    }
}

struct Lists<'c> {
    caller: &'c Calls<'c>,
    ca: [u8; 32],
    leaves: [[u8; 32]; 3],
}

/// Whoever knows the test realm's authorization tree.
pub fn tree<'c>(caller: &'c Calls<'c>) -> impl Tree + use<'c> {
    let hash = |der| certificate(der).tbs_hash();
    let [a, b] = OTHERS.map(hash);
    Lists {
        caller,
        ca: hash(CA),
        leaves: [hash(NODE), a, b],
    }
}

impl Tree for Lists<'_> {
    fn statuses(&mut self, lookup: &Lookup<'_>) -> Option<(TreeStatuses, u64)> {
        let status = |is_listed| match is_listed {
            true => TreeStatus::Listed,
            false => TreeStatus::NotListed,
        };
        let statuses = TreeStatuses {
            ca: status(*lookup.ca.tbs_hash == self.ca),
            leaf: status(self.leaves.contains(lookup.leaf.tbs_hash)),
        };
        let now = self.caller.timing.nanoseconds(self.caller.kernel.now());
        Some((statuses, now.saturating_add(STANDS)))
    }
}

/// Reads `[ADDRESS]:PORT,NODE`.
fn read(text: &str) -> Option<(Uuid, Location)> {
    let (at, node) = text.split_once(',')?;
    let at: SocketAddrV6 = at.parse().ok()?;
    let node: ObjectId = node.parse().ok()?;
    Some((node.authority(), Location::new(*at.ip(), at.port())?))
}

/// Another node, by its authority, and where it is.
pub fn place(p: &Process<'_, '_>) -> Option<(Uuid, Location)> {
    let text = p.text("peer");
    if text.is_empty() {
        return None;
    }
    let place = read(text);
    assert!(
        place.is_some(),
        "root.network-server.peer isn't [ADDRESS]:PORT,NODE: {text}"
    );
    place
}

/// What other nodes may bind here: the test's manager.
pub fn served(p: &Process<'_, '_>) -> Vec<Served<CSlot>> {
    let names = [
        "peer_0", "peer_1", "peer_2", "peer_3", "peer_4", "peer_5", "peer_6", "peer_7",
    ];
    [Served {
        interface: v1::META.id,
        grants: names.map(|n| Some(p.named(n))),
    }]
    .to_vec()
}
