// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Who`], which node of the test realm the peer is, and what the servers of
//! a real node would answer its engine: its key service, its authorization
//! tree and its time service.

use std::fs;
use std::path::Path;

use aspis_crypto::composite::{CompositeSigningKey, PREHASH_LEN, RANDOMNESS_LEN};
use aspis_crypto::hash::sha3_256;
use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::peers::{Clock, Credentials, Identity, Tree};
use aspis_time::{Date, Now};
use aspis_x509::path::{Lookup, TreeStatus, TreeStatuses};
use aspis_x509::{Certificate, RealmDomain, TrustAnchor};

use crate::net::HZ;
use crate::realm::{NODES, Node, REALM};

/// For how long the tree's answers stand.
const STANDS: u64 = 600 * SECOND;

pub struct Who {
    credentials: Credentials,
    key: CompositeSigningKey,
    /// The hashes of the realm's certificates: the CA's, and the nodes'.
    ca: [u8; 32],
    leaves: Vec<[u8; 32]>,
    /// The date in milliseconds when the count was 0.
    since: i64,
}

/// The key, the tree or the clock of a node's.
pub struct Key<'a>(&'a Who);
pub struct Lists<'a>(&'a Who, u64);
pub struct Watch(i64, u64);

fn file(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    let file = dir.join(name);
    fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))
}

fn certificate(dir: &Path, name: &str) -> Result<Certificate, String> {
    let octets = file(dir, name)?;
    Certificate::decode(&octets).map_err(|e| format!("{name}: {e:?}"))
}

impl Who {
    /// That node of the realm whose files are in `dir`
    /// ([`crate::realm::issue`]). At `count` the date is `date`, in seconds.
    pub fn new(dir: &Path, node: Node, date: i64, count: u64) -> Result<Who, String> {
        let realm = RealmDomain::parse(REALM).map_err(|e| format!("{REALM}: {e:?}"))?;
        let root = certificate(dir, "root.cer")?;
        let root = TrustAnchor::from_root(&root, &realm).map_err(|e| format!("root.cer: {e:?}"))?;
        let ca = certificate(dir, "rpc-ca.cer")?;
        let leaf = |node: Node| certificate(dir, &format!("{}.cer", node.name));
        let leaves = NODES.into_iter().map(|n| Ok(leaf(n)?.tbs_hash()));
        let passed = i64::try_from(count * 1_000 / HZ).map_err(|e| e.to_string())?;
        Ok(Who {
            credentials: Credentials {
                realm,
                root,
                chain: vec![leaf(node)?.as_der().to_vec(), ca.as_der().to_vec()],
                first_calls: None,
            },
            key: node.key(),
            ca: ca.tbs_hash(),
            leaves: leaves.collect::<Result<_, String>>()?,
            since: date * 1_000 - passed,
        })
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// What answers the engine's questions at this count.
    pub fn answers(&mut self, count: u64) -> (Key<'_>, Lists<'_>, Watch) {
        let now = count * SECOND / HZ;
        let watch = Watch(self.since, now);
        (Key(self), Lists(self, now), watch)
    }
}

impl Identity for Key<'_> {
    fn credentials(&mut self) -> Option<Credentials> {
        Some(self.0.credentials.clone())
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Option<Vec<u8>> {
        // The same for the same digest, as everything about this realm.
        let mut random = [0; RANDOMNESS_LEN];
        for (i, part) in random.chunks_mut(32).enumerate() {
            let seed = [&digest[..], &i.to_be_bytes()].concat();
            part.copy_from_slice(&sha3_256(&seed)[..part.len()]);
        }
        let signature = self.0.key.sign_prehashed(digest, b"", &random).ok()?;
        Some(signature.to_bytes().to_vec())
    }
}

impl Tree for Lists<'_> {
    fn statuses(&mut self, lookup: &Lookup<'_>) -> Option<(TreeStatuses, u64)> {
        let status = |is_listed| match is_listed {
            true => TreeStatus::Listed,
            false => TreeStatus::NotListed,
        };
        let statuses = TreeStatuses {
            ca: status(*lookup.ca.tbs_hash == self.0.ca),
            leaf: status(self.0.leaves.contains(lookup.leaf.tbs_hash)),
        };
        Some((statuses, self.1 + STANDS))
    }
}

impl Clock for Watch {
    fn now(&mut self) -> Option<Now> {
        let ms = self.0 + i64::try_from(self.1 / 1_000_000).ok()?;
        let nanos = u32::try_from(ms.rem_euclid(1_000)).ok()? * 1_000_000;
        Some(Now {
            time: Date::new(ms.div_euclid(1_000), nanos).ok()?,
            uncertainty: SECOND,
            hops: 0,
            at: self.1,
        })
    }
}
