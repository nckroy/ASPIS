<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0016. Authorization store: a sparse Merkle tree, revoked by branch

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-25

## Context

The brief: permissions (authorization) across the network-transparent environment are stored in a sparse Merkle tree, and revoking permissions means marking the relevant branch of the tree as revoked.

A sparse Merkle tree is a Merkle tree over a key space too large to store, here 2^256 leaves, almost all of them empty.

- Empty subtrees have predictable hashes, so the tree is cheap to keep.
- A single root hash commits to the whole map.
- Anyone holding a signed root can check short proofs that a key is present or absent.

Prior art:

- Laurie and Kasper proposed this structure for certificate revocation ("Revocation Transparency", 2012).
- Google's Trillian verifiable map is the same structure.
- A 2026 IETF draft builds on it for revocation lists.
- Dahlberg, Pulls and Peeters (2016) showed that proofs can be produced in roughly constant time with a modest cache.

The [authorization tree design note](../design/authorization-tree.md) covers this in detail.

## Decision

1. **Permissions live in the tree.** Each realm keeps every policy in an authorization tree: a sparse Merkle tree, hashed with SHA3-256, of sixteen numbered trees of 256-bit keys under one root ([0084](0084-the-authorization-trees-format.md), rule 1, proposed). Policies are Cedar policies ([0018](0018-cedar-policy-language.md), rules 1 and 2).
   - **Grants** of access to an object are template-linked policies: a template (a fixed set of actions) linked to one principal and one resource. They sit at grant leaves under the object's branch. An object's ACL is the set of grants under that object's branch.
   - **Realm-wide policies** (static policies and templates) sit under a reserved realm-policy branch.
   - The signed root therefore commits to every policy in force.
   - Managers read permissions from the tree rather than storing them privately ([0002](0002-capability-security-model.md), rule 3).
2. **Branches are revocation units.** Keys are laid out so that things revoked together share a prefix. [0084](0084-the-authorization-trees-format.md) (proposed), rules 1 and 4 give every tree and key. Among them:
   - the **grant tree** is keyed by object, then by a generation, then by delegation path. It keeps the object's authority and sequence number as they are. So one branch holds every grant on the objects one authority minted, one holds every grant on an object, and each grant's branch holds everything delegated from it. After an object's grants are revoked, new ones use its next generation.
   - the **principal tree** is keyed by principal ID. Each principal and each group is a leaf. IDs begin with the authority that minted them ([0001](0001-object-identifiers.md)), so a single branch holds every principal a given node or service minted.
   - realm-wide policies, certificates and the catalog have trees of their own.
3. **Revoking marks a branch.**
   - Revocation replaces the subtree at a prefix with a revoked marker whose hash commits to the prefix and the epoch.
   - A proof for any key under that prefix ends at the marker, so revocation is cheap to prove.
   - Revocation is permanent: restoring access means issuing new grants under new keys.
   - The realm's audit log records what each marker removed.
4. **Signed roots, ordered by epoch.**
   - The realm's authorization service applies changes in batches.
   - Each batch produces a new root, numbered with a 64-bit unsigned epoch and signed with the realm's key ([0003](0003-hybrid-post-quantum-cryptography.md)).
   - Epochs, not clocks, order the tree's history under one generation of the signing key. A root under a newer generation comes first, whatever its epoch, so a thief of the key can't outrun its replacement ([0084](0084-the-authorization-trees-format.md), rule 12, proposed).
5. **Every node keeps a replica.**
   - Nodes hold the realm's tree, or the branches they need, and follow the signed roots.
   - When a client binds ([0014](0014-versioned-object-apis.md)), the node's decision point checks grants against the node's replica ([0019](0019-authzen-decision-protocol.md), rules 1 and 3).
   - A client may also attach a proof and a signed root to its token.
6. **Revocation reaches live sessions.**
   - Managers tag each session and capability with the policies that determined its authorization decision, and with everything else in the tree that the decision relied on: every record the decision point read for it, such as the principal, its groups, any other principal or group that the object's attributes or the context name, and the grants above a grant that was passed on ([0019](0019-authzen-decision-protocol.md), rule 8).
   - When a new root revokes a branch that holds any of them, managers end the sessions and revoke the kernel capabilities tagged with them, but for one case, below. When a new root changes one of them in any other way, managers ask for a new decision, and end the sessions it no longer allows. So taking a principal out of a group ends what the group gave it. Suspending a principal is such a change too: its own sessions end, and those of others go on if the answer is still yes.
   - **The one case** (the project owner's decision of 2026-12-24): a principal was revoked whom only an attribute of the object names, such as its owner. Then managers ask for a new decision about the sessions that others have on that object. They keep each session if the answer is still yes, and end it on a no. The revoked principal's own sessions end at once, and so do those that come from a revoked node. So does every session that rests on a branch that holds more than that one record, such as a whole authority's.
   - **While a manager asks again,** the session does nothing new: new calls wait, and it gets no new capability. If no answer comes in time, the session ends. How a manager tells the one case, and how long it may ask, is in [0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8 (proposed). The project owner decided this bullet on 2026-12-25.
   - A decision made from an older root than the newest one its manager has applied makes no session: the manager asks again. Otherwise a revocation that arrives while the request is on its way would miss the session ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 8, proposed).
7. **Partitions fail closed.** If a node's newest signed root is older than a policy bound, its managers refuse any new bind they can't confirm. Existing sessions last no longer than their tokens.
8. **One tree per realm.** Each realm keeps its own trees. A grant from another realm is checked against that realm's signed roots, which are trusted through OpenID Federation ([0015](0015-jwt-tokens-and-oidc-identity.md)).

## Consequences

- **Revocation is cheap and provable.** It is one cheap operation, anyone holding the new root can verify it, and it reaches every node with the next root. That removes bearer tokens' weakness of staying valid until they expire.
- **New critical infrastructure.** The authorization service and root distribution must be replicated. Subtrees can be sharded by prefix if one writer isn't enough.
- **Key layout sets limits.** A grant can be passed on at most twice, and to at most 65,535 others at each step ([0084](0084-the-authorization-trees-format.md), rule 7, proposed). So wide sharing goes through groups.
- **Safety over availability during a partition.** New binds wait until a fresh root arrives.
- **POSIX mode bits** ([0012](0012-posix-compatibility-layer.md)) become a view of the object's grant branch.

## References

- [Authorization tree design note](../design/authorization-tree.md)
- [0084. The authorization tree's format](0084-the-authorization-trees-format.md), proposed
