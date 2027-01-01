<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Authorization tree: permissions and revocation with a sparse Merkle tree

*2026-11-24, updated 2026-12-31. Input to the design session. The decisions it led to are recorded in [ADR 0016](../decisions/0016-authorization-sparse-merkle-tree.md). The format is in [ADR 0084](../decisions/0084-the-authorization-trees-format.md), accepted on 2026-12-31. C27 built the library `crates/tree` on them. Where this note states the format, it restates that record.*

1. [The tenet](#1-the-tenet)
2. [Sparse Merkle trees in brief](#2-sparse-merkle-trees-in-brief)
3. [Key layout](#3-key-layout)
4. [Roots, epochs and replication](#4-roots-epochs-and-replication)
5. [How it fits the rest of ASPIS](#5-how-it-fits-the-rest-of-aspis)
6. [Open questions](#6-open-questions)

## 1. The tenet

Permissions (authorization) across the network-transparent environment are stored in a sparse Merkle tree. Revoking permissions means marking the relevant branch as revoked.

## 2. Sparse Merkle trees in brief

**What it is.** A sparse Merkle tree is a binary Merkle tree with one leaf for every possible key. With 256-bit keys that is 2^256 leaves, almost all empty.

- Only the parts that hold something are ever stored.
- One root hash commits to the whole map.
- A proof that a key is present, or absent, lists the sibling hashes along its path.

**ASPIS's tree is path-compressed.** It has a node only where two parts with contents meet, and each branch's hash commits to its bit number and its whole prefix ([0084](../decisions/0084-the-authorization-trees-format.md), rule 3). So there are no hashes for empty subtrees, and a tree of *n* items has 2*n* − 1 nodes.

**Proof size.** A proof has one step for each branch on the path: a bit number and the sibling's hash, 34 octets ([0084](../decisions/0084-the-authorization-trees-format.md), rule 8). With *n* items spread evenly, that is about log2(*n*) steps. For a million it is about 20 steps, some 700 octets. An earlier version of this note expected a bitmap of 32 octets in every proof. The list of steps is shorter up to 15 steps, and 9 octets longer at 20. A path has at most 260 branches, so no proof is over 8,876 octets.

**Prior art.**

- Laurie and Kasper proposed sparse Merkle trees for certificate revocation ("Revocation Transparency", 2012), using absence proofs. [DRL], [TRILLIAN]
- Google's Trillian verifiable map is equivalent to that tree. [TRILLIAN]
- A 2026 IETF draft on revocation-list stapling builds on the same proposal and adds a decentralized trust model. [DRL]
- Dahlberg, Pulls and Peeters gave complete definitions and caching strategies. In their measurements, audit paths took under 4 ms each, even with a cache smaller than the tree. [ESMT]

## 3. Key layout

The layout decides which revocations are a single operation. [0084](../decisions/0084-the-authorization-trees-format.md), rules 1, 4 and 5 give it, in place of the strawman of two trees that this note first gave.

**Sixteen numbered trees share one root.** A path is 33 octets: the tree's number, then a key of 32 octets.

| Tree | Holds |
|---|---|
| 0 | The realm's own record, the keys that sign its tokens, and the settings of the realm and of its nodes ([0112](../decisions/0112-settings-of-a-realm-and-of-a-node.md), proposed) |
| 1 | Grants, by object |
| 2 | Principals and groups |
| 3 | Templates, static policies and schema fragments |
| 4 | Certificates, by issuer |
| 5 | The catalog, whose keys C51 defines |
| 6 to 15 | Nothing yet |

Here are the revocations ASPIS needs, and what each marks:

| To revoke | What is marked |
|---|---|
| A grant, with everything passed on from it | the grant's branch in the grant tree |
| All access to an object | the current generation of the object's grants. New grants use the next generation |
| An object, for good | the object's branch in the grant tree |
| Every grant on the objects that one authority minted | the authority's branch in the grant tree |
| One principal or group, everywhere | its leaf in the principal tree |
| Every principal a compromised node or service minted | the authority's branch in the principal tree |
| A certificate, one expiry week of an issuer's, or all of an issuer's | its leaf, the week's branch or the issuer's branch in the certificate tree |

### 3.1 Grant tree

A grant's key names the object by its ID's first 24 octets, then a generation, then the place of the grant among those passed on. This is from `grammars/authorization-tree.abnf`, which writes the whole format:

```abnf
grant-path       = %x01 grant-object grant-generation grant-first
                   ( 4%x00 / grant-next ( 2%x00 / grant-next ) )
grant-object     = id-authority id-sequence ; an object ID's first 24 octets
grant-generation = %x01-FF
grant-first      = 3OCTET
                   ; constraint: not 0
grant-next       = 2OCTET
                   ; constraint: not 0
```

A leaf's value is the hash of the grant's record, a struct of the interface `aspis.tree.record/1` ([0084](../decisions/0084-the-authorization-trees-format.md), rule 9). Each grant is a template-linked Cedar policy ([0018](../decisions/0018-cedar-policy-language.md), rule 2). The record holds:

- the object's full ID;
- the principal or group it is for;
- the hash of the template, which fixes the interfaces, versions and methods granted, and any conditions;
- the issuer, and the epoch in which the grant was made;
- how many more times it may be passed on, and the highest index used for that;
- an expiry date, if it has one.

```mermaid
flowchart TD
    root["Grant tree, epoch n"] --> obj["Object X: 24 octets of its ID"]
    obj --> head["Head: the full ID and the current generation"]
    obj --> gen["Generation 1"]
    gen --> alice["First level: grant to Alice"]
    gen --> ops["First level: grant to the ops group"]
    alice --> build["Second level: Alice passes it on to the build service"]
    alice --> backup["Second level: Alice passes it on to a backup job"]
```

Revoking Alice's grant marks its branch. That also revokes what she passed on to the build service and the backup job, and leaves the ops group's grant untouched.

- **A grant is passed on at most twice,** and at each step to at most 65,535 others. An object can have 16,777,215 grants of its own in one generation. Wide sharing goes through groups.
- **The head decides which object it is.** It holds the full ID, so a second ID with the same first 24 octets grants nothing ([0084](../decisions/0084-the-authorization-trees-format.md), rule 6).
- **The object's authority is a raw prefix.** So one marker revokes every grant on the objects that a compromised node or a deleted deploy minted. The price is a less balanced tree. The strawman's keys began with a hash of the object's ID, followed by eight levels of 2 octets, and had no such prefix.

### 3.2 Principal tree

A principal's key is its 256-bit ID ([0001](../decisions/0001-object-identifiers.md)), used as it is. A group's is too: groups have a class of their own, `group`, and sit beside the principals. IDs begin with their 128-bit minting authority, so:

- one leaf is one principal or one group;
- the 128-bit prefix covers every principal that authority minted, such as all the workload identities of a compromised node.

A principal's record lists the groups it is directly in, at most 256, and a group's record the groups that group is directly in ([0084](../decisions/0084-the-authorization-trees-format.md), rule 9). So memberships come from this tree alone, as [0018](../decisions/0018-cedar-policy-language.md), rule 3 asks.

### 3.3 Checking a permission at bind time

A manager checks the following against its replica at its current epoch. It verifies the token itself, and its node's decision point runs Cedar for the rest ([0019](../decisions/0019-authzen-decision-protocol.md), rules 1 and 3):

1. The access token is valid: signature, `iss`, `aud`, `exp` and `cnf` ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md)).
2. A grant that applies is present in the grant tree, with no revoked marker on any prefix of it, and it names the object's full ID, as the object's head does ([0084](../decisions/0084-the-authorization-trees-format.md), rule 6). Cedar finds it itself, so tokens don't name grant keys ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).
3. The token's `sub` is present in the principal tree and not under a revoked marker, and its record says it is active. There is one exception: a node that is only approved may ask for its first certificate ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 5).
4. The grant's template covers the requested interface, version and methods ([0014](../decisions/0014-versioned-object-apis.md)), and no `forbid` policy applies ([0018](../decisions/0018-cedar-policy-language.md), rule 6), such as the realm rule that caps every decision at the token's scopes ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).

If all four pass, the manager issues a capability or session tagged with the determining policies and everything else the decision relied on, such as the principal and its groups ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8).

### 3.4 The revoked marker

Revocation replaces the subtree at a prefix with a marker node:

- Its hash commits to the prefix and the epoch of revocation. The prefix is a whole number of octets, 2 to 33, so a whole tree can't be marked ([0084](../decisions/0084-the-authorization-trees-format.md), rule 2). Only the units in that record's rule 5 may be marked. The reserved authority never is, nor is an object of it for good, nor such an object's last generation.
- Revoking again what is revoked changes nothing: the first epoch stands. Revoking a wider branch puts one marker in place of those under it.
- A proof for any key under the prefix ends at the marker, which keeps revocation proofs short.
- The marker drops the subtree's contents from the tree's commitment; the realm's audit log keeps the record.
- Revocation is permanent. Restoring access means issuing new grants under new keys, which for an object are those of its next generation.

## 4. Roots, epochs and replication

- **Signed roots.** The realm's authorization service applies changes in sets, each of which comes from one writer. Each set produces a root numbered with a 64-bit unsigned epoch and signed with the realm's tree-signing key ([0003](../decisions/0003-hybrid-post-quantum-cryptography.md); [0020](../decisions/0020-realm-certificate-authority.md), rule 1), playing the role of Certificate Transparency's signed tree head.
  - The signed part is a body of 193 or 205 octets: the realm, the signing key's generation and ID, the epoch, the hash of the previous root's body, the tree's root, the audit log's hash and, if known, the date ([0084](../decisions/0084-the-authorization-trees-format.md), rule 11).
  - A newer generation of the signing key comes first, then the epoch. So a thief of an old key can't outrun its replacement by signing high epochs (rule 12).
  - Two bodies for one epoch are a fork, and so is a second key under one generation. A node compares each root with the last one it took, also a root that comes one epoch late. If it sees a fork, it takes no more roots of that key generation, and its tree goes stale.
- **What the service does around that,** in which order it stores and signs, and how it keeps the audit log, is [0091](../decisions/0091-the-authorization-service-and-signed-roots.md)'s, with a sequence diagram of one set.
- **Distribution.** Nodes subscribe to new roots and fetch what each epoch changed, over ASPIS RPC (C30b). On the service's own node a replica asks for the newest root every 30 s, and at once when the service's eventcount advances ([0091](../decisions/0091-the-authorization-service-and-signed-roots.md), rule 11).
- **Staleness.** Each node counts how long ago its newest root was last confirmed as the newest. A root's date is optional and plays no part, so a revocation never waits for a clock. Past the bound in the realm's record, its managers refuse new binds they can't confirm (fail closed). At the bound the node also ends its open sessions and its connections to other nodes ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 7).
- **Scaling.** If one writer isn't enough, subtrees can be sharded by prefix and their roots combined.

## 5. How it fits the rest of ASPIS

- **Tokens** ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md)): access tokens name the epoch they were issued at, but not the grant keys they rely on: Cedar finds the applicable policies itself, and token scopes are an upper bound ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8). A client can attach a proof and a signed root, much as OCSP stapling attaches certificate status.
- **Capabilities** ([0002](../decisions/0002-capability-security-model.md)): managers tag each session and capability with the determining policies from its decision and everything else the decision relied on ([0019](../decisions/0019-authzen-decision-protocol.md), rule 8). When a new root revokes a branch, they end the matching sessions and revoke the matching kernel capabilities. If all that was revoked is principals whom only an attribute of the object names, such as its owner, they ask again first about the sessions of others, and end them on a no. The revoked principal's own sessions end at once ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 6). A permit decided from an older root than the newest one the manager has applied makes no session ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 8).
- **POSIX** ([0012](../decisions/0012-posix-compatibility-layer.md)): mode bits become a view of the object's grant branch, and `chmod` writes grants.
- **Federation:** each realm has its own trees. A grant from another realm is checked against that realm's signed roots, whose keys are trusted through OpenID Federation.
- **Certificates** ([0020](../decisions/0020-realm-certificate-authority.md)):
  - The realm's CA records every certificate it issues under a branch for the issuing CA, so the signed root commits to every certificate in force. The key holds a hash of the CA's ID, the week the certificate expires in and its serial number, so a peer that knows the CA's ID computes it from the certificate ([0084](../decisions/0084-the-authorization-trees-format.md), rule 4). The root records the certificates of CAs, cross-certificates included, in the same way, and each such record gives the ID of the CA it is for (rule 9). The founding node's initial certificate, which no CA issues, is recorded in the tree's genesis state, so the first signed root commits to it too ([0029](../decisions/0029-founding-node-self-signed-certificate.md), rule 3).
  - Peers check a certificate's principal and serial number against their replica during the TLS handshake.
  - Revoking a principal's branch, or a CA's branch, revokes the certificates under it.

## 6. Open questions

[0084](../decisions/0084-the-authorization-trees-format.md) answers the questions this note first had about the key layout, the depth and fan-out, the object's authority as a raw prefix, and the records. It was accepted on 2026-12-31, so they are settled ([design backlog](design-backlog.md), D61 and D62). Still open:

- **The catalog's keys** in tree 5 (C51).
- **The principal in an HTTPS server's certificate record** (C36, C52).

The project owner decided three questions on 2026-12-22:

- **The staleness bound** (D68). A node that is cut off may grant new access for 10 minutes. Each realm may choose from 2 minutes to 24 hours.
- **What a node may hold** (D69). Every node may hold the whole tree for now. This is to be looked at again before nodes stand in places that the realm doesn't control.
- **The old tree after a restore** (D69). It isn't used until somebody with the root key's file and its recovery key has looked through it. Until then the realm grants no new access.

[0091](../decisions/0091-the-authorization-service-and-signed-roots.md) answers the rest, and C30a is built on it. The [design backlog](design-backlog.md) has what is left under D68 to D72:

- **The tree certificate and the root's CRL,** and what a node keeps of them (D68). The tree-signing certificate's record names the realm as its principal.
- **Root distribution** on the service's own node (D68). Between nodes it is C30b's.
- **The authorization service's availability,** and who may read which branches (D69). One service for a realm is enough for the first production release. Later it can move to another node and have several copies ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 9; 0091, rule 14). No release is named, and how the copies agree is open.
- **Garbage collection** of expired grants and certificate records (D71).
- **The audit log,** and the hash of it that each root holds (D72).

Still open too:

- **Transparency.** Whether signed roots should also go into an append-only transparency log, so auditors can detect a forked tree. A node sees a fork only when it is shown both sides of it, within one epoch of each other. A thief who stays two epochs ahead of the service isn't seen ([0084](../decisions/0084-the-authorization-trees-format.md), Consequences).

## Sources

- [DRL] IETF draft, "DRL TLS Stapling", July 2026, which builds on Laurie and Kasper's "Revocation Transparency": https://www.ietf.org/archive/id/draft-premont-lamps-drl-stapling-00.html
- [TRILLIAN] Google, "Verifiable Data Structures" (Trillian): https://google.github.io/trillian/docs/papers/VerifiableDataStructures.pdf
- [ESMT] Dahlberg, Pulls and Peeters, "Efficient Sparse Merkle Trees: Caching Strategies and Secure (Non-)Membership Proofs", NordSec 2016: https://eprint.iacr.org/2016/683
