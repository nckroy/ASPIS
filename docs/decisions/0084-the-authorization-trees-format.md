<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0084. The authorization tree's format

- **Status:** Accepted
- **Date:** 2026-12-21, updated 2026-12-31

## Context

[0016](0016-authorization-sparse-merkle-tree.md) keeps a realm's permissions in an authorization tree: a Merkle tree over a sparse map with 256-bit keys, hashed with SHA3-256 (a Secure Hash Algorithm 3 hash of 256 bits). It revokes by marking a branch, and signs a root for each set of changes. It left the format open: its rule 2 gave a strawman of two trees, "to be refined in the design session". The [design backlog](../design/design-backlog.md) asks for the rest:

- **D61** asks how grants, principals, policies, certificates and catalog entries share one signed root, how deep and how wide delegation goes, whether a grant's key keeps the object's authority as a raw prefix, and how an object whose branch was revoked gets fresh keys.
- **D62** asks for the encoding of a grant's and a principal's record, and where group memberships are kept.

C27 builds the tree as a library ([build plan](../design/build-plan.md)). Everything after it stores, signs or checks this format: the authorization service (C30a), the certificate authority (C36), the policy decision point (C32), the policy service (C33) and the realm ceremony (C35). A realm that exists can change it only by moving every node to a new format at once. So the keys, the hashing and the signed root have to be right the first time.

Accepted records constrain the answers:

- **One root for everything.** Each realm has its own tree, and its signed root commits to every policy in force ([0016](0016-authorization-sparse-merkle-tree.md), rules 1 and 8), to every certificate in force ([0020](0020-realm-certificate-authority.md), rule 7) and to every registration in the catalog ([0028](0028-discovery-and-realm-catalog.md), rule 4). One epoch can change several of them together.
- **Things revoked together share a prefix.** That is a grant with everything passed on from it, every principal of one authority ([0016](0016-authorization-sparse-merkle-tree.md), rule 2; [0017](0017-openid-federation-membership.md), rule 5; [0026](0026-realm-as-cloud-provider.md), rule 11), and every certificate of one issuer ([0020](0020-realm-certificate-authority.md), rule 7).
- **Revocation is permanent.** A marker's hash commits to its prefix and epoch, and access comes back only as new grants under new keys ([0016](0016-authorization-sparse-merkle-tree.md), rule 3).
- **Object IDs** (identifiers) are 32 octets: an authority of 16, a sequence number of 8, then a version, a class and a random field ([0001](0001-object-identifiers.md)). An authority never uses a sequence number twice (rule 4), but an undetected clone can (rule 5).
- **One encoding for each value,** big-endian and of fixed width, described in ABNF, Augmented Backus–Naur Form ([0062](0062-core-rules-big-endian-fixed-width.md), rules 1 to 3; [0013](0013-abnf-for-protocols-and-calls.md)).
- **Signatures** are the composite of ML-DSA-65 (the Module-Lattice-Based Digital Signature Algorithm) and RSA-3072 (Rivest–Shamir–Adleman, with 3,072-bit keys). A signature's octets identify nothing ([0069](0069-cryptography-libraries.md), rule 4), and every signature carries an algorithm identifier ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5).

The options considered:

- **Sharing one root.** Sixteen numbered trees under one root (chosen). A type tag inside the 256-bit key leaves no room for a principal's whole ID. A separate signed root for each kind breaks "in one epoch".
- **The tree's shape.** A path-compressed binary tree (chosen), which has a node only where two parts with contents meet. A plain tree of 256 levels commits to the same map, but hashed 21 to 34 times as many nodes in the design research's simulation of a grant tree. Nodes with 16 children are shallower, but their proofs are longer.
- **A fixed top over the sixteen trees.** None (chosen): the tree's number is the first octet of every path, and one rule covers everything. A fixed top of four levels is a second rule, and adds hashes to every proof.
- **A grant's key.** The object's raw authority and sequence number, a generation, and three levels (chosen). A hash of the object's ID with eight levels has no prefix for an authority, so deleting a deploy would mark its objects one at a time.
- **A proof's steps.** A list of pairs, a bit number and a sibling's hash (chosen). A bitmap of the levels costs 32 octets in every proof, and a list is shorter up to 15 steps.
- **Records.** Structs of the interface definition language (IDL) (chosen). Cedar's own JSON belongs to another project, and a codec written by hand is one more to maintain.
- **What the root's signature covers.** The epoch and the tree's root alone can't show a fork, or a root's age. A JSON token would put a JSON parser under the tree.

A related design does the same with other octets. The key-transparency draft of the Internet Engineering Task Force (IETF) keeps a prefix tree whose hashes start with an octet for each kind of node ([draft-ietf-keytrans-protocol-06](https://www.ietf.org/archive/id/draft-ietf-keytrans-protocol-06.txt), 2 November 2026, section 11.9; a draft).

Claude drafted this record, and the project owner accepted it on 2026-12-31. **Its choices are Claude's defaults, but for three things that the project owner decided:** that a grant can be passed on at most twice (confirmed on 2026-12-31; rule 7), and two values in the realm's record (2026-12-22; rule 9). A node may go on deciding from its copy of the tree for 600 seconds, and the audit log keeps the parts of its entries for 365 days. Each realm can change both ([0091](0091-the-authorization-service-and-signed-roots.md), rules 9 and 11).

## Decision

Every integer here is unsigned and big-endian unless a rule says otherwise. ‖ joins octet strings. Bit 0 of an octet string is the most significant bit of its first octet. `grammars/authorization-tree.abnf` writes these layouts in ABNF.

1. **Sixteen numbered trees share one root.**
   - **A path** is 33 octets: the tree's number, 0 to 15, in one octet, then a key of 32 octets. So a path has 264 bits, and its first four are always 0.
   - One tree, compressed as rule 3 says, covers all sixteen. There is no separate level above them.

   | Tree | Holds |
   |---|---|
   | 0 | The realm's own record, and the keys that sign its tokens |
   | 1 | Grants, by object |
   | 2 | Principals and groups |
   | 3 | Templates, static policies and schema fragments |
   | 4 | Certificates, by issuer |
   | 5 | The catalog. C51 defines its keys, with the publisher's authority first |
   | 6 to 15 | Nothing yet |

2. **The tree holds leaves and markers.**
   - **A leaf** is a path and the hash of a record.
   - **A marker** says that a branch is revoked. It is a prefix of a path, 2 to 33 whole octets long, and the epoch of the revocation, which is never 0. So no whole tree can be marked.
   - **Nothing lies under a marker:** no leaf's path, and no other marker's prefix, begins with a marker's prefix.
   - Revoking what a marker already covers changes nothing, so the first epoch stands. Revoking a wider branch puts one marker in place of everything under it, narrower markers included.
   - No operation takes a marker away ([0016](0016-authorization-sparse-merkle-tree.md), rule 3).
3. **Hashing.** H(x) is SHA3-256 over the 12 ASCII octets `aspis.tree/1`, then x. The first octet of x says what is hashed and fixes the layout of the rest. So no two kinds share an input, and these hashes stay apart from ASPIS's other uses of SHA3-256.

   | Kind | What | x |
   |---|---|---|
   | `00` | A leaf | `00` ‖ path (33) ‖ record hash (32) |
   | `01` | A branch | `01` ‖ bit number (2) ‖ prefix (33) ‖ left hash (32) ‖ right hash (32) |
   | `02` | A marker | `02` ‖ the prefix's length in octets (1) ‖ prefix (33) ‖ epoch (8) |
   | `03` | An empty tree | `03` |
   | `04` | A record | `04` ‖ the record's stored octets |
   | `05` | A root's body | `05` ‖ the body (rule 11) |
   | `06` | A key ID | `06` ‖ the algorithm's object identifier (OID) in DER, the Distinguished Encoding Rules (10) ‖ the public key (2,350) |
   | `07` | A derived key | `07` ‖ tree number (1) ‖ kind (1) ‖ the input (rule 4) |
   | `08` | A link of the audit log | `08` ‖ the entry's kind (1) ‖ its number (8) ‖ the link before it (32) ‖ the hash of *what* (32) ‖ the hash of *who* (32) |
   | `09` | A part of an entry of the audit log | `09` ‖ the part (1): 1 for *what*, 2 for *who* ‖ a salt (16) ‖ the part's stored octets |

   - **A prefix is always written as 33 octets,** with every bit after its end 0.
   - **The root of a tree** depends only on its contents, never on the order in which they were written:
     - With no contents, it is the hash of kind `03`.
     - With one item, it is that leaf's or marker's hash.
     - With more, let *b* be the first bit at which any two of the items' paths or prefixes differ. The root is the hash of the branch whose bit number is *b*, whose prefix is the first *b* bits that all the items share, whose left hash is the root of the items with bit *b* 0, and whose right hash is the root of those with bit *b* 1.
   - A branch's bit number is 4 to 263, because the first four bits of every path are 0.
   - Every hash commits to its whole path or prefix, so a part of the tree can't be moved to another place.
   - Each leaf's, branch's and marker's input fits one block of SHA3-256.
   - **The audit log is a chain of links,** one for each entry. The entries are numbered from 1, and before the first link are 32 zeros. An entry's kind is never 0.
     - An entry has two parts. *What* says what changed, and replicas get it too. *Who* says who asked and when, and only a reader of the log gets it. Both are structs of the interface `aspis.audit/1`, at the reserved number `0x021d` ([0070](0070-the-object-id-format.md), rule 5), which numbers the kinds.
     - **Each part has a salt of its own, 16 random octets, which is erased with it.** The links stay when the parts are erased. Without the salt, anyone could try names and dates until one gave the hash that stayed.
4. **Keys.** The key is what follows the tree's number in a path. A path in no row of this table is refused.

   | Tree | What | Key, 32 octets |
   |---|---|---|
   | 0 | The realm's record | `01`, then 31 zeros |
   | 0 | A key for tokens | `02` ‖ its slot (1), 1 to 4, then 30 zeros |
   | 0 | The realm's settings | `03`, then 31 zeros |
   | 0 | A node's settings | `04` ‖ the node's authority (16), then 15 zeros |
   | 1 | An object's head | authority (16) ‖ sequence (8) ‖ `00`, then 7 zeros |
   | 1 | A grant | authority (16) ‖ sequence (8) ‖ generation (1) ‖ first level (3) ‖ second level (2) ‖ third level (2) |
   | 2 | A principal or a group | its object ID, as it is |
   | 3 | A template | `01` ‖ the first 31 octets of its record's hash |
   | 3 | A static policy | `02` ‖ the first 31 octets of derived(3, 2, its name's octets) |
   | 3 | A schema fragment | `03` ‖ the first 31 octets of derived(3, 3, the interface's object ID ‖ the major version (2)) |
   | 4 | An issuer's head | issuer part (12), then 20 zeros |
   | 4 | A certificate | issuer part (12) ‖ expiry week (4) ‖ serial number (16) |

   - **derived(tree, kind, input)** is the hash of kind `07`.
   - **Authority and sequence** are the first 24 octets of the object's ID.
   - **A grant's generation** is 1 to 255. **Its first level** is never 0, and after a level that is 0 the next is 0 too.
   - **The issuer part** is the first 12 octets of derived(4, 0, the issuer's object ID).
   - **The expiry week** is the certificate's notAfter, in seconds since 1970 in Coordinated Universal Time (UTC), divided by 604,800 and rounded down. It is never 0.
   - **The serial number** is the certificate's, an INTEGER in X.509, written as an unsigned big-endian integer in exactly 16 octets, with leading zeros if it is shorter. A certificate whose serial number is negative, or needs more than 16 octets, has no key, and is refused. ASPIS's certificate authorities issue serial numbers of exactly 16 octets ([0083](0083-the-certificate-profile-and-its-library.md), rule 4).
   - So a peer that knows the issuer's object ID (rule 9 says how) computes a certificate's key from the certificate, and one marker collects a whole expired week.
5. **What may be marked.** The hashing allows any prefix of 2 to 33 octets. A writer may mark only these, whose lengths count the tree's number:

   | Tree | Length | What it revokes |
   |---|---|---|
   | 0 | 33 | The realm's record |
   | 1 | 17 | Every grant on every object of one authority |
   | 1 | 25 | An object, for good: its head and all its grants |
   | 1 | 26 | One generation of an object's grants |
   | 1 | 29, 31 or 33 | A grant at the first, second or third level, with everything passed on from it |
   | 2 | 17 | Every principal and group of one authority |
   | 2 | 33 | A principal or a group |
   | 3 | 33 | A template, a static policy or a schema fragment |
   | 4 | 13 | An issuer, with all its certificates |
   | 4 | 17 | One expiry week of an issuer's certificates |
   | 4 | 33 | A certificate |

   - A generation, a level or a week that ends the prefix is never 0. A prefix of 33 octets is a whole path of rule 4, but not an object's or an issuer's head.
   - **The reserved authority is never marked,** nor is an object of it at length 25, nor generation 255 of such an object at length 26. Its IDs name lasting roles on every node ([0070](0070-the-object-id-format.md), rule 10), and each of these markers would cut one off for good. Their grants are revoked by generation, and in generation 255 one at a time.
   - **A key for tokens is never marked.** It is deleted when no token needs it any more, so that its slot can be used again.
   - **Settings are never marked either,** neither the realm's nor a node's. They are changed or deleted, and a deleted one has its start value back. After a marker nobody could set them again.
   - Nothing in trees 5 to 15 can be marked yet. C51 adds the catalog's rows.
6. **An object's head and its generations.**
   - **The head** holds the object's full ID, its type, its current generation, and the highest first level used in that generation. A new grant takes the next first level, so a key is never used twice.
   - **The head decides which object it is.** Two IDs with the same 24 octets can exist, if a clone minted one of them or a hostile node made one up. The second fails closed: a reader compares the full ID with the head's and with the grant's, and a mismatch grants nothing.
   - **Revoking every grant on an object** marks its current generation and raises the head's generation, in one change. The next grant uses the new generation. If only the marker is written, new grants are refused, which fails closed. After generation 255 the object takes no more grants, and needs a new ID to have any. An object of the reserved authority can't get one, so its generation 255 is never marked (rule 5). A writer that revokes every grant in it marks the first-level grants one by one, and those marked still count toward rule 7's limit.
   - **Deleting an object** marks its 25 octets.
7. **Passing a grant on.** The second level is a grant passed on from the first, and the third from the second. So a grant is passed on at most twice, which the project owner confirmed on 2026-12-31, and marking a grant covers what came from it. An object can have 16,777,215 grants of its own in one generation, and a grant can be passed on to 65,535 others. Wider sharing goes through groups.
8. **A proof** shows what the tree with a given root says about one path: that a record is there, that a marker covers it, or that nothing is there. The verifier already has the root and the path, and the proof names neither.
   - **The octets** are the format, `01`; the number of steps (2); the steps; and one end. A step is a bit number (2) and the hash of the sibling (32), 34 octets. Steps run from the root down, and their bit numbers are 4 to 263 and strictly ascending. So there are at most 260.

   | End | What it shows | What follows the end's octet |
   |---|---|---|
   | `00` | The tree is empty. There are no steps | nothing |
   | `01` | A record is at the path | record hash (32) |
   | `02` | A marker covers the path | the marker's length in octets (1) ‖ epoch (8) |
   | `03` | Nothing is there: another leaf is where the path would be | that leaf's path (33) ‖ its record hash (32) |
   | `04` | Nothing is there: another marker is | its length in octets (1) ‖ its prefix (33) ‖ its epoch (8) |
   | `05` | Nothing is there: the path leaves a branch above the branch's bit | bit number (2) ‖ prefix (33) ‖ left hash (32) ‖ right hash (32) |

   - **Refused by form:** an unknown format or end, steps out of order, a length or bit number out of range, an epoch of 0, a tree number above 15, a bit set after a prefix's end, and any octet left over.
   - **Checked against the path.** Let *last* be the last step's bit number, or −1 with no steps, and let *common* be the number of leading bits that the path shares with the end's own path or prefix. End `02` needs 8 × length > *last*. Ends `03`, `04` and `05` need *last* < *common*, and *common* must be less than 264, 8 × length or the bit number, in that order.
   - **Then hashed.** The verifier hashes the end. It cuts a marker's prefix in end `02` from its own path. Then, from the last step to the first, it hashes a branch whose prefix it cuts from its own path, with the sibling on the side that the path's bit doesn't take. The result must be the root.
   - Exactly one proof fits a given tree and path. A proof is at most 8,876 octets.
9. **Records are IDL structs.**
   - One stored record is one `entry`, a union of the interface `aspis.tree.record/1`, at the reserved number `0x0224` ([0070](0070-the-object-id-format.md), rule 5). It is at most 65,536 octets, and a text in it at most 49,152. C27 wrote the interface. It stays unpublished until C35 founds the first realm that is kept.
   - **A leaf commits to the stored octets.** So a reader keeps what it doesn't know, and never encodes a record again to check it.
   - **A template never changes.** Its key and every grant's reference are its record's hash, so an edit can't silently change old grants. A new version is a new template. A static policy's key is its name's, so an edit replaces it.
   - Dates are seconds since 1970 in UTC, as a signed 64-bit integer, and nanoseconds below 10^9.

   | Record | Holds |
   |---|---|
   | Realm | The realm's ID and domain; how long a node may go on deciding from its copy of the tree after the last answer that confirmed it, in seconds; how many days the audit log keeps the parts of its entries; the realm's emergency public key ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3), so that each node can repair its own; the ID of the founding node's object, which says where the realm's registry and certificate authority are. Both are optional |
   | Object head | The object's full ID and type, its generation, and the highest first level used |
   | Grant | The object's full ID; the principal or group it is for; the template's hash; who issued it, and in which epoch; how many more times it may be passed on; the highest next level used; an optional expiry date |
   | Principal | Its ID and kind (person, service, node or external); its state (admitted, active or suspended); its direct groups; the issuer of an external principal; a node's genesis public key, and the hash of the proof that the node holds it; the friendly name of a node or a person, in the form of `node-name` ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 2), which a person types to log in; when an approval that nobody used ends; the time until the lock that a person chose for their own screen, in seconds |
   | Group | Its ID, its name, and the groups it is directly in |
   | Template | Its name, the actions it covers, its Cedar text, and the hash of a template it narrows |
   | Static policy | Its name and its Cedar text |
   | Schema fragment | The interface's ID and version, and the Cedar text |
   | Issuer head | The issuer's full ID |
   | Certificate | The issuer; the serial number; the principal; the hashes of the public key and of the signed part; the dates it is valid from and to; its profile, by the number that [0083](0083-the-certificate-profile-and-its-library.md), rule 4 gives |
   | Key for tokens | Its slot, and the public key ([0099](0099-the-token-profile-and-login.md), rules 3 and 22). The ceremony writes the first one ([0094](0094-the-realm-ceremony-on-one-node.md), rule 6) |
   | The realm's settings | How long a login lasts and after what time a screen locks, both in seconds; for how many days logs, and for how many copies of crashed servers are kept ([0112](0112-settings-of-a-realm-and-of-a-node.md), proposed). Each is optional, and its start value holds if it is absent |
   | A node's settings | The node object's full ID; how many windows and how many shells it allows at a time. Both numbers are optional in the same way |

   - **A group is a class of its own,** `group`, `0x000d` ([0070](0070-the-object-id-format.md), rule 3), in tree 2 beside the principals. A group never logs in, so no token's subject can be one, and the ID alone shows it. A principal's record lists at most 256 direct groups.
   - **Who writes which record.** The registry writes tree 2. The realm's provider writes only people and groups there, one at a time, and the keys for tokens in tree 0 ([0099](0099-the-token-profile-and-login.md), rules 22 and 23). Both kinds of settings need a right of their own, `settings`, which the provider is to have as well ([0091](0091-the-authorization-service-and-signed-roots.md), rule 1). Of a principal the path doesn't show the kind. So the authorization service compares the kind of the new record, and of the one that is there.
   - **Nothing in the format makes a name unique.** The registry has to see to it for nodes, and the provider for people. Two people with one name can't log in.
   - **Only an active principal may act,** but for an admitted node, which may enroll ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). `principal_state` in `aspis.tree.record` says the same.
   - **A suspended principal** is locked out for a time. A revoked one is marked, for good.
   - **A node's record holds the whole genesis key,** as [0029](0029-founding-node-self-signed-certificate.md), Consequences ask.
   - **What administrators may change isn't in the realm's record,** because only the root's key changes that one ([0091](0091-the-authorization-service-and-signed-roots.md), rule 1). The project owner decided on 2026-12-31 that any administrator can change a realm's and a node's settings. So they are records of their own, which is Claude's default. A realm has none when it is founded.
   - Full certificates stay with the certificate authority. The record holds what a peer checks in a handshake.
   - **The root's certificates are listed like any other.** Each certificate authority is an object ([0020](0020-realm-certificate-authority.md), rule 6). So the certificates that the root issues for CAs, cross-certificates included, are records under the root's own object ID. The principal in such a record is the object ID of the CA that the certificate is for: in a cross-certificate's, the other realm's CA. `check` (rule 10) says nothing of the principal's class.
   - **The tree-signing key's certificate is recorded too,** under the root's object ID, since a CA records every certificate it issues ([0020](0020-realm-certificate-authority.md), rule 7). But the tree doesn't decide whether that certificate is in force: the root's certificate revocation list (CRL) does ([0083](0083-the-certificate-profile-and-its-library.md), rule 7). That key isn't a CA and holds no object ID, so its record names the realm as the principal ([0091](0091-the-authorization-service-and-signed-roots.md), rule 5).
   - **A peer finds a leaf's issuer through the CA's record.** A certificate names its issuer by name and key, not by object ID. So a node keeps its root's object ID with its trust anchor, looks up the CA's certificate under it ([0083](0083-the-certificate-profile-and-its-library.md), rule 1), and takes the ID of the leaf's issuer from the record it finds.
10. **A record must belong at its path.** `check` refuses a record whose meaning is wrong, whatever its encoding:
    - any record of a kind the reader doesn't know, a date with 10^9 nanoseconds or more, or an empty name;
    - a realm whose bound on a node's copy isn't 120 to 86,400 seconds, that keeps its audit log for fewer than 7 days, or whose founding node's ID isn't of class `node` or is a reserved one;
    - an object head or a grant whose object's 24 octets aren't its key's, and a head with generation 0 or a highest first level above 16,777,215;
    - a grant with epoch 0, for an ID of all zeros, or whose depth and remaining passes together are more than 3;
    - a principal or a group whose ID isn't its key or is a reserved ID ([0001](0001-object-identifiers.md), rule 7), a principal whose ID is of class `group`, a group whose ID isn't, a node whose ID isn't of class `node`, another kind of principal whose ID is, and a list of groups that isn't strictly ascending, names an ID of another class, or names the group itself;
    - an external principal without an issuer, or an issuer on another kind;
    - a node without its genesis key, but for one that is `admitted` and has no proof either, since an administrator approves it by its UUID before anybody has shown the key ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 1); one whose key doesn't derive its ID; or a genesis key or its proof on another kind. A node's ID is its node object's, number `0xf000` under the authority that the key gives ([0070](0070-the-object-id-format.md), rules 5 and 8), so the key gives the whole ID;
    - a friendly name that isn't in the form of `node-name`, or one on another kind than a node or a person;
    - a key for tokens whose slot isn't its key's, or that isn't 2,350 octets long;
    - a setting outside the bounds of [0112](0112-settings-of-a-realm-and-of-a-node.md), rule 3, a node's settings whose ID isn't that of the node's object under its key's authority, and a time until the lock on another kind than a person;
    - an end of an approval on an active or a suspended principal;
    - a template, a static policy, a schema fragment or an issuer head whose derived key isn't its key;
    - a certificate whose issuer, expiry week or serial number isn't its key's, or whose dates are in the wrong order.

    A reader that meets a kind or state of principal, or a certificate's profile, that it doesn't know keeps the record and treats it as not active. The rules above on the class `node`, the issuer, the genesis key and the friendly name say nothing of such a kind, and that on an approval's end says nothing of such a state.

    **`check` doesn't show that a head or a grant is about the object that was asked for.** It compares the 24 octets that the key holds, and two IDs can share them. So a reader also compares the whole ID with the head's and the grant's (rule 6). A reader that leaves this out would give one object's grants on another. The library's `are_about` makes the comparison, and C30a and C32 use it.

    What one record can't show is the authorization service's to check: that the grant above is live, that an index is fresh, and that a grantee exists ([0091](0091-the-authorization-service-and-signed-roots.md), rule 4).
11. **The signed root** is a body of 193 or 205 octets, then a composite signature of 3,693.

    | Offset | Length | Field |
    |---|---|---|
    | 0 | 8 | `ASPISTRT`, in ASCII |
    | 8 | 2 | Format, 1 |
    | 10 | 10 | The signature's algorithm: `id-MLDSA65-RSA3072-PSS-SHA512`'s OID in DER, `06 08 2b 06 01 05 05 07 06 29` |
    | 20 | 32 | The realm's object ID |
    | 52 | 4 | The signing key's generation, never 0 |
    | 56 | 32 | The signing key's ID (rule 3, kind `06`) |
    | 88 | 8 | Epoch, never 0 |
    | 96 | 32 | The hash of the previous root's body (rule 3, kind `05`) |
    | 128 | 32 | The tree's root |
    | 160 | 32 | The audit log's newest link (rule 3, kind `08`) |
    | 192 | 1 | `01` if a date follows, or `00` |
    | 193 | 12 | When it was issued, if known: seconds since 1970 in UTC, signed (8), then nanoseconds below 10^9 (4) |

    - **The first epoch is 1.** Its previous hash is 32 zeros.
    - **The signature covers the whole body,** with the context string `aspis.tree.root/1`. A new algorithm or a new field takes a new format number.
    - **The generation** is that of the tree certificate, which names the signing key. The root certifies that key, and the root's CRL revokes it ([0083](0083-the-certificate-profile-and-its-library.md), rule 7). What a node keeps of the two, and what an expired CRL means to it, is [0091](0091-the-authorization-service-and-signed-roots.md)'s, rules 5 and 11.
    - **The date is optional,** so a revocation never waits for a clock. It says how old a root is, and never orders two roots.
    - **A body's hash names a root.** Its signature's octets don't: one body can have many valid signatures.
12. **The order of roots.**
    - **The key's generation comes first, then the epoch.** A thief of the signing key can sign roots with very high epochs. So a root under a newer generation wins whatever its epoch, and a root under an older one is refused.
    - Within one generation, the same epoch with the same body is the same root, even with another signature. A lower epoch is refused, whether or not it shows a fork.
    - **One generation is one key.** A new key takes a new generation. It needs only to be higher than each one before. After a repair, when nobody may know those, it is the date in minutes since 1970, if that is higher ([0095](0095-admission-enrollment-and-the-rpc-ca.md)). The service never signs with a second key under one generation, and a node treats a root that names one as a fork.
    - **Two bodies for one epoch are a fork.** So are two epochs in a row of which the later doesn't hold the hash of the earlier one's body: there are then two bodies for the earlier epoch.
    - **A node compares each root it is shown with the last one it took, in both directions.** A root one epoch ahead must name the last one, and the last one must name a root one epoch behind it. So a late root can show a fork too. Roots further apart don't name each other, and show nothing.
    - A fork means a stolen key, two certificates for one generation, or a broken service. A node that sees one takes no more roots of that generation. Its tree goes stale, and new binds fail closed ([0016](0016-authorization-sparse-merkle-tree.md), rule 7). Only a newer generation ends it.
    - **The service never signs two bodies for one epoch.** It stores the tree and the body's octets durably, the date included, and signs after that. So after a crash it can only sign the same body again. If that body's key is gone before it was signed, or the disk was restored, a key of a newer generation signs the next epoch, whose body names the one that was never signed.
13. **One library, and frozen vectors.**
    - `crates/tree` (`aspis-tree`) is the only implementation in ASPIS. It is `no_std`, takes its hash and signatures from `aspis-crypto`, reads and writes nodes through a trait, and never needs the whole tree in memory.
    - `crates/tree/tests/data/golden.txt` holds inputs and results for rules 3, 4, 8 and 11, and stored records of six of rule 9's kinds. A change to a committed result is a change of format.
    - `tools/ci/check-tree-golden.py` recomputes the results from this record's text, and the stored records from the interface's IDL file, with no code from the library. It has no signature algorithm, so the library's tests verify the one signed root in the file, and make it again.
    - The library's tests hold it to rules 2, 5, 10 and 12 as well. The fuzz targets compare it with a second model, written from this record, of rules 3, 5, 8 and 10 to 12.
    - How a node is stored isn't part of the format. No hash covers it. The authorization service stores this library's nodes as they are, 128 octets each, and a record's octets apart from them.

These values are fixed. A record's octets are in quotation marks, in ASCII:

| What | Hash |
|---|---|
| The empty tree | `dc737ea1eacff0d732c3388817718b05dcc7580af00cde5c48ac0e6bc689eb7d` |
| The record "abc" | `7065b563611469790c05b6fa522e4dff4af7c274c5e5033bb07e2abea40bd878` |
| **One leaf:** tree 1, the key `00 01 02 … 1f`, the record "abc" | `424dcaace28e8a84d7d2840a8836238b1230926080056f10017961cdc1988737` |
| **Three items:** that leaf; a leaf in tree 2 with a key of 32 octets `aa` and an empty record; a marker on `01 80` from epoch 7 | `a2839eeb65251c04f6532ea3a37bbf58161b044f1658af350491d626110fb1f6` |
| derived(3, 2, "no-guests") | `8bab229ad39a6572d3674311b243b88f6b4ee64e200ffe31a2a05492c802a57a` |

## Consequences

- **D61 and D62 are settled.**
- **Changing it later is hard.** Every key, hash and proof depends on rules 1 to 4, and every node checks rule 11. A new format means a new `aspis.tree/2`, a new root format number, and one epoch in which the realm moves.
- **One marker covers what one authority made.** Deleting a deploy takes one marker in tree 1 and one in tree 2. **Removing a node from the realm isn't done that way:** the registry marks the node and the services made under its authority one by one, because the founding node's authority also made the first administrator, the administrators' group and the realm's services, and a marker is for good. The price is a less balanced tree, and keys that show who minted an object, as its ID already does.
- **A grant is passed on at most twice.** A longer chain needs a group or an exchanged token.
- **Proofs are short.** With a million leaves spread evenly, a proof has about 20 steps, some 700 octets. Contrived keys can make 260.
- **Shortened hashes.** The keys of tree 3 keep 248 bits of a hash, so finding two texts with one key takes about 2^124 attempts. An issuer part keeps 96, so making one that matches a given issuer takes about 2^96, and the issuer's head, which holds the full ID, then fails closed.
- **A proof shows what the tree says, not that the tree is right.** The signer is trusted to have followed rules 2, 5 and 10. A node with a whole replica recomputes the root and would see a broken rule. A client with one proof wouldn't.
- **A thief of the signing key isn't always seen.** A node sees a fork only when a root of the service comes within one epoch of the last root that the node took from the thief. A thief who signs further ahead is seen when the service catches up, and one who stays two or more epochs ahead isn't seen this way at all. Meanwhile the node follows the thief's tree. A new key generation ends it either way.
- **A node that never hears of a new key generation** still follows a thief's roots. The staleness bound doesn't catch it, since those roots look fresh. A reader that asks the service for the root's CRL learns of it ([0091](0091-the-authorization-service-and-signed-roots.md), rule 11). How it reaches another node is C30b's.
- **Two accepted records changed with it:** [0016](0016-authorization-sparse-merkle-tree.md), rules 1, 2 and 4, and [0070](0070-the-object-id-format.md), rules 3 and 5.
- **Still open, each with its owner:**
  - how roots, the tree certificate and the root's CRL reach other nodes (C30b). For the founding node, [0091](0091-the-authorization-service-and-signed-roots.md) says so, and how the audit log is kept and erased, and how old records are collected. The log's hashes are rule 3's. How the root certifies and revokes the key is [0083](0083-the-certificate-profile-and-its-library.md), rule 7's;
  - whom a certificate's record names as the principal when the certificate is an HTTPS server's (C36, C52), since it holds no object ID. The tree-signing key's names the realm ([0091](0091-the-authorization-service-and-signed-roots.md), rule 5);
  - how a node gets its root's object ID with its trust anchor (C36). On the founding node the ceremony gives the root the realm's own ID. And how a realm learns the object ID of a CA that it cross-certifies, which the CA's request doesn't hold (C62);
  - the catalog's keys (C51);
  - how a decision picks grants, and the rules for passing one on (C32, C33).

## References

- [FIPS 202, SHA-3](https://csrc.nist.gov/pubs/fips/202/final), a Federal Information Processing Standard
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), the ML-DSA and RSA composite
- [RFC 5234, ABNF](https://www.rfc-editor.org/rfc/rfc5234) (STD 68), and [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405), which updates it
- [draft-ietf-keytrans-protocol-06](https://www.ietf.org/archive/id/draft-ietf-keytrans-protocol-06.txt), 2 November 2026, sections 3.3 and 11.9 (a draft)
- [Dahlberg, Pulls and Peeters, "Efficient Sparse Merkle Trees"](https://eprint.iacr.org/2016/683), 2016
- [0001](0001-object-identifiers.md), [0003](0003-hybrid-post-quantum-cryptography.md), [0013](0013-abnf-for-protocols-and-calls.md), [0016](0016-authorization-sparse-merkle-tree.md), [0017](0017-openid-federation-membership.md), [0018](0018-cedar-policy-language.md), [0020](0020-realm-certificate-authority.md), [0026](0026-realm-as-cloud-provider.md), [0028](0028-discovery-and-realm-catalog.md), [0029](0029-founding-node-self-signed-certificate.md), [0062](0062-core-rules-big-endian-fixed-width.md), [0067](0067-the-aspis-idl.md), [0069](0069-cryptography-libraries.md), [0070](0070-the-object-id-format.md), [0083](0083-the-certificate-profile-and-its-library.md), [0091](0091-the-authorization-service-and-signed-roots.md), [0099](0099-the-token-profile-and-login.md)
- [Authorization tree design note](../design/authorization-tree.md)
- [Design backlog](../design/design-backlog.md): D61, D62
