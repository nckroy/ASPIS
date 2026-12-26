<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0086. Key records and the key service

- **Status:** Proposed
- **Date:** 2026-12-22, updated 2026-12-25

## Context

A node's identity is a key. The genesis key is made once, on the node's first boot, and its hash is the node's universally unique identifier (UUID; [0001](0001-object-identifiers.md), rule 3). It certifies the node's operational key ([0029](0029-founding-node-self-signed-certificate.md)). The founding node also holds a realm's working keys: those of its two certificate authorities (CAs; [0020](0020-realm-certificate-authority.md), rule 1) and the one that signs the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md), rule 4). To log in, a realm needs two more: the one that signs its tokens, and one with which a login session proves who it is ([0015](0015-jwt-tokens-and-oidc-identity.md), rules 2 and 3). [0003](0003-hybrid-post-quantum-cryptography.md), rule 6 puts cryptography in "the network server and a key service", and no record says what that key service is. The [design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity) asks:

- **D59** asks for the key service's interface, and which services sign through it.
- **D58** asks how keys are protected on a board without a chip for it, which keys count as long-lived, and who makes and holds the keys of program instances.

C25 builds the key service ([build plan](../design/build-plan.md#m4-a-founding-node-with-an-identity)). What a node does after a restore or a copy of its disk is [0087](0087-restores-copies-and-a-nodes-new-authority.md)'s.

Accepted records constrain the answers:

- **Order.** The genesis key is made only with fresh physical entropy, and is stored durably before any ID under its authority ([0021](0021-entropy-before-keys.md), rule 5).
- **The keys.** Each is a composite of ML-DSA-65 (the Module-Lattice-Based Digital Signature Algorithm) and RSA-3072 (Rivest–Shamir–Adleman, with 3,072-bit keys). A private key is stored in 416 octets beside its public key of 2,350, and a pair that doesn't match is refused ([0069](0069-cryptography-libraries.md), rules 4 and 5). Every stored key names its algorithm ([0003](0003-hybrid-post-quantum-cryptography.md), rule 5).
- **The search for RSA's primes isn't constant time,** so it runs ahead of need, where no untrusted program can time it ([0069](0069-cryptography-libraries.md), rule 3).
- **A process that holds a private key** clears the memory it frees (the same record, rule 5).
- **The genesis slot** is one of three records that the system volume keeps without an ID. The storage server commits it and never reads it ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4).
- **Shared servers are passive where they can be:** they run on their caller's processor time. A record says why one can't be ([0051](0051-scheduling-timers-and-deadlines.md), rule 3).

Building it showed these numbers, on a developer's laptop.

| What | Size or time |
|---|---|
| A signature | 3,693 octets, about 3 ms |
| A search for a key | 147 ms at the median, 1,082 ms at the slowest seen |
| The slot's record | 2,820 octets at first, and 5,172 at most, up to 1,479 of them for the emergency public key and its realm |
| A row of the key table | 2,848 octets, or 2,866 with a date |
| The file of a saved root key (C35, C85) | 2,879 octets |
| An open key in memory | 158,824 octets |

In QEMU on the same laptop, on 2026-12-24, with a client that waits for each answer. Nothing was measured on a board.

| What | 4 cores | 1 core |
|---|---|---|
| A signature, with 12% of a core as in the boot tests, beside other builds. With 8 cores it took 0.2 to 0.65 s | 0.2 to 0.65 s | 0.25 to 0.75 s |
| A signature, with production's 4%, before the clearing of the stack was made faster | 950 to 1,160 ms | not measured |
| A real search with 4% of a core, two each | 23.6 and 27.3 s | 36.9 and 5.0 s |
| From the service's start to the node's identity, with a real search | 24.7 s | 37.4 s |
| From the service's start to all six keys beside the genesis key, with real searches, on 2026-12-25 | 237.9 s, of which the identity took 43 s, and each later key 17 to 74 s | not measured |
| The same with a test's keys, whose search takes 2 s | about 55 s | about 56 s |

The options considered:

- **Who holds a signer's key.** The key service, for all of them (chosen). If each service held its own, a bug in any of their parsers could reach a key.
- **Where the other keys are stored.** Encrypted, in one stored object (chosen). In the clear, every later backup would hold them. In the slot, they would outgrow it. With one object for each key, something would have to list the objects, since the store doesn't.
- **What they are encrypted under.** A wrapping key for each row (chosen). One wrapping key for all is simpler, but then a destroyed key could be opened for as long as its old blocks were on the disk, and changing that later would change a stored format.
- **How a slot of several KiB reaches the storage server.** In pieces that fit a message (chosen). As one long message, the storage server would need large buffers for every client, and private keys would lie in them.

Claude drafted this record. **The project owner decided two things in it,** on 2026-12-22: a node asks for a passphrase at each start, so its keys don't stay on its disk without protection (rule 6; Q4 of the questions for M4), and it is final that the key service holds the keys of programs (rule 17; Q8). **Every other choice is Claude's default,** except where a rule names an accepted record.

### What is built

C25's work has six steps, and the first four are built. **A node in QEMU makes its keys at its first boot, and signs with the same keys after the service, the storage server or the node has started again. Only test images have the key service so far:** production's table has no entry for it yet. **The genesis slot isn't sealed,** and has to be before a node keeps an identity that anybody relies on (rule 6).

| Step | What | State |
|---|---|---|
| 1 | The clearing allocator and the records: rules 2 to 7 and 15 | Built |
| 2 | The service's logic, against models of all that is outside it: rules 8 to 11, 13 and 14 | Built |
| 3 | The interface files of rules 11 and 12 | Built, unpublished |
| 3 | The storage server's half of rule 12 | Built, in test images |
| 4 | The program, `programs/key-service`, and `crates/key-sessions` between the logic and the other servers (rules 1, 8, 11 and 13 to 16). It serves `aspis.keys` and `aspis.keys.manage` | Built, in test images |
| 5 | Restores, copies and resumes on a node, and a test with a real search. Real searches were run by hand alone | Waits |
| 6 | The gates of rule 18, and the edits of accepted records | Waits, but for the edits that the running service needs |
| C35 | The realm's root key for one session: its file, its logic and its interface file (rule 11). `public_key` of `aspis.keys.manage` (rule 11) | Built, unpublished. The ceremony's run uses both, on the host |
| L4 | The purposes `token` and `session` (rule 7), with room for a client of each purpose (rule 11) and for seven open keys (rule 16) | Built, in test images. Nothing makes the two keys in a real realm yet: the ceremony is to (L6b) |

## Decision

1. **One service on each node holds its keys.**
   - The key service makes, stores and uses every private key that the node keeps. The CAs, the authorization service, and later signers hold a capability to sign with one key each, and never see it. Others do cryptography only with keys that are their own: the network server for its connections, the storage server for its volume, once it is built the tunnel server for its tunnels ([0102](0102-a-tunnel-to-the-realm.md), proposed), and before the kernel runs the boot stub, which opens the disk ([0003](0003-hybrid-post-quantum-cryptography.md), rule 6).
   - **It is an active server, with processor time of its own.** [0051](0051-scheduling-timers-and-deadlines.md), rule 3 asks why. A signature is longer than one message between processes holds, and a passive server can't give a long reply. It takes about 3 ms, more than a client's usual budget of 1 or 2 ms, so a call on the client's time would be cut short. And the service calls the entropy and storage servers, which a passive server may not do.
   - The cost: clients wait in a queue, in order of priority, and the service needs a share of a core. One thread signs for everybody. Whoever starts many handshakes must limit how many ask at once (C29).
2. **The genesis slot holds the node's identity.**
   - Its record is `genesis_record` of `aspis.keys.record/1` ([0070](0070-the-object-id-format.md), rule 5), at most 8,192 octets. It holds:

   | Field | What for |
   |---|---|
   | The format's version, the sealing method, the algorithm | Read first (below) |
   | The authority, the genesis private key and public key | The node's identity |
   | At most 8 wrapping keys, each with its row's number | Rule 4 |
   | The incarnation: how many authorities this volume has had | [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6 |
   | How often this machine started with this slot | [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 8 |
   | The disk's serial number and the virtual machine's (VM's) generation, if there were any | [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 4 |
   | The mark "must renew" | [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 5 |
   | At most 16 former authorities, the newest first | [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 5 |
   | The key table's ID | Rule 3 |
   | The realm that the identity was first certified for | Rule 10 |
   | The emergency public key, if the node has one, with the domain name of the realm it was given for | What copies of crashed servers' memory are encrypted to ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3, proposed; C85) |

   - **The checks, in order:** the length, the version, the sealing method, the algorithm, every other field's bounds, the authority against the one that the public key gives ([0070](0070-the-object-id-format.md), rule 8), and the private key against the public one.
   - **What isn't known is never written over.** A slot of another version, sealing method or algorithm, or a damaged one, stops the service for this boot, and stays as it is. A mistake there would end the node's identity.
   - **Every change of the format raises its version.** A reader that skipped a field it didn't know would lose it at its next write.
3. **All other keys are in one stored object, the key table.**
   - It has 8 rows, one on each page of 4,096 octets: the row's length in 4 octets, the row, and zeros. A page of zeros is an empty row. **All 8 can be in use:** rule 7's six purposes, one former key and one next key. A damaged row then leaves no room, so a key that is to take its place is refused with `no_room` until somebody ends that row by its number (`destroy_row`). A seventh purpose needs a longer table.
   - A row holds the key's ID, its purpose, its algorithm, the incarnation it belongs to, its public key, and the encrypted private key. A key's ID has the class `key` ([0070](0070-the-object-id-format.md), rule 3).
   - **A row says only that it is live.** Whether a key is locked, former, next or destroyed follows from the slot. So locking writes nothing, and the two can't disagree.
   - **The slot names at most one next key** (rule 7), by its row's number, in the same write as that row's wrapping key. So a crash in between leaves no second live key.
   - One object commits as a whole. The slot names it. A crash after the table is made, and before the slot names it, leaves an object that nothing refers to.
4. **Each row has a wrapping key of its own, and the wrapping key is in the slot.**
   - The private key is encrypted with ChaCha20-Poly1305 ([0003](0003-hybrid-post-quantum-cryptography.md), rule 4), under the row's wrapping key and a nonce of 96 random bits that is fresh for each write.
   - **Every other octet of the row is authenticated with it.** So no field can be changed, and no key can be given another ID or purpose. The wrapping key is the row's own, so a row can't be moved either.
   - A new key takes a new wrapping key, never one that was used. A wrapping key or a nonce of zeros is refused.
   - **To make a key,** the service puts the wrapping key into the slot, and then writes the row. A wrapping key without a row does nothing.
   - **Nothing that a row says is believed before its tag was checked.** The service checks it for each row that it reads, also for a key that doesn't sign. Otherwise a changed row could give a client a wrong public key, or pass a CA's key off as one that nobody needs.
   - A row that can't be read or opened, or whose two halves don't match, is damaged. For a locked or a former key, the halves are compared only when somebody confirms it. The other keys work. **The service never writes over a damaged row unless it is asked to.** Of several former operational keys it keeps the newest and destroys the others, but only those whose rows are sound.
   - A row of a later version is neither used nor cleared.
5. **Destroying a key takes its wrapping key away.**
   - The service first closes the key, so that it signs no more. It takes the wrapping key out of the slot, and then clears the row. When `destroy` has succeeded, both of the disk's copies of the slot have been written over. What may be left of the row then can't be opened.
   - **What this can't reach: an earlier image of the disk, and a drive that keeps old blocks after they were written over,** as flash drives do. Both can still hold the old slot and the old row. Whoever has both, and the passphrase that was in force at the time, has the key. The row lies in the encrypted volume (rule 6), so without the passphrase they have nothing of it.
   - It rests on the storage server writing over both copies before it answers (rule 12). If one copy may still be old, because the disk failed in the middle of any write of the slot or because the last run ended in between, the service writes the slot once more before it says that the key is gone, or clears its row. Reading the slot back doesn't settle it, since that shows one copy alone.
   - **A row that shows no key is destroyed by its number,** with `destroy_row`. A page that the disk can't read may be readable again later, and its key would then sign again. So it must be possible to end a key that can't be named.
6. **The disk is sealed under a passphrase, and the genesis slot isn't yet.**
   - **The project owner decided on 2026-12-22 that a node asks for a passphrase at each start** (Q4). The boot stub asks for it, and the storage server encrypts the node's volume under a key that it opens ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md); [0077](0077-the-object-store-and-the-storage-servers.md), rule 10). So a node with a storage server doesn't restart without a person, after a power cut either.
   - The key table is an object in that volume. **Whoever has only the disk can't read its rows,** the realm's working CAs among them.
   - **The slot is open.** It lies in the part of the root record that is read before there is a key. So whoever has the disk has the genesis private key and the wrapping keys, without the passphrase. Whoever can write the disk can't make a slot of their own or change one, nor move one here from another volume or another root record. The tag of the root record covers the slot, under the disk's key, and a record with a wrong tag isn't used ([object store, The root record](../design/object-store.md#the-root-record)).
   - **An older slot can be put back, and sealing it won't change that.** The older root records have right tags. So whoever can write the disk can put both back while the blocks that they need are still there, or the whole older volume, and needs no key for it. This node doesn't notice at the first mount after a start ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 1; [object store, What encryption protects, and what it doesn't](../design/object-store.md#what-encryption-protects-and-what-it-doesnt)). What the slot said since then is gone: a wrapping key that was taken out is back, and its key with it if its row came back too (rule 5), and a mark "must renew" is missing.
   - The slot is to be sealed under the same passphrase, and must be before a node keeps an identity that anybody relies on. `crates/seal` has the seal, tested on the host, and nothing on a node uses it yet. Nobody outside ASPIS has reviewed it, and somebody must before the first release: the project owner's condition of 2026-12-25 ([0069](0069-cryptography-libraries.md), rule 3). The key for it is on the node already: the boot stub derives it from the passphrase, and each run of this service gets it in a page of its own, to read only ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 6). The service doesn't use that page. How the record and the service's start change is still to be written (C25).
   - The wrapping keys are for destroying keys, and they keep a copy of the key table alone from being of any use.
   - The Raspberry Pi 4 has no chip that keeps a key. The record names its sealing method, now `none`, and `status` gives it. So a later method, such as the passphrase or a chip, needs no other format. A node whose slot was open should then make new keys.
7. **A key has one purpose.**

   | Purpose | Signs | Context |
   |---|---|---|
   | `operational` | The node's handshakes, and its requests for certificates | empty |
   | `rpc_ca` | The certificates of the CA for remote procedure calls (RPC) | empty |
   | `https_ca` | The certificates of the CA for HTTPS | empty |
   | `tree` | The authorization tree's roots | `aspis.tree.root/1` |
   | `token` | The realm's tokens, for its provider | empty |
   | `session` | The proofs of a login session, for dm, the display manager | empty |

   - The purpose fixes the context string of every signature. A caller can't choose it.
   - **The empty context separates nothing,** and five of the six purposes have it. Certificates (RFC 10073, section 5.2) and TLS (Transport Layer Security) 1.3 need it, and so do tokens and the proofs beside them ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 3). So nothing in a signature by one of these keys shows which purpose it was made for. **What keeps them apart is that each purpose has a key of its own,** and that whoever checks a signature takes the key of that purpose alone: a token is good only under one of the realm's token keys, and a proof only under the key that the token names. So no key ever has two purposes.
   - **The service can't see what it signs.** It gets a digest. Whoever holds the capability is trusted with that key: a program with a grant for `token` can have any message signed as a token of the realm. So the provider alone may have that grant, and dm alone the one for `session`. The boot manifest says who has which (rule 11).
   - **The token key is replaced by `destroy` and then `create`,** with no row for a next one. The old public key can stay in the tree until its last token has ended. Between the two calls nobody can sign a token, and `create` needs the spare key (rule 8). **So whoever replaces it first waits until `status` says that there is a `spare`.** `destroy` doesn't look. Without a spare, no token is signed until one is found: a search and the wait for its entropy, or for as long as the node has no physical entropy, or until the service starts again if 8 searches in a row found nothing. This is Claude's default.
   - **Still open: who replaces the token key.** `destroy` and `create` are in the group `make`, which isn't limited to a purpose (rule 11). So a provider that had `make` could also end the keys of the CAs, the tree and the node. It isn't to get that group. Before a provider can change its own key (L7), either another program does it, or there is a method for the key of the caller's own purpose alone, which refuses with `no_spare` before it ends anything.
   - A purpose has one live key at a time. **The operational key alone can be replaced while the old one still works** (C36; [0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 8, proposed). The new one is the *next key* until then. It signs nothing but its own signing request, and for which node's CA that one is. The change is one write of the slot, which destroys the old key with it. A new identity destroys a next key. While nobody knows whether a change was stored, no key signs. Federation, and tokens for peers outside ASPIS, which need keys of their own ([0015](0015-jwt-tokens-and-oidc-identity.md), rule 6), have no purpose yet. The ceremony makes no federation key: that is Claude's default (C35).
   - **The realm's root key has no purpose here,** since it is no stored key. It signs certificates, with the empty context, through an interface of its own (rule 11).
8. **Making a key.**
   - **Every key that is ever stored waits for fresh physical entropy.** Its 80 octets come from the entropy service's `generate_pr` ([0076](0076-the-entropy-service.md), rule 7). [0021](0021-entropy-before-keys.md), rule 5 names four kinds of key, and this goes further: it includes the operational key, and later federation keys, which need no second ceremony. 0021 has the caller's runtime wait for that entropy. This service doesn't wait, since one thread serves everybody: it is told "not yet", says so in `status`, and asks again within 5 seconds.
   - **A thread of its own searches for the primes, and does nothing else.** It calls nobody. The two threads hand over octets through one record, and never an object of either one's heap. After each search it wipes its stack.
   - One key is made ahead, and kept in memory alone. `create` takes it, and refuses at once if there is none. So no request waits for a search. `make_next` takes it for a next key (rule 7), and gives the key that is there already when it is asked again. After a resume the service drops it and searches again ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 7).
   - **The keys of a realm are made one after the other,** since there is one spare. In QEMU each waits 5 to 6 seconds for its physical entropy, and then for its search. With real searches a new node had all six keys, and its genesis key, after 4 minutes (Context).
   - A search that finds nothing is repeated with new octets, 8 times in a row at most. Before the node has an identity, the service has then failed for this boot. Afterwards only the searches stop: the keys that are there go on signing.
   - **A search that is still going on after 20 minutes** means that its thread hangs. The other thread answers the root server's question whether the service is alive, so that shows nothing. So the service writes a line into its log, and reports to the root server that it is `degraded`. Nothing ends it: the keys that are there go on signing, and a person can restart it. No boot test waits that long.
9. **Signing.**
   - `sign` takes the SHA-512 digest of a message (Secure Hash Algorithm 2, with 512 bits). It asks the entropy service for the 112 random octets that a composite signature takes ([0069](0069-cryptography-libraries.md), rule 3), signs, and looks again whether the machine was copied. [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 7 gives the order and the reason.
   - A repeat gives another valid signature, and does no harm. So the method is `[idempotent]`, and no answer is kept for a repeat ([0071](0071-the-call-runtime.md)).
   - It works in the state `serving` alone (rule 14). If it must wait for something, it refuses with `not_now` and says for what, and the client asks again.
   - **It doesn't need the storage server.** Every live key stays open in memory, so signing goes on when the disk doesn't answer.
10. **The genesis key signs one thing.**
    - Nobody may ask for a signature by it. `certify_node` makes the certificate by which it vouches for the operational or the next key ([0029](0029-founding-node-self-signed-certificate.md)), and builds the statement itself, with [0083](0083-the-certificate-profile-and-its-library.md)'s library. It is valid for 7 days, from a minute before the time given. The service checks the certificate before it returns it. The key is open for that alone.
    - **It waits while a root key is there,** with `not_now` and `root_key`. So at most seven keys are ever open: those of the six purposes, and one other, which is the genesis key, the root key, the next key or a former one. The calls that open one of the last two wait for a root key in the same way. Each takes 158,824 octets, and a service that runs out of memory ends.
    - The caller gives the realm's name and the time, since the service has no clock. So whoever may call it can have a statement for any week, but always for this node and its current operational key.
    - **It also stores the emergency public key** ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3, proposed; C85). The caller gives the SHA3-256 of the key, and never a key. If the slot has that key for this realm, nothing is written for it, so a repeat is safe, also after a restart. If the service has it in memory, from this run's `end` (rule 11), the key goes into the slot in the same write as the realm, and takes the place of an earlier run's key. Otherwise the answer is `no_emergency`, and nothing is signed or stored. Without a digest the slot keeps the key that it has for this realm, as at a renewal.
    - **A key never goes over to another realm.** The slot names the realm that each key was given for, because the founder of that realm opens what is encrypted to it. If a node with a new identity is certified for another realm, the key of the first goes in the same write. The node then has none until that realm gives it one.
    - **The digest keeps out whoever may only certify.** Whoever also has a session of `aspis.keys.root` can open a root key's file of their own there, and name its key. The service can't tell it from the realm's, since it doesn't know the realm's root. So it writes a line into the log whenever a stored key is replaced or goes.
    - **One identity, one realm.** The first call stores the realm's name in the slot before it signs. Another name is then refused, for as long as the node has this identity. **There is no way back from a wrong name,** since a way back would let one genesis key vouch in two realms. That is Claude's default (C35): the ceremony stores the name last, and `status` shows it. A node with a wrong name can take a new identity.
11. **Three interfaces serve the clients,** all `[local]`, and unpublished until C36 has used them.
    - **`aspis.keys/1`** (`0x0204`): `sign`, `public_key` and `info`. One session is one key. **The grant names a purpose, not a key,** since a boot manifest can't know a key's ID. The grant's role is the purpose's number, and no request names a purpose or a context, so the boot manifest alone says who signs what. A program with two purposes has two grants. A bind is refused while there is no key for the purpose. A locked key can be bound, so that its client learns that it is locked.
    - **`aspis.keys.manage/1`** (`0x0216`): what a session may do is its action groups, and none brings another.

    | Group | Methods | For |
    |---|---|---|
    | `watch` | `status`, `wait_points`, `list`, `public_key` | Whoever waits for a key or for the node's UUID, or needs a public key. They change nothing. The first three always answer |
    | `make` | `create`, `destroy`, `destroy_row` | The ceremony and renewals (C35, C36), and clearing a damaged row. **It reaches the keys of every purpose,** so no program gets it for its own key's sake (rule 7) |
    | `confirm` | `confirm` | The person who unlocks a realm's keys ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6) |
    | `certify` | `certify_node` | The ceremony, and `node-identity` ([0095](0095-admission-enrollment-and-the-rpc-ca.md), proposed) |
    | `rotate` | `make_next`, `request`, `succession`, `switch_key` | `node-identity`: a next key; the signing request of the operational or the next key, with that key's signature that names the CA it is for ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 2); the statement of the earlier key ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 8), for which the service picks the key that signs; and the change |
    | `emergency` | `take_emergency` | `node-identity`: the emergency key from the realm's record, for the realm in the slot alone |
    | `renounce` | `renounce` | `node-identity`: ends the node's identity, by a person's word. Refused while a key of a realm is in the table (`has_realm_key`), or a row that can't be read and may be one (`unreadable_key`) |

    - `wait_points` gives an eventcount ([0053](0053-eventcounts.md)) that advances whenever `status` or `list` would say something else.
    - **`public_key` gives the public half of a key in the table, also a locked one's, and without an ID the genesis key's,** which no other method gives. Whoever writes a certificate or a record about a key needs it, and must not need a session of `aspis.keys`, which can also sign. A public key is no secret. Until the service is `serving` the method refuses with `not_now`, since a key would otherwise look as if it were gone. A damaged row shows no key, so its key is `no_such_key`. This is Claude's default (C35).
    - A damaged key doesn't hold its purpose: `create` makes another. If two live keys have one purpose, because a row couldn't be read for a while, the newer one counts, and the other shows as damaged. A key made under the present authority is newer than a confirmed one from an earlier authority. Sequence numbers are compared within one authority alone, since each authority has a counter of its own.
    - `destroy_row` takes a row that shows as damaged, and no other.
    - **`aspis.keys.root/1`** (`0x022d`, C35) holds the realm's root key for one session. The root is offline ([0020](0020-realm-certificate-authority.md), rule 1), so no node stores it. Its ten methods have no groups: whoever may call one may call all, and the ceremony alone gets the interface.

    | Methods | What they do |
    |---|---|
    | `make` | The spare key becomes the root key of a realm and generation, and the emergency secret is drawn |
    | `seal`, `sealed`, `recovery` | Encrypt it under a new recovery key, and give the file and that key |
    | `fill`, `open` | Put a saved file into a staging area, in pieces of at most 768 octets, and open the key in it |
    | `check` | Compares a file that was read back with both secrets in memory |
    | `emergency` | The emergency public key, 1,216 octets, which the ceremony writes into the realm's record |
    | `sign` | Signs a digest, 16 times in a session at most |
    | `end` | Erases both secrets, and refuses while a key that was made here is unchecked |

    - **The saved file** is `root_file` of `aspis.keys.record/1`, 2,879 octets: the format's version, the algorithm, the protection, the root's generation, the realm's ID, the public key, a nonce, and the private key with the emergency secret behind it, encrypted as one text with ChaCha20-Poly1305 as in a row (rule 4). Every other octet is authenticated. **The recovery key is 32 random octets from physical entropy.** Whoever has it and the file has the realm's root key, and can open the encrypted copies of the realm's crashed servers. With a copy of a storage server, that opens a node's disk ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 12, proposed). Without the recovery key the file is worth nothing. **So the two must be kept apart.** How is the ceremony's.
    - **The emergency secret goes with the root key everywhere** (C85): it is drawn, sealed, checked and erased with it. `make` and `open` also answer with the SHA3-256 of its public key. After the `end` of a key that is saved, whether it was made here or opened from its file, the service keeps that public key in memory, for `certify_node` (rule 10).
    - **There is one root key at a time, and it belongs to one client.** Everybody else hears `busy`. The key, the staging area, the encrypted file and the recovery key are erased together: by `end`, when the client has no session left, after 3 hours, when the machine was resumed ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 7), when the service stops or fails, and at a shutdown.
    - The logic is built, and tested on the host. All of this is Claude's default. The program doesn't serve it yet. The pieces of `fill` have up to 768 octets, for which a server needs room for long requests. The program has none, so C35 either gives it that room or makes the pieces shorter, as rule 12 has them.
    - `status` also gives the realm that the identity was certified for, if any, whether a root key is there (C35), and the SHA3-256 of the slot's emergency public key, if it has one (C85). And it gives the count of starts, whether this start is in it, and the authority that the node had before. A renewal needs them ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 8).
12. **The slot has an interface of its own,** `aspis.store.genesis/1` (`0x0217`), which the storage server serves to the key service alone.
    - **The record goes through in pieces** of at most 688 octets, which fit a message whatever its header carries. `put` fills a staging area, in order. `replace` and `renew` take effect only if the length is what was filled, and clear it.
    - **There are two ways to change the slot, so that no counter of an authority ever goes back.** `replace` touches no counter. `renew` stores a new identity and starts its authority's counter in one change, and refuses an authority that has a counter already. After a crash there are both or neither.
    - Both write over the disk's two copies of the slot before they return. **If a change fails halfway, nobody knows what the slot holds.** The storage server then refuses `read` too, until it has started again and found out.
    - `facts` says whether the volume has a counter of any authority, and gives the disk's serial number. If the disk's driver doesn't answer, it fails with `unknown_serial`. It never says "none" for "not known".
    - **The pieces hold private keys.** Both sides clear every buffer that one went through, and the storage server its staging area: after each change, whatever came of it, when a client starts over, when the session that filled it ends or another begins, and at a stop. No server prints a request of this interface.
    - **The interface's name on a grant isn't enough.** The storage server serves the slot only to a grant whose role is `0x0204`, the number of `aspis.keys`.
    - A commit is never repeated on another run of the storage server, which doesn't have what was written before it, and would report as done what isn't.
13. **No wait is without a limit, and no outcome is guessed.**
    - A call to the entropy service may take 5 seconds, and one to the storage server 60. These limits are the service's own. A client's deadline never becomes one, or a client in a hurry could leave a change half known. If the client's deadline has passed, only the answer is dropped.
    - **All calls of one turn of the thread take 45 seconds at the most together,** whatever each may take. A turn is a client's request with the service's own work after it. The root server asks every server whether it still answers ([0082](0082-supervision-of-system-servers.md), rule 7), and this one has 110 seconds for that: more than two turns, and less than the 120 after which the watchdog resets the node.
    - **While a call to the storage server waits, nobody gets a signature,** since one thread does it all. Such calls come at a start and with a change of a key, a few times in a node's life. A storage server that didn't answer is then left alone for ten times as long as it was waited for.
    - **A change that nobody answered for is read back** before any other is made. The client hears `unfinished`, and the key concerned doesn't sign until the outcome is known. A refusal such as `storage_offline` says that nothing changed.
14. **A start has five states, and no other server's start waits for a key.**

    | State | What it does |
    |---|---|
    | `deciding` | Finds out whether the disk is still this machine's ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 3) |
    | `renewing` | Makes a new identity |
    | `serving` | Signs, and makes, destroys, confirms and certifies |
    | `stopping` | Noticed that this machine is a copy, and wants a reboot |
    | `failed` | Can't go on in this boot |

    - The node's UUID is told only once it is stored with its counter. In `stopping` and `failed` it isn't told at all, since it may be another machine's.
    - After a new identity, the service makes the key table, then the operational key, then the spare.
    - **The service says that it is ready before it has any key.** A search can take minutes under emulation, and an entry of the boot manifest that waits holds back all that follow. So a client starts, says that it is ready too, and waits on `wait_points`' eventcount for as long as it takes. C23, C29, C30a and C36 follow this.
15. **No secret stays behind.**
    - **The allocator.** The process's global allocator is `aspis-rt`'s, `aspis_rt::heap`, behind the feature `heap`. It writes zeros over a block before it frees it, and never lets a block grow in place or move. It has an arena for each of the two threads and no lock, since a lock held by the slow thread would stop signing. The allocator under it is the crate `rlsf`. This is the allocator that [0069](0069-cryptography-libraries.md), rule 5 asks for.
    - **Types that hold a secret** clear themselves, and print `..` for it. So do the types that the compiler generates for the interface definition language (IDL): a field marked `[sensitive]` never prints its value.
    - No error and no line in the log carries a secret.
    - **A recovery key has a short, read-only method of its own,** so that it lies in no shared buffer and no answer that is kept for a repeat. The program clears each buffer that it goes through.
    - An open key is a value of about 35 KiB that moves over the stack while it is opened. So the program wipes its stack after all work with a key, as the searching thread does after a search. The first goes 308 KiB deep and wipes 400, the second goes 230 KiB deep and wipes 320. Both depths were measured by hand, in QEMU. A test key's search goes only 78 KiB deep, so **no test shows when a real one has grown past what is wiped.**
    - `Keys::clear()` forgets every key at once, for an orderly shutdown. The program calls it when it is told to stop ([0081](0081-shutdown-reboot-and-power.md), rule 4). It may write the slot once ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 7). The boot manifest gives it 6 seconds for that, of the 23 that all servers have together. If the storage server takes longer, the root server ends the service without that write.
16. **Its place on the node.** All of this is built, in test images:
    - It has two threads. The one that serves has core 2, priority 130 and 4% of the core, below the servers that it calls and at or above its clients. The one that searches has core 3, priority 40 and 4%. Its heaps are 1.875 MiB and 256 KiB. **The first is fullest when the genesis key certifies the node while the six others are open:** 1,414,075 octets of it in QEMU, or 72%, while no key was changed. **Changes of keys leave gaps, and then it needs more.** On the host, seven eighths of it hold 200 changes one after the other, with two certificates for each. So an eighth is to spare. A service that runs out of memory ends, and starts again with an empty heap. The boot tests give the first thread 12%, so that they take less time.
    - It takes 8 grants, which is one for each purpose, one for the management and one to spare. It has 20 buffers for long answers. Each client keeps two, the root server's session too, and two are shared, so a client can use four sessions at once. The production entry, once there is one, has to count a real node's clients.
    - Its restart class is "restart", and it is critical ([0082](0082-supervision-of-system-servers.md), rule 1). The stored keys come back by themselves, and clients bind again. Whenever the storage server's run ends, the service's ends too, and the two start again together. The service has the storage server's objects mapped, and a new run reads what is on the disk, so it can't go on with an old state. Only the first run in a boot counts the node's start. That needs nobody at the keyboard: the storage server gets the disk's key again at each of its runs ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 6). Only a restart of the node waits for a person.
    - It is never debugged. **Nor are the storage server and the disk's driver,** which the manifest says with `never_debug` ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2), since the slot passes through their memory, and the storage server has the disk's key. The disk's driver sees no other data of the volume in the open. If one of them crashes, its memory is copied, encrypted, as [0098](0098-encrypted-copies-of-crashed-servers.md) (proposed) says. A copy of the key service can hold the node's keys. The key service isn't copied while a root key's session is open (its rule 1).
    - The search runs on a core where no untrusted program has a share, core 3 if there are four. Nothing untrusted runs before C49. On a node with one core C49 must pause such programs while a search runs. The cache that the Raspberry Pi 4's cores share is a known gap.
17. **Not here yet.**
    - **Keys of programs.** The project owner's direction of 2026-12-19 is that the key service makes them ahead of need, keeps them in memory, and signs for the program ([D58](../design/design-backlog.md#m4-a-founding-node-with-an-identity)). **On 2026-12-22 the project owner decided that this is final** (Q8). C49 builds it. Nothing in the rules above depends on it.
    - **The program's half of the root key's session** (rule 11): the handlers, the grant, and the look after each message whether the root key's client still has a session, for which `aspis-call` has `Registry::has_session` (C35).
    - **Exports and backups** of a realm's keys are C80's.
18. **The gates before the first genesis key that anybody keeps.**
    - The releases, advisories and audits of `rsa`, `crypto-bigint` and `crypto-primes` are checked again, as [0069](0069-cryptography-libraries.md), Consequences ask. The work stops for an advisory on recovering a key or on signing that has no fix, and for a withdrawn version.
    - The record's decoder is a parser of what a disk holds, which anybody may have written. The root key's file is one more (C35). The fuzz target of both is `key-record`, which is held to a second model that shares no code with it ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rules 4 and 5). Its hour of fuzzing and its coverage review are still owed.

## Consequences

- **D59 is answered** by rules 1 and 7 to 14, and **D58 in part**, by rules 6, 8 and 17, once this record is accepted. The project owner has answered Q4 and Q8 (rules 6 and 17). Of the sealing that Q4 asks for, the disk's is built, and the slot's isn't.
- **The format is hard to change** once a node keeps its identity in it: the slot's fields, the row's layout, what is authenticated, and one wrapping key for each row. The version comes first in both, so a later format can be told from this one. The interfaces, the limits and the number of rows are easy to change until they are published.
- **A lost slot is a lost identity.** Nothing else holds the genesis key. The node then takes a new one, and enrolls again ([0087](0087-restores-copies-and-a-nodes-new-authority.md)).
- **One process holds every key of the node.** A bug in it reaches them all. It parses only its three records, its clients' small requests and its servers' answers.
- **An unknown state of the slot stops the node's identity for that boot.** That is the safe side: it can be repaired by hand, and a wrong write can't.
- **Tested in QEMU:** a first boot and a second one of the same disk, a restart of the service and of the storage server, a node without physical entropy, and a client that has a key for every purpose, on 1, 4 and 8 cores, with test keys ([0036](0036-qemu-configuration-and-test-builds.md), rules 5 and 6). The clients verify each signature themselves. The last one checks each of the six signatures with each of the six keys: the right six are good, and the other 30 aren't.
- **Tested on the host alone:** all else. The logic runs against models of the entropy service, the storage server and the search: a crash at each operation of one node's life, and 1,000 seeded lives for each change, with a client that asks for a signature by every key between any two operations. The root key's sessions run through every order of four of 13 events, from two states, and 500 seeded runs of 40. The messages to the two servers run against false ones, which lose answers and start again at each call. Not shown on a node: a restore, a copy, a resume, and more than one program that signs. No time was measured on a board.
- **Accepted records change with this one:** [0070](0070-the-object-id-format.md), rules 3 and 5 (the class `key`, and five interface numbers), and [0069](0069-cryptography-libraries.md), rules 5 and 6 (the allocator, and how a record names its algorithm). Now that the service runs, so do [0021](0021-entropy-before-keys.md), rules 5 and 6, [0036](0036-qemu-configuration-and-test-builds.md), rules 2, 5, 6 and 8, [0069](0069-cryptography-libraries.md), rules 3 and 5, [0073](0073-the-root-server-and-the-boot-manifest.md), rule 2, [0077](0077-the-object-store-and-the-storage-servers.md), rules 4 and 10, [0078](0078-the-realm-namespace-and-path-resolution.md), rule 11, and [0082](0082-supervision-of-system-servers.md), rules 2 and 7. [0015](0015-jwt-tokens-and-oidc-identity.md), [0022](0022-spiffe-and-wimse-workload-identity.md), [0025](0025-twelve-factor-app-contract.md) and [0026](0026-realm-as-cloud-provider.md) say that a program holds its key. Q8's answer changes that, and they don't say so yet.

## References

- [0001](0001-object-identifiers.md), [0003](0003-hybrid-post-quantum-cryptography.md), [0021](0021-entropy-before-keys.md), [0029](0029-founding-node-self-signed-certificate.md), [0051](0051-scheduling-timers-and-deadlines.md), [0069](0069-cryptography-libraries.md), [0070](0070-the-object-id-format.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0083](0083-the-certificate-profile-and-its-library.md), [0084](0084-the-authorization-trees-format.md), [0087](0087-restores-copies-and-a-nodes-new-authority.md)
- `crates/keys` (`aspis-keys`), `crates/key-sessions` (`aspis-key-sessions`), `programs/key-service`, `crates/storage/src/genesis.rs`, `crates/rt/src/heap.rs`, and `interfaces/aspis/keys/record/v1.idl`, whose comments give the format field by field
- [RFC 8439, ChaCha20 and Poly1305](https://www.rfc-editor.org/info/rfc8439)
- [RFC 10073, Composite ML-DSA for use in X.509](https://www.rfc-editor.org/info/rfc10073)
- [`rlsf`](https://crates.io/crates/rlsf)
