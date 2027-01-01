<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0091. The authorization service and signed roots

- **Status:** Accepted
- **Date:** 2026-12-26, updated 2026-12-31

## Context

[0016](0016-authorization-sparse-merkle-tree.md) keeps a realm's permissions in one authorization tree, whose roots are signed, and [0084](0084-the-authorization-trees-format.md) gives the tree's format. Neither says what the service around the tree is: who may change what, when a change holds, what a crash or a restore does to it, how the audit log is kept, and how a copy of the tree knows that it is current.

This record says so for the first node of a realm. C30a builds it ([build plan](../design/build-plan.md)):

- `crates/authz` (`aspis-authz`): the service, but for its threads, its messages and its files.
- `crates/tree-replica` (`aspis-tree-replica`): the copy that a reader keeps, and the questions about certificates.
- `crates/authz-sessions` (`aspis-authz-sessions`): how the service talks to its clients and to its servers.
- `programs/authz-server`: the program. It runs in boot tests, and no production image has it (rule 13).

**The project owner decided three things on 2026-12-22:**

- A node that is cut off from the realm may give new access for 10 minutes. Each realm can choose between 2 minutes and 24 hours.
- Every node may hold the whole map of who may do what, for now. It is looked at again before nodes stand in places that the realm doesn't control.
- After a restore the old access rules aren't used until somebody with the root key's file and its recovery key has looked through them.

The time for which the audit log's contents are kept, a year by default, and that its links stay for good, was decided that day too. On 2026-12-26 they set a limit to the links, 32,768 (both rule 9).

**On 2026-12-31 the project owner accepted this record, and decided:**

- One service on one node is enough for the first production release. Later there are several, and they can move (rule 14).
- The service is critical in production too, on nodes that offer a login (rule 13).
- A saved copy of the tree has to work before the first production release (rule 7).
- A server notes whom it refused, and nobody notes who opened what (rule 8).
- Any administrator can change a realm's and a node's settings, without the root's key (rule 1).
- The interfaces of rights are published only once 256 windows and the mouse are in (rule 1).

**All else here is Claude's default.**

Options weighed:

- **Collect changes for a while and sign one root for many, or one root for each set.** Collecting saves signatures. But a writer then waits for the interval, or hears "done" before its change is signed. A signature takes 0.2 to 0.4 s on QEMU, and a realm changes seldom. So there is no interval (rule 2). If a realm ever has many writers, sets of several callers can share a root later without a new format.
- **Sign before the commit, or after.** Signed before, a crash could leave a signed root whose tree isn't stored, and the next run would sign another body for the same epoch. That is a fork (0084, rule 12). So the body is stored first, and signed after that.
- **A lease of the service's own on its state, or the storage server's commit.** The service writes the tree, the log and its own state in one commit of the storage server ([0077](0077-the-object-store-and-the-storage-servers.md)). So it needs no journal.
- **A service that takes the old tree back after a restore.** It would work at once. But it would also give back all access that was revoked since the backup, under a fresh signature. The project owner decided against it.

**Terms.** A **set** is the changes of one call, which hold as a whole or not at all. The **ceremony** is the realm ceremony, where a person has the root's key ([0020](0020-realm-certificate-authority.md), rule 1). A **former** authority is the one that this disk's node had before it got a new identity ([0087](0087-restores-copies-and-a-nodes-new-authority.md)).

## Decision

1. **One service writes the tree, and nobody else does.**
   - It has one thread and answers one message at a time. So changes have one order, and need no locks.
   - It serves three interfaces: `aspis.authz/1` for those who change the tree, `aspis.tree/1` for those who read it, and `aspis.audit/1` for the log. All three are `[local]` and unpublished. The policy decision point (C32) and the ceremony (C35) use them, in test images alone. They are published only once 256 windows and the mouse are in, as those of the login and the windows are, since publishing can't be undone (the project owner, 2026-12-31). C30b opens the tree to other nodes.
   - **What a client may do is its bind grant's role,** a set of bits:

     | Role | Writes | Reads |
     |---|---|---|
     | `policy` | Trees 1 (grants) and 3 (policies) | Trees 1 to 3 |
     | `registry` | Tree 2 (principals and groups) | Tree 2 |
     | `ca` | Tree 4 (certificates), under an issuer that is there and isn't the root | Tree 4 |
     | `catalog` | Tree 5. Its keys aren't defined before C51, so nothing goes in yet | Tree 5 |
     | `provider` | People and groups in tree 2, and the keys for tokens in tree 0 | Trees 0 and 2 |
     | `settings` | The realm's settings and those of its nodes, in tree 0 ([0112](0112-settings-of-a-realm-and-of-a-node.md), proposed). It revokes nothing | Tree 0 |
     | `ceremony` | Only by `found`, `replace_key`, `set_crl` and `settle` | Every tree, also after a restore |
     | `replica` | Nothing | Every tree, and each epoch's changes |
     | `network` | Nothing | Single paths of trees 2 and 4, and the realm's own record |

   - A set that crosses trees needs a bit for each. The realm's own record changes only by `found` and `replace_key`, so only with the root's key. **What administrators may set is in records of its own,** such as how long a login lasts and for how long logs are kept. The provider is to write them, with the bit `settings` beside its own, which doesn't include it ([0112](0112-settings-of-a-realm-and-of-a-node.md), proposed). *The bit is built, and no program has it yet.*
2. **One set is one epoch.**
   - A set has at most 64 changes and 128 KiB of records. The genesis has at most 96 changes and 64 KiB.
   - The service answers once the set's root is signed. There is no interval in which changes are collected.
   - A set that has nothing to do, such as a revocation of what is revoked already, makes no epoch, and the answer says `changed` false.
   - A writer names the epoch that it expects, `next`, and must do so with a new grant, whose record holds that epoch. If another set came first, the answer is `moved`. Each `put` and `delete` names the hash of the record that it replaces. So a set that is sent twice does no harm.
3. **How a set is made.** The steps are in the diagram, and the order is what matters.

   ```mermaid
   ---
   config:
     sequence:
       messageAlign: left
       boxMargin: 16
   ---
   sequenceDiagram
       autonumber
       participant W as Writer
       participant A as Authorization<br/>service
       participant E as Entropy and<br/>time services
       participant S as Storage<br/>server
       participant K as Key<br/>service
       participant R as Replica
       W->>A: submit(changes, records, next, actor)
       A->>A: phase, role, rate, form, order, next
       A->>S: drop what an earlier try left
       A->>E: 96 random octets, and the date if there is one
       A->>A: check each change against the tree
       A->>A: write records, nodes, the log's entry,<br/>the root's body and the state
       A->>S: commit all of it at once
       Note over A,S: Before this answer nothing has happened.<br/>After it the epoch exists, and its body never changes.
       S-->>A: stored
       A->>K: sign the body's digest
       K-->>A: signature
       A->>A: verify the signature
       A-->>W: epoch
       A->>R: the eventcount advances
       R->>A: newest, then changes
       A-->>R: the signed root and what the epoch changed
       R->>R: work out the root, and compare
   ```

   - **No epoch ever has two bodies,** wherever the service stops. The next run finds either the old state or the new one, and signs the same body again. The signature isn't stored: ML-DSA and RSA-PSS draw random numbers, so its octets differ each time, and a root is named by its body (0084, rule 11).
   - **Two errors say that something may have been done.** `unsigned` names an epoch that is stored and waits for its signature. The service tries again after 1 s, then after 2, 4 and so on, up to 30 s, and takes no new set before. `unfinished` says that the storage server's answer never came. The service then reads back which of the two states holds. All other errors say that nothing was changed.
   - **A body that was never signed, whose key is gone,** is passed over by `replace_key`: the next epoch names it, under a newer generation.
   - **A missing date refuses nothing.** The root and the log's entry are then without one. Missing random octets do refuse a set, since the log needs its salts.
4. **What the service checks of a set.** The tree's library checks one record at a time (0084, rule 10). The service compares each change with the tree, as it is before the set and as the whole set leaves it. So one set can write an object's head, a grant and its grantee.
   - **An object's head** is never deleted, only revoked. Its ID and its type never change. Its generation goes up by one, once the old one is revoked.
   - **The indexes of grants** go on from the highest that was ever used, without a gap, and the head or the grant above says so in the same set. So no key of a grant is used twice.
   - **A new grant** needs a live grant above it that may be passed on this far, a grantee and a template that are there, and the object's whole ID in the head.
   - **A grant that is changed** keeps its object, grantee, issuer and epoch. It may only be passed on less far than before. Its template and its end may change.
   - **A grant is deleted** only if nothing is beneath it. Otherwise it is revoked.
   - **A certificate's issuer** has a head in the tree. An issuer's head is never deleted.
   - **The provider** touches no principal but people and groups, and revokes them one at a time, and only one that is there. An unused ID may be a node's.
   - **It doesn't check what a policy says.** That is the policy service's work ([0092](0092-the-node-pdp-and-the-policy-service.md)). Nor does it ask whether a grant has ended, since a change never waits for a clock.
5. **Trust, on the node that has the service.**
   - `found` takes the root's certificate, the tree-signing key's certificate and the root's certificate revocation list (CRL), with the genesis' records. It checks them as [0083](0083-the-certificate-profile-and-its-library.md) says, and that the certified key is the one that the key service holds. It works only where there is no realm.
   - The service gives these files to all who may read, with those of the realm's certificate authorities, up to eight kinds. **A reader checks them itself,** under a root that it has from somewhere else.
   - **On the founding node there is nowhere else.** A program there believes the service about the root's certificate. That is no loss, since who controls the service or its disk controls the realm's roots anyway. A node that enrolls has the root from a person who compared its fingerprint (C36).
   - **Something new is checked at the real date. Something accepted stays accepted.** A certificate or a CRL that ends stops nothing that runs, and `status` says from 60 days before that it will. If the node has no date, `status` says that nobody has compared them with one.
   - The number of the CRL never goes down, and neither does the key's generation. `set_crl` brings a newer list, and `replace_key` a newer key.
   - The certificate of the tree-signing key names the realm as its principal, since it holds no object ID of its own.
   - **ASPIS has no enterprise number yet** (0083, rule 9), without which no certificate of a realm can be checked. A production build therefore founds no realm: `found` answers `invalid`, with `no_number`. Test builds use the number for documentation.
6. **Whose state it is.** The service's state is the object `0xf003` under the node's own authority ([0070](0070-the-object-id-format.md), rule 5). So a new identity doesn't find it by itself, and has to say what it takes over.

   | What the service finds | What it does |
   |---|---|
   | State under the node's authority | It goes on |
   | State under a former authority, which says that there is no realm | It takes it over. There is no realm |
   | State under a former authority, which has a realm | It takes it over in one commit, which marks it as restored (rule 7) |
   | None, and it is certain that this is the disk's first identity | It stores that there is no realm |
   | None, and there may have been one | `unknown`. A person ends it with `settle` |
   | State that is damaged, or of a format that it doesn't know | `damaged`. It is never written over |

   - **"There is no realm" is said only when it is certain,** since the ceremony destroys left-over keys on this word. A first identity is one with no former authority, the incarnation 1, and `lost_slot` false. The key service's `status` says all three ([0086](0086-key-records-and-the-key-service.md), rule 11).
   - **`lost_slot`** says that this disk once had an identity whose slot was gone, as after a restore without the slot. The key service then makes identity 1 again and can name no former authority. Without `lost_slot` that would look like a new disk. Every later identity keeps it.
   - **`settle`** is a person's word, and works in `unknown` alone. It names this node's authority, so that an answer meant for another machine does nothing. It also names the authority that the disk had, and the service takes that one's state over. Without a former authority the person says that there never was a realm on this disk. If that is wrong, the old tree stays on the disk unread, and keeps up to 49 MiB for good. The ceremony's question 8 says so ([0094](0094-the-realm-ceremony-on-one-node.md), rule 9).
7. **After a restore nothing goes on by itself.** The project owner decided this.
   - A restored or copied disk with a realm is in the phase `restored`. The service signs nothing, serves no root and takes no set. Only the ceremony can read the tree.
   - **The way out is `replace_key`,** with a certificate of a higher generation, a CRL whose number isn't lower, and the revocations that must be made again. A person confirming the node's old keys in the key service (0087, rule 6) isn't enough.
   - It takes a set like any other, so the epoch goes on from the restored one. Replicas follow, since a newer generation wins (0084, rule 12).
   - **A disk that was moved on purpose counts as a copy,** as its serial number is another ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 10). The project owner decided on 2026-12-31 that a person can announce a move, and that the node then keeps its identity. Then nothing of this rule applies. *Decided, not designed and not built. No release is named.*
   - **A saved copy of the tree is the way back when the disk is lost.** Only the root key's file and its recovery key together open it (the project owner, 2026-12-22). It has to work before the first production release, the copy and the way to use it (2026-12-31). *Not built:* it is C36's ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 14). It won't bring back what changed after it was made, nor the login passphrases, which are never in the tree. Until it is there, a lost disk of the first node ends the realm.
   - **A restore that nobody notices is another matter.** The key service notices one by what 0087 names. What it can't notice, the service can't either. The old tree then goes on, and a replica that knew a later epoch refuses its roots, so that its copy goes stale.
8. **The audit log.**
   - **Each epoch has one entry, in the same commit.** An entry has a **link**, which is a hash that covers the link before (0084, rule 3), and two parts. *What* is the changes with their records, which replicas read too. *Who* is the client's label and role, the `actor` on whose behalf it says that it asks, and the date if there is one. Only those with a grant on `aspis.audit/1` read *who*.
   - **The client is named by its bind grant's label,** never by a name that it gives itself. `actor` is the client's word, unchecked, and the log says so.
   - The signed root holds the newest link, so it commits to the whole log.
   - **Each part has 16 random octets of salt, which are erased with it.** The hash of an erased part then helps nobody to try out names and dates.
   - **What a revocation removed comes soon after it,** as entries of their own, since a revocation doesn't wait for it. These entries, and those about what was erased, make no epoch. The next root commits to them.
   - The log records changes, and not who used a right. **Whom a server refused is that server's to log, with the person's number,** in the node's log, where it stays as long as every other line: 30 days to begin with, and as long as the realm's administrators choose ([0096](0096-logs-crash-records-and-health-on-one-node.md), rules 2 and 6). **Who was let in is noted nowhere.** The project owner decided both on 2026-12-31. The person's number isn't in those lines yet. C58 brings these records together.
9. **How the log ends.**
   - **The contents go after `keep_log_days`,** a setting in the realm's own record: 365 by default, which the project owner decided, and each realm can change it. The log is erased in segments of 512 KiB, each once its newest entry is old enough. A segment is closed after 30 days, so a content can stay that much longer. An entry without a date counts from the next one that has one.
   - **The links stay for good,** which the project owner decided too, with one limit (2026-12-26): there is room for 32,768. From 24,576 on, the service drops the oldest links whose contents are erased, and keeps the number and the hash of the last one that it dropped. The chain holds from there. What is lost is the hash of a single old entry whose contents are gone anyway.
   - **The log is never erased early to make room.** Usual sets may use 4,928 KiB of the contents' 8 MiB and 27,648 links. Past that, there are shares:

     | Whose | Contents | Links |
     |---|---|---|
     | Sets of nothing but deletions, and revocations of what is there: one share for each of the four writers' trees, and one for the provider, which changes of settings use too | 192 KiB each | 512 each |
     | What revocations removed | 1,536 KiB | 2,048 |
     | The deletion of what has expired | 256 KiB | 256 |
     | `replace_key`, `set_crl` and erasure | 512 KiB | 256 |

   - So a writer that fills the log can't stop another one's revocations. When a set doesn't fit, the answer is `log_full`. The way out is `replace_key` with a shorter `keep_log_days`, at least 7, and it needs a date. `status` warns when three quarters are used.
   - **A service that never learns the date erases nothing.** Its log fills up in the end, and then it takes no usual set. *Open:* whether a node without a date needs another way out.
10. **The service's own work comes in pieces, at most one after each message.**
    - **It clears what a revocation cut off,** at most 256 nodes in a piece. The links to the branches that wait are in the state, so a crash loses none. It has room for 1,024. 260 of them are kept for the piece under way, which can leave more branches than it began with, and 64 more for `replace_key`. So a usual set may bring the number to 700, and `replace_key` to 764. A set that would bring more is answered `not_now`, which names what it waits for, until enough of them are cleared.
    - **It deletes what has ended,** a day after: a grant once nothing is beneath it, and a certificate once the week of its end has passed too. That is a set like any other, of at most 64 deletions, and at most one each minute. 
    - **It erases the log's oldest part** (rule 9).
    - **Nothing is deleted or erased by the date** until the node's date has gone on evenly for a day of the service's own time, to within an hour. A clock that is wrong for a while then does no harm.
    - None of this goes on in any phase but `serving`.
11. **Replicas, and how old a root may be.**
    - **A replica asks for the newest root every 30 s, and at once when the service's eventcount advances.** It gets each epoch's changes, applies them to its own copy, works out the root itself and compares it with the signed one. If it is more than 64 epochs behind, or the log no longer has them, it reads the whole tree.
    - **A copy's age is the time since a question went out whose answer said that this root is the newest.** An answer given while a later epoch waits for its signature confirms nothing. A date in a root plays no part, since clocks may be wrong.
    - **The bound is `staleness_s` in the realm's record,** 600 s by default, and from 120 s to 24 hours. The project owner decided this. At the bound the copy is stale, and a bind is answered `tree_too_stale` ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 7). At the same bound the node ends the sessions that are open and its connections to other nodes ([0016](0016-authorization-sparse-merkle-tree.md), rule 7). `retry_after` is the time to the next try, 1 to 30 s: the tries come after 1, 2, 4, 8, 16 and then 24 s, each with up to a quarter more by chance.
    - **It remembers the highest generation and the highest number of the CRL that it saw,** while it runs. It takes no lower one, and reads the list again whenever the number rises. A replica on the disk, which remembers them over a restart, is C30b's.
    - **A certificate's status** is asked with proofs: the issuer's, the certificate's own record and the principal's. The network server is to ask so ([0093](0093-the-secure-rpc-transport.md)), without a copy of the tree.
    - **Every node may hold the whole tree.** The project owner decided so for now. So whoever takes over a node can read who may do what in the whole realm. It is looked at again before nodes stand in places that the realm doesn't control.
12. **Bounds.**
    - **Room.** The tree has at most 32,768 stored nodes of 128 octets, and 8 MiB for records, in units of 256 octets. These are the largest that a policy decision point keeps too. Some nodes stay free for those who make room: a usual set leaves 2,048, a set of nothing but deletions and revocations 1,024, and the deletion of what has ended 512. `replace_key` may use them all. The state has 128 KiB, the links 4 MiB and the public files 256 KiB. All of it fits on the smallest volume, 8 MiB, for a small tree, since a file takes room as it grows.
    - **Pages.** A set may change at most 512 pages of nodes, or it is refused with `spread`. One change always fits. With the records, the log and the state a commit has at most 610 pages.
    - **Time.** A turn ends within 50 s: 15 s for reading, checking and writing, then a commit within 30 s, a signature and its check. After the first 15 s no commit begins, and the answer is `not_now`. After 35 s no signature is asked for, and the answer is `unsigned`. Whoever asks whether the service hangs has an answer after two turns, so the limit for that is 110 s ([0082](0082-supervision-of-system-servers.md), rule 7).
    - **Rates.** One client can make 64 sets at once and then one every 30 s, and has a count of its own for sets of nothing but revocations and deletions: 256, and then one every 5 s. The octets of records count too: 1 MiB, and then 1 KiB every 30 s. A refused set counts, unless the answer is `not_now`. The counts are in memory, so a new start of the service forgets them.
13. **The program, and where it runs.**
    - `programs/authz-server` runs at priority 130 on core 2, with 5 ms in 50. It has 576 pages: a heap and a stack of 512 KiB each, and its buffers. It takes six grants, and has 14 buffers of 12 KiB for long answers.
    - **It is ready before it knows whether there is a realm,** and says in `status` what it is doing. So no boot waits for a realm, a date or a key.
    - **It is critical on a node that offers a login,** since the provider can't start without it ([0082](0082-supervision-of-system-servers.md), rules 1 and 2). The project owner decided on 2026-12-31 that this holds in production too. So far only the boot test's tables of a login have it so, `login`, `login-window` and `login-hostile`. Elsewhere it isn't critical. It starts again when it ends, and with the storage server, whose objects it maps. A page that doesn't come within 25 s ends it, and so does one that the disk can't read.
    - **At each start it first has the storage server drop** what an earlier run changed and never committed. A write-back that the storage server doesn't finish is tried again, at most 8 times and as long as the turn has time.
    - Its random octets come from a generator of its own, which the entropy service seeds.
    - **It holds no secret key.** The key service signs, with a grant for the tree's key alone.
    - **No production image has it,** for two reasons. The key service has no entry there yet: its slot on the disk is sealed, but its entry doesn't fit a real node, which may have no store or a single core, and has more clients ([0073](0073-the-root-server-and-the-boot-manifest.md), Consequences). And ASPIS has no enterprise number (rule 5).
    - **Its tests** are the host tests of its crates, with a loss of power at every write, the fuzz target `authz-state`, and the boot test's rows `authz`, `authz-again`, `authz-locked`, `authz-power` and `authz-full` ([0036](0036-qemu-configuration-and-test-builds.md), rule 5).
14. **One service now, several later** ([0016](0016-authorization-sparse-merkle-tree.md), rule 9). The project owner decided on 2026-12-31:
    - **One is enough for the first production release,** as built. It is on the realm's first node, and the user guide has to say that this node must stay on.
    - **Later an administrator can have it moved to another node, and a realm can have several copies of it,** as of its other core services. *Decided, not designed and not built. No release is named.* What it needs beside a design: C30b's replicas, and a realm of several nodes that works.
    - *Open:* everything about how. This record rests on one writer: one order of changes (rule 1), one state on one volume (rule 6), one signing key in that node's key service (rule 13), and never two bodies for one epoch (rule 3). A design has to say which of these must have one holder at a time, and how that holder changes ([backlog, D69](../design/design-backlog.md)).

## Consequences

- **Measured in QEMU on the development Mac,** with the service's 10% of a core. The small tree is that of the boot test's rows `authz`, `authz-again`, `authz-locked` and `authz-power`, on 4 cores, and the first two on 1 and 8 as well. The full tree is that of `authz-full`, on 4 cores: 30,000 of 32,768 nodes, scattered as widely as they can be. Each range is over all runs that were kept, some of them beside other work:

  | What | First part | Commit | Signature | Whole turn |
  |---|---|---|---|---|
  | A usual set, small tree (5 to 10 pages, 202 sets) | 2 to 489 ms | 66 to 703 ms | 109 to 585 ms | 0.2 to 1.3 s |
  | The founding (47 pages, 31 times) | 0.9 to 1.4 s | 0.6 to 1.7 s | 0.2 to 1.1 s | 1.8 to 3.5 s, and 2.5 to 4.0 s as the client sees it |
  | A usual set, full tree (8 or 9 pages, 12 sets) | 0.2 to 0.8 s | 0.3 to 0.4 s | 0.2 to 1.3 s | 0.6 to 2.0 s |
  | 64 records of 2 KB, full tree (268 pages, 6 sets) | 6.8 to 10.4 s | 4.7 to 7.1 s | 0.2 to 1.1 s | 11.7 to 18.2 s |
  | The 50 deepest deletions, full tree (424 pages, 5 sets) | 8.7 to 10.5 s | 9.1 to 10.1 s | 0.7 to 1.3 s | 19.6 to 20.6 s |

- **The largest sets have little room on a slower machine.** The storage server has 20 s to write a commit back. At 24 ms for each page, 610 pages take 14.6 s here, and 23.4 s on a machine that is 1.6 times slower. The most that a real set was made to change is 448 pages, which take 10.7 and 17.2 s. The first part of the largest sets, up to 10.5 s here, would take 16.7 s there, and it has 15. A set that doesn't fit is refused with `not_now` and nothing of it is kept. Another try goes faster, since pages stay in memory, and the runtime of a call makes up to three by itself. A writer that is refused after them sends its set in parts. `authz-full` does so too.
- **A tree that has grown needs the memory server.** The storage server's own 256 pages are too few for a tree near its limit, and the service then ends with a memory fault. Its own memory was 370 pages at the most, with 358 KiB of its heap in use.
- **After a start** the first root of a full tree is there within 1.2 to 3.1 s.
- **A revocation holds at the service when it is answered,** and at a replica on the same node a moment later. A cut-off node learns of it after the bound at the latest, by refusing.
- **The service is one process on one node.** If it stops, no access is given or revoked, and after the bound every copy of the tree is stale, and what is open on the other nodes ends (rule 14 on copies of the service). Shards of the tree aren't decided ([backlog, D69](../design/design-backlog.md)).
- **All other nodes need that one node.** A realm has at most 32 nodes, and a node is connected to at most 8 others at once. How more than 9 nodes share the first one isn't solved. The project owner decided on 2026-12-31 to keep both limits and to solve the sharing first. Until then ASPIS promises realms of at most 9 nodes ([0095](0095-admission-enrollment-and-the-rpc-ca.md), [0093](0093-the-secure-rpc-transport.md)).
- **A writer that is hostile, and not only broken, can fill the tree's usual part for good,** by revoking places where nothing is. Each such marker counts as a new record, and stays. About 230 sets of 64 do it. What is kept for deletions, for revocations of what is there and for `replace_key` stays free. The writers are the realm's own services.
- **Reading isn't limited by rate.** A client that reads all the time slows the writers.
- **`status` may be a minute late with the date,** since the service looks for one every 60 s. A set asks for it itself.
- **A thief of the disk has the whole tree and the log,** if the disk's encryption doesn't hold. A thief of the service's process can have anything signed while it runs. A new key generation ends that.
- **Accepted records changed with it:** 0016, rules 3, 4 and 7; [0020](0020-realm-certificate-authority.md), rules 1, 7 and 9; 0065, rule 7; [0072](0072-the-bind-interface-and-bootstrap-binding.md), Context; and 0036, rule 5.
- **Left to others:**
  - **C30b:** roots on other nodes, by streams, with a heartbeat; a replica on the disk; sets of several callers under one root, if measuring shows a need. The three interfaces are `[local]` until then.
  - **C35:** the ceremony's program calls `found` on a node now, and asks the question that leads to `settle` ([0094](0094-the-realm-ceremony-on-one-node.md), rules 3 and 9). Not built: `set_crl` from a node, since the recovery key has no way back in yet, though it is due before the first production release (0094, rule 10); and the way after a restore, on which a program has to show a person the old tree before it calls `replace_key`.
  - **A production entry for both programs.** The policy decision point (C32) reads its tree from this service in the boot tests `chain` ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). On one core or two the shares of both programs with their servers don't fit together, so that table says that the decision point needs three. A first login needs four ([inside a node, section 5](../design/node-components.md#5-the-cores)).
  - **C36 and C51:** the first real writers, and the catalog's keys.
  - **A review of the fuzz target's coverage,** and its campaign ([0068](0068-the-fuzzing-and-differential-testing-gate.md)), for `authz-state`.
  - **Measurements on hardware** (MH): every time above is QEMU's.

## References

- [FIPS 202, SHA-3](https://csrc.nist.gov/pubs/fips/202/final), a Federal Information Processing Standard
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), the ML-DSA and RSA composite
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), certificates and certificate revocation lists
- [0016](0016-authorization-sparse-merkle-tree.md), [0020](0020-realm-certificate-authority.md), [0036](0036-qemu-configuration-and-test-builds.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0082](0082-supervision-of-system-servers.md), [0083](0083-the-certificate-profile-and-its-library.md), [0084](0084-the-authorization-trees-format.md), [0086](0086-key-records-and-the-key-service.md), [0087](0087-restores-copies-and-a-nodes-new-authority.md), [0092](0092-the-node-pdp-and-the-policy-service.md), [0093](0093-the-secure-rpc-transport.md), [0096](0096-logs-crash-records-and-health-on-one-node.md)
- [Authorization tree design note](../design/authorization-tree.md)
- [Design backlog](../design/design-backlog.md): D68 to D72
