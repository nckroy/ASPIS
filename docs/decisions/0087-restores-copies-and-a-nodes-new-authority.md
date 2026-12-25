<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0087. Restores, copies and a node's new authority

- **Status:** Proposed
- **Date:** 2026-12-22, updated 2026-12-25

## Context

A node that finds its disk restored or copied takes a new authority ([0001](0001-object-identifiers.md), rule 5). Otherwise two machines could make object IDs with the same numbers, and both could sign as one node. That record leaves two things to C25: how a node notices, and what it keeps. The [design backlog's D48](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) asks the same.

Three things can happen to a machine, and they call for different answers:

- **A resume.** The machine was suspended, and goes on. Its keys are still its own. Only its random generators must take a new seed.
- **A copy.** Two machines run from one disk image, or from one saved state of a virtual machine (VM). Only one of them may keep the identity, and neither knows of the other.
- **A restore.** An older state of the disk is put back. The numbers given out since then are forgotten.

Accepted records constrain the answers:

- **The entropy service notices a new generation of the VM,** where the hypervisor tells it, and a resume, where the node's power code does. Either way it advances the restore eventcount and pauses its output until it has a new seed ([0076](0076-the-entropy-service.md), rules 9 and 10). Whether the node then takes a new authority is left to the key service.
- **The identity is in the genesis slot,** which the system volume commits together with the counters of sequence numbers and the persisted seed ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4).
- **The registry refuses to enroll an authority that it already knows** ([0001](0001-object-identifiers.md), rule 6).
- **A founding node's disk also holds the realm's keys** ([0086](0086-key-records-and-the-key-service.md), rules 3 and 7). Two copies of those could make two realms with one name, and nothing can merge them.

The options considered:

- **A sign that was there and is gone.** It counts as a copy (chosen). A new identity can be enrolled, and a twin does harm. A warning alone would leave the twin running.
- **A sign that is there for the first time.** It is taken in (chosen), since an update of the hypervisor or of ASPIS can bring one. If it counted as a copy, every node would lose its identity in that update.
- **What a noticed copy may do until it has a new identity.** It signs nothing (chosen). If it went on with the old key, it would sign as the original for as long as a search takes.
- **The realm's keys after a restore.** Locked until a person confirms (chosen: rule 6). Usable at once would heal a realm without anybody, but a copy made by accident would split it.

Claude drafted this record. **The project owner decided one thing in it,** on 2026-12-22: the realm's keys stay locked after a restore until a person confirms them (rule 6; Q6 of the questions for M4). **Every other choice is Claude's default.**

### What is built

The decisions of rules 3 to 7 are built in `crates/keys`, and tested on the host against models. The key service's program makes them on a node, in test images alone. **No boot has shown a restore, a copy or a resume yet:** the tests in QEMU have a first boot, and starts of the same machine. The steps are [0086](0086-key-records-and-the-key-service.md)'s.

| Rule | State |
|---|---|
| 3 to 7, the key service's logic | Built (steps 1 and 2) |
| 1, the disk's serial number, and 5, a new identity and its counter in one change | Built (step 3). The storage server asks the disk's driver for the number |
| 1, the VM's generation | The entropy service doesn't give it yet |
| 3, a first boot and a later start of the same machine, on a node in QEMU | Built (step 4), and shown by the boot test |
| 3 to 7, a restore, a copy and a resume on a node in QEMU | The program has it all. The tests wait (step 5) |
| 2 | Holds by itself so far, since ASPIS makes no backups. C80 must keep it |
| 8 | The slot counts the starts, and `status` gives the count and the last authority. The rest is C36's |
| 9 | A duty of whoever stores references ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 11). C23 is the first |

## Decision

1. **A node can notice a restore or a copy only by a sign. On M3's platforms it has none by default.**

   | Sign | From | Today |
   |---|---|---|
   | The disk's serial number is another | The disk | QEMU gives a disk none unless it is told to. `cargo xtask` tells it to, with a number made from the path of the disk's file. A copy that is given the same number looks the same |
   | The VM's generation is another | The hypervisor | No platform of M3 has one ([0076](0076-the-entropy-service.md), rule 9) |
   | The slot is empty, and the volume has counters | The volume | Always there. It shows a volume that was restored without its slot (rule 2) |
   | The entropy service noticed a new machine in this boot | The hypervisor | As for the VM's generation |

   - **So a disk image that is copied to a second machine without a serial number gives two running twins with one genesis key.** Neither can notice. Only another node that meets both can (rule 8).
   - **`status` says which signs a node has,** in `detects`. A node with neither of the first two says so in its log at each start.
   - **These can't be noticed at all:** an exact copy written back to its own disk; a copy made while the sign was not there yet; and a hostile disk that gives an old slot, since nothing outside the disk remembers the newer one.
   - **An older image of the disk opens with the passphrase that was in force when it was made** ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), Consequences). A copy has the same volume key as the disk that it was made from. So the passphrase neither shows a restore nor prevents one.
   - A board's serial number would be another sign. Nothing gives ASPIS one today. C63 finds out whether the Raspberry Pi 4 can. A new sign is a new version of the slot's format.
2. **ASPIS's own snapshots, backups and replicas never hold the genesis slot,** as they never hold the persisted seed. So a volume that is restored from one of them shows itself, by the third sign above. A raw image of the whole disk does hold both, and ASPIS can't prevent that. Whoever wants to keep a realm's keys exports them in a step of its own (C80).
3. **At a start, the first row that applies counts.**

   | The slot | What else is seen | What it means | What happens |
   |---|---|---|---|
   | Damaged, or of an unknown version | Anything | Not known | The service has failed for this boot. The slot is never written over |
   | Any other | The entropy service noticed a new machine earlier in this boot | A copy, noticed while the service was down | Stop, as in rule 7. Never a new identity in the same boot |
   | Empty | No counters | A first boot | A new identity |
   | Empty | Counters | Restored without the slot | A new identity. The wrapping keys were in the slot, so the old keys are lost |
   | Marked "must renew" | Anything | An earlier run decided it | A new identity |
   | Holds an identity | A sign says "another machine" (rule 4) | A copy, or a disk that was moved | A new identity |
   | Holds an identity | No sign does | The same machine, as far as can be told | Go on, and count the start |

   - The service reads the restore eventcount first, then asks the entropy service and the storage server. **If one doesn't answer, it stays undecided and asks again.** Nothing is ever signed on a guess.
   - **A disk that was erased is a first boot,** with a new passphrase and a new identity ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 10).
   - If the start can't be counted because the disk can't be written, the node serves all the same, and says so in the log.
4. **Each sign is compared by itself.**

   | In the slot | Seen now | What follows |
   |---|---|---|
   | none | none | Nothing. This sign can't show a copy here |
   | none | some | It is taken into the slot, with a line in the log. A copy made before isn't noticed |
   | some | none | Another machine |
   | some | the same | Nothing |
   | some | another | Another machine |

5. **A new identity is stored before anything is signed with it, and nothing is signed until then.**
   - **From the first request on, however long it takes, no stored key signs:** not while the case is undecided, not during the search, and not if the search fails or no physical entropy comes. In memory every key belongs to an older identity from the moment the case is decided.
   - *The order.* The slot, if it holds an identity, is marked "must renew", so that the decision outlasts a crash, or a disk that goes back to its old machine. Then come the random octets and the search. Then the entropy service looks once more for a new machine, since a copy made during the search has the same key. **If the machine was resumed since the random octets were drawn, the key is dropped, and the search starts again** (rule 7). Then the new slot and the new authority's counter are stored in one change ([0086](0086-key-records-and-the-key-service.md), rule 12). Only then does the service tell the node's universally unique identifier (UUID).
   - *What the new slot takes over:* the wrapping keys, since the locked keys must stay readable; the key table; the emergency public key ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3, proposed), since the node's crash copies are for the same people until it joins another realm, and then the key goes ([0086](0086-key-records-and-the-key-service.md), rule 10); and the old authority, as the first of at most 16 former ones. The incarnation goes up by one. The realm's name is cleared, so that the identity can be certified again. The signs are those seen now.
   - The old authority's counter stays ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4). A volume has room for the counters of 64 authorities. If it is full, the service has failed for this boot.
   - A disk that was marked and goes back to its old machine loses its identity there too, although it signed nothing elsewhere. That is the cost of one path for every case.
6. **What becomes of the old identity's keys.** Each row of the key table names the incarnation it belongs to, and the slot the present one.
   - **The realm's keys are locked:** the two certificate authorities' (CAs), the tree's, the one for tokens and the one for login sessions ([0086](0086-key-records-and-the-key-service.md), rule 7). `sign` refuses them until somebody confirms the key, each by itself. `confirm` encrypts the same key again, under the present incarnation. Locking writes nothing, so no crash can undo it.
   - Only a holder of the action group `confirm` can do that, and no other group brings it. A locked key holds its purpose, so nobody makes a second one beside it by mistake.
   - **What the lock doesn't do: stop a thief.** The passphrase does that. Whoever has the disk and its passphrase has the keys ([0086](0086-key-records-and-the-key-service.md), rule 6). The lock keeps a copy made by accident from acting as the realm.
   - The cost: a restored founding node doesn't bring its realm back by itself. Certificates last seven days at most, so an unattended realm stops within about a week. **Nobody can log in there meanwhile:** the provider gets no signature for a token, and dm none for a proof. So the keys have to be confirmed without a login. The plan, not built yet and Claude's default, is that the session with the root key's file and its recovery key holds the group `confirm`, and that the login pad says so and takes no passphrase.
   - **The project owner decided on 2026-12-22 that the keys are locked** (Q6).
   - **The old operational key is kept, and signs nothing but the statement of succession** (rule 8). Only the newest one is kept. It is destroyed once the new identity has a certificate. Until then whoever has the disk and its passphrase can open it.
7. **While the node runs.**
   - **A resume isn't a restore.** Keys, sessions and the identity stay. Signing is refused until the entropy service has its new seed, and then goes on with the same keys. A call that was under way is refused, since a copy may have drawn the same random octets.
   - **A key that isn't stored yet doesn't outlast a resume:** neither a new identity's, nor the spare key, nor one that is being searched for. A saved state that is resumed twice has it twice, and where the hypervisor gives no generation, a resume is all that anybody sees. The cost is one search. **The realm's root key goes too, also one that was opened from its file** ([0086](0086-key-records-and-the-key-service.md), rule 11): no node stores it, and one that isn't saved yet is lost with it. A key that is stored stays, also if nobody had answered for that yet when the machine was resumed. What is left is a resume between the last look and the end of the change. It has the same effect as a copy made just after it.
   - **A new machine stops the service.** It forgets every key at once, marks the slot "must renew", trying 3 times at most, and asks the root server for an orderly reboot ([0081](0081-shutdown-reboot-and-power.md), rule 3). The next start makes the new identity. On a node with a sealed disk that start waits for somebody who types the passphrase. If the slot can't be marked, the service stops all the same, and says that the next start may not know. Then only another sign can tell. A shutdown that comes before the mark is stored tries it once more, for 6 seconds at most. **The mark is lost if the storage server doesn't answer in that time,** or if a call to it was under way when the shutdown came. Then too only another sign can tell.
   - **Around each signature,** the service first asks the entropy service for the random octets, because the entropy service looks for a new machine when it handles a request. Then it reads the restore eventcount, signs, and reads the eventcount again before the answer leaves. If it moved, the signature is dropped. What is left is a copy made between the entropy service's look and the answer: a signature on its way can't be called back.
   - **An eventcount that can't be read may have moved.** So the service signs nothing, certifies nothing and makes no key until it can read it again, however long that takes. Meanwhile it drops what isn't stored, as after a resume, asks the entropy service at each look whether the machine is new, and says that it waits for entropy.
   - The same look comes before every nonce, every wrapping key and every new identity. In between, the service looks every 5 seconds.
   - **A person can end the identity too.** `renounce` marks the slot as a new machine does, and asks for the reboot ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 12, proposed). It is refused while a key of a realm is in the table, or a row that can't be read. The new identity then waits until a person says which realm it is to join.
8. **What only other nodes can notice** is C36's.
   - The slot counts how often its machine has started. The key service's `status` gives the count to whoever enrolls or renews the node, and says whether this start is in it (rule 3). The node sends it with its request. A lower count than the registry remembers shows a restore, and one identity on two live nodes a copy.
   - **A statement of succession,** signed with the *old operational* key, tells the administrator which node a new one was before. It is evidence, and never admits anybody by itself. The key service makes it and chooses the key. Its format is in [0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 2 (proposed), and is used at each renewal too, where it shows which key the node had before. *Built, on the host.* The realm's certificate authority checks it, in `crates/registry`, on the host too. No program runs that yet.
9. **Old IDs aren't rewritten.** IDs made under the old authority keep their values ([0001](0001-object-identifiers.md), rule 5). The node's own well-known IDs change with its authority. So nothing that is stored refers to a node's own well-known object by its ID. It stores the role, such as "this node's root directory".
10. **A disk that is moved to another machine on purpose** looks like a copy, and gets a new identity. There is no way yet to say so in advance. It would need a record that an operator writes, which C35 or C36 may define.

## Consequences

- **D48 is answered for M4** once this record is accepted, but for what C36 adds.
- **The usual development setup is built to notice a copied disk file,** since `cargo xtask` makes the disk's serial number from the file's path. The cost: a disk file that is moved gets a new identity too. `--disk-serial` sets another number, or none. No boot has shown it yet (step 5).
- **Two twins without a sign are the largest gap.** They sign as one node, and make object IDs with the same authority and sequence numbers, which only the 40 random bits keep apart ([0001](0001-object-identifiers.md), rule 5). A site that copies images should give each copy's disk a serial number of its own, or copy an image from before its first boot, which holds no key.
- **A mistake in the signs costs an identity, not data.** The node enrolls again, and somebody confirms the realm's keys.
- **Tested on the host alone:** every row of both tables, a machine that changes before each step of a signature, two copies that are resumed at each moment of a first boot, and a crash at each operation with a start after it. In QEMU the boot test has shown a first boot and later starts of the same machine alone.
- **Accepted records change with this one:** [0001](0001-object-identifiers.md), rule 5 cites it, and [0077](0077-the-object-store-and-the-storage-servers.md), rule 4 says what "brings back together" means. [0078](0078-the-realm-namespace-and-path-resolution.md), rule 11 has rule 9 of this record. [0076](0076-the-entropy-service.md), rule 9 changes with step 5.

## References

- [0001](0001-object-identifiers.md), [0021](0021-entropy-before-keys.md), [0070](0070-the-object-id-format.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md), [0086](0086-key-records-and-the-key-service.md)
- `crates/keys/src/decide.rs`, and its test against a second table, `crates/keys/tests/machine.rs`
