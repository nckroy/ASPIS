<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0095. Admission, enrollment and the RPC CA

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2026-12-31

## Context

Accepted records say that the realm is its own certificate authority (CA) for calls between nodes, that a node is enrolled once it proves that it holds its genesis key, and that issuing a certificate is an authorized call ([0020](0020-realm-certificate-authority.md), rules 1, 4 and 6). They say that the founding node signs its own first certificate and then renews with the CA ([0029](0029-founding-node-self-signed-certificate.md)). They leave open who lets a node into a realm, how its first call travels before it has a certificate, what the proofs look like, how a key is replaced while the old one works, and how a node gets back whose certificate has ended. The [design backlog](../design/design-backlog.md#m4-a-founding-node-with-an-identity) asks this in D81 and D82. C36 builds the answer ([build plan](../design/build-plan.md)).

**Terms.** ALPN is application-layer protocol negotiation, by which the two ends of a TLS connection agree on a protocol. The **PDP** is the policy decision point, which says whether a policy allows a call. The **tree** is the authorization tree ([0016](0016-authorization-sparse-merkle-tree.md)), and its **key number** says which key signs it: 1 in a new realm, and higher after each repair. The **fingerprint** of a realm is a hash of its domain name and its root's key ([0083](0083-the-certificate-profile-and-its-library.md)). A node's **operational key** is the one that signs its handshakes, and its **next key** the one that is to take that place.

**It says of each rule whether it is built, planned or open.** What is built has run on the host alone, in tests: a node's own side, the registry and the CA, and the first call between two network servers. There they work together, in a realm that the ceremony's own code founded, with the real authorization service and the real key service. **No program has any of it yet, and the repair of a realm isn't built. So nobody can enroll on a node, and no node can renew.** What stands between the parts there is modeled: the disks, the clock, and a decision point that asks nothing but its own rule on who may ask (rule 5).

Claude drafted this record, and the project owner accepted it on 2026-12-31. **Its choices are Claude's defaults, except these answers of the project owner's.** From 2026-12-22:

- An administrator approves each node by its fingerprint, and an unused approval ends after 7 days (rule 1).
- A node may come back by itself until someone revokes it, and each return is logged and shown (rule 10).
- A realm's name is permanent.
- What an account passed on stays when the account is revoked (rule 4).
- Only the realm's own nodes read the list of its nodes' addresses (rule 4).
- After a restore, the realm's keys stay locked until a person confirms them ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6), and nobody uses the old access rules until somebody who has the root key's file and its recovery key has looked through them. If the first node's passphrase is forgotten, a saved copy of the rules helps, which only that file and that key open (rule 14).

From 2026-12-24:

- Two running machines that say they are the same node are both stopped, until an administrator decides (rule 11).
- A node without a date that hasn't reached the founding node for 10 minutes asks public time servers (rule 7; [0088](0088-time-on-a-node-and-between-nodes.md), rule 11).

From 2026-12-31:

- Both checks of rule 1 stay, and nodes with a camera may read what they need as a QR code, in both directions. An invitation may be shown as one too, and the recovery key never (rule 1).
- A realm may have 32 nodes, and how they share the founding node's places is solved first (rule 4).
- The way back after the loss of the founding node's disk comes before the first production release (rule 14).
- Later, a realm's core services can move from node to node, and several copies of them can run (Consequences).

## Decision

1. **A person compares two fingerprints and passes on one number.** *Built at both ends, on the host.*

   | What | How long | Shown by | Given to | It stops |
   |---|---|---|---|---|
   | The node's fingerprint, which is its UUID | 32 digits, with 122 bits of a hash of its genesis key | The new node | The registry | A wrong node from joining |
   | The realm's fingerprint | 64 digits | The founding node | The new node | A false realm from catching the node |
   | The tree's key number | 1 in a realm that was never repaired, and up to 10 digits after a repair | The founding node | The new node, as the lowest that it accepts | A founding node from before a repair that still runs. It has the same fingerprint |

   - The new node is also given the realm's domain and one or more addresses. If it reaches the founding node only through a hub, it gets an invitation too: the hub, and a tunnel key for one use, which is a secret ([0102](0102-a-tunnel-to-the-realm.md), rule 8). A node that is already in the realm can get one as well, to register a new tunnel key. How people hand all this over is C76's.
   - **A node with a camera may read it as a QR code** (quick response code, a square pattern that a camera reads), in both directions. The project owner decided this on 2026-12-31: "Keep both checks, but allow nodes with a camera to accept a QR code that encodes the payload in both directions." So the new node can show its fingerprint as such a code, and the administrator's node can show what the new node needs: the realm's domain, an address, the realm's fingerprint and the key number. *Decided, not built yet, and no release is named.*
     - It takes three things that ASPIS doesn't have: code that draws a QR code as SVG, code that reads one from a camera's picture, and a camera's driver. The picture may be a stranger's, so the reader is a parser at a trust boundary, with a fuzz target ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rules 1 and 2).
     - **The checks stay the same.** A code only saves the typing, which stays for nodes without a camera.
     - **The same parts are to serve the first login's code,** which the project owner asked for on the same day ([0099](0099-the-token-profile-and-login.md), rule 17; [0094](0094-the-realm-ceremony-on-one-node.md), rule 10).
     - **An invitation may be shown as a code too,** although it has a secret: it lets one node in, and works once. **The recovery key never is** (both the project owner, 2026-12-31). Whoever has a photo of a code has the secret, also in the cloud copy of a phone's pictures. So the page that shows one is to say so, which is Claude's default.
     - *Open:* the form of what a code holds.
   - **The number isn't optional.** An old founding node has working keys and a list of revocations that doesn't name it, so it passes every other check. A node that nobody told of a repair stays with the old one for as long as that runs.
   - **The registry shows no list of nodes that wait.** Anybody could fill it, and somebody would approve from the list instead of from the node's own screen.

2. **What a node shows to get a certificate.** *Built:* the interface `aspis.ca/1` (`0x0220`), unpublished, and the check of a request in `crates/registry` (`aspis-registry`).
   - There are two methods with one request and one answer. `enroll` is for a node that has no certificate, or one that has ended or isn't accepted any more. `renew` is for a node whose certificate is in force.
   - A request has at most 32 KiB: the genesis public key; the certificate by which that key vouches for the new operational key, in the form of [0029](0029-founding-node-self-signed-certificate.md); a signing request (RFC 2986) by the new key itself; the new key's signature for this one CA; how often the node has started ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 8); up to 4 addresses, which are hints; and at most one statement of the earlier key. *Before C36 publishes the interface,* it gets room for 8 addresses, of either family, and for the public key of the node's tunnel with its kind. The new key's signature covers that key too (0102, rule 7).
   - **No field says who asks.** The identity is the hash of the genesis key. For `renew` it must also be the node at the other end of the connection.
   - **A request counts at one node's CA alone.** The new key signs a record that names the node whose CA is asked, the node that asks, and the key's own hash, with the context `aspis.asking/1`. The CA writes that record itself, with its own node's authority, and checks the signature. The node takes the CA's node from the certificate that the server showed. So whoever poses as the CA can't use what it was sent: not at the real CA, and not later, when it would look like the request of a copy (rule 11).
   - **The statement of the earlier key** is one format for two cases. It names the realm, the authority of the node whose key signs, the authority that the node has now, and the SHA3-256 of the new operational key. The *earlier* operational key signs it, with the context `aspis.succession/1`, which no other signature has. The earlier public key goes along, since the registry is to remember only hashes, and a hash checks no signature.
     - If the two authorities are the same, it proves which key the node had before. Rule 11 needs that. A key's name without a signature would prove nothing, since every peer sees a node's public key.
     - If they differ, it is the statement of succession of [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 8: which node this one was before. **It admits nobody.**
   - A request with a statement had 24,841 octets in the tests.
   - No certificate of a node carries the genesis proof. The CA keeps it.

3. **What the CA does then.** *Built, on the host:* `ca` in `crates/registry`.
   - It looks at the cheap things first: that there is a date, the genesis key's certificate, the signing request, that the request is for this CA, the statement, and that the new key wasn't used before. Then it reads in the tree whether the node was removed or stopped, and whether it is approved. Then it looks at the history of keys (rule 11).
   - **One request is under way, and four wait,** of which one at most is a stranger's. A node gets one new certificate in 30 seconds, and has 8 at most that haven't ended. **Neither limit holds up a request that doesn't prove the node's newest key,** since that may be the only sign of a copy (rule 11). Otherwise a copy could renew eight times, and the real node would hear `not_now` for a week while nobody learned why. Whatever happens, the answer comes within the 60 seconds that a node waits for it.
   - **The PDP is the last question before anything is signed** ([0020](0020-realm-certificate-authority.md), rule 6). It has to know the tree that the CA has just looked at. If it doesn't answer, the node hears `not_now`, and nothing is signed.
   - **It records first and answers second.** The certificate goes into its own store. Then it goes into the tree in one change, together with the state of a node that joins. The answer waits until that root is signed. A certificate that was signed and not recorded opens nothing, since every peer asks the tree.
   - **The store says what the tree doesn't have yet, and the tree says what counts.** What is still to be written follows from the two as they are at that moment. So a crash, a lost answer or another writer's change in between leaves nothing half done, and the registry settles such a row by itself. The store also has who wanted it, so the audit log names the node or the administrator however late that is. The lines for the log are written when a row is settled. After a crash one may be there twice, and none is missing.
   - **Without a date an approved node isn't let in,** also not by a certificate that was signed before: its approval may have ended meanwhile. The registry waits for a date.
   - **A request that comes again with the same new key gets the same certificate.** So a lost answer needs no other care. If that certificate has ended or was deleted, the key gets another one. A key that was used before is `used_key`, and the node makes another.
   - **Each certificate of a node begins later than its last one,** so two nodes agree on the newer one. It never begins after the date at which it is made.
   - No other node gets a certificate before the founding node has one of the CA that is in force ([0029](0029-founding-node-self-signed-certificate.md), rule 5). The change that brings the founding node's first one revokes the ceremony's.
   - **Until the proofs hold there is one answer, `refused`.** After them the node hears why: `not_approved`, `approval_ended`, `removed` or `suspended`. Only the holder of the genesis key gets that far, so it learns about itself alone.

4. **The registry keeps in the tree whatever counts.** *Built, on the host,* with `aspis.registry/1` (`0x0221`), unpublished.
   - A node is approved, and then active. It can be stopped and go on, and it can be removed, which is for good. Its own store has only what the tree has no field for, so a saved copy of the tree is enough to bring it back.
   - Registry and CA are one program, because a node becomes active in the same change that records its certificate.
   - **An approval names a UUID and gives it a name,** which no other node of the realm has. An approval that nobody used can be taken back, or given anew after it ended. A week after its end it is deleted, without a mark in the tree, so that the node hears `approval_ended` until then.
   - Removing a service's account, or an external principal's, ends that account and nothing else. The registry then counts and lists what it had passed on, for a node and its services too. **Removing a node ends the services that were made under its authority too,** and names the people and groups that stay. If they are more than one change holds, the node goes last, and an answer never says "nothing was changed" once some of them are gone. It never uses the marker for its whole authority, since the founding node's authority also made the first administrator.
   - It keeps the addresses that nodes gave, their tunnel keys, and only nodes of the realm may read them. *The check of who reads them comes with the program.* A node can replace its tunnel key. The registry refuses one that any other node, hub or invitation has or had, at enrollment as at a replacement (0102, rule 7). It also keeps the list of hubs, and reminds an administrator of an invitation that has ended at a hub that isn't a node (0102, rule 8).
   - **The registry removes no person.** It answers `person`, whoever asks, and leaves people to the login service ([0099](0099-the-token-profile-and-login.md), rule 23). That one alone knows who can log in, so it alone can keep the last administrator who can. Two services that each remove administrators could leave nobody, since each would check without the other. This is Claude's default, set when the two were joined. The authorization service doesn't enforce it: its role `registry` still covers all of tree 2.
   - The registry can't remove its own node, nor the services that the ceremony made.
   - If its store is lost, the tree still says who is a node and who is stopped, and each node's next request fills its row again.
   - **A system service that needs a name gets a principal under its node's authority,** one for each service. On its node it works through what the boot gave it, so no service needs a token or a certificate to start (D83). The ceremony makes those of the first node. *Open:* which method makes them for another node. None does yet.
   - 32 nodes at most, for the room in the audit log (rule 16). The project owner decided on 2026-12-31 that this stays. **But a node has at most 8 peers at once** ([0093](0093-the-secure-rpc-transport.md), rule 9), and every node needs the founding one. How more than nine nodes share its places has to be solved first. Until it is, ASPIS promises realms of at most nine nodes.

5. **Who may ask.** *Built, on the host.* A node has no token when it asks for a certificate, and it isn't active before its first one. So C36 needs two exceptions, and nothing more:
   - **A node that is only approved may be asked about for `enroll` alone.** *Built, on the host,* with the PDP's library: `aspis_policy::principals::may_ask` ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 4).
   - **A node without a token gets through the token ceiling** ([0085](0085-cedar-schemas-and-the-authzen-profile.md), rule 9) for the CA's two methods. *Built, on the host:* the ceiling says so, and the policy `nodes-certify`, which every new realm has, permits the two. An administrator can take it away.

6. **The first call.** *Built, on the host.* A node without a certificate makes one call on a connection where **only the server shows certificates.** Its ALPN name is `aspis-enroll/1`.
   - The server shows three: its own, the CA's and the root's, since the new node has only the root's hash. With the longest names the three take 22,643 octets of the 32 KiB that a handshake may have, and the signature 3,701. If they don't fit, the server says so and takes no first calls. Calls between nodes go on.
   - **The ALPN name decides whether a client's certificate is asked for.** So a client that offers two names is refused.
   - The connection has one stream with one call, on a fixed session with the one method `enroll`. It has no hello, no bind, no capability and no export. A second stream, another method or anything else ends the connection, before a worker has seen anything of it.
   - **It has the place that [0093](0093-the-secure-rpc-transport.md), rule 8 gives to strangers, and no other.** The request must be whole 10 seconds after the handshake, and all is over after 60. At most one of the four workers is busy with a stranger's request.
   - At the new node, its own network server makes the call for `node-identity`, by two methods of `aspis.rpc.peers/1` in a group of their own, `first_call`. `first_chain` gives the three certificates, and `first_call` takes the request and gives the answer. The network server checks only that the server has the key of its certificate. It judges nothing else.

7. **What the new node checks, and in which order.** *Built, on the host:* `crates/node-identity` (`aspis-node-identity`).
   1. The root's key and the domain give the fingerprint. If it isn't the one that a person gave, the node stops there. A typing mistake costs nothing.
   2. The path from the server's certificate to that root, for the purpose of a node.
   3. The dates. **Without a date it waits.** If a certificate isn't in force at the node's date, the status says `wrong_date`, since the node's clock is the likely cause. The first date comes from the other node too (`aspis-time/1`, C34b, planned). If the node hasn't reached it for 10 minutes, the five public time servers may give one, as the project owner decided on 2026-12-24 ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11). *Not built.*
   4. **Only now is the identity tied to the realm,** because `certify_node` ties it for good ([0086](0086-key-records-and-the-key-service.md), rule 10). Then the request goes out.
   5. Every part of the answer, from the fingerprint down: the list of revoked certificates (CRL), the certificate of the tree's key, whose number may not be too low, the signed root, and under it the proofs of the realm's record, of the CA's, the server's and the node's certificates, and of both nodes' records. **The realm's record names its founding node, where the registry is.** An answer that came from another node is refused, and a node that has its certificate renews it at the founding node alone. The checks of the CRL and the root are those of every replica (`aspis-tree-replica`).
   6. The certificate and all that the node trusts are stored in one change. Then the emergency key goes to the key service (rule 13).

   **What the key service makes for a request outlives a failed try, for a day at most.** Otherwise a node whose key service needs more than the 10 seconds of rule 6 would never join.

   **The key number is a person's word until an answer shows it.** The number that the last checked answer had is stored beside it. So `realm_moved` can correct one that was typed too high, and nothing takes the node below the one that was shown. A founding node takes no higher number from a person. It hears of a repair from its own authorization service.

   The founding node starts with the ceremony's certificate and the public files of its own authorization service, and renews at once.

8. **Renewal, and the change of keys.** *Built at the node, on the host.*
   - It starts from 40% to 50% of the way through the certificate's life, at a point that follows from the certificate's hash. So nodes don't come together, and half of the 7 days is left for repairs. A try that fails is repeated after 1 minute, doubling to 1 hour.
   - The key service makes the next key, which signs nothing but its own signing request. The present key signs the statement of rule 2.
   - **The old key goes on after the new certificate is there,** for as long as the realm lets a node decide from an old copy of the tree (`staleness_s`, 10 minutes unless the realm says otherwise). Until then a peer may not know the new certificate.
   - Then `switch_key` is one stored change: the next key signs, and the old one is destroyed ([0086](0086-key-records-and-the-key-service.md), rule 7). A crash at any point leaves one key that signs and a certificate for it.
   - The old certificate isn't revoked. Its key is gone, and it ends within 4.2 days, the 60% of its life that are left at the earliest renewal. The founding node's first certificate is the exception ([0029](0029-founding-node-self-signed-certificate.md), rule 5).

9. **A certificate can't be renewed on an open connection,** because RFC 9001, section 4.4 forbids it over QUIC. *Built, on the host.* So a node with a new certificate dials anew, and both ends keep the new connection. [0093](0093-the-secure-rpc-transport.md), rule 5 says how they agree. Sessions belong to the peer, so they go on.

10. **A node that comes back.** *Built, on the host. The lines in the log are the program's, which is planned.*
    - A node whose certificate has ended uses `enroll` again, with a new key. It needs no new approval until someone revokes it. Each return is to be a line in the log. It is an entry in the audit log, and a count and a date that administrators see.
    - A certificate can stop working before it ends: the tree no longer has it, or its CA was replaced. **After 3 refusals over a certificate in a row, the node uses `enroll`.** No answer at all doesn't count. One refusal can be forged by somebody on the network, or be an accident.
    - **Three can be forged too.** So after the new certificate the old key goes on as in rule 8, if its own certificate hasn't ended by its date. If the old one is refused three more times, the change of keys comes at once. Forged refusals so cost an `enroll` and a key, and no connection.
    - **A node never stops asking.** The first call is repeated after 30 seconds, doubling to 5 minutes. Its status says why the last try failed.

11. **One identity on two running nodes.** *Built, on the host:* `history` in `crates/registry`, and the CA calls it.
    - The CA remembers up to 6 keys of each node: the newest, those that were left in the last 14 days, and as many older ones as there is room for. Beside them it remembers the last 2 other keys that asked and got nothing. If a request proves the newest one, or its new key is the newest one already, it is ordinary. If it proves another one or none, the node was restored, or there is a copy. It gets its certificate and a warning. The key that was the newest until then counts as left for 14 days, and its certificate is deleted from the tree.
    - **A request by a key that was left shows that both are running.** Then both are stopped until a person decides. The project owner decided this on 2026-12-24: neither machine gets a new certificate until an administrator decides. So the rule that a node comes back by itself has this one exception.
    - **A sixth key that is left within 14 days stops the node too,** so nobody can push out the mark that shows a copy by asking often. This is Claude's default.
    - This shows a copy at the latest the second time that the real node asks after it. It doesn't show a copy that never asks for a certificate, or one that runs while the real node is off.
    - **After that a person chooses one key,** and only a request that proves the newest key counts, for good or until a person chooses again. Any other is refused, with a warning. Otherwise the other copy would come back with no key at all.
    - A machine that is refused can't keep the chosen one from its certificate by asking often, nor from being noted: each key is noted at most every 30 seconds, by itself. *A limit:* a thief who makes up new keys all the time can push the right one out of those 2 places. Then the node is removed, as after any theft.
    - **The tree says whether a node is stopped,** if the registry's store says something else. A store that was lost has forgotten the keys. Each node's memory then begins with the newest key that the tree has a certificate for, so its next renewal is ordinary. The machine that is to go on has to ask once before a person can choose its key. **A person's choice is lost with the store too.** If the machine that was shut out asks then, it gets a certificate with a warning, and the next request of the chosen one stops both again.
    - A count of starts that went back is a warning alone.
    - Going on with one of the two is for a copy whose other disk is erased. **It doesn't end a theft,** since the thief has the genesis key. Then the node is removed, takes a new identity, and is approved as a new node.

12. **A new identity by a person's word.** *Built, on the host.* `start_over` of `aspis.identity/1` has the key service mark its slot, as it does by itself when it notices a copy ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 7), and asks for a reboot. The person names the node's UUID, so a call that is meant for another machine does nothing. **The new identity asks nobody before a person says `join`,** since the first good chain of certificates ties it to a realm for good (rule 7), and the person may want another one. An identity that the key service ended by itself asks its realm again without that. `start_over` is refused while the node holds a key of a realm, so on a founding node. It is also refused while a row of the key table can't be read, with `unreadable_key`: that row may be such a key, and whoever knows better ends it first. A node never does it by itself, also not when it hears `removed`.

13. **A joining node gets the emergency key from the realm's record in the tree.** *Built, on the host: the ceremony writes the key into the record, and the node takes it from there.* So the node's trust in that key goes back to the fingerprint. It compares the record with the key service's slot at each start, and repairs the slot. This is the key to which crash copies are encrypted ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3). **So whoever has the root key's file and its recovery key can open a crash copy of every node,** and not only of the first.

14. **A saved copy of the access rules, and the repair of a realm.** *Planned, and not built yet.* The project owner decided on 2026-12-31 that the copy and the way to use it are built before the first production release, for a founding node whose disk is lost. The way back for a realm whose only administrator can't log in any more is due before the same release. That is not this copy, but the emergency way ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11; C88). A command saves a copy of the tree, encrypted to the emergency key, on the ceremony's removable disk. After the founding node's disk was lost, a session of the ceremony opens it with the root key's file and its recovery key, shows what is in it, and gives the realm a new tree key with a higher number. **Unlocking the keys of a first node that was restored belongs to this way back,** and is due before the same release (the project owner, 2026-12-31; [0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 6). Details follow when it is built.

15. **The programs.** *Planned.* What they are to run is built as libraries, `aspis-registry` and `aspis-node-identity`. `registry-server` is to run on the founding node, with the registry and the CA. `node-identity` is to run on every node.
    - `node-identity` has no private key and can't get one. It isn't part of the network server, because whoever broke into that one from outside could then replace the emergency key.
    - It serves `aspis.identity/1` (`0x0231`), which is `[local]`, unpublished, and has three groups: `watch`, `credentials` for the network server, and `control` for the person at the node.
    - Both are to be active servers, against the usual of [0051](0051-scheduling-timers-and-deadlines.md), rule 3, since each waits up to 60 seconds for others.

16. **Limits.** Each is one constant.

    | What | Value | State |
    |---|---|---|
    | A request, an answer | 32 KiB, 192 KiB | *Built* |
    | A stranger's first call | 10 s until the request is whole, 60 s in all | *Built* |
    | One answer from the CA, as the node waits for it | 60 s | *Built* |
    | Refusals over a certificate before `enroll` | 3 | *Built* |
    | Addresses of a node | 4 | *Built* |
    | Nodes of a realm | 32 | *Built* |
    | Requests at the CA | 1 under way, 4 waiting, 1 of them a stranger's | *Built* |
    | New certificates of one node | 1 in 30 s, and 8 that haven't ended. A request that doesn't prove the newest key isn't held up, and the sixth in 14 days stops the node | *Built* |
    | An approval | 1 to 7 days, and deleted 7 days after its end | *Built* |
    | Keys remembered for a node, and how long one that was left | 6, 14 days | *Built* |
    | Other keys that asked and got nothing, and how often each is noted | 2, every 30 s | *Built* |
    | A node's row in the registry's own store | 24 KiB. The longest has 20,566 octets | *Built* |

    **32 nodes is what the audit log has room for.** Measured in a realm with the real log, a certificate takes 367 octets there and 459 to 463 with its deletion after it ended. The log keeps a year. If each of 32 nodes renews as often as it may, every 2.8 days, that is 37% of the 5 MiB for usual changes, and half was the bound. A single node that asks for all that the limits allow, 8 in a week, takes 4% of it. An approval takes at most 333 octets, and a node's first certificate 3,125, since its key goes into the tree with it.

17. **Tests.**
    - *Built:* the registry and the CA in a realm that the ceremony's code founded, over the real authorization service and key service. Every call that they make fails, loses its answer, or is the last one before a crash, one at a time: while a node enrolls, renews and comes back, is stopped, chosen, approved and removed, and while the registry starts. Afterward one certificate counts or none, a next try ends well, and both logs have what was done and for whom.
    - *Built:* a model of a node, whose key service is the real one, loses, repeats or breaks off every call and starts again after each. It joins, renews, lapses, comes back, and takes a new identity, at that same registry. Two machines with one identity run there until an administrator chooses. Two whole engines make first calls and change certificates over a network that loses, delays and repeats packets, 200 seeded runs of each for a change and more at night. In one test, nodes join and renew through both engines with the real handshake, at the real registry. A test of the heap holds a first call beside every other limit ([0093](0093-the-secure-rpc-transport.md), rule 9).
    - *Built:* the fuzz target `ca-request`, for requests, statements, a server's certificates and answers. `quic-handshake` and `rpc-peer` have a stranger who makes a first call.
    - *Built:* every order of six requests by a node and a dishonest copy of it, 46,656 of them, against a second table that was written from rule 11. Once the real node asked twice after the copy, no order had left both running.
    - *Owed:* each target's CPU-hour and coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5).
    - *Planned:* all of it in QEMU, with a second node.

**How a node joins,** once the programs are there. Only step 5 isn't built on the host yet:

```mermaid
---
config:
  sequence:
    messageAlign: left
    boxMargin: 16
---
sequenceDiagram
    autonumber
    participant A as Administrator
    participant N as New node
    participant S as Founding node's<br/>network server
    participant R as Registry<br/>and CA
    participant P as PDP
    participant T as Authorization<br/>service
    N-->>A: shows its UUID
    A->>R: approve this UUID,<br/>with a name
    R->>T: principal,<br/>state admitted
    A->>N: domain, address,<br/>fingerprint, key number
    N->>S: aspis-time/1: the date
    N->>S: aspis-enroll/1: a handshake
    S-->>N: certificates of the server,<br/>the CA and the root
    Note over N: Root and domain give<br/>the fingerprint. Then<br/>the path and the dates.
    Note over N: Only now is the identity<br/>tied to the realm.
    N->>R: enroll: genesis key, its certificate<br/>for the new key, signing request
    R->>R: proofs, approval,<br/>removal
    R->>P: may this node<br/>have it?
    P-->>R: permit
    R->>T: active, and the<br/>certificate
    T-->>R: signed root
    R-->>N: certificate, what to trust,<br/>proofs from the tree
    Note over N: Checks every part from<br/>the fingerprint down,<br/>then stores it.
```

## Consequences

- **D81, D82 and D83 are answered in part:** the proofs, the CA's interface, the first call, what a node trusts, how a system service is named, how it gets back, and the registry. What is left is the programs, and the repair.
- **An administrator compares two things and not one.** Nothing less stops both a wrong node and a false realm, unless the network is trusted.
- **A new node may have to wait.** A stranger can keep the one open place busy, for as long as they like. Known nodes go on.
- **A node that was removed can pose as the founding node to a new one,** until its certificate ends. It can refuse, or give an old tree. It can't issue a certificate, so the new node doesn't join, or joins rightly.
- **A member can't be stored in the founding node's place.** A joining node takes whoever showed the certificates for the founding node, and stores that. A member that passes the request on gets nothing, since the request is for its own node's CA (rule 2), and the realm's record names the founding node.
- **The founding node should have a fixed address.** One made from its disk changes with a new disk, and then a person has to tell every other node the new one.
- **Two certificates with the same dates are told apart by their serial numbers.** If the new one has the lower number, connections go on with the old one until it ends. So the CA gives each certificate a later first date than the last one's.
- **[0020](0020-realm-certificate-authority.md), rules 3 and 6 get their two exceptions.** With this record changed [0084](0084-the-authorization-trees-format.md), rule 9, [0086](0086-key-records-and-the-key-service.md), rules 3, 7, 8 and 11, [0087](0087-restores-copies-and-a-nodes-new-authority.md), rules 6 and 8, [0093](0093-the-secure-rpc-transport.md), rules 5, 6 and 8, and [0098](0098-encrypted-copies-of-crashed-servers.md), rule 3. What the registry, the policies and the programs need of other records changes with them.
- **A realm's core services are to become movable, and to have more than one copy.** The project owner asked for this on 2026-12-31, for a later date: administrators can move core services from node to node, and several copies of them can run on different nodes of one realm. In their words: "This is akin to Active Directory's multimaster directory synchronization, and domain RID and SID masters, as well as multiple time servers, etc." (RID is a relative identifier, and SID a security identifier.) *A requirement, with no release and no design yet* ([0016](0016-authorization-sparse-merkle-tree.md), rule 9; [D69](../design/design-backlog.md#m4-a-founding-node-with-an-identity)). Until then the registry and the CA run on the founding node, and one authorization service is enough for the first production release ([0091](0091-the-authorization-service-and-signed-roots.md)). The record that designs it has to say which services move by an administrator's word, which can have several copies, and what must have one holder at a time.
- **Still open:** replacing a CA's key while the old one works; and how a node learns of a repair that nobody told it of.

## References

- [RFC 5280, Internet X.509 Public Key Infrastructure Certificate and CRL Profile](https://www.rfc-editor.org/info/rfc5280)
- [RFC 2986, PKCS #10: Certification Request Syntax Specification](https://www.rfc-editor.org/info/rfc2986)
- [RFC 9001, Using TLS to Secure QUIC](https://www.rfc-editor.org/info/rfc9001), section 4.4
- [RFC 9846, TLS 1.3](https://www.rfc-editor.org/info/rfc9846), which has a server's certificate alone as the ordinary case
- [Key flows: first boot](../design/key-flows.md#2-first-boot-genesis-identity-and-enrollment)
- [The CA note](../design/realm-certificate-authority.md), sections 6 and 8
