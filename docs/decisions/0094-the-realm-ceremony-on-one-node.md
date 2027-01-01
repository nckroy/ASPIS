<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0094. The realm ceremony on one node

- **Status:** Accepted
- **Date:** 2026-12-26, updated 2027-01-02

## Context

A realm begins with a ceremony on its first node ([0029](0029-founding-node-self-signed-certificate.md); [0021](0021-entropy-before-keys.md), rule 6). It makes the realm's keys and first certificates, the first authorization tree, and the first person's way in. Those records say what a ceremony has to bring about. They leave open how a person holds one, in which order things become durable, and how a secret gets from the node to the person.

What was there before this record:

- **The keys.** The key service makes the realm's keys and holds the root key for one session ([0086](0086-key-records-and-the-key-service.md), rules 7 and 11). The root key's file opens only with a recovery key of 32 random octets.
- **The commit.** The authorization service takes a whole first tree in one call, `found`, and signs its first root ([0091](0091-the-authorization-service-and-signed-roots.md), rule 5).
- **No console.** A node has no program yet that a person can answer. It has a log, and disks.
- **No enterprise number.** ASPIS has none of its own, so no production build can make a realm's certificates ([0083](0083-the-certificate-profile-and-its-library.md), rule 9).

**What the project owner decided** on 2026-12-22, from options that Claude offered, as far as it touches a ceremony:

- The root key is an encrypted file on removable media, with a long random recovery key that is shown once.
- The first administrator is one named person.
- The realm's name is permanent. A new name means a new realm.
- The first node takes its time from secured public servers, with a person as the backup.
- After a restore the old access rules aren't used until somebody with the root key's file and its recovery key has looked through them.
- A node that is cut off may grant new access for 10 minutes, and the contents of access records are kept for a year. Each realm can change both.

**On 2026-12-31 they accepted this record, and decided:**

- What the root key signed can be renewed before the first production release (rule 10).
- A saved copy of the access rules, and a way to go on with it when the first node's disk is lost, work before that release too (rule 10).
- Real machines found a realm on their own screen. The command on the Mac is for nodes in QEMU, and is enough for the first beta. A machine without a screen can't be a realm's first node (rules 8 and 10).
- The outside review also covers the root key's file and the hand-over. It is due before ASPIS SR 1.0, and the beta doesn't wait for it (Consequences).
- The recovery key is never shown as a QR code, and the first login's code may be (rule 10).
- Unlocking the keys of a restored first node is due before the first production release (rule 10).
- A founding says which public time servers a node asks, and how to turn that off (rule 3).

**Everything else in this record is Claude's default:** the questions, the places on the disk, the hand-over, the order, the command, and every number and text.

The choices, for the defaults that shape the others:

- **How answers reach a node whose ID nobody knows yet.** (a) Two boots: the node writes its questions down, and the answers are there at the next start. (b) One boot, in which the Mac writes the answers into the second disk's file while the node waits. (b) is chosen: one passphrase and one start, and the rule stays that an answer repeats the node's own facts. A test showed that a guest sees what the host writes into a raw disk file that QEMU has open.
- **How the recovery key gets to the person.** (a) In the log. (b) In the open on the removable disk. (c) Encrypted to a key that the person's program made for this one founding. (c) is chosen. A log is kept, and what was once on a disk in the open can be found there later.
- **When the first person's login becomes durable.** (a) After the realm. (b) Before it. (b) is chosen: with (a) a loss of power could leave a realm that nobody can log in to.

## Decision

1. **A program holds the ceremony, and it is in one image alone.**
   - `programs/ceremony` runs the ceremony. All that it decides is in the library `crates/ceremony`, which tests on the host run on a modeled node.
   - The boot manifest has it as `founding`, in the image that `cargo xtask found` boots. It runs once, and isn't started again by itself. No other image has it, so a node that runs every day has no program with these rights.
   - Its rights are: to make and to certify the node's keys, and to use the realm's root key; to sign with the keys of the RPC CA and the HTTPS CA; to call `found`, and to read the tree; to read the date and to confirm it; to store one object as the realm's provider; to take sequence numbers; to draw entropy; and to read and write the second disk.
   - It is `never_debug`: nobody may attach a debugger to it, and nothing keeps a copy of its memory when it crashes ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 1).
   - Its heap clears each block that it frees. Its stack is cleared after each step.

2. **The person and the node talk over a second disk, and the node's log.** The disk is the removable medium that keeps the root key's file. The program knows it by its serial number. It has four areas, each at a fixed place. An area begins with a mark, a format number, its length and its SHA3-256 hash, and it is read whole or not at all.

   | Area | Who writes it | What it holds |
   |---|---|---|
   | Answers | The person's program | The answers to the questions, and the public key of rule 5 |
   | Root key | The node | The realm's root key, encrypted under the recovery key |
   | Hand-over | The node | The recovery key and the first administrator's code, encrypted (rule 5) |
   | Results | The node | The realm's certificates and its first revocation list, two requests of the CAs, and what the realm is |

   Their records are in `aspis.ceremony.record`. **No area ever holds the recovery key in the open.** `cargo xtask check-production` refuses the mark of an earlier design that did.

3. **The node asks, and changes nothing before each question is answered.** Its questions are in the log. Each has a number and the facts that it is about, such as the node's ID.

   | Number | Question |
   |---|---|
   | 1 | Shall a realm be founded, or its revocation list be renewed? |
   | 2 | What is the realm called? The name is given twice, and is permanent |
   | 3 | Is this the time? With the earliest and the latest time that the person vouches for, at most an hour apart |
   | 4 | Who is the first administrator? One named person |
   | 5 | Under which number are the realm's policies? Only the number for documentation can be taken, so the realm is a test realm for good |
   | 6 | May the keys be destroyed that an earlier attempt left on this node? |
   | 7 | May the root key's file and the hand-over on this disk be replaced? |
   | 8 | Did this node ever have a realm? (rule 9) |

   - Questions 6 to 8 are asked only where there is something to ask about.
   - **An answer counts only if it repeats the question's facts octet for octet.** So an answer for one node, or for one state of a disk, is worth nothing for another.
   - Questions 4 and 5 name the realm, so they come in a second round. The program waits up to 10 minutes for the answers to each round, for 16 rounds at most.
   - The time comes from the person. The library can also wait up to 5 minutes for public time servers first ([0088](0088-time-on-a-node-and-between-nodes.md), rule 11). The program has that switched off: a founding on QEMU has no need of a network.
   - **A founding has to say who is asked for the date later on:** a production node asks five public time servers by default, and `root.network-time.servers=none` turns that off (the project owner's decision of 2026-12-31; [0088](0088-time-on-a-node-and-between-nodes.md), rule 11). *Decided, not built.*

4. **What becomes durable, and in which order.** Each line is on the disk before the next begins.
   1. The clock is confirmed, and keys that were left over are destroyed.
   2. The node's key service makes five keys: those of the RPC CA and the HTTPS CA, the one that signs the tree, the one that signs tokens, and the one for login sessions. It makes the realm's root key, which stays in memory, and the realm's emergency key ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 3).
   3. The root signs its own certificate and the first revocation list. It also signs the certificates of both CAs and of the tree's key, each from a request that the key service made.
   4. **The root key's file and the hand-over go to the second disk.** The program reads both back, compares them with what it wrote, and has the key service open the file with the recovery key. Only then is the root key erased from the node's memory. If this fails three times, the ceremony ends, and there is no realm.
   5. The node's own certificate is stored, with the realm's name and the emergency key's public half.
   6. The first administrator's login is stored: an object of the realm's provider ([0099](0099-the-token-profile-and-login.md), rule 22), with nothing but the hash of the first code.
   7. The program looks at everything once more, both areas among them.
   8. **The first tree is handed in, and the realm exists.**
   9. The results are written. A program that starts later writes them again if they are missing.

   Before the eighth line there is no realm, however the ceremony ends. After it there is a whole one. The keys and files of an attempt that didn't get so far are named by questions 6 and 7 the next time.

5. **The hand-over goes to a key of this one founding.**
   - The person's program makes a key pair of X-Wing, which joins ML-KEM-768 with X25519. Only the public key leaves it, in the answers. The private one is never stored.
   - The node encrypts 48 octets to it: the recovery key and the first administrator's code. The content is encrypted with ChaCha20-Poly1305, under a key derived from X-Wing's shared secret with SHA3-256. The realm, the node, the root key's file and the public key all go into that derivation, so a hand-over opens beside its own file only.
   - X-Wing is an Internet-Draft (`draft-connolly-cfrg-xwing-kem-11`, 23 September 2026). So the record has a format number.
   - **It doesn't prove who made it.** Anybody who has the public key can write such a record. So the node logs the first 16 octets of the public key's hash, and the person's program compares them, the realm, the node and the root key's file before it shows anything. Somebody who can change both the log and the disk during a founding could still replace it. That person has the Mac's files already.

6. **What the first tree holds.** It has 81 changes, of the 96 that the authorization service takes at once.
   - The realm's own record: its name, how long a node that is cut off may grant new access (600 seconds), how long the contents of access records are kept (365 days), the emergency key, and the founding node.
   - The principals: the founding node, the first administrator, the authorization service, the workload registry and dm. The group `administrators` has one member.
   - The realm's issuers, four certificates (both CAs', the tree key's and the founding node's), and the first token key.
   - 53 fragments of Cedar schemas, and the twelve policies of [0092](0092-the-node-pdp-and-the-policy-service.md), rule 11.
   - The revocation list lasts 366 days, and the node's certificate 7 days. **Nothing on a node renews either yet** (rule 10; [0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 8 for the node's certificate).

7. **A second founding is refused.** A node with a realm says which one it is, that nothing of it was changed, and asks what is to be done. The answer "found" isn't taken there. The person's file and the hand-over on a disk stay as they are.

8. **`cargo xtask found` is the person's side for a node in QEMU.**
   - It founds a realm in a test build, on a new disk for QEMU. It takes no realm's name or secret from the command line, and it refuses to start where there is no terminal, or one that can't hide what was shown. It tries that out: it goes to the terminal's second screen and back, and asks where the cursor is. GNU screen fails that unless `altscreen on` is set, and the secrets would stay above the prompt there.
   - It asks for the realm's name, the first administrator's, whether the Mac's clock is right, and a passphrase for the node's disk ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). It starts when the word `found` is typed. It then boots the node once and answers its questions.
   - **It shows the recovery key and the first code once,** on the terminal's second screen, which goes away again. The recovery key is 64 hexadecimal digits in 8 groups, and the code 32. The person types both back, without seeing what they type, in at most five tries for each. The node keeps the code's hash alone, so a digit that was copied wrong would otherwise be a realm that nobody can ever log in to. What a terminal program keeps by itself can't be cleared from there, and the command says so.
   - **The names of the two files come last.** Until then they end in `.founding`. Once both secrets were typed back, the hand-over is overwritten with zeros, the image gets the system without the ceremony, and both files get their names, the node's disk last. Whatever fails before that leaves no file and so no realm, and so does a person who stops, with Control-C or by closing the window. Nobody has to be there for these last steps: a window that is closed then changes nothing.
   - If the Mac itself stops, or somebody kills the program, files that end in `.founding` are left. They are no realm, and the next founding with that name deletes them. **There is one exception:** if the root key's disk has its name already, only the node's disk lacks its own. That realm is whole. The next `found` says so, changes nothing, and gives the command that names the disk.
   - One founding runs at a time in a copy of the repository. It has its own copies of both images from its start on, so that no other command changes what goes onto the disk at the end.
   - It makes real keys, never the committed test keys, whose private halves everybody has.
   - It never touches a file that is there already under one of the two names.

9. **The question about an earlier realm has a cost.** A node whose volume was restored or copied without its realm can't always tell whether there was one ([0091](0091-the-authorization-service-and-signed-roots.md), rule 6). Then the ceremony asks. A wrong "no" doesn't endanger another realm. But the old tree stays on the volume unread, up to 49 MiB of it, for good, and the keys that the ceremony destroys may have been that realm's. The question says so.

10. **What isn't built.**
    - **Renewing what the root key signed.** The project owner decided on 2026-12-31 that all of this can be renewed before the first production release:

      | What | It ends after | What happens then |
      |---|---|---|
      | The root's revocation list | 366 days | Nodes that know it go on. A node that is new to the realm refuses it, and can't join |
      | The tree key's certificate | 3 years | The same |
      | The certificates of the RPC CA and the HTTPS CA | 3 years | Calls between nodes stop, and servers in the realm's domain have no valid certificate |

      The root's own certificate lasts 20 years, and can wait. No part of the three certificates' renewal is built.
    - **For the revocation list the library is there,** and the host tests show it. The program refuses, with "This build can't renew the revocation list yet. Nothing was changed." The recovery key would have to go from the person to the node, and rule 5 only goes the other way. A new list is meant to come every 11 months (Claude's default).
    - **A saved copy of the access rules.** Only the root key's file and its recovery key together open it. With it a person looks through the old rights and goes on with the realm after the first node's disk was lost or its passphrase forgotten. The project owner wants the copy and the way to use it before the first production release. Changes since the last copy and login passphrases don't come back. The design is C36's ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 14). Until then a lost first disk ends the realm.
    - **The way back for a realm's only administrator** who has forgotten their passphrase, due before the same release. It is the emergency way ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11; C88).
    - **What a person sees after a restore.** Nobody is shown the old tree yet before it is taken over, and no command unlocks the keys of a restored node. So a copy of a founded node's disk that is started as another disk is no working backup today. One that is written back to its own disk isn't noticed ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 1): there the realm goes on with its old rights. The project owner decided on 2026-12-31 that unlocking the keys of a restored first node belongs to the way back, so it is due before the first production release too.
    - **A node with a screen of its own.** Rule 8 is for QEMU on a Mac. A real machine asks the questions on its own screen and shows both secrets there, once (C88). The project owner decided on 2026-12-31 that this page has to exist before a release for real machines. How it looks is open.
    - **The first login's code as a QR code** (quick response code, a square pattern that a camera reads). The project owner asked on 2026-12-31 that the code is also shown in this form, and that a node with a camera reads it back, so that nobody has to type it. *Wanted for later, and no release is named.* Typing stays ([0099](0099-the-token-profile-and-login.md), rule 17). **The recovery key never gets a QR code** (the project owner, the same day). With the root key's file it gives control over the whole realm, for as long as that file is good, and whoever has a photo of such a code has the secret.
    - **The realm's fingerprint.** It is in the founding's log. The command doesn't show it, though whoever brings a second node into the realm has to give it to that node ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 1).
    - **The certificate policy as a text.** The certificates name the realm's policy by its number. The document that says what it promises ([0020](0020-realm-certificate-authority.md), rule 8) isn't written.

11. **A production build refuses.** It says that it can't found a realm, since ASPIS has no enterprise number of its own, and that nothing was changed. The project owner has applied for the number. Two more things are missing beside it: a way for the ceremony to turn the node off, where `found` uses the test builds' boot monitor, and a person's side that founds a realm with a production image, since `found` takes test builds alone. The first beta needs all three, as a node of it can found a realm ([0101](0101-versions-their-names-and-releases.md)). For it the command on the Mac is enough, with nodes in QEMU.

12. **How it is tested.**
    - On the host the whole run is tested on a modeled node, with the real logic of the key service and the authorization service, and a crash at each call.
    - In QEMU, `ceremony-found` runs every night. It founds a realm with `found`'s own code, starts the everyday image on the disk, finds the same realm, and looks for both secrets in each file of the run and in every log. The night has six more rows ([0036](0036-qemu-configuration-and-test-builds.md), rule 5).
    - `tools/first-login` tries the first code on the host, with the provider's own library, on what the founding left on the disk. The code is good once.

## Consequences

- **A realm can be founded on a development machine,** by a person at a terminal. It is a realm for trials: its policies are under the number for documentation, and that can't be changed later.
- **Nobody can log in to it yet.** The image that `found` starts afterwards has no provider ([0099](0099-the-token-profile-and-login.md)) and no login. The code stays good until it is used. **People do log in to a realm of this ceremony in other test images:** `cargo xtask run --window --login` founds one and shows its login, with keys that everybody can have, and the boot tests named `login-window` do the same.
- **Three things have to be kept:** the passphrase of the node's disk, the recovery key, and the disk with the root key's file. The last two are useless without each other, and together they open the realm's root. They belong in two places, neither of them the node. [Founding a realm](../design/founding-a-realm.md) is for the person who does it.
- **What the ceremony costs,** measured on the development Mac, on QEMU with 4 cores: about 100 seconds with test keys. With real keys it was run once, by a script in place of a person: 284 seconds, of which 193 went to making the keys. How long the search for primes takes varies.
- **No person has founded a realm yet.** The fuzzing campaigns for the ceremony's records are owed, and CI hasn't run the nightly rows.
- **Nobody outside ASPIS has reviewed the hand-over, or the seal of the root key's file.** Both use reviewed algorithms in a construction of ASPIS's own. The project owner decided on 2026-12-31 that somebody outside ASPIS reviews both before ASPIS SR 1.0, together with the seal of the key service's record ([0069](0069-cryptography-libraries.md), rule 3) and the encryption of crashed servers' copies. The beta doesn't wait for that, and its notes say so plainly. Nobody has been asked yet.
- **Losing power is safe.** 976 losses of power, at 325 writes of a founding, left no realm or a whole one each time.
- **Still to be built:** what rule 10 lists, the production build's way (rule 11), and how a node other than the first is brought in, which is [0095](0095-admission-enrollment-and-the-rpc-ca.md)'s.

## References

- [0020](0020-realm-certificate-authority.md), the realm's certificate authorities; [0021](0021-entropy-before-keys.md), rule 6, what a ceremony makes; [0029](0029-founding-node-self-signed-certificate.md), the founding node's certificate and the first tree
- [0083](0083-the-certificate-profile-and-its-library.md), the certificates; [0084](0084-the-authorization-trees-format.md), the tree's records
- [0086](0086-key-records-and-the-key-service.md), rules 7, 11 and 16, the keys; [0091](0091-the-authorization-service-and-signed-roots.md), rules 5 and 6, `found` and `settle`
- [0092](0092-the-node-pdp-and-the-policy-service.md), rule 11, the policies that ship; [0099](0099-the-token-profile-and-login.md), rules 17 and 22, the first code and the provider's object
- [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), the disk's passphrase; [0098](0098-encrypted-copies-of-crashed-servers.md), rule 3, the emergency key
- [Key flows](../design/key-flows.md#3-realm-creation-ceremony), flow 3, the ceremony as a diagram
- `draft-connolly-cfrg-xwing-kem-11`, "X-Wing: general-purpose hybrid post-quantum KEM", an Internet-Draft of 23 September 2026
