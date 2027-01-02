<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0098. Encrypted copies of crashed servers' memory

- **Status:** Accepted
- **Date:** 2026-12-23, updated 2027-01-01

## Context

When a server of the node crashes, its memory is the best evidence of why. [0061](0061-debugging.md), rule 5 describes crash dumps of user processes: a policy decision allows one, and it is stored as an object. Neither works for the node's own servers. The policy decision point or the storage server may be what crashed. And a server's memory holds secrets, so its copy must not lie on a disk in plain form.

**What the project owner decided,** on 2026-12-22 where no other day is given:

- Production nodes save these copies in M4.
- They are encrypted, and can be opened in the administrator's way and in the emergency way.
- All servers are copied, the entropy, root and network servers too, **but never the key service** (2026-12-26, and again on 2026-12-31).
- **The programs through which people's passphrases go are copied, but not while they hold one** (2026-12-31): the keyboard's driver, Display SVG, which draws the screen, dm, the window manager, the shell and the login service. The text in windows may be in a copy, which the project owner was told.
- A copy of the storage server is made like the others and opens in both ways, although it may open the whole disk.
- A copy is erased after 30 days, and a person can erase it sooner. **30 days are the start value, and any administrator of the realm can set another number** (2026-12-31).
- **A copy of the storage server goes after 30 days at the latest,** whatever the administrators set (2026-12-31).
- **There is room for 64 copies** on a disk of 16 GB or more, which is fixed when the disk is set up (2026-12-31).
- The place on the disk that is set aside for them is called *eschatology* (2026-12-31).
- The outside review also covers how these copies are encrypted. It is due before ASPIS SR 1.0, and not before the beta (2026-12-31).

**Everything else here is Claude's default.** Claude drafted this record, and the project owner accepted it on 2026-12-31.

**This record says of each rule whether it is built, planned or open.** What is built runs on the host: the format, `crates/crash-copy` (`aspis-crash-copy`), and a tool that lists, opens and erases copies. Test images also make the emergency key on a node, when a realm is founded there ([0094](0094-the-realm-ceremony-on-one-node.md)). **No node makes a copy yet.** Two questions that rules 9 and 10 rest on were put to the test kernel in QEMU, and answered.

**The store on the disk is encrypted** ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10), under a key that the same passphrase opens. The boot stub asks for it at each start of a node with a storage server ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). `cargo xtask erase-node` erases what a node stored.

**Terms.** A **copy** is what other systems call a core dump. The **copier** is the program that makes copies. A **place** is the room for one copy. **Eschatology** is the partition of a node's disk that is set aside for the copies. The **unlock key** is what Argon2id makes from the node's passphrase and a salt. The **root key's file** and its **recovery key** are what a realm's founder keeps ([0086](0086-key-records-and-the-key-service.md), rule 11). ELF is the Executable and Linkable Format, the form of programs and core files. GPT is the GUID partition table. A KEM, a key encapsulation mechanism, sends a fresh key to the holder of a private key.

## Decision

1. **Which crashes are copied.** *Planned.*
   - The root server asks for a copy when a server ends in a way that counts against it ([0082](0082-supervision-of-system-servers.md), rule 1): a fault, a hang, an exit that wasn't wished, or a start that never got ready. A wished stop, a shutdown, and a client that ends with its manager make none. Nobody has to switch it on.
   - A server is copied twice in one boot at most.
   - **The key service is never copied** (the project owner). It can hold the node's private keys, the key of the genesis slot and, during a session, the realm's root key.
   - **The keyboard's driver, Display SVG, dm, the shell and the login service aren't copied while they hold a passphrase** (the project owner). Otherwise they are, with the text in the windows. *Decided, neither designed nor built.* Each of them has to mark that moment, and C85 designs how, before the first copy on any node. A crash can come with a wrong mark. So it has to be on the safe side: where it isn't certain that no passphrase is held, no copy is made.
   - **The ceremony program and the driver of the ceremony's disk are never copied either,** since they hold the root key's file and its recovery key. That is Claude's default.
   - The log says each time that no copy was made for one of these reasons.
   - **The boot manifest's mark `never_debug` doesn't decide who is copied.** It forbids a debugger and a dump in the open, and clears an entry's memory at a shutdown. Servers that are to be copied have it too ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). *Built:* the ceremony's two entries and the key service have it. *Open, for C85:* how the root server is told which entries are never copied.
2. **A program of its own makes them.** *Planned.*
   - The copier starts early, serves nobody, and borrows no memory while it copies. So it works when the memory server, the entropy service or storage is what crashed.
   - The root server keeps the ended server's job, and gives the copier read-only capabilities to its address space and threads. The copier can't write, resume, map or debug anything with them. No policy decision is asked for.
   - **A crashed shell's job is the process manager's, and not the root server's** (C49a; [0113](0113-the-process-manager-and-a-logins-programs.md), rule 15, proposed). Today the process manager ends it, and the memory is cleared. With the copier it has to keep the job and hand it to the root server, which passes it on, to read only. The process manager gets no session with the copier. *Planned, for C85,* with two questions: how long a program's memory may be kept while the next one waits for its room, and what becomes of a copy when somebody logs out meanwhile.
   - The root server waits for a copy for 30 seconds at most, times the deadline scale, and then restarts the server or the node.
3. **Two key pairs, and either one opens a copy.** The running node has neither private key, so nothing on it can read a copy back.
   - **The administrator's.** *Built, as a library.* Its private key is SHA3-256 of the label `aspis-crash1-adm` and the unlock key. `aspis-seal` derives it. A copy carries the salt and the cost, so whoever knows the passphrase can work the key out again. *Planned:* the boot stub makes the public key at each start and hands it to the copier alone, since a reader could test guesses of the passphrase with it.
   - **The emergency key.** *Built* (`crates/keys`, `crates/ceremony`), on the host and in test images. Its private key is 32 random octets of its own, drawn with the root key from fresh physical entropy, and kept in the root key's file: one plaintext with the root key, under the same recovery key and one tag. The root key itself is used for nothing here ([0020](0020-realm-certificate-authority.md), rule 1).
     - *Its way to the node.* The key service puts the public key into the node's genesis slot, in the same write as the realm, when the ceremony has it certify the node ([0086](0086-key-records-and-the-key-service.md), rule 10). Before the realm's first write, the ceremony compares the SHA3-256 of the key in the slot with that of the key that it saved. If they differ, there is no realm. A new identity keeps the key ([0087](0087-restores-copies-and-a-nodes-new-authority.md), rule 5), but not in another realm: that realm's crash copies must not open for the first one's founder.
     - *A node that joins a realm* takes the key from the realm's record in the authorization tree, after it has checked the proof of that record, and compares the two at each start ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 13). The ceremony's side is built in test images, and the other one on the host. The ceremony writes the key into the record, after it has compared it with the digest that the key service gave.
     - *Planned:* the boot stub hands it to the copier at each start. So it counts from the node's next start, and the ceremony's last line says so. A node that is never started again after its founding has copies for the passphrase alone.
     - **What protects the key in the slot is the tag of the store's root record,** which covers the slot under the disk's key ([object store, The root record](../design/object-store.md#the-root-record)). So somebody who writes the raw disk can't put a public key of their own there and read later copies. The slot's own seal covers the key too ([0086](0086-key-records-and-the-key-service.md), rule 6), but the stub never opens the slot, so it can't go by that. Everybody who has the disk can read the key, and it is public. *Planned:* the stub reads it only from a root record whose tag it has checked with the disk's key. That must come before a node hands the key to a copier.
   - **A copy opens with the passphrase that was in force when it was made.** A new passphrase doesn't protect an old copy.
4. **How a copy is encrypted.** *Built.*
   - Each public key gets the copy's key by X-Wing, a KEM of ML-KEM-768 and X25519 ([0003](0003-hybrid-post-quantum-cryptography.md), rule 1; [0069](0069-cryptography-libraries.md), rule 2). **X-Wing isn't a standard.** It is an Internet-Draft, `draft-connolly-cfrg-xwing-kem-11` of 23 September 2026. The head names the method, so another can come beside it.
   - The body is ChaCha20-Poly1305 in pieces of 65,536 octets. Each nonce holds the piece's number and whether it is the last, so no piece can be moved, dropped, doubled or added.
   - All of a copy's secrets come from 32 random octets of the entropy service, and also from the server's name, its run, the copy's number and the clock's count. The octets are drawn before anything crashes, and are used once.
   - **A virtual machine's saved state that is started twice** has the same octets in both machines. *Planned:* the copier draws anew once the entropy service has reseeded, within about a minute. The other inputs keep the keys apart until then. **What is left:** both machines crash the same run of the same server at the same tick of the clock, or the entropy service gives nothing new. Whoever has both disks then learns how the two memories differ.
   - The octets of all this are in the documentation of `crates/crash-copy/src/lib.rs`, and golden copies are committed beside it.
5. **The head.** *Built.*
   - It is the type `crash_head` of `aspis.crash.record` (`0x022f`), in one page of 4,096 octets with a SHA3-256 at its end.
   - **It can be read without a key:** the server's name and run, how it ended, when, how large it is, what was left out, and the digests of the server's program and of the initial image. The choice of a place and the list need them. The address of a fault is inside only.
   - The tag of a key's entry covers every other field of the head, but for the other key's encrypted entry. So whoever changes that one takes the copy away from the other key alone.
   - Behind the head, the page has the copy's number on the disk (rule 7). No tag covers it, since the copy is encrypted before it has one.
   - A new field is a new format. A reader looks at the format first, and leaves one that it doesn't know alone.
6. **What is inside.** *Built.*
   - An ELF core file, as `aspis-core-dump` writes it: every thread's registers, the mappings, and the resident memory. LLDB and GDB read it unchanged. It has 127 pieces at most, 8,323,072 octets. If a server has more, the copy says what is missing.
   - After each copy the library overwrites its buffers, its keys, the random octets and 160 KiB of the stack below it, whether the copy was made or not.
   - **Pages that only one server may read** stay out: the kernel refuses a debugger's read of them. That isn't a promise about the keys on them, since registers and stacks can hold the same keys.
7. **Copies lie in eschatology.** *The logic is built, and a large enough disk image has the partition. No node uses it yet.*
   - It is a partition of its own, with a type GUID of its own (`Guid::ASPIS_ESCHATOLOGY` in `aspis-gpt`), outside the encrypted store. So a copy can be written while storage is dead, and read when the store can't be opened. It has 1 to 64 places of 8 MiB, behind 1 MiB for its own head. So no crash can fill the disk.
   - **How many places it has is fixed when a disk is set up,** and can't be changed later without erasing the disk. `cargo xtask image` goes by the size of the whole image ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 6). An installer has to take the same numbers.

     | The disk | Places | Eschatology |
     |---|---|---|
     | 15,000,000,000 octets or more, as one has that is sold as 16 GB | 64 | 513 MiB |
     | 1 GiB or more | 16 | 129 MiB |
     | Smaller | None, so no copies | There is none |

     The 64 places are the project owner's decision. The other numbers are Claude's defaults.
   - **Its own head says for how many days copies are kept,** the last number that the node was told, and since when a copy of the storage server without a true date is known. It is one page that is kept twice. Each change goes to both, one after the other, so a cut leaves one of them whole. **A number of days counts only if both pages have it.** If one page was damaged, the other may have a number that somebody has raised since, and copies erased by that can't come back. So then no number is known until the node tells it again, at the next start at the latest, and until then only the storage server's 30 days hold. *That it takes both is Claude's default.*
   - A copy takes the first of these: the older of the server's own two; an empty place, or one with a damaged head; the oldest copy of a server that has two; the oldest of all. So a server never has more than two.
   - **Which copy is older is told by a number that the disk gives,** when a copy is written to it: one more than the newest copy's there. All copies go through the region, one after the other, so they are written in the order of their age. The copy's own sequence number, in the head, can't tell it: a copy that was made while the disk was away has the number 1. It only goes into the copy's keys.
   - The numbers go around: after 2^64 - 1 comes 0, and the newest copy is the one with the widest gap behind it. So whoever writes to the disk once, with whatever numbers, can't make each new copy take the place of the last one for good.
   - The place's old head is cleared first, then the body is written, and the head comes last. A cut at any moment leaves no head on a body that isn't whole.
   - **A copy is erased, with zeros over its whole place, when it is as old as the realm's administrators set,** by a trusted clock: 30 days to begin with, and from 7 to 3,650 ([0112](0112-settings-of-a-realm-and-of-a-node.md)). Without a number nothing is erased for its age, but for the storage server's copies. *Built in the library, and so is the setting's record. Nothing tells a node's partition the number yet.*
   - **A copy of the storage server goes after 30 days at the latest,** or sooner if fewer days are set (rule 11 says why). This holds without any number too. If such a copy has no time of its own, or one in the future, it counts from the day on which a node with a trusted clock first saw it. *Built in the library.*
   - **More time brings no more room.** One server has two places at most, and the partition never grows. So an old copy still makes way for a new one, as above, however long it was to be kept. The time is the longest, and no promise.
   - **Kept for longer than the time that is set** are another server's copy without a time or with one in the future, and every copy of a later format, which an older system can't read. They go when another copy takes their place, or when a person erases them. So after a step back to an older system a copy of the storage server can outlive its 30 days. *Open, for C79, before there is a second format.*
   - **A sector that can't be read any more stops storing and erasing in the whole partition.** QEMU's disks have none. *Open, for C85 or the first hardware.*
   - A copy with a damaged head is erased at the same check, whatever its age, which can't be read. The tool can't open it, but somebody could put a wrong bit right by hand, and the key and the body are still there.
   - **`cargo xtask erase-node` writes zeros over the whole partition too,** its head included, and reads them back, before it says that it is done. *Built.* An old copy of the storage server may open what is left of an erased disk.
8. **Opening a copy.** *Built, both ways.*
   - It takes another computer with the ASPIS tools, and the disk or an image of it. No node can open a copy, since none has a private key for it (rule 3). `cargo xtask crash-copies` has `list`, `open` and `erase`. `list` also says how many copies there is room for, and for how many days they are kept, or that nobody set that. `erase --all` erases every place, and leaves the partition's own head.
   - **In the administrator's way,** `open` asks for the passphrase. **In the emergency way,** `open ... --root-key <file>` takes the root key's file and asks for its recovery key, as 64 hexadecimal digits, among which spaces and hyphens don't count. `cargo xtask found` shows it in that form, in 8 groups ([0094](0094-the-realm-ceremony-on-one-node.md), rule 8). This way needs neither the encrypted store, nor the slot, nor the passphrase. The root key is cleared at once, and never used. A wrong recovery key and a file whose contents were changed give one answer. What can't be a root key's file, or is only a part of one, is told before the recovery key is asked for.
   - `open` judges the cost that the copy asks for before it sets memory aside, checks every piece, and only then writes the file. It never writes over a file, and only the file's owner may read it. On a Mac that also holds in a folder whose access control list gives new files to others.
   - What is typed as the passphrase or the recovery key isn't shown, from before the tool asks for it. Nothing of it is left in the terminal for the shell, also after a wrong key or Control-C. What was typed before the tool started can't be hidden.
   - **A copy proves nothing about who made it.** Its keys are public ones, so anybody who can write the disk can make one.
9. **A copy goes to RAM first.** *Planned.*
   - The boot stub reserves one more place of 8 MiB behind C73's panic region ([0082](0082-supervision-of-system-servers.md), rule 8). It survives a reset. So a crash that reboots the node, or takes the disk away, leaves its copy there, and the copier writes it to the disk when it can.
   - **That much RAM survives a reset on QEMU.** A test build's stub takes these 8 MiB already, and the boot test's rows `region` fill them, panic, reset by PSCI's `SYSTEM_RESET`, and compare all 2,048 pages at the next boot. No production build reserves them yet. **Not shown:** a reset by the watchdog, a power cut, and real hardware.
   - It holds one copy. A crash while one waits isn't copied.
10. **The root server's own copy.** *Planned.* While a watchdog is armed, the root server's threads have a fault endpoint that the copier owns. The copier copies, revokes the endpoint, and the thread faults again, now into the kernel's panic. Without an armed watchdog the node panics at once, as it does today, and there is no copy. The copy leaves out the initial image, which the build has.
   - **The kernel can do its part as it is.** Tests in the kernel hold a fault of a root-server thread, a bad access and a `brk`, and then let it go. With the endpoint's original revoked first and the reply dropped after it, the panic has the same words as without a copier. So it does when the reply object is destroyed, and when all of the copier's memory is taken away. In the wrong order, or if only another capability of the endpoint is revoked, the fault comes to the endpoint again. So the copier must own the endpoint's original. The [kernel specification](../design/kernel-specification.md#fault-delivery) says what these tests don't show.
11. **An opened copy is as secret as what it can open.** People who keep a node must know this table.

    | Copy of | Whoever opens it can |
    |---|---|
    | Storage server | **Read and change the whole disk, if they have it, until that disk is erased.** So no such copy is kept for more than 30 days (rule 7). The disk's key never changes ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), Consequences). They also see the pages that were in memory. **But they don't get the node's identity:** the genesis slot is sealed under another key, which this server never has |
    | Network server | Read the traffic of the sessions that were open, and use tokens that hadn't run out |
    | Policy decision point, authorization service | See who may do what in the realm |
    | Entropy service | Do little. Its last answer may still be in its message buffer, and could be the seed of a key |
    | Memory server, drivers, name service, root server | See names, tables and buffers |
    | Login service | See the people of the realm, and test guesses of their passphrases against the stored hashes. The realm's key for tokens isn't in it: the key service has that |
    | dm | Read the text in all windows |
    | Display SVG | See what was on the screen |
    | Shell | Read the commands that were typed there, and their answers |
    | Keyboard's driver | See the last keys, if they weren't overwritten yet |
    | Node manager | See what it was asked, and lines of the log |

    The rows from the login service on follow from what each program works with. Nobody has looked into a copy of one yet. **The key service has no row,** since it is never copied. Whoever had its memory could pose as the node for good, and could open each later genesis slot of that disk until its passphrase is changed.

    If an opened copy, or a copy and what opens it, got into the wrong hands:

    - **Storage server:** erase the whole disk and join again. Nothing less helps, a new passphrase least of all. On the founding node that ends the realm, until a saved copy of its access rules can be used ([0095](0095-admission-enrollment-and-the-rpc-ca.md), rule 14).
    - **Login service:** the people of the realm choose new passphrases, since a weak one can be guessed from its hash.

12. **The root key's file and its recovery key also protect the disk's contents, and must be kept apart.** *This follows from the project owner's decision that the emergency way opens every copy.* Whoever has both, and a node's disk with a copy of its storage server, can read that disk without the passphrase.
    - They also open every other copy of the realm's servers' memory that was encrypted to that key.
    - **Keep them in two places,** neither of them with the node. One of the two alone opens nothing. `cargo xtask found` says so, and [Founding a realm](../design/founding-a-realm.md) has a table of what belongs where.
    - An old file goes on opening the copies that were made for it, also after the node has a newer emergency key.

### How it is to work

The copy of an ordinary server on a node, as rules 1, 2, 7 and 9 plan it:

```mermaid
sequenceDiagram
    participant S as Crashed server
    participant R as Root server
    participant C as Copier
    participant M as RAM that survives a reset
    participant D as Eschatology

    Note over C: Has 32 random octets and<br/>the public keys, but no private key
    S->>R: Fault, or no answer in time
    R->>R: Stop the server's job, and keep it
    R->>C: Read-only capabilities to it
    loop Each piece of 64 KiB
        C->>S: Read registers and memory
        C->>M: Write the encrypted piece
    end
    C->>M: Write the head
    C->>R: Done
    Note over R: Waits 30 s at most
    R->>S: Take the job down, start the server again
    Note over C,D: At once, or when the disk's driver<br/>is back, or in the next boot
    C->>D: Clear the place's old head
    C->>D: Write the body, then the head
    C->>M: Clear the head
```

### Not quite every crash

These leave no copy in M4, only their line in the log or the kernel's panic report:

- a crash before the entropy gate opens, since there is no random key to encrypt with ([0021](0021-entropy-before-keys.md));
- the copier's own crash;
- a crash while another copy waits in RAM;
- a crash that a power cut or a power-off follows before the disk was written;
- a root server that hangs instead of crashing;
- a root server's crash without an armed watchdog, or while another copy is being made and doesn't end in time;
- a server's third crash in one boot;
- a crash of the key service, of the ceremony program or of the driver of its disk (rule 1);
- a crash of a program that holds a passphrase, or may hold one (rule 1).

## Consequences

- **Nobody on the node can read a copy, and no thief of the disk alone.** A copy is as strong as the passphrase of its time, and may outlive it by as long as copies are kept: 30 days, or what the realm's administrators set. For the storage server's it is never more than 30 days of a trusted clock.
- **The 30 days hold only on a node that runs, and knows the date.** A disk in a drawer erases nothing, and neither does a node without a trusted clock.
- **A forgotten passphrase has a second way in by accident.** If storage has crashed at least once, the root key's file, its recovery key and that disk open the encrypted store.
- **A crashed server comes back later,** by the time its copy takes. How long that is on a node isn't measured.
- **Each release's unstripped server programs must be kept,** or a production copy shows bare addresses. Keeping them isn't arranged yet.
- **The passphrase is typed into another computer.** It must be one that is trusted as the node is.
- **Accepted records need edits when the rest is built:** 0003 (rule 6), 0021, 0036, 0041, 0061 (rule 4), 0073, 0075 to 0077, 0081 and 0082. Until then they stand as they are.
- **People's and apps' programs aren't covered.** [0061](0061-debugging.md), rule 5 has them, from M7. They can use this format.
- **Nobody outside has reviewed how a copy's secrets are derived.** It is made of standard parts. The outside review covers it, beside the key service's seal, the root key's file and a ceremony's hand-over ([0086](0086-key-records-and-the-key-service.md), rule 18). It is due before ASPIS SR 1.0. The beta doesn't wait for it, and its notes say so plainly (the project owner, 2026-12-31). Nobody has been asked yet.
- **A crash of a program that people type into may stay unexplained,** if a passphrase was in it or may have been.

**Open:** how a program marks that it holds a passphrase, and how the root server knows who is never copied (rule 1); copies of a later format, and a sector that can't be read (rule 7); how long a copy takes on a node; whether 8 MiB of RAM survive a reset by the watchdog, and one on real hardware; who keeps the servers' unstripped programs.

## References

- [0003](0003-hybrid-post-quantum-cryptography.md), [0020](0020-realm-certificate-authority.md), [0021](0021-entropy-before-keys.md), [0061](0061-debugging.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0069](0069-cryptography-libraries.md), [0070](0070-the-object-id-format.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0082](0082-supervision-of-system-servers.md), [0086](0086-key-records-and-the-key-service.md)
- [X-Wing, general-purpose hybrid post-quantum KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/), draft 11, 23 September 2026
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final); [RFC 7748, X25519](https://www.rfc-editor.org/rfc/rfc7748); [RFC 8439, ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439); [FIPS 202, SHA-3](https://csrc.nist.gov/pubs/fips/202/final)
