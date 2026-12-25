<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0097. A node's keys and disk are sealed under a passphrase

- **Status:** Proposed
- **Date:** 2026-12-23, updated 2026-12-25

## Context

A node keeps everything that it stores on its disk, and from M4 on its keys are there too. Somebody who takes the disk, or who gets an old one, shall not be able to read them. Something must therefore open the disk at each start that isn't on the disk.

What was there before this record:

- **The volume is always encrypted** under one random key, which never changes. The root record has a place for a lock, which is that key wrapped under a passphrase ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10). That record left open who asks for the passphrase, and who hands the storage server the key.
- **ASPIS has no input before its drivers run.** The kernel's console takes none, and the drivers for keyboards come later. The storage server needs the key before most of the node has started. The firmware can read a keyboard and a serial line, but only until the boot stub leaves boot services, and ASPIS calls no firmware service after that ([0039](0039-no-uefi-runtime-services.md), rule 1).
- **The stub had almost no cryptography.** It took SHA-512, to check the initial image ([0040](0040-the-stub-checks-the-initial-image.md)). [0003](0003-hybrid-post-quantum-cryptography.md), rule 6 put all other cryptography in user-space servers.
- **A boot page for a secret existed.** The firmware's seed goes from the stub to the root server in a page that the kernel never reads ([0041](0041-boot-abi.md), rule 4).

**What the project owner decided**, on 2026-12-22, from options that Claude offered:

- A node asks for a passphrase at each start. The recommended choice was another one.
- The whole disk is encrypted, now, and opened by that same passphrase.
- There is no second way in, for now. **A forgotten passphrase loses everything on that node's disk.** The documents and the first prompt must say so.
- No node restarts without a person. That follows from the first decision, and it was part of the question.

**Everything else in this record is Claude's default,** and open to change: where the prompt runs, how the key is handed on, what a guess costs, what each disk leads to, and every number and text.

The choices, for the default that shapes all others:

- **The boot stub asks** (chosen). The firmware's keyboard and serial line work on every machine that boots ASPIS. The key is there before any server starts. The price: more code runs with full privilege before the kernel, among it a parser of what is on the disk, a key derivation and a cipher.
- **A program asks, once ASPIS's own drivers run.** That needs the console's input, which comes later, and storage couldn't start until then. The code would be isolated.
- **GRUB opens the disk.** It has a prompt and Argon2id support of its own. It would hand its result on in a form that ASPIS doesn't control, and other ways to boot the stub ([0006](0006-uefi-boot-image.md), rule 3) would have no prompt.
- **A security chip (TPM) opens the disk.** Then no person is needed, which isn't what the project owner chose. The Raspberry Pi 4 has none.

## Decision

1. **The boot stub asks for the passphrase, before it places the kernel.**
   - **It asks only if the initial image has an executable named `storage-server`** ([0037](0037-initial-image-format-and-contents.md), rule 3), after the image's digest was checked. An image without one asks nobody, and its node starts as before. The stub reads neither the boot manifest nor the command line for this. **A production image has that program,** so every node with a store partition asks.
   - The build refuses an image in which that program and the manifest's route for the key don't go together ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 8).
   - Text goes to the firmware's console and to the serial line, and keys are taken from both. Each typed character is shown as `*`. The passphrase is never shown or logged.
   - The stub turns the firmware's watchdog off before it asks, and leaves it off. The prompt waits without a limit.
   - It has the firmware connect all of its drivers first. Otherwise the firmware shows little more than the disk it booted from, and a store on a second disk would go unnoticed.
2. **What is on the disks decides what happens.** The stub reads through the storage server's own libraries, with a device that refuses every write. So the prompt never writes to a disk. It looks at up to 16 disks, with sectors of 512 octets, and says so if there are more or others.

   | What it finds | What it does |
   |---|---|
   | No disk, or no store partition | A line, no prompt, and the boot goes on without a key. The node runs without storage (below) |
   | One, on a disk that the storage server doesn't get (below) | It names that disk and says that this version can't use it. No prompt, and the boot goes on without a key |
   | More than one | It names each disk with what its partition holds, such as "empty" or a volume's ID, and stops |
   | An empty store partition | It asks for a new passphrase, twice (rule 3) |
   | A volume with a lock that it knows | It asks for the passphrase (rule 4) |
   | A lock of a format, method or cost that it doesn't know, in either root record, or a second lock | It says so and stops |
   | A volume of another version, a damaged one, something else, or a partition that is too small | A line, no prompt, and the boot goes on without a key. The storage server says what is there, writes nothing and ends with a failure (below) |
   | A place in the store partition that can't be read | It says so and stops |
   | A disk whose partition table can't be read | It names the disk and doesn't use it, if exactly one other disk has a store partition. If none has, the store may be on it, so it stops |
   | A partition table that is damaged, or one behind a sector 0 that isn't its own | It names the disk and doesn't use it. If no other disk has a store partition, the boot goes on without a key, and the storage server fails if the disk is its own (below) |
   | Firmware that offers no console to type on | It says so and stops |

   - **A node with nothing to store on runs without storage** (C22). It must have been handed no page. Then nothing restarts for it, nothing counts as a failure, and the name service, which comes after storage, starts all the same. There are two cases:
     - The machine has no disk that ASPIS has a driver for, or none at all. The storage server isn't started. The boot waits as long as the disk's driver may take, 20 s, before it goes on.
     - The disk that the storage server gets has no partition table, no partition for the store, or no room for such a table. The storage server starts, says "this node has no disk to store on, and goes on without", and ends with exit status 3. The root server takes that status so from this one entry alone, and only in a boot without a page ([0082](0082-supervision-of-system-servers.md), rule 2).
   - **The prompt comes only for a disk that the storage server gets.** This version gives it one: the first virtio block device on the PCI bus, by segment and address (`aspis_devices::roles`). The stub asks the firmware which of its disks that is (`STORAGE_DISK` in `crates/unlock`), since it would otherwise ask for a passphrase that nothing uses, and hold a page for a server that never starts. If the firmware can't say, every disk counts as that one. Two store partitions stop the boot wherever they are.
   - **A store partition that can't be used is a failure, not such a node.** That is one of another version, a damaged one, one that is too small, and one that holds something else. So are two store partitions, and a partition table that is damaged or may be: a sector 0 without the protective record that belongs there says "no partition table" only if there is no table behind it, or a sound one without a store partition. Storage is critical, so past its bound the node restarts itself, three times at the most, and then stays up for somebody to look at ([0082](0082-supervision-of-system-servers.md), rule 8). A node that went on quietly could hide that its store is damaged.
   - **"Stops" means that the kernel isn't entered.** The text stays on the screen until somebody presses Enter, and for good if nobody can: each of these needs a person. Then the stub goes back to the boot loader. Without that wait, GRUB would put its menu over the text after ten seconds.
   - **A missing keyboard mostly can't be noticed.** EDK2, for one, always offers a console to type on, with nothing attached to it too. There the node waits at the prompt. So the prompt says what to do if no `*` shows for a key.
   - Two root records can have different locks, after a change of the passphrase that a power cut interrupted. A phrase is tried on the newer one first and then on the older one.
3. **A new disk gets a new passphrase.**
   - The prompt says that everything on the disk is lost if the passphrase is forgotten, and that nobody can reset it.
   - A phrase has 15 to 128 printable ASCII characters, at least five of them different, and isn't in a short list of common ones. No other rule applies. The prompt suggests five or more random words, and letters and spaces, since a keyboard may be read as an American one. The phrase is typed twice.
   - **The stub draws a salt and a step,** 16 octets each, from `EFI_RNG_PROTOCOL`, by calls of their own. Both are public. They need to be unique, and not secret ([0021](0021-entropy-before-keys.md), rule 3). Without that protocol no new disk can be set up on the machine, and the prompt says so.
   - **It makes no key for the disk.** The page gets the salt, the cost, the step and the wrapping key made from them. The storage server draws the volume's key from the entropy service's output, once the gate is open, and wraps it itself.
   - **A prompt for a new passphrase on a node that has already run means that something is wrong.** The disk isn't the one it was. Don't type anything: turn the node off.
4. **A later start asks for the passphrase until it is right.** There is no limit on tries, and no wait between them, since a thief wouldn't use the prompt. From the third wrong one on, the prompt names the page [A forgotten passphrase](../design/a-forgotten-passphrase.md). The stub opens the lock, and the page gets the volume's key alone.
5. **A guess is made expensive by Argon2id** (RFC 9106), with three passes over 256 MiB, or over 128 or 64 MiB on a machine that can't give more. The lock says which. A lock with a cost outside 64 MiB to 1 GiB and 1 to 10 passes is refused before any memory is reserved. The step goes into the key that wraps the disk's key, by SHA3-256. The lock's layout, its labels and the encryption are in `crates/seal` and in [0077](0077-the-object-store-and-the-storage-servers.md), rule 10. A forgotten passphrase can't be recovered by the authors of ASPIS either: there is no other copy of anything.
6. **The disk's key reaches the storage server in one page, and nobody else.**
   - The stub allocates the page before it asks, and clears it on every way out that hands no key on. A panic of the stub is the exception: it leaves the page as it is, shows its text for ten seconds and turns the machine off. The boot information names it in record 14, and its memory has type 14 ([0041](0041-boot-abi.md), rules 2 and 3).
   - **The kernel never reads it.** It leaves the page out of its direct map, makes it a boot memory object, and maps it non-cacheable, so that no cache holds the key ([0048](0048-kernel-memory-and-address-spaces.md), rules 2 and 4).
   - The root server gets it in root slot 38, and gives it to one entry of the manifest, `storage-server`, at each of its runs. The build's check 37 lets no other entry have it ([0073](0073-the-root-server-and-the-boot-manifest.md), rules 5 and 8). So a storage server that is started again needs nobody at the keyboard. Its entry must be marked `never_debug`: its job is then ended at a shutdown, so that its memory is cleared, and whoever brings a debugger for entries (C49) must refuse this one.
   - The storage server uses the key where it lies and keeps no copy. The page also holds the store's witness ([0077](0077-the-object-store-and-the-storage-servers.md), rule 10).
   - **The key service gets a page of its own** (C25), with the key of the genesis slot, if the image has an executable named `key-service` beside the storage server. No production image has one so far, so there the stub makes no second page.
     - The stub derives this key by SHA3-256 from what Argon2id makes of the passphrase, and from the step of the lock that the phrase opened, or of the new lock at a first start. So it is another key for each lock. The volume's key and the genesis slot's key open nothing of each other's.
     - The stub makes both pages before it asks. Either both are filled, or neither is handed on. It clears both on every way out that hands nothing on, but for the panic above. It doesn't look at what is in the slot, so the slot changes nothing at the prompt.
     - Record 14 has the address of this page too, and its memory is of the same type. The kernel treats it as the other one.
     - The root server gets it in root slot 39, which its startup block doesn't name, and gives it to each run of `key-service`, to read only. The build's check 40 lets no other entry have it, and asks for `never_debug` here too ([0073](0073-the-root-server-and-the-boot-manifest.md), rules 5 and 8).
     - **Nothing reads this page yet.** The key service gets it and doesn't look at it (below, "What isn't built").
7. **What the prompt leaves behind is cleared.** The phrase, what was derived from it and the derivation's memory are cleared after each try. Before the stub goes on, it writes over 64 KiB of its stack and clears the registers. That is nearly twice the depth that was measured in QEMU, 34,320 octets.
   - The firmware's own buffers for typed keys can't be cleared by the stub. They lie in memory of the firmware's boot services, which the kernel fills with zeros before anybody gets it.
   - A test searches the whole memory of the machine for the phrases and for what is derived from them, while the node runs and after a shutdown has cleared the pages with keys ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). A second one does the same on a node with the key service, and finds the genesis slot's key in its page alone, and nowhere after the shutdown.
8. **An orderly shutdown clears the pages with keys last** ([0081](0081-shutdown-reboot-and-power.md), rule 4). Once the jobs of the storage server and the key service have ended, the root server writes zeros over the storage server's page and then over the key service's, if there is one. It reads the zeros back, and says so in the log for each page. If that fails for one, it logs an error, and goes on with the other page and the shutdown.
   - **Nothing clears the pages** at a panic of the kernel or the root server, a reset by the watchdog, a power cut, a second press of the power key, or a shutdown that hangs before this step. Those paths must depend on nothing that can hang. Without power the memory loses its content within seconds to minutes, longer if it is cold. After a reset it keeps it until something is written there, and the stub of the next boot takes new pages without clearing the old ones.
9. **No node with a sealed disk restarts without a person.** After every reset, whoever or whatever asked for it, the stub waits at the prompt. Before a reset that the root server makes, its last line says so: "This node starts again only when somebody types its passphrase". It says that if the stub handed over the storage server's page in this boot. A node whose stub asked nobody starts again by itself. A panic and a watchdog have no such line.
10. **An erased disk can be used again.** `cargo xtask erase-node <disk image>` erases the store partition, after a question. Of an encrypted volume it writes zeros over the first 128 blocks, where both root records are, and with `--whole` over all of it. A partition that isn't known to be encrypted is always erased as a whole. So is the partition for copies of crashed servers' memory, if the disk has one, since a copy of the storage server has the disk's key ([0098](0098-encrypted-copies-of-crashed-servers.md), rule 7, proposed). It takes image files alone and refuses a device.
11. **Nothing of the tests can reach production** ([0036](0036-qemu-configuration-and-test-builds.md), rules 6 and 8). The stub of a test build makes and takes locks at a cost that stops nobody. A production stub refuses such a lock, and `cargo xtask check-production` searches every image for that cost's marker and for the phrases that the tests type.

**What isn't built:**

- **The sealing of the node's own keys.** The same passphrase is to seal them too, in the genesis slot of the root record ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4). `crates/seal` has the seal, tested on the host, and the key for it reaches the key service in a page (rule 6). Nothing uses either yet: **the slot lies open on the disk,** for whoever has it ([0086](0086-key-records-and-the-key-service.md), rule 6, proposed). The sealed record, and a key service that reads and writes no other, are C25's next step.
- **A change of the passphrase.** The prompt doesn't offer it. The project owner decided on 2026-12-24 that it comes in M4. The lock and the key service's slot must change in one write, so it comes with the key service, as the last step of the sealed slot. The library's prompt and the storage server's part exist, tested on the host.
- **`erase-node` for a real disk.** Each system tells a device's size in another way, and it needs a question that names the device.

**Built in production images** (C22, December 2026). The image has the storage server, which draws the volume's key and all of its other random numbers from the entropy service, once the gate is open. So each start of a node that stores something needs a person. That a node stores, encrypts its disk and asks at each start follows from the project owner's decisions of 2026-12-22, above ([design backlog, D172](../design/design-backlog.md#m4-a-founding-node-with-an-identity)). How it is done, and what a node without a store does, are Claude's defaults. The boot test types a passphrase of that run alone at production images: a first start with each change, and at night a wrong try, a later start, and one each on 1 and 8 cores ([0036](0036-qemu-configuration-and-test-builds.md), rule 5).

## Consequences

- **A disk that was taken can't be read without the passphrase.** What a guess costs is all that protects it, and all of the disk's copies can be guessed at in parallel, without the node. A phrase of random words is out of reach. One that somebody could think up isn't.
- **A forgotten passphrase loses everything on that node's disk.** Nobody can reset it. The page [A forgotten passphrase](../design/a-forgotten-passphrase.md) says so, and how to use the disk again. On a realm's founding node that is also the only copy of the realm's access rules, until C36 has the saved copy that the project owner asked for, which the root key file and its recovery key open together.
- **A node can't come back by itself** after a power cut, a crash or an update. [0082](0082-supervision-of-system-servers.md) restarts a node after some failures. On a node with a sealed disk that ends at the prompt.
- **What a thief of the disk still learns:** the boot files, the partition table and the open part of the root record, among it the volume's ID and size and the cost of a guess. Whatever was on the disk before ASPIS stays readable until something is written over it, so **use a new disk, or erase it first.** [The object store note](../design/object-store.md#what-encryption-protects-and-what-it-doesnt) has the whole list.
- **The passphrase doesn't protect against changed boot files.** Somebody who can write to the ESP, or who puts another machine in the node's place, can show a prompt that records what is typed. Secure Boot (C64, in MH) is the answer to the first. Until then the ESP must be kept from others. **A passphrase that was recorded so opens more than the disk:** the genesis slot's key comes from it as well, so once the node's own keys are sealed, it opens those too, and whoever has them can pose as the node.
- **Nor against somebody at a running node.** The keys in both pages are in memory for as long as the node runs, and after a reset until they are written over. A copy of the storage server's memory has parts of it too, so it must be treated as the key ([0061](0061-debugging.md), rule 5).
- **A new passphrase doesn't make an old one useless.** The volume's key stays the same. Whoever has an old copy of the root record and the old passphrase has the key ([D173](../design/design-backlog.md#mh-hardware-and-hardening)).
- **Never start a saved state of a virtual machine twice.** Two running copies may use one number twice for different data, which breaks the encryption of both blocks.
- **More runs with full privilege before the kernel:** the readers of the partition table and of the root record, Argon2id, SHA3-256 and ChaCha20-Poly1305. All of it is safe Rust that is tested on the host, and the readers of the partition table and the volume are fuzz targets. The stub grew by 68 KiB.
- **The wait.** One try takes 0.29 s on an Apple M-series Mac, and about 1.4 s in QEMU there. The Raspberry Pi 4 is unmeasured (C63).
- **What was checked, and what wasn't.** The boot tests type at the serial line. Nobody has typed at a real machine's keyboard yet. The firmware's stack use on real machines is unmeasured, and so is whether `EFI_RNG_PROTOCOL` is there on the Raspberry Pi 4 (MH). Before the kernel runs, the stub writes the pages with keys out of the processor's caches, since whoever reads them maps them non-cacheable. QEMU has no caches, so no test would notice if one page were left out. Only a real machine can show it (MH).
- **Accepted records change with this one:** [0003](0003-hybrid-post-quantum-cryptography.md), rule 6; [0006](0006-uefi-boot-image.md), rule 4; [0021](0021-entropy-before-keys.md), rules 1, 3 and 5; [0036](0036-qemu-configuration-and-test-builds.md), rules 2, 5, 6 and 8; [0037](0037-initial-image-format-and-contents.md), rule 3; [0040](0040-the-stub-checks-the-initial-image.md), Consequences; [0041](0041-boot-abi.md), rules 2, 3 and 4; [0048](0048-kernel-memory-and-address-spaces.md), rules 2, 4 and 5; [0061](0061-debugging.md), rule 5; [0069](0069-cryptography-libraries.md), rules 2, 3 and 5; [0073](0073-the-root-server-and-the-boot-manifest.md), rules 5 and 8; [0077](0077-the-object-store-and-the-storage-servers.md), rules 9 and 10; [0081](0081-shutdown-reboot-and-power.md), rule 4; and [0082](0082-supervision-of-system-servers.md), rule 1. With C22's last step, these change too: [0036](0036-qemu-configuration-and-test-builds.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md), rule 4, and [0082](0082-supervision-of-system-servers.md), rules 2 and 7. They are edited in place, in the same change.

## References

- [0003](0003-hybrid-post-quantum-cryptography.md), [0006](0006-uefi-boot-image.md), [0021](0021-entropy-before-keys.md), [0036](0036-qemu-configuration-and-test-builds.md), [0037](0037-initial-image-format-and-contents.md), [0039](0039-no-uefi-runtime-services.md), [0040](0040-the-stub-checks-the-initial-image.md), [0041](0041-boot-abi.md), [0048](0048-kernel-memory-and-address-spaces.md), [0061](0061-debugging.md), [0069](0069-cryptography-libraries.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md), [0082](0082-supervision-of-system-servers.md)
- [A forgotten passphrase](../design/a-forgotten-passphrase.md); [the object store](../design/object-store.md); [key flows](../design/key-flows.md#13-a-first-and-a-later-start-with-a-passphrase), section 13; [design backlog](../design/design-backlog.md): D172 and D173; [build plan](../design/build-plan.md): C22, C25, C36 and C64
- `crates/unlock` (rule 2), `crates/seal` (rules 3 to 6), `boot/stub/src/disk.rs`
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications, September 2021
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), ChaCha20 and Poly1305 for IETF Protocols, June 2018
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), Authentication and Authenticator Management, July 2025: only the least length is taken from it, 15 characters for a password that is used alone. ASPIS doesn't follow the rest
- [UEFI Specification 2.11](https://uefi.org/specs/UEFI/2.11/), December 2024: the console protocols, `SetWatchdogTimer`, `ConnectController` and `EFI_RNG_PROTOCOL`
