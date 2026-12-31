<!-- SPDX-FileCopyrightText: 2026 Timothy Middelkoop -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0111. A shared card, and keeping a system that works

- **Status:** Proposed
- **Date:** 2026-12-30, updated 2026-12-31

## Context

No record says how a node gets a new system, or how it goes back from one that fails ([D146](../design/design-backlog.md#mh-hardware-and-hardening)). [0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 6 has two slots for it on one EFI system partition (ESP), and [0039](0039-no-uefi-runtime-services.md), rule 5 has files there make the choice.

**A Raspberry Pi 4 without UEFI has the choice already,** in its own bootloader. That reads whole partitions, so each system is a partition with one signed file: firmware, loader, kernel and initial image. The card that was tried on a Raspberry Pi 400 has this GUID Partition Table (GPT):

| Partition | To the bootloader | First sector | Last sector | Has |
|---|---|---|---|---|
| 1 | 1 | 2,048 | 133,119 | The recovery system, and `autoboot.txt`, at sector 4,099 |
| 2 | not counted | 1,050,624 | 34,605,055 | ASPIS's store, 16 GiB |
| 3 | 2 | 133,120 | 591,871 | System a |
| 4 | 3 | 591,872 | 1,050,623 | System b |

`autoboot.txt` says which system is the normal one. The other can be started once, by a flag of the firmware's (`tryboot`). Any start after that is the normal one again. So far a computer at the cable does all the writing, with a program that runs in place of ASPIS.

For a node to do this itself, a program has to write to the card that storage uses. **A driver with one client can't give it that:**

- An `open` puts the last client out and resets the disk. Storage would lose its session, with its unflushed writes in doubt. `open` is in the group `read`, so even a grant to read does that.
- Whoever may write may write anywhere.
- The unlock service has a grant to read the card already ([0110](0110-a-console-on-a-serial-line-and-the-unlock-service.md), rule 2). It and storage don't meet, since storage waits until the unlock service is done.

## Decision

This is for the Raspberry Pi 4's table alone. It answers the part of D146 that this table needs: how a system is chosen, how a failed one goes back, and when a new one stays.

1. **A disk's driver has one place or two.** A place has one client at a time, with its own buffer, its own two flags for writes that may be lost, and its own area of the disk. The SD card's driver (`emmc2`) has two. `virtio-blk` has one, with the whole disk, and takes any role.
   - **The role of a client's grant says which place it has.** The boot manifest gives it, and the driver finds it with the session. `STORE` is 1, for storage and the unlock service, one after the other. `BOOT` is 2, for the update program.
   - **A grant with no role, or with another one, gets nothing** from a driver with two places: each call fails with the system error `method_not_granted`.
   - **A later `open` takes over its own place, and no other.**
2. **The areas come from the partition table.** The driver reads it once, as it starts, with the strict reader that storage and the unlock service use (`crates/gpt`).

   | Role | Reads | Writes |
   |---|---|---|
   | `STORE` | the whole card | the store's partition |
   | `BOOT` | the partition table, and the boot area | the boot area |

   - **The boot area** goes from the table's first usable sector to the last one before the store: sectors 34 to 1,050,623 on the card above. It never begins before sector 34, whatever a table says. What is behind the store is nobody's to write.
   - **Nobody writes the table,** in either copy. So the areas hold for the driver's whole run. A card that comes back as another one ends the run.
   - **`BOOT` can't read the store.** Nothing seals the record in its genesis-key slot yet ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4).
   - **`STORE` reads everything,** since storage and the unlock service say themselves what is wrong with a table.
   - **On a card without a store that is certain** nobody writes, and `BOOT` doesn't read either.
   - **The backup stands in for a first table that can't be read.** If a read fails and no store is found, the driver's run ends: a client that reads the table later may find one. A look at each `open` instead could take longer than a call may.
   - A request outside the area is `out_of_range`. `info` gives the size of the whole card, as the table's second copy is at its end.
3. **What one client does never costs the other a write without a word.**
   - **`open` resets the disk only if the other place wasn't opened in this run.** The driver isn't told when a session ends, so a place that was opened once counts as open.
   - **A reset puts in doubt every place that has unflushed writes,** and so does a flush that fails, with a reset or without. The client that asked hears it at once, if its request was a write or a flush. Whoever else has such writes hears it at the next write or flush, once, and that request doesn't reach the disk.
   - **A flush is the whole disk's, and clears the flag of its caller alone.** So a client may be told of a loss that there wasn't. That goes for the SD card too, where a reset loses nothing that was answered (`crates/driver/src/sd.rs`).
4. **`aspis.block` keeps its methods and its errors,** and its text says all this. It isn't published.
5. **The manifest's checks get one more** (46): a grant that allows `aspis.block` with the role `BOOT` goes to one entry alone, whose program is the update program. A test of this table holds the rest: of the entries with the role `STORE`, storage alone may write.
6. **An update program, `update`, keeps a system that works.**
   - It has the place `BOOT`, the log, and what rules 7 and 8 give it. It runs at a lower priority than storage. It isn't critical: a node whose update program fails goes on, and keeps nothing.
   - It comes before storage in the table, and storage doesn't wait for it. It is ready at once, and opens the disk only when it has something to do there.
   - **It keeps the running system if all of these hold:** it is a or b; it was started for one time; the node works (rule 7); and sector 4,099 is, octet for octet, the text that names the other system as the normal one.
   - **Then it writes that one sector,** with the text that names the running system, flushes, and reads it back. If the driver fails, it begins anew, three times in all. It says "on trial" in the log when it starts, and "kept" after that.
   - **In every other case it writes nothing,** and says why. One case is that the sector names the running system already.
   - Both texts are 512 octets long, so the program needs no code for a file system. The sector's number is a constant that goes with the layout above.
7. **"The node works" is a rule of its own,** and the root server judges it. No other program sees whether the start is complete, who ended, or who answered.
   - **All of these hold:** the start is complete; since then nothing has ended, but for a task of class `once` that ended well; each critical entry with a run is ready, and has answered since then if it has `liveness_ms` or drives the watchdog; and 30 s have passed since then, multiplied by the deadline scale.
   - After any other end this start doesn't count as one that works, however long it goes on. The log says so.
   - Storage is asked least often, every 25 s. So 30 s are enough for one answer of each.
   - **It isn't "settled"** ([0082](0082-supervision-of-system-servers.md), rule 8), which takes 500 s in this table and says whether a node may go on restarting itself.
   - **The root server tells it by an eventcount,** which it advances once. A new resource of the manifest, `node_works`, gives an entry the right to read it, and a table without it has none of this rule. A later run of the update program finds it advanced.
8. **The boot information says which system runs, and whether for one time.** It gets a new optional record ([0041](0041-boot-abi.md)): tag 15, "started system", from version 1.6, not critical. It has the bootloader's number of the partition, and whether that was asked for one time.
   - **After a one-time start the loader waits for nobody.** Where it refuses to go on, it says why and starts the board again, and the normal system comes. Otherwise it waits for Enter at the serial port. It knows once it has read the device tree's node, so what fails before that waits all the same.
   - The loader fills it from the firmware's device tree (`/chosen/bootloader`: `partition` and `tryboot`), and leaves it out if either is missing. Without it nothing is kept.
   - **Both are needed.** After a trial that couldn't start, the recovery system runs with the flag still set: partition 1, `tryboot` 1. After a normal system that couldn't start, the other runs without the flag. Neither is kept.
   - The update program gets it by the route `boot_information`, which exists. That gives it the kernel's place too. Once that is random (C78), the root server should hand on this record alone.
   - **0041 expects such a record** (Consequences). A kernel argument, `root.update.partition=2`, would have been less work, but no `root.` argument is to grant authority ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 10), and this one would decide a write. The loader's device tree goes to the device manager alone.
9. **A system on trial doesn't change the store's format.** There is one store for both, and if the trial fails, the old system has to read it. So a system writes a new format version or feature, in the volume or in what a server keeps there, only once it is kept. There is one format so far, so nothing checks this. The first change of the format has to bring the check.

**Receiving a system over the USB-C cable isn't decided here.** What it needs of these rules:

- **The boot area includes the idle system's partition,** so the same place serves for writing it. Only the program's own code keeps it off the normal system, the recovery system and the bootloader's choice.
- **"For one time" isn't a copy of the firmware's flag.** Such a start may also come from the partition's number in the reset status. `tryboot` should be 0 then, and the loader can tell by that status, which the firmware's node has too (`rsts`).

## Consequences

- **A failed trial needs nobody, if it ends.** A system that hangs, panics or restarts brings back the old one. On a Raspberry Pi 400 (2026-12-30) this was tried with one that hangs, and one whose signature is wrong.
- **A trial that doesn't end stays.** A node that waits for a person, or for a server that doesn't get ready, neither works nor restarts. It isn't kept, and the next start is the old system.
- **A power cut during the one write** leaves the old text or the new one, if the card writes a sector whole. What starts if it leaves neither wasn't tried.
- **The bootloader's choice isn't signed.** Whoever writes the boot area can choose an older system that was signed, or leave the node none that starts. On the node that is the update program alone.
- **A request of the update program's that fails can stop storage's volume.** If storage had unflushed writes, it takes no more changes, reports `failed` and is started again. The fourth time in a minute, the node reboots (0082, rule 1).
- **Storage may wait longer.** The driver still does one request at a time.
  - Storage's calls pass the update program's, and wait for one of them at the most. Reading 256 KiB takes some 22 ms, by a measurement outside ASPIS, and longer with the driver's 5% of a core. *Not measured.*
  - On a card that fails, one request may take 9.5 s, and two in a row 19 s. Storage gives an operation 18 s, so it can lose its session where one failure alone didn't cost it that.
- **The liveness check still holds.** The longest call is at most 16 s, and `liveness_ms` is 40 s. The root server's question passes every waiting call.
- **It costs the driver 64 pages** for the second buffer of 256 KiB. The entry has 320 pages reserved.
- **What stays open:**
  - **D146's rest:** the choice and the fallback under UEFI; how a new system reaches a node, and who may send one; the kernel interface library's support periods; realm services; and measured boot.
  - **How a node asks for the one-time start.** `aspis.watchdog`'s `start_from` knows only "usual" and "computer", and only the root server has a session of it.
  - **Whether a trial that neither works nor ends gets a deadline.**
  - **Protection against older versions is missing.** Any system that was ever signed can be tried and kept, also one with a known hole. It has to come before the first production release on a Raspberry Pi 4, and be in that release: an older one without it would still start.
  - **A recovery system for real,** and the node asking for it after starts that went wrong in a row.
  - **How the update program finds a and b.** The reader of `crates/gpt` gives the one partition of a type, and refuses three.
  - **A partition for crash copies** ([0098](0098-encrypted-copies-of-crashed-servers.md)), which wants a place of its own.

## References

- [0035](0035-toolchain-image-linkage-and-esp-layout.md), [0037](0037-initial-image-format-and-contents.md), [0039](0039-no-uefi-runtime-services.md), [0040](0040-the-stub-checks-the-initial-image.md), [0041](0041-boot-abi.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md), [0082](0082-supervision-of-system-servers.md), [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), [0098](0098-encrypted-copies-of-crashed-servers.md), [0110](0110-a-console-on-a-serial-line-and-the-unlock-service.md)
- [Design backlog](../design/design-backlog.md#mh-hardware-and-hardening): D146; [build plan](../design/build-plan.md): C78, C79; [the object store](../design/object-store.md#2-the-disk), §2
- [Raspberry Pi documentation, `autoboot.txt`](https://www.raspberrypi.com/documentation/computers/config_txt.html): `boot_partition`, `tryboot_a_b` and the `[tryboot]` section
- [UEFI Specification 2.11](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html), December 2024: chapter 5, the GUID Partition Table
