<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# A forgotten passphrase

*2026-12-23, updated 2026-12-31. For whoever runs a node: what a forgotten passphrase means, and how to use the disk again. The prompt at a node's start names this page. It follows [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md).*

**If the passphrase of a node is forgotten, everything on that node's disk is lost. Nobody can reset it. The authors of ASPIS can't either.** There is no second way in, no master key and no copy of the key anywhere else.

## Before you give up

- **Look at the text above the prompt.** If it says that the disk is new, this isn't the disk that you know, or it was erased. Don't type a new passphrase, which would set the disk up afresh. Turn the node off and find out what happened to the disk.
- **Try again. There is no limit,** and a wrong try harms nothing. Each try takes a moment, and some seconds on a slow machine.
- **If no `*` shows when you type,** the node doesn't get your keys. Attach another keyboard or a serial line, and start the node again. It can't tell by itself that a keyboard is missing.
- **Think of the keyboard.** The firmware may read it as an American one, whatever is printed on the keys. Then `y` and `z`, and most signs, may be in other places than you think. Try typing the passphrase as you would on an American keyboard. If the node has a serial line, type there: it has no such problem.
- **Check Caps Lock, and spaces at the beginning and the end.** The prompt shows one `*` for each character, so you can count them.
- **If the passphrase was changed not long ago,** try the old one too. (No version of ASPIS can change it yet.)
- **If the node is still running, leave it running.** It needs the passphrase only at its next start. Copy what you need from it to another place now.

## What is lost

Everything that the node stored on its disk: its objects, its settings and its keys. The disk itself isn't damaged.

- **Other nodes of the realm aren't affected** by that. What they hold a copy of is still there. A node that is set up again is a new node to the realm.
- **On a realm's first node, the realm's access rules are lost too,** as long as no other node has them. With only one node that is the whole realm. The root key's disk and the recovery key don't bring it back today. [Found a new realm](founding-a-realm.md) on a new disk. A saved copy of these rules is planned, which the root key file and its recovery key open together. It isn't built yet (chunk C36 of the [build plan](build-plan.md)), and is due before the first production release. It won't open the disk.

## Using the disk again

Erase what ASPIS stored. At the next start the node then finds an empty disk, and asks for a new passphrase.

**This can't be undone.** If the passphrase comes back to you later, it opens nothing any more. Keep a copy of the whole disk first if you think that it might.

`cargo xtask erase-node` does it, on a developer's machine. **So far it works on a disk image in a file alone,** such as a virtual machine's:

```
cargo xtask erase-node path/to/disk.img
```

It says what it found, and asks you to type the word `erase`.

- If it finds an encrypted volume, it writes zeros over the first 128 blocks of the store's partition, 512 KiB. Both copies of the lock are there. Without them nothing opens the rest, not even the old passphrase.
- If it finds anything else, or with `--whole`, it writes zeros over the whole partition.
- If the disk has a partition named *eschatology*, it writes zeros over all of that too. ASPIS sets it aside on large disks for copies of its servers' memory, which are made when one of them crashes, and for nothing else. Such a copy may hold the disk's key.
- It reads back what it wrote.
- It leaves the partition with the boot files as it is, so the node starts from the same disk.

**It refuses a real disk,** since it has no safe way yet to name one. For a real disk, use your drive's own erase function, or a tool of your system that writes zeros over the whole disk. Then write the ASPIS disk image to it again. Check twice that you name the right disk.

## What may still be readable

- **An older copy of the disk** has an older copy of the lock. Whoever has one, and learns the passphrase, can read that copy. The same goes for a snapshot of a virtual machine. Erase those too.
- **A drive with flash memory** (an SSD, a USB stick, an SD card) may keep old contents in places that no program can write to. So the old lock may still be there after zeros were written over it. It is of use only to somebody who knows the old passphrase and can read the drive's memory directly. The drive's own erase function reaches those places, if the drive has one that works.
- **What was on the disk before ASPIS** was never encrypted by it. It stays readable until something is written over it. So **use a new disk for a node, or erase the disk in full first.** Erasing the first blocks alone doesn't remove such data, and `--whole` removes only what is in the store's partition.

## So that it doesn't happen

- Write the passphrase down, and keep the paper in a safe place away from the node. Five or more random words are easy to write and to type.
- Let a second person whom you trust know where it is.
- Don't keep it in a file on the node, which you couldn't read when you need it.
