<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# The object store

*2026-12-22, updated 2026-12-31. How an ASPIS volume is laid out on a disk, how the store changes it without ever losing a commit, and what the storage server owes the library that does so. It gives the mechanism behind [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), and records what C22 has built so far, the encryption of the whole volume included. It led to edits of [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), [0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6, [0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 6, [0069](../decisions/0069-cryptography-libraries.md), rules 2, 3, 5 and 7, [0021](../decisions/0021-entropy-before-keys.md), rule 5 and [0076](../decisions/0076-the-entropy-service.md), rule 7. How a node gets the key at its start is [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)'s.*

1. [What is built](#1-what-is-built)
2. [The disk](#2-the-disk)
3. [The format](#3-the-format)
4. [How it works, and why it is safe](#4-how-it-works-and-why-it-is-safe)
5. [The storage server's duties](#5-the-storage-servers-duties)
6. [The interfaces](#6-the-interfaces)
7. [Constants](#7-constants)
8. [How it is tested](#8-how-it-is-tested)
9. [Choices C22 made](#9-choices-c22-made)
10. [Still open](#10-still-open)

[0077](../decisions/0077-the-object-store-and-the-storage-servers.md) says what is decided and why. This note says how. If the two disagree, the record is right. The tables of section 3 are normative for the format: the code must match them octet for octet, and golden images hold it to that. Everything this note marks as a default of C22's was chosen while building, and can be changed.

## 1. What is built

C22 is built in two parts. **A production node with a store partition runs the storage server** since C22's last step. The first part is the store:

- **`crates/store`** (`aspis-store`): the format's codecs and the store's logic, from formatting an empty partition to recovery after a crash. It encrypts and authenticates every block with the volume's key. It is `no_std`, allocates nothing, has no `unsafe` code, and takes its block device through a trait.
- **`crates/gpt`** (`aspis-gpt`): a strict reader and a writer of the GUID Partition Table (GPT; GUID is a globally unique identifier).
- **`interfaces/aspis/store/v1.idl`, `interfaces/aspis/sequence/v1.idl` and `interfaces/aspis/page_error/v1.idl`**: the storage server's interfaces, unpublished until C23b has used them.
- **`cargo xtask image`**, which writes the disk image, and `cargo xtask run --gpt`, which boots one.
- **The fuzz targets** `store-format`, `store-mount` and `gpt-read`.

**A volume is always encrypted.** The project owner decided on 2026-12-22 that a node's whole disk is encrypted in M4, and opened by the passphrase that the node asks for at each start. How it is done is Claude's default, here and in [section 9](#9-choices-c22-made). **It is built, from the prompt in the boot stub to the storage server ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)), and production images use all of it.** What was missing before, and what still is:

| Part | State |
|---|---|
| The prompt for the passphrase, in the boot stub | Built. `mount::records` reads the root records' open part without a key, `crates/unlock` decides what a disk leads to, and `crates/seal` has the prompt |
| Whoever hands the storage server its page, and keeps it while the server restarts | Built: the boot stub makes the page, and the root server keeps it, gives it to each run, and clears it at a shutdown ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 5; [0081](../decisions/0081-shutdown-reboot-and-power.md), rule 4) |
| The call by which the key service writes its slot | Built (C25), in test images: `aspis.store.genesis/1`, which the storage server serves to a grant with the key service's role alone |
| A new lock with that call | Not built. `set_genesis` and `renew_genesis` take one, and `crates/storage` has the function that such a call will use. No call asks for it, and the prompt doesn't offer a change before that (C25) |

The second part is the storage server, in six steps, the first two on the host:

- **`crates/storage`** (`aspis-storage`): the server's logic, over traits for the kernel's calls, the clock and the other servers. Step 1 made the disk over a session with the block driver, the limits of the server's own calls, the clock and the start. Step 2 made the open objects, the pager, and the handlers of the three interfaces. Then came [the start with a key](#the-start-with-a-key) and new numbers while the store runs. It is `no_std`, allocates nothing and has no `unsafe` code.

- **`programs/storage-server`**, step 3: the program, with no logic of its own. It gives `crates/storage` the kernel's calls, among them the window through which it looks at its own objects (`aspis-rt`'s `window::Paged`), takes all its memory at its start, and formats or mounts the volume. It serves `aspis.lifecycle/1`'s `stop`, so a node that shuts down ends it in order, and its `alive`, so one that hangs is started again. Its key comes [from the boot stub](#the-start-with-a-key). Its random numbers come from the entropy service, or in some of the boot test's runs [from a test's stream](#numbers-while-it-runs), which no production build has.
- **The cache job**, step 4, which the root server makes for each run ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 7; `programs/root-server/src/jobs.rs`). Out of it the program makes its objects' memory. If there is a memory server, the root server registers the job with it, and the program itself as the pager that is asked for the job's pages.

- **Memory during a commit, and power loss**, step 5. The memory server's requests go to an endpoint and a thread of their own, and the server does what they ask between the parts of a long commit ([below](#what-the-memory-server-and-the-manifest-ask-of-it)). The boot test makes memory short in the middle of a commit, and replays losses of power from a log of what QEMU's disk was given.

- **Storage in production**, step 6. The server draws all its random numbers from the entropy service through one session (`crates/storage/src/entropy.rs`), and exchanges the persisted seed with it ([below](#the-start-with-a-key)). Production's boot manifest has its entry. A node without a disk, or without a store partition, starts without it.

`cargo xtask boot-test` runs it with clients ([section 8](#8-how-it-is-tested)). No program of a production image is its client yet: C25 gives a node its authority, and C23b is the first client.

## 2. The disk

The disk has a GPT with two partitions, or three on a large disk ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6): the EFI system partition (ESP; EFI is the Extensible Firmware Interface), the store partition, which is empty in every image, and **eschatology**, the partition for encrypted copies of crashed servers' memory and for nothing else ([0098](../decisions/0098-encrypted-copies-of-crashed-servers.md), rule 7). The storage server doesn't touch eschatology. No node stores a copy there yet. `cargo xtask image` writes `build/<flavor>/aspis.img`:

| Part | Where | Size |
|---|---|---|
| Protective MBR (Master Boot Record), GPT header and entries | from sector 0 | 34 sectors of 512 octets |
| ESP | at 1 MiB | 128 MiB |
| Store partition, all zero | at the next whole MiB | 64 MiB, or `--store-size` (8 MiB to 1 TiB) |
| Eschatology, all zero | behind the store | 513 MiB for 64 copies if the image has 15,000,000,000 octets or more, 129 MiB for 16 from 1 GiB, and none below. `--eschatology 0`, `16` or `64` sets another number |
| Backup entries and header | the end of the last MiB | 33 sectors |

The GUIDs are fixed, so that two builds give the same octets ([0038](../decisions/0038-reproducible-builds-and-provenance.md), rule 1). They name the image, not a disk.

| GUID | Value |
|---|---|
| Type of a store partition | `a591b5ed-951b-4b8d-b631-926a1281e4ea` |
| Type of eschatology | `c3c59457-7723-4ba4-9878-d60ac2fc5e41` |
| The disk | `d1c7dde5-402b-43d3-b1fe-bd562bbfd9ee` |
| The ESP | `3c643cf3-ed33-4914-adc4-d2f2c452c4b3` |
| The store partition | `de1dae05-f126-4323-9127-2d8f6fab5bc8` |
| Eschatology | `f64e82f8-f020-4f27-8c49-274bca054ec3` |

**Finding the partition.** The storage server formats an empty partition that it finds, so the reader refuses every disk it has a doubt about. It refuses a sector 0 that has any record beside the protective one (a "hybrid" MBR), a table that is wrong anywhere, and a disk with two store partitions. If the first table is wrong or can't be read, the backup in the disk's last sectors stands in for it. A sound first table without a store partition is an answer, and the backup isn't asked. If sector 0 isn't the protective one, the reader looks behind it. With no table there, or a sound one without a store partition, the disk has no place for a store, and a node may go on without one. With a store partition or a damaged table there, the disk has lost its sector 0, or something wrote over it, and that is an error of its own ("unprotected"), on which the storage server fails ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2). The reader takes at most 67 sectors, whatever the disk holds. It doesn't check that the partition starts and ends on a 4 KiB boundary: the server must.

`cargo xtask test`, and `cargo xtask run` without `--gpt`, still boot the ESP alone, without a partition table.

## 3. The format

A volume is a partition's blocks 0 to N − 1, of 4,096 octets each. It has at least 2,048 blocks (8 MiB) and at most 2^40 (4 PiB). A block is as long as a page. Every integer is big-endian ([0062](../decisions/0062-core-rules-big-endian-fixed-width.md)), and every octet without a meaning is zero, and is checked.

| Blocks | What |
|---|---|
| 0–3 | Root slot 0: the root records of even generations |
| 64–67 | Root slot 1: the root records of odd generations |
| The rest of 0–127 | Reserved, zero |
| 128 to N − 1 | Tree nodes, objects' pages and log blocks |

The two root records name everything else:

```mermaid
flowchart TB
    R1["Root record g<br>the newest"] --> T1["Tree root"]
    R0["Root record g - 1<br>in the other slot"] --> T0["Older tree root"]
    T1 --> N1["Changed nodes"] --> P1["New pages"]
    T1 --> S["Nodes both trees share"] --> P["Pages"]
    T0 --> S
    T0 --> N0["Old nodes"] --> P0["Old pages, held"]
    R1 --> L["Intent log of g<br>commits since g"] --> PL["Pages of those commits"]
```

There is no map of free blocks on the disk. Mount rebuilds it from the tree ([Mount and recovery](#mount-and-recovery)).

**What a decoder accepts.** A decoder takes whole blocks, reads every octet, and refuses what it doesn't know. The exceptions are a later minor version and unknown compatible features, which it keeps. So an accepted block encodes again to the same octets ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5). A tag says that somebody with the key made the block, for this place. It doesn't say that the code that made it had no mistakes. So the decoders trust nothing because a tag was right.

### Keys

A record's key says what the record is of. Keys compare bytewise: by object, then attribute, then offset.

| Octets | Field |
|---|---|
| 0–31 | The object's ID |
| 32–35 | The attribute, u32 |
| 36–43 | The offset, u64 |

| Attribute | What the record is | Offset |
|---|---|---|
| 0 | The object's header | 0 |
| 1 | A page of its octets | The page's: a multiple of 4,096 below 2^48 |
| 2 to 0xff | Reserved, and refused | |
| 0x100 to 0x7fff_ffff | An attribute of the object's manager | 0 |

Bit 31 of the attribute marks a **working** record: one of the version of the object that nobody has committed yet, or that is being put in the committed one's place. So an object's working records are one run of keys, right after its committed ones.

An object's ID is of format version 1, and its authority is neither the Nil nor the Max UUID ([0070](../decisions/0070-the-object-id-format.md)).

### Sealed blocks

Every page, tree node and log block, and the private part of a root record, is encrypted and authenticated ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rules 5 and 10). There is no other form, not even in tests. `||` joins octets, and each label has 16 octets.

```text
number    = prefix (12 random octets) || count (u32)
block key = SHA3-256( "aspis-store-key1" || volume key (32) || number (16) || address (u64) )
sealed    = ChaCha20-Poly1305( key = block key, nonce = 12 zeros, associated data, octets )

masked number = number XOR the first 16 octets of
                SHA3-256( "aspis-store-msk1" || volume key (32) || address (u64) || tag (16) )
```

- **The cipher is ChaCha20-Poly1305** ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), June 2018, the current version), and the hash that makes the keys is SHA3-256 ([0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rules 3 and 4). Both come from `aspis-crypto` ([0069](../decisions/0069-cryptography-libraries.md)).
- **The nonce is zero, because each block key is used once.** So all that has to hold is that no number is given twice ([Numbers](#numbers)).
- **A number is never on the disk in the open.** It would show in what order blocks were written, and which belong together. A pointer has it as it is, inside an encrypted node. A block that carries its own number has it masked, beside its tag.
- **The block's address is in its key.** If a number were ever given twice after all, that would do harm only where both blocks went to one address. A root record's address is its slot's first block.

What is bound to each kind of block, as its associated data:

| Block | Associated data | Octets |
|---|---|---|
| Page | `aspis-store-data`; the volume's UUID; the object's ID (32); the page's offset, u64; the birth, u64 | 80 |
| Tree node | `aspis-store-node`; the UUID; the address, u64 | 40 |
| Log block | `aspis-store-log1`; the UUID; the chain before it (32); the address, the base and the index, u64 each | 88 |
| Root record | `aspis-store-root`; SHA3-256 of the record's open octets (32) | 48 |
| Zeros at a new log's head | `aspis-store-wipe`; the UUID; the address, u64 | 40 |

### Pointers

A pointer names a block and checks it ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 5).

| Octets | Field |
|---|---|
| 0–7 | The block's address, u64 |
| 8–15 | Its birth: the generation it was written in, u64, at least 1 |
| 16–31 | The number it was sealed with |
| 32–47 | Its tag |

A tree node says inside what address, generation and level it is of. A page has no room to say so: all of its 4,096 octets are the object's. So its object, offset and birth are bound to it. A block that was changed, swapped with another, or put back from an earlier time doesn't open.

### Tree nodes

| Octets | Field |
|---|---|
| 0–15 | The node's number, masked |
| 16–31 | Its tag |
| 32 | Kind, u8: 1 interior, 2 leaf |
| 33 | Level, u8: 0 in a leaf, at most 11 |
| 34–35 | The number of entries, u16 |
| 36–37 | The octets of entries, u16 |
| 38–39 | Zero |
| 40–47 | Its generation, u64: its pointer's birth |
| 48–55 | Its owner, u64: 1, the object tree |
| 56–63 | The node's own address, u64 |
| 64–4095 | The entries, packed, in strictly ascending order of their keys, then zeros |

**Octets 32 to 4,095 are encrypted.** So a node looks like any other block, and only somebody with the key can tell what it is. The number and the tag must be the ones that the parent's pointer has. They are in the node too, so that somebody with the key can open it without its parent: a tag that fits says that the block is a node of this volume at this address. A scan can find every node that way, and rebuild metadata.

An interior node's entry takes 92 octets: a child's lower bound, which is a key, and the child's pointer. A leaf's entry is a record:

| Octets | Field |
|---|---|
| 0–43 | The key |
| 44 | The value's kind, u8 |
| 45 | Zero |
| 46–47 | The value's length, u16 |
| 48– | The value |

Between nodes:

- Every key of a child is at least the child's lower bound, and less than the next child's.
- An interior node's first key is its own lower bound, which is all zeros at the tree's left edge. A leaf's first key may be greater than its bound.
- Every node but the root has at least 1,008 octets of entries, a quarter of the 4,032 it has room for. The space reserved for metadata depends on it.
- A root that is an interior node has at least two children.

### Records

| Kind | Of | Value |
|---|---|---|
| 1 | A header | An object's header, 64 octets |
| 2 | A page | A pointer, 48 octets |
| 3 | An attribute | 0 to 512 octets, the manager's |
| 4 | An attribute | None: in the working version, the attribute is gone |

An object's header:

| Octets | Field |
|---|---|
| 0–7 | The object's size in octets, u64, at most 2^48 |
| 8–15 | The floor, u64: committed pages from this number on are gone; 2^64 − 1 for none |
| 16–23 | How often the object was committed, u64 |
| 24–27 | The number of the manager that made it, u32 |
| 28–31 | Flags, u32: 1 committed, 2 deleted |
| 32–63 | Zero |

A committed header has no floor and no flags. A working header whose size has fewer pages than the committed one's has a floor, which is at most its own number of pages. Without one, the pages past the new end would stay, so a mount refuses such a volume. Once those pages are gone, promotion removes the floor before the header. In a working header, "committed" says that this version is durable and is on its way to the committed one's place, and "deleted" that this version of the object is that it is gone.

A page without a record is all zeros. So a new object takes no blocks for its pages until they are written, although it reserves them.

### The root record

A root record takes 16,384 octets, four blocks. The record of generation g goes to slot g mod 2.

| Octets | Field |
|---|---|
| 0–7 | `ASPISTOR` |
| 8–9 | Major version, u16: 1 |
| 10–11 | Minor version, u16: 0 |
| 12 | Block size, u8: 12, for 2^12 octets |
| 13 | Algorithm, u8: 2, ChaCha20-Poly1305 with a key for each block |
| 14–15 | Zero |
| 16–23 | Incompatible features, u64: none |
| 24–31 | Read-only-compatible features, u64: none |
| 32–39 | Compatible features, u64: none |
| 40–55 | The volume's UUID |
| 56–63 | The generation, u64, at least 1 |
| 64–71 | The volume's blocks, u64 |
| 72–79 | The first data block, u64: 128 |
| 80–111 | The key ID: SHA3-256 of `aspis-store-kid1` and the volume's key |
| 112–159 | The pointer to the tree's root |
| 160 | The root's level, u8 |
| 161–167 | Zero |
| 168–175 | The log's base generation, u64 |
| 176–183 | The next log block's address, u64 |
| 184–191 | Its index, u64 |
| 192–223 | The log's chain; zero for this record's own hash, at 16352 |
| 224–225 | The number of counters, u16, at most 64 |
| 226–231 | Zero |
| 232–1767 | The counters, 24 octets each: an authority's UUID and its mark, u64, 0 for none |
| 1768 | Whether there is a seed, u8: 0 or 1 |
| 1769–1775 | Zero |
| 1776–1839 | The persisted seed |
| 1840–1841 | The genesis record's length in octets, u16; 0 for none |
| 1842–1847 | Zero |
| 1848–10039 | The genesis record |
| 10040–10167 | The lock: the volume's key, wrapped |
| 10168–10295 | The place of a second lock: zero |
| 10296–16319 | Zero |
| 16320–16335 | The record's number, masked, with the slot's first block as its address |
| 16336–16351 | Its tag |
| 16352–16383 | SHA3-256 of octets 0 to 16,351, as they are on the disk |

**Octets 112 to 1,839 are encrypted:** where the tree and the log are, the counters and the seed. The rest is open. What is bound to them is the hash of octets 0 to 111 and then 1,840 to 16,319, the open ones. **The store doesn't encrypt the genesis record. Its owner does:** the key service seals it under a key of its own, which comes from the same passphrase and which the storage server never has ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 6). So whoever has only the disk has no key of the node. The lock is open too, since it is read before there is a key.

**A record is checked twice.**

- **The outer check needs no key.** By the hash at the end it tells a whole record from a torn one, and it says whether this version of the code may read it. `probe` uses it, and so can a loader that looks for the lock. It protects against damage, and not against somebody who changes the disk.
- **The inner check opens the record with the key.** Only then is it known that nobody changed it, the open part included. The key ID tells another volume's key from a record that was changed.

**The locks.** The store carries the first one and never reads it. Its 128 octets are `aspis-seal`'s: the version and the method, the cost and the salt of the passphrase's derivation, a step, a nonce, and the volume's key, encrypted. The table is in that crate's module `lock`, and the volume's UUID is bound to it. `format` refuses a lock of zeros, since nobody could open that volume again. The second place is kept for a recovery key. A record that has anything in it is refused as unsupported.

**Versions.** Another major version, block size or algorithm is refused as unsupported, and so is an unknown incompatible feature. Algorithm 1, a SHA3-256 checksum without encryption, was the store's while it was being built. No volume that anybody keeps has it, and it is refused like any other. The octets that name the first three are checked before the hash, whose place and kind they decide, so a record could seem to be of a later version when it is only damaged there. If its hash is right once they are put back to version 1's values, the record is a damaged one of version 1, and the other slot serves. An unknown read-only-compatible feature is refused too, since the store has no read-only mode. A later minor version and unknown compatible features are kept. The octets that are zero today are still checked then, so a feature that gives one of them a meaning needs an incompatible or a read-only-compatible bit. A compatible feature has another limit: this version changes the volume and keeps the bit. So whatever such a feature stores must say which generation it was written for, or a later version would trust it when it is stale.

**The log's place.** A log starts at its root record: the base is the record's generation, the index 0 and the chain zero. Only recovery writes a record that keeps an earlier record's log. It has that log's base, how far the log was replayed, and the chain there.

### The intent log

The log holds what was committed since the last checkpoint. Each block names the next one.

| Octets | Field |
|---|---|
| 0–15 | The claim: the first 16 octets of SHA3-256 of `aspis-store-clm1`, the volume's key, the address, the base and the index, u64 each |
| 16 | Flags, u8: 1 the first block of a transaction, 2 the last |
| 17 | Zero |
| 18–19 | The number of items, u16 |
| 20–21 | The octets of items, u16 |
| 22–23 | Zero |
| 24–31 | The base generation, u64: that of the root record the log starts from |
| 32–39 | The block's index in the log, u64, from 0 |
| 40–47 | The block's own address, u64 |
| 48–55 | The next block's address, u64 |
| 56–63 | Zero |
| 64–4063 | The items, packed, then zeros |
| 4064–4079 | The block's number, masked |
| 4080–4095 | Its tag |

**Octets 16 to 4,063 are encrypted.**

**The chain.** A block's last 32 octets, as they are on the disk, are the chain's next value, which is bound to the block after it. The chain starts from the root record's own hash. So a log that another root record left at the same addresses, even one of the same generation, never follows this record.

**The claim** says, to somebody with the key, that a block which doesn't open was meant for this place in this log. So a mount can tell a log that a crash cut off from whatever was at that address before. Without the key a claim looks like any other octets.

An item:

| Octets | Field |
|---|---|
| 0 | The item's type, u8: 1 object, 2 record, 3 counter |
| 1 | A record's kind, u8, as in the tree; zero in the others |
| 2–3 | The length in octets of the object's ID, the record's value or the counter's row, u16 |
| 4– | Object: the ID, 32 octets |
| | Record: the attribute, u32, with bit 31 set; the offset, u64; the value |
| | Counter: an authority's UUID, 16 octets, and its mark, u64 |

A record is of the object of the last object item before it, in the same block. A transaction is one of:

- **A commit** of 1 to 16 objects, in at most 16 blocks. Each object has an object item and all of its working records, its header first, with the committed flag set. Its pages are below its size. A block that goes on with an object repeats the object item. IDs, and an object's keys, strictly ascend.
- **One counter's** new mark, in a block of its own.

A log has at most 64 blocks. A transaction of 16 blocks has room for the pointers of 975 changed pages of one object, a little under 4 MiB.

## 4. How it works, and why it is safe

### What encryption protects, and what it doesn't

**It protects a disk that was taken.** Without the key nobody reads a name, a page, an attribute or an object's size. Without it nobody makes a block that opens, either.

**What a thief still learns.** The boot files, the partition table and the open part of a root record can't be encrypted, since they are read before the passphrase is known. They show:

- that this is an ASPIS volume, its version, UUID and size, and, from the lock, what a guess of the passphrase costs;
- how many checkpoints were made;
- of the sealed genesis record its length, and so roughly how many keys and former identities the node has, and the emergency public key, which is the same on the nodes of one realm ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 6);
- how much of the partition was ever used. The store fills it from front to back before it uses a block again, so a block's place also hints at when it was written;
- from two copies of one disk, which blocks changed in between, and so how busy the node was.

**What was on the disk before stays readable** until something is written over it. Formatting writes nine blocks, and looks at blocks 0 to 127 alone. `cargo xtask erase-node` without `--whole` writes over those blocks alone, too, and over eschatology, which has the copies of crashed servers' memory. So a node needs a new disk, or one that was erased in full.

**A taken-over disk driver learns more, while the node runs:** which blocks are read and written, when, and in what order. From that it can guess the tree's shape, how large a commit is, and which data is used together. It can lose data and stop the node, but it can't change what is stored. Once the store has mounted in this run of the computer, it can't show it an older state either ([The witness](#the-witness)). At the first mount after a start it can.

**What goes unnoticed:**

- **An older state of the whole volume,** put there while the node is off, or by a taken-over driver before a reboot. A taken-over driver can also show one at the first mount after a start, when there is no witness yet, and the disk itself needs no change for that. An older state is as well sealed as the newest. **Access that was taken away since then is back.**
- **The last seconds before a power cut.** Whoever has the disk can cut off the end of the log, or damage the newer root record, and needs no key for it. It looks like a power cut a moment earlier. What is lost is what was committed since the older root record was written. With a checkpoint every 5 seconds, and one more after a quiet time, that is about ten seconds, or more if the disk is slow. **Such a change may be access that was just taken away.** Nothing on the disk itself can show it.
- **A running virtual machine whose saved state is started twice,** where nobody tells ASPIS. Both copies give the same numbers until each has a prefix that came from noise it took after the start. Where both wrote different data to one address in that time, somebody with both disks learns how the two differ, and may be able to forge a block for that place. So a saved state must never be started twice. It also has the key in it.

**Losing the key loses everything.** The two root records are the only places for the lock. If both are damaged, or the passphrase is forgotten, nobody can open the volume. [A forgotten passphrase](a-forgotten-passphrase.md) says it for whoever runs a node, and how the disk can be used again: `cargo xtask erase-node` writes zeros over blocks 0 to 127, where both root records are, or over the whole partition.

**One bad place can stop a node.** A mount reads every tree node, both root records and the log. If a block of these can't be read, the volume doesn't mount. If a tree node is damaged and both root records lead to it, it doesn't mount either. By the estimate of [section 9](#9-choices-c22-made), about one block in thirty of a full volume is a tree node. A damaged page costs that page alone. If the bad place is in a root record or in the log, a copy of the disk with zeros there mounts, and lacks the last changes. With a tree node that doesn't help. There is no repair tool yet ([D174](design-backlog.md#mh-hardware-and-hardening)), and one will need the volume's key.

### Numbers

A number names one encryption of one block. If one were ever given twice with different octets, the volume would go on working, and leak. So one object, `Numbers`, gives them all:

- It is neither `Copy` nor `Clone`, and one function alone takes a number from it. `format` borrows it, and the mount that follows takes the same one, so the count goes on. A mount that fails uses it up.
- **Each start of the store has a new random prefix,** drawn before its first write. A crash, a restart and a copied disk then need no special case, and nothing about numbers is kept on the disk.
- The count goes up before the block goes to the disk, whatever becomes of the write.
- **It asks its source before each block.** The source is the storage server's, over the entropy service. It says to keep the prefix, gives a new one, or says to stop. After a stop the old prefix is never used again. A prefix of zeros, or the last one again, counts as a stop.
- A prefix gives 2^32 − 1 numbers. Then, and after a stop, a call fails with "no number" and the volume goes offline.

Address and birth don't serve as a number, because they repeat: a block that was freed before a commit is used again in the same generation, and after a crash the same generation is made again with other data.

The limits, all far away:

| What | Limit |
|---|---|
| Two equal prefixes among 2^32 random ones | A chance of 2^-33. At one prefix a minute, that many take 8,000 years |
| Octets under one block key | At most 4,096. RFC 8439, section 2.8 allows 274,877,906,880 for one key and nonce |
| *v* forged blocks, tried anywhere on the volume without the key | One of them passes with a chance of about *v* × 2^-94, by RFC 8439, section 4 |

The construction is ASPIS's own, from standard parts. Nobody outside the project has looked at it yet.

### The witness

An older state of the volume opens as well as the newest. While the store runs, it has the newest in its memory. But a taken-over driver could make the storage server fail, and show its next run an older one. So the store writes down what it left in 184 octets of memory that outlives the storage server and that the driver can't reach. They are zeros at each start of the computer.

| Octets | Field |
|---|---|
| 0 | The state, u8: 0 for none; 1 or 2, the place that counts; 4 more if the other place is *begun* |
| 1–7 | Zero |
| 8–95 | Place 1 |
| 96–183 | Place 2 |

A place:

| Octets | Field |
|---|---|
| 0–7 | The root record's generation, u64 |
| 8–39 | Its hash |
| 40–47 | The base generation of its log, u64 |
| 48–55 | The index that its log goes on at, u64 |
| 56–87 | The log's chain there |

A change writes the place that doesn't count, and then the state, which is one octet. So a run may end anywhere. What a mount finds counts before the mount writes anything. A root record is begun before it is written, and counts once it is flushed. A transaction moves the log's place once it is flushed. While a mount replays a log, the witness names the end of the log that was found, not how far it was replayed.

**With a witness, a mount takes the root record that it names,** or the one that was begun if that one is whole. The log must reach the place that it names. Otherwise the mount fails with "older" and writes nothing. It never goes back to the older root record, even if the newer one's tree is damaged. So damage to a log's last block after a restart also gives "older": the store can't tell the two apart. After a reboot there is no witness, and the ordinary rules hold.

The store has one caller, the thread of the storage server that serves, and no locks. It assumes this of the device: writes to one block land in order, writes to different blocks land in any order, and until a flush each may land whole, in part, or not at all. A part is a sector of 512 octets.

### Two versions of an object

A change goes to the object's working version: records beside the committed ones, which stay as they are. The first change copies the committed header. A commit makes the working version the committed one. A mount drops a working version that nobody committed.

So an object always comes back as it was last committed: its octets, its size and its attributes. Reclaim may write a page back and a checkpoint may follow, and still nothing of a half-done update becomes durable. Without this, the atomic commit of a set ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 3) would promise nothing.

Reading page p gives the working record's page if there is one. If not, it gives zeros when p is at or past the working header's floor, and else the committed record's page, or zeros. Octets past the object's size in its last page always read as zeros. They are made zero on the disk only when the object grows, so a shrink is one header, whole or not at all.

### Steps

Every call is made of steps. Before a step, the store makes sure of the blocks the step can take, with a checkpoint if it must. It never takes a checkpoint within a step. So whatever a step leaves may become durable, and a mount can go on from there.

A change of the tree first reads every node it needs, siblings included, and only then changes the first one. So a read error leaves the tree as it was.

### Free blocks

The space map is three bitmaps in memory, a bit a block each: used, freed since the last checkpoint, and freed in the interval before that. A block that was freed stays held until two more checkpoints are done. The older root record still names it until then, and falling back to that record works only if its whole tree and log are still there.

One kind of block is free at once: a tree node, or an uncommitted page, that was written since the last checkpoint. No root record or log names it.

### Reservation

[0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 6 promises that a write within an object's size never lacks space. An object reserves:

| What | Blocks | Octets of records |
|---|---|---|
| Each page of the larger of its two versions | 2 | 192 |
| Its headers | | 224 |
| Each attribute value, of either version | | 96 and its length |

A page reserves two blocks because its committed and its uncommitted version exist side by side. The records' octets count as tree nodes at one block for every 896 octets, and 16 blocks more: a node other than the root holds at least 1,008 octets, and costs its parent 92. Everything together must fit in the volume's data blocks less the **slop reserve**: a 32nd of them, and at least 512 blocks (2 MiB). Creating an object, growing one and setting an attribute are the only calls that can say "no space". Before one does, the store finishes every commit whose space can still be freed.

The cost is that a full volume holds about 44% of its size in object data, and one of 8 MiB, the smallest, 31%. The slop reserve is what changes, checkpoints and the log work in, however full the volume is. A mount computes the reservation again from the tree, and refuses a volume that reserves more than it has.

### Commit

`commit` takes 1 to 16 objects. An object without changes is already durable, and takes no write. For the others:

1. Check the whole set. If one object is missing, or is named twice, nothing changes.
2. Make sure of the space for all of it.
3. Set the committed flag in each working header, all in one step. The flags are only in memory yet.
4. Make them durable. A small commit goes to the log: its blocks, with every working record of its objects, and then one flush, which also covers the pages written before it. A commit is a checkpoint instead if it takes more than 16 blocks, if the log has too little room left, or if the volume would be left with too little free space for a mount to replay it ([Room for a replay](#room-for-a-replay)).
5. Return. The commit is durable.

A crash leaves all of the flags or none. An error once the first flag is set takes the volume offline, since nobody knows then what is durable. The next mount shows it.

### Room for a replay

A mount that replays the log builds the tree of each commit in turn, and until it is done it keeps every block of the log and every page that the log names. A volume with too little space for that could never be mounted again, so a commit goes to the log only if it leaves enough.

What the last commit left free isn't enough by itself. Records that came and went within one log made the tree larger for a while. The running volume got those nodes back at once, and a mount needs them again. The mount's tree may also have more nodes than the running one had for the same records. So the store keeps the most octets of records that were reserved at any time since the last checkpoint, and from them the most nodes that a tree of those records can have. A commit in the log leaves free:

- the difference between that number and the nodes that the tree has now;
- what the largest step of a replay takes, in the highest tree of so many nodes;
- 128 blocks more: 64 for the step, and 64 for the counters that may be logged later.

This is a bound for the worst case, so on a nearly full volume some commits are checkpoints that would have fitted the log. Even on a volume with nothing left to reserve, a new log has room for commits.

### Promotion

After a commit, the working records still have to take the committed ones' places. That can wait: the flag alone says which version counts. `work` does it, one record a step, whenever the server has nothing better to do. A change of an object finishes its promotion first, which takes long after a large commit; `work_on` does it in pieces. At most 32 objects wait, and a commit that needs more finishes the oldest.

Of a deleted object, every record goes, the headers last. Of any other, the committed pages from the floor on go first, and then the floor. Then each working record takes its place: it is removed and the committed one put, in one step, since a checkpoint between the two would name the page twice or lose it. The header comes last. Promotion keeps nothing in memory but the object's ID, so it goes on from wherever a crash left it.

### Checkpoint

A checkpoint of generation g:

1. seals and writes every changed node, children first, so that each parent gets its children's numbers and tags, and takes a block for the head of the next log, which starts empty;
2. flushes, so that everything the new root record names is durable;
3. seals the root record of g, writes it over that of g − 2, and flushes. The [witness](#the-witness) has the record as begun before that, and as the one that counts after it;
4. frees what was held for the record of g − 2.

A crash before the end of step 3 leaves the record of g − 1, and one after it the record of g. Both name whole trees. A root record that was torn at any of its blocks fails its hash. A checkpoint commits no object.

**One more after a quiet time.** What can be cut off unnoticed is what the newer root record has and the older one hasn't. If a node made one checkpoint and then fell quiet, that would stay so for hours. So `wants_second` says whether anything was made durable between the last two root records. The server then takes one more checkpoint, after which it says no, and an idle volume writes nothing.

### Mount and recovery

1. Read both slots, and check each record from outside. If either can't be read, is of another version or has a feature this code doesn't know, stop. A slot that is only damaged, in the octets of its version too, leaves the other. Then open both with the key. A record that is whole and doesn't open is passed over, and the report says why: it is of another key, somebody changed it, or it says what no store writes. If none opens and one is of another key, the mount fails with "wrong key". With a [witness](#the-witness), only the record that it names counts.
2. Walk the whole tree of the newest record that opens. Open each node, check it against its parent, and check each block's address against the map. This rebuilds the space map and the reservation. If a block of the tree is **wrong**, try the older record. If a block **can't be read**, stop: another try may do better, and going back would lose the newest commits.
3. Follow the log. A transaction counts if all of its blocks follow the chain and open, and every page it names opens. One flush covers the log and the pages, so a crash can leave a log block without its page. The log ends at the first transaction that doesn't count.
4. Mark what only the older root record needs as held, as long as 64 blocks stay free. An older record of another volume is ignored.
5. Finish the objects whose working version is flagged as committed, and drop every other working version.
6. Replay each transaction: put its records back as an uncommitted working version, a step each; then, in one step, flag it and move the log's place on; then promote it.
7. Raise every counter's mark.
8. Write sealed zeros over the head of the new log, and take a checkpoint, or two if there is any counter. The zeros are 4,064 octets, sealed like a log block, with a number and a tag at its end. They look like any other block, and no claim fits them.

Nothing is written before step 5, so a mount that stops earlier leaves the disk as it was. During steps 5 to 7 every freed block is held, because the log may name it. If the volume is too full to go on without a checkpoint, that checkpoint keeps the old log, with its place in the root record. A crash within a recovery is like any other crash: the next mount starts again from step 1.

A mount reports what it did: whether it went back to the older root record and why, why a whole root record was passed over, how many transactions it replayed, and why the log ended if it ended in something that claims to be a part of it. A crash within a commit that never returned looks the same as damage to one that did, so the report says only that one of the two happened.

**Three cases that tags alone don't catch:**

- **A disk that loses a root record it said was durable.** The mount then finds the older record, whole, with its log. After a restart of the storage server alone, the witness catches it.
- **A stale log at the right address.** Its chain starts from another root record's hash, so it doesn't open.
- **A stale log that claims to be this one.** Two mounts of one volume can write root records of the same generation, with their logs at the same address. The second record has another number and so another hash, and the first log doesn't follow it. But its claim has the same address, base and index, so the next mount would report a commit that was cut off. That is why a mount writes over the new log's head first.

### Sequence numbers

`reserve_block` raises an authority's mark in the counter table, logs the new mark, flushes, and only then returns the block of numbers. So no number is given twice after a crash. A disk that loses a root record could still bring back a lower mark. Three things keep that from giving a number twice:

- Every mount raises every mark by 2^24, and to at least 65,535 + 2^24. A lost root record and its log had at most 65 marks that the older one's log hasn't, each for at most 2^16 numbers, which is about a quarter of 2^24.
- A mount that raises marks takes two checkpoints, so both root records have them before a number is given.
- A new authority's row also goes to both root records before the call returns.

Gaps are allowed, and reuse never is ([0001](../decisions/0001-object-identifiers.md), rule 4). A counter lasts for about 2^40 mounts. Two root records lost in a row are outside what the store promises.

### The seed and the genesis record

Neither is ever in the log. A change of either goes to both root records before the call returns, so no slot keeps the old one. The blocks of a root record are the only ones that hold them, and no `Debug` output prints them. The seed is in the encrypted part. The genesis record is in the open part. It comes sealed from the key service, so the store doesn't know what it says ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 4).

**Two calls write the genesis record.** `set_genesis` replaces it. `renew_genesis` is for a node with a new identity: it also gives the new authority its row in the counter table, at mark 0. The record, the row and a new lock, if there is one, go into one root record, and that is written to both places before the call returns. After a crash, each root record has all of the old or all of the new. It refuses an authority that has a row already, since a mark never goes back, and a 65th authority. After a refusal nothing has changed.

**A new lock** goes into the same write as a new genesis record: both calls take one. After a crash, each root record has the old two or the new two, never one of each. The volume's key stays as it is. So an old lock, on an older copy of the disk or in a place that a flash drive kept, still opens today's volume with the old passphrase ([D173](design-backlog.md#mh-hardware-and-hardening)).

### Formatting

`probe` says that a partition is empty, formatted or foreign. It needs no key. **Empty** means that no root record passes the outer check and every reserved block is zero, except those of slot 1. `format` takes the volume's key, its lock and the numbers. It refuses a key or a lock of zeros, which is what memory holds that nobody filled: anybody could read such a volume, or nobody could open it again. A mount refuses such a key too, before it reads anything. `format` writes an empty leaf, flushes, writes root record 1 to slot 1, flushes, writes root record 2 to slot 0, and flushes. So a crash within it leaves a partition that is still empty, or a volume. The store never writes to a foreign partition. That includes a volume whose root records are both damaged.

### Errors

| What happened | What the store does |
|---|---|
| A page can't be read, or doesn't open | The call fails. The page reads as zeros in the caller's buffer, and the volume goes on |
| A tree node can't be read, before a change began | The call fails, and nothing changed |
| A tree node can't be read in the middle of a change of many steps, such as a long shrink | The volume goes offline, so that nobody commits half of the change |
| A write or a flush fails | The volume goes offline, since nobody knows what is durable |
| There is no number for the next block | The volume goes offline. Only a mount with a new prefix goes on |
| A mount finds another key, or a state older than its witness | The mount fails, and nothing was written. Neither may ever be followed by a format |

An **offline** volume takes no changes until it is mounted again. Reads go on. The disk then has every object's last commit, and perhaps the one that was under way.

## 5. The storage server's duties

The library makes no kernel call. The server that runs it has these duties. `crates/storage` does them all, with the kernel's calls that its program makes, but for one part: a new seed after a restore, which nothing signals in M3. It relies on the boot stub and the root server for the memory of 19, which is in the page that they hand it:

1. **One thread calls the store,** the one that is both the server of `aspis.store/1` and the pager of every object. A call returns when it is done. The program's other thread only listens for the memory server ([below](#what-the-memory-server-and-the-manifest-ask-of-it)), and has nothing of the store.
2. **A stable copy of each page.** It copies a dirty page out of its mapping window into a buffer of its own before it calls `write_page`. If a client could write to the page during the call, what is sealed could be a mix of two versions.
3. **Only resident pages through the window.** It is the pager of those very objects. If it touched a page that isn't resident, it would wait for itself.
4. **Cleaning before a commit.** It cleans the objects' dirty pages, which write-protects them, and writes them with `write_page`, and then calls `commit` ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 3). It answers only after `commit` returned. The pages go in groups of 64: it asks which are dirty, cleans exactly those, maps the group, and copies and writes one after another. A page that a client writes after the clean is dirty again, and the next write-back has it.
5. **Stopping when a change may be lost.** After a clean the kernel takes the page for unchanged, so only the server knows that it isn't on the disk. `write_page` can fail there and leave the store online. An eviction would then lose the change, or a later commit would leave it out and still say yes. So any failure between a clean and the end of its write stops the volume, by a flag of the server's own. All that can fail without harm comes before the clean.
6. **Short calls while faults may wait.** The thread that calls the store is the pager too, so no page is supplied during a call. It calls `work` with a small budget when no page request waits. These calls take a step for each record they go through. A server can make them short first, and serve page requests between the pieces:

   | Call | What takes long | What to call first |
   |---|---|---|
   | `write_page`, `resize`, `delete`, `set_attribute`, `remove_attribute` | The object's last commit isn't promoted yet | `work_on` for that object with a small budget, until it says that nothing is left |
   | `resize` to a smaller size | Each uncommitted page past the new end | Several smaller shrinks, one after the other |
   | `revert` | Each uncommitted page and attribute | `revert_some`, until it drops nothing more. Then only the revert may follow |
   | `commit` | 32 objects wait, and the oldest are finished | `work` |
   | `create`, `resize` to a larger size, `set_attribute` | There is no room, and every waiting object is finished | `work`, until nothing is left |

   Between the pieces of a shrink, calls see the size reached so far, so the server answers for the pages past the end it is going to. If a piece fails and the volume is still online, the object keeps the size of the last piece. Any call may still take one or two checkpoints. A mount takes as long as it takes, before anything is served.

   `crates/storage` does all of these: promotions 8 records at a time, shrinks and reverts 256 pages at a time, and `work` in between messages too. A `create` also promotes the deletion of an object that had the same ID. A change that finds no time for the promotions is refused with `write_back_unfinished`, and has changed nothing (duty 7). A shrink or a revert that has begun goes on to its end. If the disk fails in the middle, a shrink leaves a shorter object, and a revert stops the volume, so that nobody commits half of one.

   A shrink of 5,000 pages to none, right after their commit, took 12.5 s, nearly all of it promotion. If nobody committed the pages, the shrink itself is what takes long: 198 calls of the disk in the tests' model. An object on M3's volume of 64 MiB has at most about 7,000 pages. **For C76,** which makes volumes grow: a shrink or a revert of many more pages could take longer than a turn may.

   A change that finds no free frame for a tree node writes every changed node first, up to 192 in the program, and that took 3.6 and 4.9 s. So the server calls `write_ahead` between the parts of its work, which writes 16 of them at a time until half of the frames are free.
7. **A bound for each turn.** A turn begins no group of pages after 20 seconds of write-back, and no promotion that a change waits for. The call is then refused with `write_back_unfinished`. Nothing is committed or changed, what was written or promoted stays so in the store, and the next try goes on from there. With one disk operation that fails, at most 20 seconds, and 5 for the rest, a turn takes at most 45 seconds. Of the 5, the store's own commit took at most 1.5 s, and a step of an eviction 1.0 to 3.1 s. The server logs a turn that is longer than any before it and than half a second, and likewise the longest time in which it didn't look for the memory server.
8. **Checkpoints.** It calls `checkpoint` every 5 seconds if anything changed, and sooner when `wants_checkpoint` says that one is due: the log has too few blocks left for the largest commit, or fewer blocks are free than half of the slop reserve. If `wants_second` says so, it takes one more 5 seconds after the last, and one at an orderly end. A call that can't wait for that takes a checkpoint itself.
9. **Evicting past a shrink.** When an object shrinks, the server changes the store first, and then cleans and evicts the pages past the new end. The kernel would otherwise go on showing them. A page that is pinned, or that a client writes meanwhile, may stay. It is never written back. When an object is deleted, reverted or closed, its memory object ends, for everybody who has it.
10. **Zeros before growth.** What an object gains reads as zeros, and the store sees to that for the disk's copy only. A resident page can hold other octets there: whatever a client wrote past the end, or what a shrink left. So before it calls `resize` to a larger size, the server writes zeros over every resident page of the part that is gained, and over the end of the last page.
11. **Failing what isn't there.** It answers a page request that `read_page` refuses with a Fail, whose key is one of `aspis.page_error/1`'s.
12. **Keeping write errors apart from read errors.** A driver that queues writes reports a failed one at a later write or at the flush, never at a read. The store goes on after a failed read, and must not after a failed write.
13. **Memory.** It gives the store its frames for tree nodes, at least 48, the space map, 3 bits a block, and 44 KiB of buffers. The buffers hold both root records, open, and so the seed. The frames hold open tree nodes. It never prints, copies or shares them. The driver gets sealed blocks alone.
14. **A stopped volume.** Once the store is offline, or a change may be lost, the server takes no changes, and evicts no page: one in memory may be the only copy. It still supplies pages, and an object can still be opened to read. It reports to the root server that it has failed, once, and goes on running. Only a new run mounts the volume again.
15. **Work between messages.** A step of an eviction, of at most 64 pages, a checkpoint, or `work`: one piece when no message waits. If messages come without end, a step of an eviction follows each of them, since a client waits for its pages, and one of the other pieces comes after 32. Before each piece the server looks whether the memory server asked for something. A client can open an object of 1 GiB that has nothing in it, and an eviction that passed all of that would take thousands of steps. So the server keeps the end of the highest page that can be resident, for each open object: a Supply raises it, and a shrink lowers it to what is left. No search for pages goes past it. A page past the end that is pinned keeps it up, so a manager's 16 objects can still cost an eviction up to 16 times the length that the volume had room for.
16. **The volume's UUID** comes from the entropy service when it formats the partition ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 9).
17. **The volume's key.** 32 octets that the entropy service drew for this volume alone, since it lives as long as the volume ([0021](../decisions/0021-entropy-before-keys.md), rule 5). A key that was on its way while the computer was restored from a saved state is thrown away, and another is drawn, since a copy of the computer may have the same one ([0076](../decisions/0076-the-entropy-service.md), rule 8). The store takes it by reference and keeps no copy. Whoever has it can read the whole disk. So the page that was handed over is the only place where it is kept, for as long as the server runs. The server's stack isn't free of it, though: the store hashes the key for each block, and that leaves pieces of it there. So a copy of the server's memory counts as the key, even one without that page.
18. **The numbers.** It makes one `Numbers` for each run, with a new prefix from the entropy service before the first write, and gives the one that it formatted with to the mount. Its source draws a new prefix after a minute of sealing, when the entropy service has reseeded, and before the count ends. After a restore ([0076](../decisions/0076-the-entropy-service.md), rule 9) it waits for a new one, and says to stop if none comes ([Numbers while it runs](#numbers-while-it-runs)).
19. **The witness's memory.** 184 octets that are zeros at a start of the computer and stay as they are over a restart of the storage server.
20. **A search for a manager's objects** (`objects`; C23b). A call looks at 256 objects at most, or for 1 second, and at one object at the least. After each object the server looks whether the memory server asked for something. The server keeps the place at which the next call goes on, one for each bind grant. So a search is as long as the volume has objects, whoever they belong to, and no call of it is long. **At a damaged node of the tree the search is over.** A manager gets its objects that come before it, with `done` and `missing`, so it knows that it may have more, and every later call says the same. A search doesn't step over such a node yet, so the manager gets none that come after it. **Where the device fails, a call ends with what it has found, and the next one is refused with `media_error`,** until the device works again.
21. **A page by a call** (`read_page`, `write_page`; C23b), for an object that isn't open. So the cache never has such a page, and there is one copy of it. An open object's pages are in its memory object, and these calls are refused with `object_is_open`. A page that is written this way counts as a change, as any other does, for the checkpoints too.
22. **Rows for every manager** (C23b). Each manager with a bind grant can always open 3 objects, whatever the others have open. With eight grants, the most that there can be, one manager gets 11 at the most. With fewer it may get up to 16.
23. **Memory for long messages** (C23b). A page doesn't fit in a message. So the server has 12 buffers of two pages for its answers, and room for one long request. All of it is there from the start, so no call waits for memory. One buffer is kept for each account.

A logged commit and a sequence block cost one flush. A checkpoint costs two. Adding an authority, replacing the seed and setting the genesis record, with or without a new lock, take two checkpoints each.

### What the memory server and the manifest ask of it

The storage server's entry (`tools/boot-manifest/src/entries/storage.rs`), in production's table and in the boot test's, has to fit the memory server ([0074](../decisions/0074-the-memory-server.md)), the checks of the boot manifest (`crates/boot`) and `crates/storage`'s own times:

| What | What holds |
|---|---|
| **The order** | After the memory server and the block driver in the manifest. A shutdown stops it in the phase `storage`, before the drivers. The memory server is never stopped ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 4) |
| **What it needs is critical** | Storage is critical ([0082](../decisions/0082-supervision-of-system-servers.md), rule 2), and what a critical entry can't start without is critical too (rule 1), which the check requires. So the device manager, the PCIe driver and the boot disk's driver are critical, in production's table and in the tests' |
| **Priority** | No thread of an entry calls a server that serves at a lower priority. The memory server's two endpoints are at 191 and the block driver's at 150, so the storage server is at 150 at most. It serves at or above each of its clients, and at 64 or above, for the root server |
| **Share** | The shares of all entries that a node with one core starts have to fit there, with the root server's. The memory server has 17% of core 1, and the storage server 10% of core 2: 8% for the thread that serves, and 2% for the one that listens. The pager must evict a batch, 64 pages, in the time that the memory server gives it, below |
| **Its own pages** | `pages` and `limit_pages` are equal, since its own job never borrows ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 7). So they hold everything that it ever touches, its stack included. At its limit nobody lends it any. It has 1,024, and 252 of its job's 1,088 were free with all memory touched |
| **The cache job** | `cache_pages` reserved, at most `cache_limit_pages`, and a piece of 2^17 octets or more, which holds 4 KiB for each of the 32 open objects. The piece comes out of the entry's service piece. The memory server has 32 places for jobs, and the check lets the other entries and the cache jobs take 31. The entry has to come after the memory server, which the check requires too. Reclaim leaves a job its reservation and 64 pages more, and nothing else is sure. The entry reserves 256 pages and may have 1,024 |
| **`ready_within_ms`** | 60 s, since the root server ends a manager that doesn't answer a call of its in that time, and a turn may take 45 s, and 10 more after a restore |
| **`stop_within_ms`** | Up to 60 s: phases 4 to 6 have 45, 5 and 10 s by default, for the turn under way, the seed and the checkpoint. One `stop` covers them |
| **`liveness_ms`** | 100 s. The root server ends a run that leaves its question whether it hangs without an answer for that long ([0082](../decisions/0082-supervision-of-system-servers.md), rule 7). The question waits behind a commit, for the turn under way, and the limit has to be more than twice the longest, 45 s. With less, the root server would end a healthy server |
| **A request to evict** | Is sent only to a pager that waits in a receive at that moment. The memory server then looks at the job's accounts, and doesn't need the `done`. So `done` goes through `aspis_session::memory::Pager`, which stays silent when the job has to wait, and with a deadline far below `MEMORY_MS`, since the same thread serves the page requests |

**A turn may be longer than the memory server waits.** It waits 5 s for a pager of the job that needs the memory (`pager_within_ms`), and 1 s when another job does (`reclaim_within_ms`). A commit of all that the cache holds takes 11 to 23 s here, and any turn may take 45 s (duty 7). If the server heard nothing meanwhile, a client that touches one more page while the cache job is at its limit would take a memory fault, which ends most programs. The kernel specification wants evictions there, and no failed fault ([its invariants](kernel-specification.md#invariants-the-prototype-checks)).

**So the server is heard at any time** (step 5; the waits of [0074](../decisions/0074-the-memory-server.md), rule 10 stay as they are):

- **An endpoint of its own.** Only the memory server gets it. The program's main thread does nothing but wait on it. It puts the newest request into a box in memory and wakes the server, which is a worker thread (`crates/storage/src/ear.rs`). A receive on the clients' endpoint, in the middle of a commit, would take clients' calls, and a flood of them would keep the memory server out.
- **A commit in parts** of at most 16 dirty pages. Between two of them the server looks into the box, and evicts for at most 250 ms and one step that writes. Then the next part follows, whatever is still asked, so nothing that is asked can stop a commit. `close` does the same, but for the look after its last part: a write that a client makes after that part is lost. Every other change looks before and after its own work, and between the pieces of what takes long (duty 6).
- **An eviction doesn't wait for a promotion.** A page of an object whose last commit left work can only be written once that is done, which took 12.3 s for 5,000 pages here. So a step of the sweep does one piece of it, passes over the page and goes on to others. The sweep begins again until there are enough pages or the time is over.
- **While memory is short, a commit leaves nothing over:** if the memory server has asked for anything since the last commit, the server promotes before it answers, as far as the 20 s of the turn allow. The commit itself is safe before that.
- **What a commit promises is unchanged.** The answer comes after the store's own commit, and so after the flush. A page that an eviction writes in between is a write beside the commit. If that write fails, the volume has stopped, and the commit says so.
- **Pages are free early.** The pager library evicts each run of 16 dirty pages as soon as it is written, not a whole step of 64 at its end.

**What it still doesn't hear, or hears late:**

- **Pages that a large commit still holds.** If every page in memory is a changed one of an object whose last commit left more work than fits in 5 s, a request finds none. Here that takes a commit of about 2,000 pages whose turn had no time left for its own promotions, a client that writes all of its pages in memory again at once, and then one more page. That client's fault then fails. On a host 3 times slower about 700 pages are enough. The work goes on meanwhile, so it doesn't stay so.
- **The store's own commit,** with its flush, and now and then a checkpoint: at most 1.5 s here. On a host 3 times slower that would be about 4.5 s, just under the 5 s.
- **A step of an eviction,** of up to 64 dirty pages. The pages that it frees count at once, but a second request that comes in the middle waits for its end.
- **A disk that fails or hangs,** for up to 20 s. The refusal after 5 s is then the truth.
- **Another job's need,** which waits for 1 s only. On a slow host the server may miss that. After three requests without an answer the memory server leaves the pager out for 10 s, but for the cache job's own need. Reservations hold all the same.
- **A page request** waits for the end of the commit, as before. A page has 60 s.

**What was measured** on 2026-12-23, on an Apple M5 Max with other work beside it, in QEMU without an accelerator, with one run of each:

| What | `cortex-a72`, 1 core | `cortex-a72`, 4 cores | `max`, 4 cores | `cortex-a72`, 8 cores |
|---|---|---|---|---|
| A client writes 900 pages in memory | 3.1 s | 2.4 s | 2.5 s | 4.5 s |
| Its commit, in one turn | 14.4 s | 13.5 s | 14.0 s | 17.5 s |
| It reads them again, from the disk | 15.0 s | 12.1 s | 11.0 s | 12.1 s |

These are from before step 5. A commit costs about 15 to 20 ms a page here, at a share of 8% of a core. A second run of three of them, when the machine had more to do, took 17.9 s on `max`, and on 1 and 8 cores it passed the limit of 20 s. There the first turn ended with `write_back_unfinished`, after 20.8 and 20.4 s, and the call was sent again and finished in a second one, after 23.2 and 24.2 s in all. The server's start took 5 to 9 s when it formatted the volume of 64 MiB, 1.4 to 2.7 s when it mounted it, and its orderly end 0.4 to 0.7 s. In `store-memory` a commit of 1,100 pages took 15 to 18 s in one turn, and 37 to 47 s in two or three when the machine ran slowly, with 22.7 s for the longest turn.

**With step 5,** on the same machine on the same day, on `cortex-a72` with 1 and 4 cores, which hardly differ:

| What | Measured |
|---|---|
| A commit of 900 pages in which memory is asked for | 14.4 to 18.3 s in one turn, in four runs. In three slower ones 24.6 to 30.0 s in two turns, and the first run of all took 32.3 s. Since then such a commit also does what it leaves over before it answers: 19.1 s on 4 cores and 19.9 s on 1, one run each |
| From such a request to its first free page | 97 to 382 ms, in 8 runs. 32 to 64 pages went back during each commit |
| The store's own commit of 900 pages | 0.6 to 1.0 s, and 1.5 s with a checkpoint in it, for 1,000 pages of an object of 5,000 |
| The longest time without a look for the memory server | In a commit 1.0 to 1.7 s, in three runs. Between calls 1.0 to 2.2 s, and once 3.1 s: a step of an eviction with a checkpoint in it |
| The largest shrink, 5,000 pages to none | 12.5 s in 624 pieces, the longest of them 71 ms |

**With stored names** (C23b), on the development Mac on 2026-12-24, with 4 cores and other work on the machine. The name service has 5% of a core, or 1%, production's share, and storage has production's share in both. Each run made 302 changes. A change is one commit:

| What | At 5%, middle and worst | At 1%, middle and worst |
|---|---|---|
| A new directory, as its client sees it | 267 and 689 ms | 472 and 1,030 ms |
| A new link | 142 and 652 ms | 236 and 524 ms |
| A rename of an entry | 200 and 844 ms | 276 and 611 ms |
| A rename of a directory | 348 and 774 ms | 416 and 649 ms |
| A removal of an entry that is no directory | 143 and 315 ms | 214 and 461 ms |
| Storage's processor time for one of these changes | 3 to 7 ms, and 16 ms | 3 to 6 ms, and 17 ms |
| A start of the name service that makes its root directory, two runs | 0.7 and 1.0 s | 3.9 and 4.3 s |
| A start that reads 63 directories, one run | 9.1 s | 34.7 s |

While another manager committed 200 pages, which took 5.2 s, a change of a name waited 5.8 s and was made. Processor time is what the guest's scheduling contexts say, under QEMU's emulation.

Nothing of this is measured on CI's (continuous integration's) runners, which are slower, or on real hardware.

### The start with a key

The storage server is handed 312 octets of memory that a restart leaves as they are. They are the start of one page, which the boot stub makes. The root server gives it to every run, and clears it at a shutdown once the server's job has ended ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rules 6 and 8). Without a page the server says so, looks at the disk, and writes nothing. If it finds no partition table or no store partition then, or a disk too small for a table, it ends with exit status 3, and the node goes on without storage ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2). Any other end of a start is a failure. The first 120 are `aspis-seal`'s page: flags, the volume's key, and what the next lock is made with, which is a cost, a salt, a step and a key that wraps. Eight octets are zero, and the last 184 are the witness. At the start `crates/storage` splits that memory once, into the key, the witness and the rest.

| Partition | The page's key | For a next lock | What the start does |
|---|---|---|---|
| A volume | There | Nothing | Mounts it |
| A volume | There | There | Mounts it. If the disk has that lock already, a run ended before it cleared the page, and this one clears it. If not, it makes the new lock in memory and writes nothing yet |
| A volume | Not there | There | A run may have ended after it formatted and before the key counted. So it looks for a lock with the page's cost, salt and step, takes the key out of it, compares it with the record's key ID, and mounts. No such lock: "no key". One that doesn't open: "wrong key" |
| A volume | Not there | Nothing | "No key" |
| Empty | Not there | There | The first start: draws the key, the UUID, the nonce and a prefix, makes the lock, formats, and mounts with the same numbers |
| Empty | There | Either | "Wrong key". A key says that there was a volume |
| Empty | Not there | Nothing | "No key". Nobody could open the volume later |
| Anything else | | | Refuses |

- **A start that is refused writes nothing** on the disk, and the page says what it said before. There are three exceptions, and the next run goes on from each:
  - The key came out of the volume's own lock, and something failed after that, such as the entropy service or the mount. The key stays in the page, and what the lock was made with is gone.
  - The format of a first start failed, or the mount after it. There may be a volume. The page has its key, or what its lock was made with.
  - A mount failed while it put things in place, because of the disk. It may have written to the disk, and the witness has moved with it.
- **A witness that is none ends the start** before anything else changes, with a reason of its own. Nobody can say then how new the volume has to be. A new start of the computer makes a new witness.
- **The key goes right into its field of the page.** It counts only once the volume is there, by one octet, which is written last. What the lock was made with is cleared after that.
- **A new lock is written only with the key service's slot,** in one `set_genesis`. After a power cut exactly one of the two passphrases opens both. A start that had to pass over a root record makes no new lock, since the older record has an older slot.
- **Reading a lock from another disk** gives nothing: the UUID is bound to it, and so is each of its fields.

**The start's limits.** The root server starts the storage server once the entropy service's gate is open, so waiting for the gate takes none of this time. The numbers that a start needs may take 30 s, and a slow disk 20 s. Then comes the persisted seed ([0076](../decisions/0076-the-entropy-service.md), rule 11): the old one is handed in and a new one drawn, in 5 s together. If that is late or fails, the server logs it, keeps the old seed and goes on. All of it fits into the 60 s in which the entry has to be ready, and the build checks that.

### Numbers while it runs

Before each block that is sealed, the source of prefixes answers the store. It has no loop without a limit:

| What it sees | What it does |
|---|---|
| Nothing new | Keeps the prefix. So a quiet volume asks for nothing |
| The generation word changed, or blocks were sealed and the prefix is 60 seconds old, or 2^20 numbers are left | Asks for a new one, for at most a second in a turn. If that fails, or gives zeros, the old one goes on, and it asks again after 5 seconds |
| A restore was signaled, or can't be ruled out | Never uses the old prefix again. Waits for the reseed, at most 10 seconds and once in a turn. Then it stops the volume |

It reads the count of restores before it asks and again after the answer. An answer from before a restore isn't used. Reading it costs a call to the kernel for each block that is sealed, which nobody has measured yet.

**From where.** The storage server has one grant on the entropy service, for `aspis.entropy/1` and `aspis.entropy.source/1`. If its session is lost, it asks for a new one by itself, once in a turn. If the entropy service ends, the node restarts, so there is nothing to wait for then.

**For test images** the feature `test-start` has a stream of numbers for the boot test's tables without an entropy service, whose rows measure times or replay writes. It follows from one value, the kernel argument `root.storage.test-random`, and the run's number, so that a restarted server doesn't repeat them. A new volume's key is one of these numbers. Its lock is made as on any node, from what the boot stub handed over, but for the weak cost of a test build's stub. So the runner opens it with the tests' passphrase. The feature also has the one authority under which the boot test's clients mint their objects' IDs ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 6). `cargo xtask lint` lets the storage server's manifest alone turn the feature on, and only in a test build. `check-production` looks for its two marks, which no production image may have.

## 6. The interfaces

The IDL files are the reference. All three interfaces are at version 1.0 and unpublished, with empty locks, until C23b has used them. A published minor never changes, and nothing in production is their client yet. `crates/storage` serves them, in `src/wire.rs`. The tests in `crates/interfaces/tests/loopback.rs` serve them over the real store on a simulated disk with a model of their own, and `crates/storage/tests/wire.rs` makes the same calls to the server.

- **`aspis.store/1`** (`0x0212`) is for managers. A kernel memory object has a fixed size, so `create` and `open` take a `maximum`: the object grows in place up to it, and needs a new `open` to grow past it. An open object has one memory object, whoever opens it again. `delete` is a change like any other: it is durable, and the ID free, once `commit` names the object. `revert` drops what isn't committed, a deletion included, and closes the object: a manager that starts again after a crash finds its old changes in its open objects. At most 32 objects are open at once, and at most 16 of one manager's, fewer if other managers' 3 would be gone ([section 5](#5-the-storage-servers-duties), 22). More are `too_many_open`.
  - C23b added three methods, for a manager that keeps small objects, as the name service does. `objects` lists the manager's own objects, at most 16 in an answer. `read_page` and `write_page` have one page of an object that isn't open. The errors `object_is_open`, `damaged_page` and `past_end` say that nothing changed. `damaged_page` is damage to that page, or to what leads to it, and other objects may be good.
- **`aspis.sequence/1`** (`0x0213`) hands out blocks of up to 65,536 sequence numbers.
- **`aspis.page_error/1`** (`0x020c`) says why a page isn't there. It has the six common codes of [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 8. One of them is `past_end`, since the memory object may be longer than the object.

**Whose objects.** Each object records the number of the manager that created it. Any other manager that names it gets `no_such_object`, since an ID isn't a permission ([0001](../decisions/0001-object-identifiers.md), rule 8). The number comes from the session's bind grant. A session whose grant has none has no objects, and can't create one. `stat` says nothing of an object whose deletion isn't committed, and `commit` and `revert` take one, so the server asks `Store::owner` for these two, before anything is written. `objects` asks `Store::next_owner`, and lists what these two take. It asks for `page_error` too. That session outlives its object, and the ID is free once the deletion is committed. If another manager has an object with it then, the old session goes on saying `object_deleted`.

**A volume that stops within a call.** In `aspis.store/1`, `volume_offline` says that the volume had stopped before the call, so nothing ran. A call in which it stops ends with `media_error`, which says no such thing. In `aspis.sequence/1`, `volume_offline` covers both: numbers lost that way are never given, so asking again is always safe.

## 7. Constants

All but the last five are the format's or the library's.

| Constant | Value |
|---|---|
| Smallest and largest volume | 2,048 blocks (8 MiB), 2^40 blocks (4 PiB) |
| Largest object | 2^48 octets |
| Longest attribute value | 512 octets |
| Deepest tree | 12 nodes |
| Objects in one commit | 16 |
| Blocks in a transaction, and in a log | 16, 64 |
| Authorities in the counter table | 64 |
| Numbers in a sequence block | up to 65,536 |
| What a mount adds to each mark | 2^24 |
| Longest genesis record | 8,192 octets |
| Slop reserve | 1/32 of the data blocks, at least 512 blocks |
| Committed objects whose promotion waits | 32 |
| Frames for tree nodes | at least 48 |
| Buffers (`Work`) | 44 KiB: two root records, three blocks |
| The volume's key, a lock, the witness | 32, 128 and 184 octets |
| Numbers under one prefix | 2^32 − 1 |
| Objects that a call of `objects` looks at, and how long | 256, 1 second, in the server |
| Objects in an answer of `objects` | 16, in `aspis.store/1` |
| Rows kept for each manager with a grant | 3, in the server |
| Checkpoint interval, and the wait for one more after a quiet time | 5 seconds, in the server |
| Store partition in an image | 64 MiB, in `cargo xtask image` |

## 8. How it is tested

- **Golden octets.** A separate encoder, written in Python from the format's tables, made the golden blocks that the Rust codecs are compared with. It has a cipher of its own, checked against RFC 8439's vector, and made the sealed octets too, with a block key and a mask for each kind of block.
- **Crashes.** A simulated disk keeps a journal of one run's writes and flushes. For every point in it, the tests build what a crash there may leave, with unflushed writes dropped, torn by sector and reordered. They mount it, and compare each object with a reference model. Crashes within a recovery are tested the same way, twice over, and so is a disk that loses a flushed root record.
- **Starts.** A volume is formatted, mounted with the same numbers, given a seed, ended and started again, as the storage server will do it. A key or a lock of zeros is refused.
- **Numbers.** Each number is recorded where it is given. A scan with the key finds the numbers on the disk too, and both must agree. No number is given twice over hundreds of seeded runs with crashes, restarts, copied disks that both go on, and disks that were set back. In every other test a guard watches for a number given twice. A copied computer is tested as far as the store sees it: the source stops it, or both copies give the same numbers until a new prefix.
- **The witness.** The disk goes back to each earlier flush between two runs, and each state is refused. The newest tree is damaged, and the mount says so and doesn't go back. The store ends at each write, in a recovery too, and the next run starts. Without a witness the end is cut off, and what is missing is never older than the checkpoint before the last, and nothing after a quiet time.
- **What the disk shows.** The tests' names, pages, attributes and seeds hold a marker, and no block of the disk ever has it. Each field and each part of a page is changed, and each time the block is refused and the buffer holds nothing open. Blocks are swapped, and put back from earlier. A lock, a key and a root record of somebody else's making open nothing. The store's own memory never has a copy of the volume's key.
- **One bad place.** A read error or damage in each kind of block gives what [What encryption protects](#what-encryption-protects-and-what-it-doesnt) says.
- **Damage.** Every kind of block is swapped, made stale or has bits flipped. Hostile volumes are sealed with the right key and have wrong contents: cycles, shared children, wrong levels, orders and counts, logs that loop, and shrinks without a floor. A volume that a mount took is mounted again, once neither root record is the damaged one's.
- **Errors.** Reads, writes and flushes fail at every call.
- **Full volumes.** Every page of a full volume is rewritten and committed over and over. The tree also grows and shrinks within one log before the pages fill it. The volume is mounted after the commits that left the least space.
- **Long calls.** The calls of the disk are counted while a commit of 2,000 pages is promoted, and a shrink and a revert of as many are made, in pieces.
- **Deliberate breaks.** The code was broken on purpose in about a hundred ways, once, by hand-run scripts that aren't in the repository. Tests were added for most of the breaks that none caught. One is known to be uncaught still: a block that leaks after a failed insert, on a path that no test reaches. Six more breaks were made in the encryption, the numbers and the witness. Two of them got past the first tests, which then got two more.
- **Fuzzing.** `store-format`, `store-mount` and `gpt-read` ([The harness](call-language.md#the-harness)) have had smoke runs only. A fuzzer can't get past a tag, so the first two change what is inside a block, and the target seals it again with the tests' key. Some inputs change the sealed octets. Their CPU-hours and coverage reviews ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5) are owed, on the encrypted format.

**The storage server's logic** has tests of its own, in `crates/storage/tests/`:

- **Seeded clients.** They map, write, read, commit, resize, close, delete and revert objects, over a simulated disk and a model of the kernel's memory objects, with evictions, power cuts, disk errors and restarts in between. A reference model holds every object's committed and current octets. Every page that a client reads is compared with it, and every object after each restart. The model of the kernel is held to `kvm`'s own code by a test that runs both.
- **Commits.** As the server answers, the test takes the disk as a power cut would leave it, without the writes that no flush covered, and mounts it. The commit is there.
- **Requests of the memory server in the middle of a call:** at each part of a commit, in the other calls, without end, and with a power cut at each write or a write that fails. The first pages are free within 2 s of the test's clock, and what a commit promises holds. Changes of an object of 5,000 pages, committed or not, are heard through on a disk three times as slow too, and so are evictions right after such a commit and in a flood of messages. A disk that fails in the middle of a shrink or a revert leaves nothing half done that could be committed. Some of the seeded clients run with such requests too. The box between the two threads is tested with two threads.
- **Single cases:** sizes, deletions, the bounds of a turn, a slow disk, a volume that stops at each place where it can, and what a hostile client can try.
- **The calls,** over the call runtime on a fake kernel, with sessions that were bound with a grant.
- **Searches** (`tests/search.rs`): every object of a manager is found once and no other's, on volumes with several managers, slow disks and requests of the memory server. **Rows** (`tests/rows.rs`): seeded managers open as many objects as they can, and each still gets its three.
- **A manager over these calls:** `crates/names/tests/kept.rs` runs the name service's logic with stored directories over this server's logic, with each call failing in each way.
- **Starts with a key,** on the real page: each row of [the table](#the-start-with-a-key), a power cut or an end of the server at each write of the disk, an end between any two writes of the page, a page that is none, and a witness that is none. A start that gets no random numbers after the key came out of the lock keeps that key, and the next one mounts.
- **A new passphrase:** a power cut at each write. After it, exactly one of the two passphrases opens the lock and the slot. A fallback to the older record, a lock from another disk, and a lock with each field changed.
- **New numbers:** a restore at each point of a start and of a commit, a reseed that never comes, a service that fails, is slow or gives zeros, and a count near its end. The guard against a number given twice is on in all of them.
- **The key in one place:** after each kind of start it is in the page once, and nowhere in the memory that the volume has. The server's stack isn't searched, since the store leaves pieces of the key there. What `aspis-seal` does with a lock leaves none, and `crates/rt/tests/seal_secrets.rs` checks that, with the store's own check of a key.
- **On a node:** the boot test starts the storage server on QEMU, with the block driver, the root server and clients (`programs/test-entry/src/stored/`; [0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 5). They commit one object and sets, search for their objects, write and read pages by calls, open sixteen, shrink, grow and revert them, and touch a page past the end. A second manager finds none of the first one's. Commits run on when the client gives up. The block driver and then the storage server are started again, and the clients open their objects again and find what they committed. One that had an object mapped ends by a fault. Another boot of the same disk finds what the first one committed and not what it only wrote, and the runner opens the lock with the passphrase and reads both root records. With the memory server, an object larger than the cache job may be goes to the disk and comes back, and so it does after a restart of the storage server, whose old cache job gives back what it borrowed.
- **Memory short in a commit** (`store-pressure`, on 4 cores and on 1): a client fills the cache job to its limit and commits 900 pages, and its other thread then touches one page more. The memory server asks, the storage server gives pages back within the commit, and nobody faults. Right after it the client writes all 900 pages again and touches four more. Meanwhile another client is started, which binds to the storage server. A third then takes all the memory that there is to borrow. Afterward the first finds its objects as it wrote them. With the look between two parts taken out, the client ended by a memory fault.
- **A loss of power** (`store-power`). Ending QEMU isn't one: what the guest wrote is in the host's cache then, and a driver that never flushes would pass. So QEMU logs each write and flush of the disk, in its `blklogwrites` driver. A client commits two small objects and an attribute again and again, and four times a third object of 256 pages with them, all in one commit with one number. From the log and the disk as it was before the boot, the runner makes what 200 losses of power could have left (`xtask/src/power.rs`), 120 of them in those four commits. Of the writes after the last flush, each is there in whole, by some of its sectors, or not at all. The store's own code mounts each disk. All objects show one number, it never goes down, and at the last flush it is what the client was told. In `store-power-boots` two of the disks boot again, one of them cut in the middle of a large commit. The server mounts them, and the client finds the number that the runner found and goes on. With a driver whose flush did nothing, the row failed. How a real disk treats writes that it hasn't flushed is only modeled, and a disk that lies about its flushes isn't modeled at all.
- **Names on a node** (C23b), in test builds. The name service keeps its directories here, while a client makes the changes of a fixed script. After a restart of that service, one of storage and a second boot, the client finds each change that it had an answer for, and at most one more. `names-power` cuts the power in the middle, from QEMU's log of the writes. One disk has all up to the last flush, and another has the last writes whole, torn or gone. In `names-full` another manager takes all of the room, and then commits 200 pages at once ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 5). A damaged volume under the name service is tested on the host alone.
- **The passphrase on a node:** the boot test types it at the boot stub's prompt, for a new disk and for a later start, with wrong tries. It searches the machine's memory for the phrases and the keys, while the node runs and after a shutdown. It compares the numbers of all blocks after two restarts of the server. The nightly adds disks that are old, newer, damaged, erased or two at once, a cut of the power at the first format's three writes, and production images at the real cost ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 5). What a disk leads to is tested on the host, in `crates/unlock`.
- **The entropy service, on a model of it** (`crates/storage/tests/entropy.rs` and others): a session that is lost, a service that is late, and an exchange of the seed that fails in each half. On a node, the rows `store-start`, `store-foreign` and `disk-…` draw from the real one. `store-start`, `disk-first`, `disk-restart` and the production rows fail if the seed isn't exchanged, and a later start must say that the last run's seed was mixed in. The runner also compares the seeds on the disk after `store-start`'s, `disk-first`'s and `production-prompt`'s boots: each start left another one.
- **Production images** ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 5): each change boots one without a store and one that makes a new disk. The nightly starts one disk four times, on 4, 1 and 8 cores, and boots a node without a disk.
- **Nothing readable:** no block of the whole disk ever holds what a client wrote, nor does any write that a later one covered.

The nightly runs the store's and the server's seeded tests at 5 times the per-change count, not at the other crates' 20: at 5 times the store's take 100 seconds on an Apple M5 Max since every block is encrypted, and the server's 60 to 90, and 20 times would be too long for the nightly's step on CI's runners.

### What a page's encryption costs

`crates/store/tests/speed.rs` prints the time of one page of 4 KiB, beside that of the SHA3-256 checksum that encryption took the place of. It is a report, not a gate. It decides nothing about the Raspberry Pi 4, where neither has been measured (C63).

Measured on 2026-12-22 on an Apple M5 Max, in the software code that `aarch64-unknown-none` gets, without the processor's SHA instructions. The machine wasn't quiet: other builds ran, and the load average was 11 on 18 cores. Five runs of each build, 41 rounds of 500 pages a run. Each cell has the range of the five runs' middle rounds, and the fastest round of all.

| Build | SHA3-256, as before | ChaCha20-Poly1305 with a block key |
|---|---|---|
| As user programs are built, for size (`opt-level = "s"`) | 33.1 to 36.8 µs, fastest 30.2 | 9.0 to 10.1 µs, fastest 7.5 |
| The same, with `chacha20`, `poly1305`, `sha3` and `keccak` at `opt-level = 3` | 32.5 to 35.1 µs, fastest 30.3 | 7.9 to 9.6 µs, fastest 6.9 |
| The same, with `aspis-crypto` at 3 as well | 6.7 to 6.8 µs, fastest 6.1 | 6.5 to 7.3 µs, fastest 5.4 |

So in the build that ships, encryption takes less than a third of the checksum's time on this machine. Opening a page takes as long as sealing one, within the spread. The second build changes little, because those crates' code is generic and is compiled in `aspis-crypto`, at that crate's level. If the board's measurement asks for speed, that is the crate to build for it. Nothing is built that way today.

## 9. Choices C22 made

[0077](../decisions/0077-the-object-store-and-the-storage-servers.md) left these to C22, or didn't foresee them. Each is a default that Claude chose while building, not a decision of the project owner's. The last column says what a change would cost.

| Question | Default | Cost to change |
|---|---|---|
| What does a crash leave of uncommitted changes? | Nothing: an object comes back as of its last commit | An object flag and a feature flag for objects that don't want it |
| How much space does a page reserve? | Two blocks, and its tree nodes at worst | A class of objects that reserve one |
| Where is the space map? | In memory only. A mount reads all metadata, about 36 MB for a full 1 GiB volume by estimate | A read-only-compatible feature, which this version refuses: the root record needs a pointer to the map, and a version that doesn't know the map would let it go stale. Large SD (Secure Digital) cards will want it |
| When is a freed block used again? | After two more checkpoints | A constant |
| How large is the slop reserve? | 1/32, at least 2 MiB | A constant. A larger one could refuse growth on a volume that is already full |
| When are checkpoints taken? | Every 5 seconds, or sooner when the log or free space is short | A constant in the server |
| How large is a sequence block? | As asked, up to 65,536 | None while the interface is unpublished |
| What happens to counters at a mount? | Each mark goes up by 2^24, in both root records | A constant |
| How large is the genesis slot? | 8,192 octets. C25's record takes no more ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 2) | A format change, once volumes exist |
| Who may open an object? | The manager that created it | A header field |
| How does an object grow in a memory object of fixed size? | Up to the `maximum` it was opened with. A fault past the object's size Fails with `past_end` | None while the interface is unpublished |
| Does the format have ABNF? | No. [0013](../decisions/0013-abnf-for-protocols-and-calls.md) covers calls and text formats. The tables and golden images are normative | Writing a grammar |
| What if both trees are damaged? | The mount refuses and says why. The store never formats a partition that isn't empty | A repair tool. With the volume's key, a scan can find the tree nodes |
| When does a mount go back to the older root record? | Only for a block that is wrong, never for one that can't be read or for an unknown version. A record that is damaged only in the octets of its version counts as wrong | A rule in one place |
| What if a log block can't be read? | The mount stops. Taking it for the log's end would silently drop commits that returned. So a card with one unreadable log block doesn't mount until there is a repair tool | A rule in one place |
| What if the device fails in a change? | The volume goes offline until the next mount, and so it does when a change of many steps ends halfway | Finer handling, with a flag in the working header |
| What if a commit doesn't fit the log? | It is a checkpoint. So is one that would leave too little space to replay it, by a bound for the worst case | None |
| How does the server keep long calls from holding faults up? | It makes them in pieces: `work_on` for one object's promotion, smaller shrinks, and `revert_some`. The store still finishes a promotion itself if a change finds one, but the server lets none come to that: it refuses the change with `write_back_unfinished` | A typed "busy" error in place of finishing |
| How is a transaction replayed? | In steps, since a full volume has no room for it in one | None |
| How large may the volume be beside its device? | `format` takes the whole partition. A volume smaller than its partition mounts, and one that is larger is corrupt | A tool that grows a volume |
| What do octets past an object's size read as? | Zeros. On the disk they are cleared when the object grows, so octets that were cut off may stay on the disk until then, or until the block is used again | A few lines |
| Where is a block encrypted? | In the store. A layer below it would need a second pass over the data or could be shown old blocks, and would be a second place for crashes | The format |
| Which key has a block? | One of its own, from its number and address, with a nonce of zero. A nonce of 12 octets is too short to be random for billions of blocks | The format |
| When does the server draw a new prefix? | After 60 seconds of sealing, when the generation word changes, and near the count's end | Constants |
| What if no new prefix comes after a restore? | The volume stops after 10 seconds | A constant |
| What if there is an empty partition and a key, or a volume and no key? | Neither is formatted or mounted | A rule in one place |
| How long does the volume's key live? | As long as the volume | A format minor. Each pointer has a birth, so a later version can tell which key a block needs ([D173](design-backlog.md#mh-hardware-and-hardening)) |
| Is there an unencrypted form? | No, not in tests either | Nothing to add before the first volume that anybody keeps |
| Does formatting fill the partition? | No. What was there before stays, and a thief sees how much was ever used | Time at the first start |
| What if the numbers stop? | The call fails, and the volume goes offline until it is mounted with a new prefix | A rule in one place |
| Does a mount with a witness ever go back? | No, not for a damaged tree either. A log that ends too early is "older", even if damage did it | A rule in one place. The witness isn't on the disk |
| How strict are the decoders? | As strict as an honest writer allows, in the format and in the partition table | Loosening a check is easy, tightening one isn't |
| How many objects are open at once? | 32, and 16 of one manager's | A constant here and one in the manifest's check, and the size of the cache job's piece |
| How large may an object be? | 1 GiB, which bounds the search for dirty pages | A constant |
| How does the server hear the memory server in a long commit? | On an endpoint and a thread of its own, between parts of 16 pages ([section 5](#what-the-memory-server-and-the-manifest-ask-of-it)) | A commit whose answer waits while others are served would shorten the waits for pages too. It changes `aspis-call` and [0071](../decisions/0071-the-call-runtime.md) |
| May a page request be served during a commit? | Not yet. Only memory comes during one | The same |
| What share does the server get? | 10% of a core: 8% to serve and 2% to listen | One line of its entry, and one file that the program shares with it |
| What does a commit do that takes too long? | It is refused after 20 seconds of write-back, with `write_back_unfinished`, and the next try goes on. The error names no time to wait | A constant |
| What does a server do whose volume has stopped? | It supplies pages, evicts nothing, and refuses changes, `open` to write and `close` | A few lines. Ending instead would take the pages in memory with it |
| Which pages does a page request bring? | The one that faulted, whatever the kernel suggests: Supply takes no other | The kernel's `read_ahead` |
| How long may the start wait for its numbers, and for the exchange of the seed? | 30 s and 5 s. A late exchange keeps the old seed | Constants |
| What does the server do on a node with nothing to store on? | It ends with exit status 3, and the node goes on without it. Any other disk that it can't use is a failure | A rule in one place, `End::is_no_place` |
| Which sizes and GUIDs has the image? | Those of [section 2](#2-the-disk) | An option. The type GUID can't change once an image ships |

## 10. Still open

- **Publishing the three interfaces,** once C23b has used them.
- **A new seed after a restore** ([0076](../decisions/0076-the-entropy-service.md), rule 11), with the first chunk that brings a source of restores.
- **How long the slowest start takes,** after a crash with a full log, is unmeasured.
- **What the storage server still doesn't hear** ([section 5](#what-the-memory-server-and-the-manifest-ask-of-it)): the store's own commit and one step of an eviction. On a host 3 times slower than the one measured they come near the memory server's 5 s. Steps of 16 pages would shorten the second. And a full cache of pages that were written again right after a large commit can hold a request up for longer than that, if the commit had no time for its promotions.
- **The image in CI.** `tools/ci/reproducible.sh` doesn't build it yet. Two builds here gave the same octets.
- **The fuzz gate** for the three targets: a CPU-hour each, and the coverage reviews. `store-format` and `store-mount` owe theirs on the encrypted format, once, on its final code.
- **The rest of the encryption** ([section 1](#1-what-is-built)): the call that writes a new lock with a newly sealed genesis record, for a change of the passphrase (C25).
- **Erasing a real disk.** `cargo xtask erase-node` takes image files alone.
- **A review of the construction** by somebody outside the project, before the first realm that anybody keeps.
- **An older state at the first mount after a start** ([section 4](#what-encryption-protects-and-what-it-doesnt)). The boot stub reads a root record for the lock, before any driver of ASPIS runs. But nothing is planned that compares what it saw with what the driver shows the storage server later. The stub could write it into the witness. A volume whose newest tree is damaged would then need a rule of its own, since a mount with a witness never goes back.
- **A new key for a volume** that keeps its data ([D173](design-backlog.md#mh-hardware-and-hardening)), **and a repair tool** ([D174](design-backlog.md#mh-hardware-and-hardening)), which the build plan proposes as C84.
- **Time on the Raspberry Pi 4,** of a page's encryption and of a mount, is unmeasured (C63).
- **Publishing `aspis.store.genesis`,** the genesis record's interface, which is built on both sides ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 12). It waits for C36. How deep the storage server's calls go with a piece of the record on the stack wasn't measured. It clears 128 KiB.
- **Later tools and features:** growing a volume to fill its card (C76), a space map on the disk, snapshots, several volumes, compression and replication.
