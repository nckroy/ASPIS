<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# The object store

*2026-12-22. How an ASPIS volume is laid out on a disk, how the store changes it without ever losing a commit, and what the storage server owes the library that does so. It gives the mechanism behind [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), and records what the first part of C22 built on the host. It led to edits of [0077](../decisions/0077-the-object-store-and-the-storage-servers.md) and [0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6.*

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

C22 is built in two parts. The first needs no kernel, driver or server, and runs on the host:

- **`crates/store`** (`aspis-store`): the format's codecs and the store's logic, from formatting an empty partition to recovery after a crash. It is `no_std`, allocates nothing, has no `unsafe` code, and takes its block device through a trait.
- **`crates/gpt`** (`aspis-gpt`): a strict reader and a writer of the GUID Partition Table (GPT; GUID is a globally unique identifier).
- **`interfaces/aspis/store/v1.idl`, `interfaces/aspis/sequence/v1.idl` and `interfaces/aspis/page_error/v1.idl`**: the storage server's interfaces, unpublished.
- **`cargo xtask image`**, which writes the disk image, and `cargo xtask run --gpt`, which boots one.
- **The fuzz targets** `store-format`, `store-mount` and `gpt-read`.

The second part builds on the root server (C19) and the block driver (C20b), which are there: the storage server itself, its pager, its cache job and its part in reclaim, the exchange of the persisted seed with the entropy service, and the tests in QEMU.

## 2. The disk

The disk has a GPT with two partitions ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 6): the EFI system partition (ESP; EFI is the Extensible Firmware Interface), and the store partition, which is empty in every image. `cargo xtask image` writes `build/<flavor>/aspis.img`:

| Part | Where | Size |
|---|---|---|
| Protective MBR (Master Boot Record), GPT header and entries | from sector 0 | 34 sectors of 512 octets |
| ESP | at 1 MiB | 64 MiB |
| Store partition, all zero | at the next whole MiB | 64 MiB, or `--store-size` (8 MiB to 1 TiB) |
| Backup entries and header | the end of the last MiB | 33 sectors |

The GUIDs are fixed, so that two builds give the same octets ([0038](../decisions/0038-reproducible-builds-and-provenance.md), rule 1). They name the image, not a disk.

| GUID | Value |
|---|---|
| Type of a store partition | `a591b5ed-951b-4b8d-b631-926a1281e4ea` |
| The disk | `d1c7dde5-402b-43d3-b1fe-bd562bbfd9ee` |
| The ESP | `3c643cf3-ed33-4914-adc4-d2f2c452c4b3` |
| The store partition | `de1dae05-f126-4323-9127-2d8f6fab5bc8` |

**Finding the partition.** The storage server formats an empty partition that it finds, so the reader refuses every disk it has a doubt about. It refuses a sector 0 that has any record beside the protective one (a "hybrid" MBR), a table that is wrong anywhere, and a disk with two store partitions. If the first table is wrong or can't be read, the backup in the disk's last sectors stands in for it. A sound first table without a store partition is an answer, and the backup isn't asked. The reader takes at most 67 sectors, whatever the disk holds. It doesn't check that the partition starts and ends on a 4 KiB boundary: the server must.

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

**What a decoder accepts.** A decoder takes whole blocks, reads every octet, and refuses what it doesn't know. The exceptions are a later minor version and unknown compatible features, which it keeps. So an accepted block encodes again to the same octets ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5). A checksum says that a block is the one its parent names, not that an honest writer made it. So the decoders trust nothing because a checksum was right.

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

### Pointers and checksums

A pointer names a block and checks it ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 5).

| Octets | Field |
|---|---|
| 0–7 | The block's address, u64 |
| 8–15 | Its birth: the generation it was written in, u64, at least 1 |
| 16–47 | Its checksum, SHA3-256 |

A tree node's checksum is over its 4,096 octets, which say what volume, address, generation and level they are of. A page has no room to say so. Its checksum is over all of this, in order:

| Octets | What |
|---|---|
| 16 | `aspis-store-data` |
| 16 | The volume's UUID |
| 32 | The object's ID |
| 8 | The page's offset, u64 |
| 8 | The birth, u64 |
| 4,096 | The page |

### Tree nodes

| Octets | Field |
|---|---|
| 0–3 | `ASND` |
| 4 | Kind, u8: 1 interior, 2 leaf |
| 5 | Level, u8: 0 in a leaf, at most 11 |
| 6–7 | The number of entries, u16 |
| 8–9 | The octets of entries, u16 |
| 10–15 | Zero |
| 16–31 | The volume's UUID |
| 32–39 | The node's own address, u64 |
| 40–47 | Its generation, u64: its pointer's birth |
| 48–55 | Its owner, u64: 1, the object tree |
| 56–63 | Zero |
| 64–4095 | The entries, packed, in strictly ascending order of their keys, then zeros |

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
| 13 | Checksum algorithm, u8: 1, SHA3-256 |
| 14–15 | Zero |
| 16–23 | Incompatible features, u64: none |
| 24–31 | Read-only-compatible features, u64: none |
| 32–39 | Compatible features, u64: none |
| 40–55 | The volume's UUID |
| 56–63 | The generation, u64, at least 1 |
| 64–71 | The volume's blocks, u64 |
| 72–79 | The first data block, u64: 128 |
| 80–111 | The key ID: zero until volumes are encrypted |
| 112–159 | The pointer to the tree's root |
| 160 | The root's level, u8 |
| 161–167 | Zero |
| 168–175 | The log's base generation, u64 |
| 176–183 | The next log block's address, u64 |
| 184–191 | Its index, u64 |
| 192–223 | The log's chain; zero for this record's own checksum |
| 224–225 | The number of counters, u16, at most 64 |
| 226–231 | Zero |
| 232–1767 | The counters, 24 octets each: an authority's UUID and its mark, u64, 0 for none |
| 1768 | Whether there is a seed, u8: 0 or 1 |
| 1769–1775 | Zero |
| 1776–1839 | The persisted seed |
| 1840–1841 | The genesis record's length in octets, u16; 0 for none |
| 1842–1847 | Zero |
| 1848–10039 | The genesis record |
| 10040–16351 | Zero |
| 16352–16383 | SHA3-256 of octets 0 to 16,351 |

**Versions.** Another major version, block size or checksum algorithm is refused as unsupported, and so is an unknown incompatible feature. The octets that name the first three are checked before the checksum, whose place and kind they decide, so a record could seem to be of a later version when it is only damaged there. If its checksum is right once they are put back to version 1's values, the record is a damaged one of version 1, and the other slot serves. An unknown read-only-compatible feature is refused too, since the store has no read-only mode. A later minor version and unknown compatible features are kept. The octets that are zero today are still checked then, so a feature that gives one of them a meaning needs an incompatible or a read-only-compatible bit. A compatible feature has another limit: this version changes the volume and keeps the bit. So whatever such a feature stores must say which generation it was written for, or a later version would trust it when it is stale.

**The log's place.** A log starts at its root record: the base is the record's generation, the index 0 and the chain zero. Only recovery writes a record that keeps an earlier record's log. It has that log's base, how far the log was replayed, and the chain there.

### The intent log

The log holds what was committed since the last checkpoint. Each block names the next one.

| Octets | Field |
|---|---|
| 0–3 | `ASLG` |
| 4 | Flags, u8: 1 the first block of a transaction, 2 the last |
| 5 | Zero |
| 6–7 | The number of items, u16 |
| 8–9 | The octets of items, u16 |
| 10–15 | Zero |
| 16–31 | The volume's UUID |
| 32–39 | The block's own address, u64 |
| 40–47 | The base generation, u64: that of the root record the log starts from |
| 48–55 | The block's index in the log, u64, from 0 |
| 56–63 | The next block's address, u64 |
| 64–4063 | The items, packed, then zeros |
| 4064–4095 | SHA3-256 of the chain's last value, 32 octets, and octets 0 to 4,063 |

A block's checksum is the chain's next value. The chain starts from the root record's own checksum. So a log that another root record left at the same addresses, even one of the same generation, never follows this record.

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

The store has one caller, the storage server's one thread, and no locks. It assumes this of the device: writes to one block land in order, writes to different blocks land in any order, and until a flush each may land whole, in part, or not at all. A part is a sector of 512 octets.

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

1. writes every changed node, children first, so that each parent gets its children's checksums, and takes a block for the head of the next log, which starts empty;
2. flushes, so that everything the new root record names is durable;
3. writes the root record of g over that of g − 2, and flushes;
4. frees what was held for the record of g − 2.

A crash before the end of step 3 leaves the record of g − 1, and one after it the record of g. Both name whole trees. A root record that was torn at any of its blocks fails its checksum. A checkpoint commits no object.

### Mount and recovery

1. Read both slots. If either can't be read, is of another version or has a feature this code doesn't know, stop. A slot that is only damaged, in the octets of its version too, leaves the other.
2. Walk the whole tree of the newest record that verifies. Check each node against its parent and each block's address against the map, and rebuild the space map and the reservation. If a block of the tree is **wrong**, try the older record. If a block **can't be read**, stop: another try may do better, and going back would lose the newest commits.
3. Follow the log. A transaction counts if all of its blocks follow the chain and every page it names matches its checksum. One flush covers the log and the pages, so a crash can leave a log block without its page. The log ends at the first transaction that doesn't count.
4. Mark what only the older root record needs as held, as long as 64 blocks stay free. An older record of another volume is ignored.
5. Finish the objects whose working version is flagged as committed, and drop every other working version.
6. Replay each transaction: put its records back as an uncommitted working version, a step each; then, in one step, flag it and move the log's place on; then promote it.
7. Raise every counter's mark.
8. Write zeros over the head of the new log, and take a checkpoint, or two if there is any counter.

Nothing is written before step 5, so a mount that stops earlier leaves the disk as it was. During steps 5 to 7 every freed block is held, because the log may name it. If the volume is too full to go on without a checkpoint, that checkpoint keeps the old log, with its place in the root record. A crash within a recovery is like any other crash: the next mount starts again from step 1.

A mount reports what it did: whether it went back to the older root record and why, how many transactions it replayed, and why the log ended if it ended in something that claims to be a part of it. A crash within a commit that never returned looks the same as damage to one that did, so the report says only that one of the two happened.

**Three cases that checksums alone don't catch:**

- **A disk that loses a root record it said was durable.** The mount then finds the older record, whole, with its log.
- **A stale log at the right address.** Its chain starts from another root record's checksum, so it doesn't verify.
- **Two root records with the same octets.** Two mounts of one volume can write the very same record. That is why a mount writes zeros over the new log's head first.

### Sequence numbers

`reserve_block` raises an authority's mark in the counter table, logs the new mark, flushes, and only then returns the block of numbers. So no number is given twice after a crash. A disk that loses a root record could still bring back a lower mark. Three things keep that from giving a number twice:

- Every mount raises every mark by 2^24, and to at least 65,535 + 2^24. A lost root record and its log had at most 65 marks that the older one's log hasn't, each for at most 2^16 numbers, which is about a quarter of 2^24.
- A mount that raises marks takes two checkpoints, so both root records have them before a number is given.
- A new authority's row also goes to both root records before the call returns.

Gaps are allowed, and reuse never is ([0001](../decisions/0001-object-identifiers.md), rule 4). A counter lasts for about 2^40 mounts. Two root records lost in a row are outside what the store promises.

### The seed and the genesis record

Neither is ever in the log. A change of either goes to both root records before the call returns, so no slot keeps the old one. The blocks of a root record are the only ones that hold them, and no `Debug` output prints them. The store doesn't know what the genesis record says ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 4).

### Formatting

`probe` says that a partition is empty, formatted or foreign. **Empty** means that no root record verifies and every reserved block is zero, except those of slot 1. `format` writes an empty leaf, flushes, writes root record 1 to slot 1, flushes, writes root record 2 to slot 0, and flushes. So a crash within it leaves a partition that is still empty, or a volume. The store never writes to a foreign partition. That includes a volume whose root records are both damaged.

### Errors

| What happened | What the store does |
|---|---|
| A page can't be read, or fails its checksum | The call fails. The page reads as zeros in the caller's buffer, and the volume goes on |
| A tree node can't be read, before a change began | The call fails, and nothing changed |
| A tree node can't be read in the middle of a change of many steps, such as a long shrink | The volume goes offline, so that nobody commits half of the change |
| A write or a flush fails | The volume goes offline, since nobody knows what is durable |

An **offline** volume takes no changes until it is mounted again. Reads go on. The disk then has every object's last commit, and perhaps the one that was under way.

## 5. The storage server's duties

The library makes no kernel call. The server that runs it has these duties:

1. **One thread.** It calls the store from the one thread that is both the server of `aspis.store/1` and the pager of every object. A call returns when it is done.
2. **A stable copy of each page.** It copies a dirty page out of its mapping window into a buffer of its own before it calls `write_page`. If a client could write to the page during the call, the checksum would be of octets that were never on the disk.
3. **Only resident pages through the window.** It is the pager of those very objects. If it touched a page that isn't resident, it would wait for itself.
4. **Cleaning before a commit.** It cleans the objects' dirty pages, which write-protects them, and writes them with `write_page`, and then calls `commit` ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 3).
5. **Short calls while faults may wait.** The thread that calls the store is the pager too, so no page is supplied during a call. It calls `work` with a small budget when no page request waits. These calls take a step for each record they go through, so the server makes them short first, and serves page requests between the pieces:

   | Call | What takes long | What to call first |
   |---|---|---|
   | `write_page`, `resize`, `delete`, `set_attribute`, `remove_attribute` | The object's last commit isn't promoted yet | `work_on` for that object with a small budget, until it says that nothing is left |
   | `resize` to a smaller size | Each uncommitted page past the new end | Several smaller shrinks, one after the other |
   | `revert` | Each uncommitted page and attribute | Shrinks to nothing, in pieces |
   | `commit` | 32 objects wait, and the oldest are finished | `work` |
   | `create`, `resize` to a larger size, `set_attribute` | There is no room, and every waiting object is finished | `work`, until nothing is left |

   Between the pieces of a shrink, calls see the size reached so far, so the server answers for the pages past the end it is going to. If a piece fails and the volume is still online, the object keeps the size of the last piece. Any call may still take one or two checkpoints. A mount takes as long as it takes, before anything is served.
6. **Checkpoints.** It calls `checkpoint` every 5 seconds if anything changed, and sooner when `wants_checkpoint` says that one is due: the log has too few blocks left for the largest commit, or fewer blocks are free than half of the slop reserve. A call that can't wait for that takes a checkpoint itself.
7. **Evicting past a shrink.** When an object shrinks or is deleted, it evicts or decommits the pages past the new end. The kernel would otherwise go on showing them.
8. **Failing what isn't there.** It answers a page request that `read_page` refuses with a Fail, whose key is one of `aspis.page_error/1`'s.
9. **Keeping write errors apart from read errors.** A driver that queues writes reports a failed one at a later write or at the flush, never at a read. The store goes on after a failed read, and must not after a failed write.
10. **Memory.** It gives the store its frames for tree nodes, at least 48, the space map, 3 bits a block, and 40 KiB of buffers. The buffers hold both root records, and so the seed and the genesis record. It never prints, copies or shares them, and neither does the driver.
11. **The volume's UUID** comes from the entropy service when it formats the partition ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 9).

A logged commit and a sequence block cost one flush. A checkpoint costs two. Adding an authority, replacing the seed and setting the genesis record take two checkpoints each.

## 6. The interfaces

The IDL files are the reference. All three interfaces are at version 1.0 and unpublished, with empty locks, until the storage server serves them. The tests in `crates/interfaces/tests/loopback.rs` serve them over the real store on a simulated disk, and are a model for the server's handlers.

- **`aspis.store/1`** (`0x0212`) is for managers. A kernel memory object has a fixed size, so `create` and `open` take a `maximum`: the object grows in place up to it, and needs a new `open` to grow past it. An open object has one memory object, whoever opens it again. `delete` is a change like any other: it is durable, and the ID free, once `commit` names the object. There is no call that drops uncommitted changes.
- **`aspis.sequence/1`** (`0x0213`) hands out blocks of up to 65,536 sequence numbers.
- **`aspis.page_error/1`** (`0x020c`) says why a page isn't there. It has the six common codes of [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 8. One of them is `past_end`, since the memory object may be longer than the object.

**Whose objects.** Each object records the number of the manager that created it. Any other manager that names it gets `no_such_object`, since an ID isn't a permission ([0001](../decisions/0001-object-identifiers.md), rule 8). The number comes from the session's bind grant.

**A volume that stops within a call.** In `aspis.store/1`, `volume_offline` says that the volume had stopped before the call, so nothing ran. A call in which it stops ends with `media_error`, which says no such thing. In `aspis.sequence/1`, `volume_offline` covers both: numbers lost that way are never given, so asking again is always safe.

## 7. Constants

All but the last two are the format's or the library's.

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
| Checkpoint interval | 5 seconds, in the server |
| Store partition in an image | 64 MiB, in `cargo xtask image` |

## 8. How it is tested

- **Golden octets.** A separate encoder, written in Python from the format's tables, made the golden blocks that the Rust codecs are compared with.
- **Crashes.** A simulated disk keeps a journal of one run's writes and flushes. For every point in it, the tests build what a crash there may leave, with unflushed writes dropped, torn by sector and reordered. They mount it, and compare each object with a reference model. Crashes within a recovery are tested the same way, twice over, and so is a disk that loses a flushed root record.
- **Damage.** Every kind of block is swapped, made stale or has bits flipped. Hostile volumes have right checksums and wrong contents: cycles, shared children, wrong levels, orders and counts, logs that loop, and shrinks without a floor. A volume that a mount took is mounted again, once neither root record is the damaged one's.
- **Errors.** Reads, writes and flushes fail at every call.
- **Full volumes.** Every page of a full volume is rewritten and committed over and over. The tree also grows and shrinks within one log before the pages fill it. The volume is mounted after the commits that left the least space.
- **Long calls.** The calls of the disk are counted while a commit of 2,000 pages is promoted, and a shrink of as many is made, in pieces.
- **Deliberate breaks.** The code was broken on purpose in about a hundred ways, once, by hand-run scripts that aren't in the repository. Tests were added for most of the breaks that none caught. One is known to be uncaught still: a block that leaks after a failed insert, on a path that no test reaches.
- **Fuzzing.** `store-format`, `store-mount` and `gpt-read` ([The harness](call-language.md#the-harness)) have had smoke runs only. Their CPU-hours and coverage reviews ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5) are owed.

The nightly runs the seeded tests at 5 times the per-change count, not at the other crates' 20: that takes over 160 seconds on an Apple M5 Max, too long for the nightly's step on CI's (continuous integration's) runners.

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
| How large is the genesis slot? | 8,192 octets, for the larger records M4 may need. C25 confirms it | A format change, once volumes exist |
| Who may open an object? | The manager that created it | A header field |
| How does an object grow in a memory object of fixed size? | Up to the `maximum` it was opened with. A fault past the object's size Fails with `past_end` | None while the interface is unpublished |
| Does the format have ABNF? | No. [0013](../decisions/0013-abnf-for-protocols-and-calls.md) covers calls and text formats. The tables and golden images are normative | Writing a grammar |
| What if both trees are damaged? | The mount refuses and says why. The store never formats a partition that isn't empty | A repair tool. Metadata blocks describe themselves, so a scan can find them |
| When does a mount go back to the older root record? | Only for a block that is wrong, never for one that can't be read or for an unknown version. A record that is damaged only in the octets of its version counts as wrong | A rule in one place |
| What if a log block can't be read? | The mount stops. Taking it for the log's end would silently drop commits that returned. So a card with one unreadable log block doesn't mount until there is a repair tool | A rule in one place |
| What if the device fails in a change? | The volume goes offline until the next mount, and so it does when a change of many steps ends halfway | Finer handling, with a flag in the working header |
| What if a commit doesn't fit the log? | It is a checkpoint. So is one that would leave too little space to replay it, by a bound for the worst case | None |
| How does the server keep long calls from holding faults up? | It makes them in pieces: `work_on` for one object's promotion, and smaller shrinks. A change that comes first still finishes the promotion itself | A typed "busy" error in place of finishing, before the server calls it |
| How is a transaction replayed? | In steps, since a full volume has no room for it in one | None |
| How large may the volume be beside its device? | `format` takes the whole partition. A volume smaller than its partition mounts, and one that is larger is corrupt | A tool that grows a volume |
| What do octets past an object's size read as? | Zeros. On the disk they are cleared when the object grows, so octets that were cut off may stay on the disk until then, or until the block is used again | A few lines |
| How strict are the decoders? | As strict as an honest writer allows, in the format and in the partition table | Loosening a check is easy, tightening one isn't |
| Which sizes and GUIDs has the image? | Those of [section 2](#2-the-disk) | An option. The type GUID can't change once an image ships |

## 10. Still open

- **For the second part of C22:** the storage server's side of the block driver's interface, `aspis.block/1`, which C20b wrote; who creates and sizes the cache job, in the root server that C19 built, and who registers it, with C83 ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 7); the sweep that orders evictions, with C83; the exchange of the seed with the entropy service, with C21; whether an offline volume, which can still be read, goes on supplying pages; and publishing the three interfaces.
- **Tests that wait for the server:** storage in QEMU, a store that lives through a restart (`cargo xtask run --gpt` writes a new image for each run), and tests that boot the GPT disk.
- **The image in CI.** `tools/ci/reproducible.sh` doesn't build it yet. Two builds here gave the same octets.
- **The fuzz gate** for the three targets: a CPU-hour each, and the coverage reviews.
- **Time on the Raspberry Pi 4,** of the checksum and of a mount, is unmeasured (C63).
- **The genesis record's interface,** and whether 8,192 octets are enough (C25).
- **Later tools and features:** a repair tool, growing a volume to fill its card (C76), a space map on the disk, snapshots, several volumes, compression, encryption at rest and replication.
