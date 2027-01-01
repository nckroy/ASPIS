<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0037. The initial image: an ASPIS format, carrying everything that starts before storage

- **Status:** Accepted
- **Date:** 2026-11-25, updated 2026-12-31

## Context

[0006](0006-uefi-boot-image.md), rule 2 has the initial image, `initfs.img`, carry the root server and the core servers that bring up storage and networking. Boot also needs:

- the entropy service and the RNG drivers ([0021](0021-entropy-before-keys.md), rule 1 and Consequences);
- `bootfb` ([0009](0009-text-as-graphics-console.md), rule 4);
- the key service ([node view §2](../design/node-components.md#2-boot-time-core)).

No record names the image's format ([design backlog, D04](../design/design-backlog.md#m1-first-light)).

The common formats are cpio, as Linux's initramfs uses, and tar.

- cpio's `newc` variant aligns file data to 4 bytes, and ustar to 512 bytes. So an executable's pages can't be mapped from the image in place; they must be copied first.
- Neither format carries a hash for each file, or says which entry is the manifest.

The project owner decided on 2026-11-25: a format of ASPIS's own. The rules below spell that decision out.

## Decision

1. **`initfs.img` uses an ASPIS format.**
   - **Header:** the magic `ASPISIMG`, a major and minor format version, the alignment, the number of entries, the offset of the entry table, and the index of the boot manifest's entry.
   - **Entry table:** one entry for each file, giving its name, kind, flags, offset, length and SHA-512 digest.
   - **Contents:** each file starts at an offset that is a multiple of the alignment. The alignment is a power of two, at least 4 KiB. The builder uses 64 KiB, which suits any translation granule, until the kernel specification fixes the page size.
   - Integers are little-endian. The image is an in-memory structure for the node that boots it, not a message, so the byte order of messages ([0062](0062-core-rules-big-endian-fixed-width.md), rule 2) doesn't apply.
2. **An ABNF grammar defines the format**, with test vectors, and CI checks it like every other grammar ([0013](0013-abnf-for-protocols-and-calls.md), rule 6). The image's parser, `crates/initfs`, is a fuzzing target, `initfs-parse`, from C17b, when the stub first reads the image to place the root server ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 1).
3. **There are three kinds of entry:** an executable, which is a static ELF64 AArch64 program; data; and the boot manifest. The manifest is an IDL-defined record in the IDL wire encoding, which `cargo xtask` builds from a typed Rust table ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 1). The executable entry named `root-server` is the root server, which the stub places ([0041](0041-boot-abi.md), rule 3). The builder refuses that name for any other kind, as it refuses `manifest`. The names `storage-server` and `key-service` are also for an executable alone: the stub asks for the disk's passphrase if the image has an executable named `storage-server` ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 1). If it has one named `key-service` as well, the stub makes that server's page too, with the key of the genesis slot (0097, rule 6). `cargo xtask build` refuses an image in which either program and its entry in the manifest don't go together ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 8).
   **A font file is an entry of the kind data,** unchanged from its release ([0109](0109-fonts-are-bound-late.md), rule 11, proposed). A program gets data entries by the boot manifest's resource `image_data`, which lends it the whole image read-only ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5). `cargo xtask build` refuses an entry of the kind data that no route names. The font disk, on which people bring fonts of their own, has this format too, with a boot manifest's place taken by a mark, so that no image is taken for the other.
4. **Executables are mapped in place.** Because each file is aligned, the root server can map an executable's segments straight from the image's memory without copying them. How the image's memory becomes a memory object is decided with the kernel specification. The root server itself is the exception: nothing runs yet to map it, so the stub copies it out of the image, relocates it and places it ([0041](0041-boot-abi.md), rule 3).
5. **The image carries everything the root server starts before storage is up**, as the boot manifest lists. [0006](0006-uefi-boot-image.md), rule 2's list is read as a minimum, not as the whole. For the first targets, the image holds:
   - the root server and the boot manifest;
   - the entropy service and the RNG drivers;
   - the memory server, which the root server starts right after the entropy service ([0058](0058-jobs-and-budgets.md), rule 4);
   - the device manager, which the root server starts after the memory server ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 1);
   - `bootfb`;
   - the key service;
   - the drivers ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6): the PCIe driver, the virtio-blk and virtio-net drivers on it (which share the virtio-pci library with the virtio-rng driver above), the power-key driver and the watchdog driver. The image holds no SMMUv3 driver, because the kernel programs the SMMUv3 ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 2);
   - the name service, which the root server starts after storage ([0078](0078-the-realm-namespace-and-path-resolution.md), rule 3; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 4);
   - the storage servers and the network server;
   - the font service with the font files that ship, in an image with windows ([0109](0109-fonts-are-bound-late.md), rules 2 and 11, proposed). Only test images have them so far.
6. **The image holds no secrets** ([0021](0021-entropy-before-keys.md), rule 11): no keys, no credited seed and no node configuration that would make two nodes' images differ. Every node of a release boots the same bytes.
   - **For the time being the Raspberry Pi 4 without UEFI has an image of its own** ([0006](0006-uefi-boot-image.md), rule 6). It has production's table with the driver of its own disk, `emmc2`, since an entry's grant names the one manager that it is for, and so the storage server can't have the disk of whichever driver a machine has. All such boards still boot the same bytes. It ends when a grant can name what it is for and not who has it.
7. **Each entry's digest is checked before it is used.** The stub checks the whole image against the digest in `aspis.efi` ([0040](0040-the-stub-checks-the-initial-image.md)). The root server also checks each entry's own digest before it starts or reads the entry, so that a fault in the image is reported against the file it hit. A program that reads data entries checks theirs. The stub checks the `root-server` entry's digest the same way before it places it.

## Consequences

- **Executables start without a copy**, and their pages are shared with the image. The root server is the one exception, which the stub copies (rule 4).
- **The format is small, and it is ASPIS's own.** It needs a builder (C02) and a parser, which the stub and the root server share, both tested against the grammar. No existing tool reads it, so the builder also lists and extracts images for debugging.
- **The alignment wastes some space.** An image of about fifteen files, each padded to 64 KiB, is at most about 1 MiB larger.
- **The root server's design ([0073](0073-the-root-server-and-the-boot-manifest.md), from D40) inherits the boot manifest**, and the kernel specification inherits how the image becomes memory objects.

## References

- [Linux: ramfs, rootfs and initramfs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html) (the `newc` cpio format)
- [0006. Boot: a UEFI PE32+ image loaded by GRUB](0006-uefi-boot-image.md); [0013. ABNF](0013-abnf-for-protocols-and-calls.md); [0021. Entropy](0021-entropy-before-keys.md)
- [Node view §2: the boot-time core](../design/node-components.md#2-boot-time-core)
