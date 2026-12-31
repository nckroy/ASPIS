<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0006. Boot: a UEFI PE32+ image loaded by GRUB

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2026-12-31

## Context

The founding requirement is that ASPIS boots with GRUB on ARM64. GRUB builds its multiboot and multiboot2 loaders only for x86 and MIPS. On arm64, GRUB's `linux` command:

- requires a PE/COFF EFI image;
- starts it with UEFI `LoadImage` and `StartImage`;
- passes the command line as UTF-16 load options;
- serves the initrd through `EFI_LOAD_FILE2_PROTOCOL` (`LINUX_EFI_INITRD_MEDIA_GUID`) if the image's PE major image version is 1 or higher.

GRUB's `chainloader` loads any EFI image. ([Research §4.1](../research/aegis-domain-os.md#41-grub-on-arm64).)

## Decision

1. **Boot artifact.** ASPIS boots from an AArch64 UEFI PE32+ executable containing a Rust boot stub and the kernel. Its PE major image version is 1 or higher, so GRUB's `linux` command serves the initrd through `LoadFile2`.
2. **Initial image.** The initrd carries the initial user-space image: the root server and the core servers needed to bring up storage and networking.
3. **GRUB entry.** The EFI system partition has two slots, `a` and `b`, each a directory holding an `aspis.efi` and an `initfs.img` ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 6). The entry for slot `a` is:

   ```
   menuentry "ASPIS" {
       linux  /aspis/a/aspis.efi <kernel arguments>
       initrd /aspis/a/initfs.img
   }
   ```

   `chainloader /aspis/a/aspis.efi` and direct firmware boot are also supported. In those cases the stub loads the initial image from its own directory on the EFI system partition ([0041](0041-boot-abi.md), rule 6), so each slot is self-contained.
4. **The boot stub** reads the command line and collects the UEFI memory map, the device tree and/or ACPI tables, the initrd, the framebuffer (GOP) and, where available, a seed from `EFI_RNG_PROTOCOL`. If the initial image has a storage server, it also asks for the disk's passphrase and hands on what the disk is opened with ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). It then exits boot services and enters the kernel at EL1, first configuring and leaving EL2 if the firmware handed over at EL2.
5. **Development** uses QEMU `virt` with EDK2 firmware and GRUB arm64-efi.
6. **A Raspberry Pi 4 can also start without UEFI.** Its own firmware starts Trusted Firmware-A, which starts a loader of ASPIS's (`boot/rpi4`) in the boot stub's place. Rules 1, 3 and 4 are for UEFI, which stays the way for every other machine and stays possible on this one.
   - The loader carries the kernel and the initial image's digest, and refuses any other image, in a test build too ([0040](0040-the-stub-checks-the-initial-image.md)). It enters the kernel in the same state as the stub, and shares the stub's code for that ([0041](0041-boot-abi.md), rule 1). The boot information has the same form, without four records that a kernel goes on without: the kernel symbols, the persistent panic region, the framebuffer and the seed.
   - The kernel arguments are fixed when it is built, and a production build has none.
   - It asks for the disk's passphrase as the stub does ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)), at the serial port.
   - Where it refuses to go on, it says why at the serial port, and starts the board again once somebody has pressed Enter there ([0040](0040-the-stub-checks-the-initial-image.md), rule 2).

## Consequences

- One image boots under GRUB, from the firmware boot manager, or on U-Boot boards that implement UEFI.
- ASPIS depends on UEFI, but for the Raspberry Pi 4 (rule 6). Other boards without UEFI firmware need U-Boot's UEFI layer.
- The Raspberry Pi 4's loader is a second way to start that has to be kept working. CI builds it and tests its logic on the host, and only a board runs it.
- Without UEFI there is no Secure Boot. The Pi's own bootloader can check one signature over firmware, loader, kernel and initial image instead. Whoever has the board can turn that off, unless the key's hash was written into the chip, once and for good.
- The PE header and load-option handling need care, and future GRUB releases could change the loader's requirements.
- Secure Boot needs a signed image (through shim or our own key). GRUB 2.14's shim loader protocol and TPM 2.0 support feed into the measured-boot design.

## References

- [Research notes §4.1](../research/aegis-domain-os.md#41-grub-on-arm64)
