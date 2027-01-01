<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0075. The device manager, the SMMUv3 and DMA

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2027-01-01

## Context

Drivers run in user space, and reach memory-mapped I/O (MMIO) and interrupts only through capabilities ([0009](0009-text-as-graphics-console.md), Context; [0002](0002-capability-security-model.md), rule 1). The device tree comes first, and ACPI (the Advanced Configuration and Power Interface) later ([0007](0007-initial-hardware-targets.md), rule 3). On QEMU `virt`, every virtio device sits on PCI Express (PCIe), behind an SMMUv3 (Arm's System Memory Management Unit, version 3), and ASPIS uses no virtio-mmio ([0036](0036-qemu-configuration-and-test-builds.md), rule 2). The SMMUv3 is Arm's IOMMU (input/output memory management unit). It translates and checks every direct memory access (DMA) a device makes, for each *stream*. On QEMU a stream is one PCIe requester ID: the segment, bus, device and function that name a PCIe function. [0007](0007-initial-hardware-targets.md), rule 1 names the SMMUv3 as the way to develop DMA isolation for user-space drivers.

M2 settled the pieces below the driver model:

- **Interrupts.** The root server holds the interrupt control capability. Each handler advances an eventcount. The kernel manages message-signaled interrupts (MSI) where the Generic Interrupt Controller (GIC) receives them: through a GICv2m frame or the GICv3's Interrupt Translation Service (ITS) ([0055](0055-interrupt-objects.md), rules 1 to 4). An MSI request names its device by its PCIe requester ID, which the kernel translates through the host bridge's `msi-map` ([kernel specification K35](../design/kernel-specification.md#k35-naming-a-device-for-msi), first half).
- **MMIO.** It reaches drivers as device untyped memory and device memory objects, except the frames the kernel drives itself ([0048](0048-kernel-memory-and-address-spaces.md), rule 1; [0057](0057-memory-objects-and-the-pager-protocol.md), rule 1). A driver's manager moves device pieces of at most 64 MiB into the driver's job, and they end with the job ([kernel specification, "Device pieces"](../design/kernel-specification.md#job-memory)).
- **Pinning.** A thread's IPC (inter-process communication) buffer is a pinned page that eviction, decommit and reclaim skip ([0048](0048-kernel-memory-and-address-spaces.md), rule 5).

Several things were still open, in the [design backlog's D43](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) and D157, and in [0057](0057-memory-objects-and-the-pager-protocol.md)'s Consequences, which left DMA to the driver model:

- who parses the device tree beyond what the kernel reads, and who starts drivers;
- who programs the SMMUv3;
- how a driver gets memory a device can reach;
- what authority an MSI request needs over its device ([K35](../design/kernel-specification.md#k35-naming-a-device-for-msi), second half; D157);
- how PCIe configuration space is shared;
- which drivers exist in M3;
- what a system error (SError) raised by a driver's MMIO does ([K77](../design/kernel-specification.md#k77-when-the-kernel-unmasks-serror)).

The M3 research also found four problems in what M2 left:

- **The SMMUv3 was given away, and left in bypass.** Its registers went to the root server as device untyped memory, and nothing programmed it. A disabled SMMUv3 lets every stream bypass translation, unless the firmware set its global bypass to abort, so any PCIe device could write anywhere in RAM.
- **QEMU's virtio devices bypass the SMMUv3 even when it is on.** QEMU sends a virtio device's DMA through the emulated IOMMU only when the device offers `VIRTIO_F_ACCESS_PLATFORM`, which the device property `iommu_platform=on` turns on (QEMU's `hw/virtio/virtio-bus.c`, `virtio_bus_device_plugged`). ASPIS's QEMU configuration didn't set it. So 0036 rule 2's "all on PCIe so that the SMMUv3 covers them" was false, and no SMMUv3 code could have been tested in CI.
- **0037 rule 5 put a user-space SMMUv3 driver in the image.** Such a driver can't learn when memory is revoked. A revoked buffer could become another object while a device still writes to it. That breaks complete revocation ([0049](0049-capability-spaces-rights-and-revocation.md), rule 4).
- **MSI addresses change under translation.** `aspis.kernel.interrupt_control` 1.0's `msi_alloc` returns the doorbell's physical address. Once the SMMUv3 translates a device's DMA, it translates the device's MSI writes too. So the address the device must write is the I/O address at which the doorbell is mapped in that device's stream.

The options, and what other systems do:

- **Who parses the device tree and starts drivers.**
  - The root server could do it all, but that puts a large parser and the driver policy in the most trusted process.
  - A device manager, started by the root server, could do it. Fuchsia's driver framework (DFv2) and Genode's platform driver work this way.
  - Static tables per board could be generated at build time, as the seL4 Microkit's system description does. But PCIe is found at run time, and every node of a release boots the same image ([0037](0037-initial-image-format-and-contents.md), rule 6), so the image would still have to read the device tree to pick a table.
- **Who programs the SMMUv3.**
  - **The kernel**, as it programs the ITS. seL4 keeps the IOMMU in the kernel (IOSpace capabilities on x86; stream-ID and context-bank capabilities for the Arm SMMUv2), and so does Fuchsia (the IOMMU and bus transaction initiator objects).
  - **A user-space driver**, as Genode's platform driver has done since release 23.11. That driver can map any page, kernel memory included, into any device's stream, so it is as trusted as the kernel. It also can't learn of revocations.
  - **Staging**: no translation in M3, and the SMMUv3 in a later chunk behind the same interface. M3 would come sooner, but devices could reach all memory until then.
- **How a driver gets memory a device can reach.**
  - **A device capability with one I/O address space.** The driver maps memory into it, and the kernel pins the pages. This is the shape of Fuchsia's bus transaction initiator (BTI) and its `zx_bti_pin`.
  - **Contiguous memory with a physical-address query**, as seL4's frames and the Microkit's fixed-address memory regions give. This reveals physical addresses and isolates nothing.
  - **Binding an ordinary address space to a stream**, as seL4 binds an SMMUv2 context bank to an address space (its VSpace). ASPIS maps lazily and sends faults to pagers ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 3), and a device can't take a page fault.
- **What authority an MSI request needs.**
  - Interrupt control could stay enough. Then the PCIe driver could claim any device's interrupts.
  - A copy of interrupt control could be limited to a range of requester IDs. That still mixes MSI authority with the authority over shared peripheral interrupts.
  - A device capability for each requester ID could carry both MSI and DMA authority. Both are the same identity, the requester ID.
- **PCIe configuration space.**
  - The PCIe driver could keep the configuration window, PCIe's Enhanced Configuration Access Mechanism (ECAM), and mediate each function's access, as Fuchsia's PCI bus driver does.
  - Each function's driver could get its own ECAM page, mapped directly. Then a driver could move its base address registers (BARs) over another device's registers, or redirect its MSIs. Linux's VFIO (Virtual Function I/O) avoids this by mediating configuration space in the kernel and virtualizing the BARs and the MSI capabilities, which is the first option's filtered access.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-12-14 and also decided that a small change of its own adds `iommu_platform=on` to [0036](0036-qemu-configuration-and-test-builds.md), rule 2 and to `xtask`'s QEMU options, after C70 merges, and checks that EDK2, the UEFI (Unified Extensible Firmware Interface) firmware QEMU bundles, still boots.

## Decision

1. **A device manager starts drivers.**
   - The root server starts the device manager, after the memory server ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 4). It gives the device manager the device tree, read-only ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5).
   - The device manager reads the device tree beyond what the kernel reads. It finds the devices, and decides which driver serves each.
   - It doesn't spawn drivers. It asks the root server, through `aspis.device_authority/1`, to start a driver's manifest entry, to give the driver's job its device pieces, and to make its interrupt handlers ([0073](0073-the-root-server-and-the-boot-manifest.md), rules 6 and 7).
   - It matches drivers to devices with a table in its own code: by `compatible` for a device in the tree, and by vendor and device ID for a PCIe function, which the PCIe driver reports to it through `aspis.devices/1`. Where two functions are alike, the order of their requester IDs decides. **A row may name a role and no entry** (C48): the virtio GPU's driver starts in its turn at every boot, because its clients wait for it, and asks the PCIe driver for its role itself ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 11). In M3 it looks only at the children of the tree's root, and takes only a power key on pin 3 of the GPIO controller.
   - **It passes over a device that the tree says is `disabled`,** with one exception (C34a): the PL031 real-time clock on QEMU's `virt` machine, which it knows by the root's `compatible`, `linux,dummy-virt`. The clock is `disabled` in the tree that the firmware hands on, probably because the firmware keeps it for its own runtime services. ASPIS calls none of those ([0039](0039-no-uefi-runtime-services.md), rule 1), so nobody else uses the clock. On another machine a disabled clock may have no power, and reading it could stop the node.
2. **The kernel programs the SMMUv3.**
   - **It keeps the SMMUv3's register frames.** None is given out as device untyped memory ([0048](0048-kernel-memory-and-address-spaces.md), rule 1).
   - **Every stream aborts from boot.** Before user space runs, and before it hands any memory out, the kernel sets every enabled SMMUv3 so that a stream no device capability has set up reaches no memory, and stops the boot if it can't. It drives one SMMUv3, and any other keeps aborting.
   - **It maps each stream's MSI doorbell itself**, because only it knows where the GIC's doorbells are ([0055](0055-interrupt-objects.md), rules 4 and 5).
   - **A DMA mapping is a binding.** It holds a copy of the memory object's capability ([0049](0049-capability-spaces-rights-and-revocation.md), rule 4). Revoking the memory, or the device capability, ends the mapping. Before the memory can be reused, the kernel unmaps it from the stream, invalidates the SMMUv3's cached translations, and waits for the SMMUv3 to confirm. If the SMMUv3 never does, the kernel panics, since the memory can't be shown to be safe to reuse ([kernel specification K87](../design/kernel-specification.md#k87-waiting-for-an-smmuv3-sync)).
   - **The SMMUv3's shared tables are hardware state**, as the ITS's tables are. The kernel keeps their capabilities, and a revocation that reaches them leaves them in place ([0049](0049-capability-spaces-rights-and-revocation.md), rule 4; [0055](0055-interrupt-objects.md), rule 4). They are made from untyped memory the root server supplies, as the ITS's are.
   - **The translation tables use the processor's page-table format** (the SMMUv3's stage 1), so the kernel's page-table code serves the processor and the SMMUv3 alike.
   - This is a departure from seL4, whose 17.0.0 release supports only the SMMUv2 on Arm ([0047](0047-the-kernel-follows-sel4.md), rule 3).
3. **A device capability names one requester ID.**
   - It carries that device's I/O address space and its MSI requests.
   - A device-control capability over a range of requester IDs mints device capabilities. The kernel gives the root server one over every requester ID at boot, with its other control capabilities, and the root server keeps it ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5).
   - Both are kernel objects. They share one interface, `aspis.kernel.device`, at `0x0115` ([0070](0070-the-object-id-format.md), rule 5), with its calls in `kabi` block `0x15`.
   - A device capability and its I/O translation tables are made from untyped memory that its maker supplies, and count against that job, like every object. So revoking that memory ends the device, and revoking device control doesn't ([0048](0048-kernel-memory-and-address-spaces.md), rule 1; [0058](0058-jobs-and-budgets.md), rule 5).
4. **Drivers map memory for DMA through the device capability.**
   - **A driver maps anonymous memory** into its device's I/O address space, at I/O addresses it picks. The kernel makes the pages resident and the object's own, charged to the object's job, and pins them, as it pins an IPC buffer ([0048](0048-kernel-memory-and-address-spaces.md), rule 5), and fills the device's translation tables at once, since a device can't take a page fault. Pinned pages stay charged to their memory object's job ([0058](0058-jobs-and-budgets.md), rule 5). A mapping takes the read right, and the write right for a device that writes. A clone can't be mapped.
   - **One boot object can be mapped too, to be read only: the boot framebuffer's memory** (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 2). So a display device can show what the kernel draws before anybody has claimed the display. Its pages are the boot's and never freed, so nothing is pinned. A device that could write there could draw a false report, so the write right is refused. All other boot objects stay refused, among them the pages with keys, the initial image and the panic region.
   - **Without an IOMMU, the same call returns bus addresses**, so a driver is written once for both kinds of platform. Drivers never see physical addresses where an IOMMU exists. Where none does, the kernel can't stop a device, so its driver must stop the device's DMA before the memory is given back.
   - **For a translated requester, MSI goes only through its device capability.** Its MSI request maps the doorbell into the device's stream and returns the doorbell's I/O address, with the data to program. A request for MSI-X (the extended form of MSI, with a table of vectors) takes exactly the vectors it asks for, with no rounding to a power of two. A device has one allocation at a time. Through GICv2m, whose vectors every device shares, it has at most a quarter of them, so that one driver can't take them all.
   - **`interrupt_control.msi_alloc` refuses a translated requester**, with `invalid_argument`, an error it already declares, and serves untranslated requesters only ([0055](0055-interrupt-objects.md), rule 4). `aspis.kernel.interrupt_control` needs no new minor.
   - **The Frame kernel object gets no interface, and DMA doesn't use it.** Whether the kind is kept is C63's, with a contiguous property for the Raspberry Pi 4's DMA memory ([0070](0070-the-object-id-format.md), rule 5).
5. **The PCIe driver keeps configuration space.**
   - It gives each function's driver a filtered session of `aspis.pci`, at number `0x020d`. The session filters writes to the BARs, to the bus-master bit and to the MSI and MSI-X capabilities. In M3 it passes no write to configuration space, and turns bus mastering on or off through a method of its own.
   - It assigns BARs itself, from the host bridge's windows, rather than trusting the firmware's assignment.
   - A BAR that holds a function's MSI-X table or its pending bits is withheld whole from the function's driver. A function's expansion ROM is turned off, and never gets an address.
   - It uses MSI-X only in M3, with no legacy pin-based (INTx) interrupts.
   - Before it deletes a device's interrupt handlers, it turns off the device's MSI and bus mastering. GICv2m can't tell devices apart, and only the holder of configuration space can do this ([kernel specification](../design/kernel-specification.md#msi-and-the-gicv3-its)). In an orderly shutdown it does so for every function at once, and opens none after that ([0081](0081-shutdown-reboot-and-power.md), rule 4). When the PCIe driver itself ends without doing so, the end of its job ends each device capability, and the SMMUv3 then aborts the device's MSI writes with its DMA. Its next run turns every function off before it does anything else. A platform without an IOMMU doesn't have this protection. That is C63's.
6. **The M3 drivers on QEMU** are:
   - the device manager (rule 1);
   - the PCIe driver, for QEMU's generic ECAM host bridge;
   - the virtio-pci library, which implements the modern virtio transport over PCIe (VIRTIO 1.4, §4.1) and which the virtio drivers share;
   - the virtio-rng, virtio-blk and virtio-net drivers;
   - `bootfb` ([0080](0080-the-display-driver-interface-and-the-console-handoff.md));
   - a power-key driver for QEMU's `gpio-keys` GPIO (general-purpose input/output) button, so continuous integration (CI) can test an orderly shutdown. It tells the root server that the key was pressed, and when, and may ask it for nothing else. No phase of a shutdown stops it, so that it still sees a second press ([0081](0081-shutdown-reboot-and-power.md), rule 3);
   - the watchdog driver, for QEMU's `sbsa-gwdt` ([0082](0082-supervision-of-system-servers.md), rule 7);
   - since M4, `pl031`, the driver of the PL031 real-time clock (C34a). It reads the clock every 10 seconds, without an interrupt, and hands each reading to the time service, its only user ([0088](0088-time-on-a-node-and-between-nodes.md)). It never writes the clock. A clock that stands still counts as none. On a machine without one it isn't started.

   - for M6, `virtio-input`, the driver of a virtio keyboard, mouse or tablet (C86; [0100](0100-input-from-keyboards-and-pointers.md)). The device manager has two roles for it, for the first two such functions on the bus, `virtio-input-0` and `virtio-input-1`. Each run of the program has one device, asks it what it is, and hands its events to the server of `aspis.input.source`. It serves nobody. What is typed may be a passphrase, so the driver logs fixed words only, no debugger may attach to it, and it overwrites each event once it was handed on. Only the boot test's manifests start it so far. Production's gets it with the server that takes the events (C45).

     **QEMU 11.1.3 reports a length of 8 for a light that was set,** which is what the device read. By the standard the length is never more than what a device wrote, and here it writes nothing (VIRTIO 1.4, §2.7.8.2). The virtio library takes a length that is too long as a broken queue. Only a queue whose driver says that its device counts so may have it, and this driver's queue for the lights is the one that does.

   - for M6, `virtio-gpu`, the display driver of a virtio GPU in its 2D mode (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md)). It is ready on a machine without the device too, and has no output there. Only the boot test's manifests start it so far, and with them the images that a person tries with `cargo xtask run --window` and `--login`, `--dm` or `--show-screen`.

   - for the Raspberry Pi 4 without UEFI ([0006](0006-uefi-boot-image.md), rule 6): `rng200`, the driver of the SoC's random number generator, a source of the entropy service, and `emmc2`, the driver of the SD card's controller, which serves `aspis.block`. Neither uses DMA, which nothing on that board could confine: the processor copies. `rng200` is in every production image, and `emmc2` in that board's alone ([0037](0037-initial-image-format-and-contents.md), rule 6).

   There is no driver for the serial port (UART): the kernel keeps the only one, and the test builds' boot monitor reads it through the kernel ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 11).
7. **An SError from a driver's MMIO still panics the node in M3.** Containing an asynchronous SError needs RAS (reliability, availability and serviceability) support and real hardware. C63 and C78 revisit it.
8. **The virtio-pci library always accepts `VIRTIO_F_ACCESS_PLATFORM`** (feature bit 33, VIRTIO 1.4, §6). Every QEMU virtio device has `iommu_platform=on`, in [0036](0036-qemu-configuration-and-test-builds.md), rule 2 and in `xtask` (Consequences). Without the property, QEMU's virtio DMA bypasses the SMMUv3. A device that offers the bit may stop working if its driver refuses it (VIRTIO 1.4, §6), and QEMU's do. The library leaves it to each driver to say that it needs the bit. A driver whose device is translated must do so, since a device without the bit goes past the SMMUv3.
9. **The device manager and the drivers present no objects with IDs in M3.** Devices are objects that [0050](0050-ids-for-kernel-objects.md), rule 2 would name once a server presents them, and that needs the node authority, which comes in M4. The chunk that first needs devices as objects presents them.

## Consequences

- **What this settles.** D43 is settled for QEMU. The Pi 4's driver list goes to C63 and MH: its random number generator, the second-level interrupt controller, the BCM2711's PCIe root complex, the watchdog, the SD (Secure Digital) card and Ethernet. D157's last item, the authority half of K35, is settled by rules 3 and 4. K77 is settled for M3 (rule 7). [0057](0057-memory-objects-and-the-pager-protocol.md)'s Consequence on DMA is settled by rule 4.
- **Edits to accepted records.** The same change edits these in place:
  - [0037](0037-initial-image-format-and-contents.md), rule 5 adds the device manager to the image and drops the SMMUv3 driver.
  - [0048](0048-kernel-memory-and-address-spaces.md), rule 1 adds the SMMUv3's frames to what the kernel keeps, and rule 5 adds the DMA pin beside the IPC buffer's.
  - [0049](0049-capability-spaces-rights-and-revocation.md), rule 4 records a DMA mapping as a binding, and the SMMUv3's tables as hardware state beside the ITS's.
  - [0055](0055-interrupt-objects.md), rule 4 sends a translated requester's MSI through its device capability.
  - [0057](0057-memory-objects-and-the-pager-protocol.md), rules 1 and 8 and Consequences say how DMA reaches anonymous memory, and that eviction and decommit skip frames pinned for DMA.
  - [0047](0047-the-kernel-follows-sel4.md), rule 3 lists the SMMUv3 as a departure from seL4.
  - [0070](0070-the-object-id-format.md), rule 5 binds `0x0115` and `0x020d`, and its note says that frames have no interface.
- **Revocation stays complete.** No user process can point a device at kernel memory, at the ITS's tables, or at memory that has become another object. A driver's end revokes its DMA mappings with its job, and the device's later DMA aborts at the SMMUv3.
  - **On QEMU, one request can outlast this.** The rule holds for each access that the SMMUv3 sees. QEMU translates a virtio request's buffers once, when it takes the request, and its SMMUv3's sync waits for nothing. So a disk read in flight when its driver ends still lands in the driver's old memory.
  - **What C20b saw** with QEMU 11.1.3, on both processors and with the disk slowed to 32 KiB a second: QEMU held a read of 256 KiB for 7.7 seconds. The driver and its job were gone after a few hundred milliseconds. QEMU then completed the read, with success, into the memory that the driver had used. That was the driver's keep memory, which belonged to nobody else, and 4 MiB of new pages that a test process looked at all the while stayed zero. The driver's next run read the right data, and a reset of the device makes QEMU finish the held read first.
  - **So ASPIS's virtio drivers keep their DMA memory in their service job,** which outlives them, and reset the device before they use that memory again. A hostile driver can still use this on QEMU. It is an emulator's limit, not the SMMUv3's.
  - **The display driver of a virtio GPU is the exception** (C48): its device reads the clients' own memory. There QEMU keeps the pages' addresses for as long as the memory is attached to a picture, not only for one request. So the driver looks at the mapping again after each copy, and shows nothing that was read after the mapping had gone. It detaches the memory, and waits for the device's answer, before it gives it back ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rules 4 and 5). What is left is that QEMU itself may read another process's page, which nobody sees.
  - **A completion doesn't show that DMA worked.** QEMU's virtio devices report success for a request whose writes the SMMUv3 refused. Only `faults`, and the memory itself, tell.
- **The kernel grows.** It gains an SMMUv3 driver: a command queue, a stream table, context descriptors and an event queue. The kernel waits for the SMMUv3 under its lock, as it waits for the ITS ([kernel specification K39](../design/kernel-specification.md#k39-waiting-for-the-its)), so that wait has a bound, 2^20 reads.
- **The SMMUv3 is on the path to the entropy gate on QEMU's `cortex-a72` configuration.** That processor has no hardware random number instruction, so the gate opens only through virtio-rng, which is a PCIe device behind the SMMUv3. So C20a and C20b come before C21's gate there. On `max`, the processor's random number instruction can open the gate without them ([0036](0036-qemu-configuration-and-test-builds.md), rule 3).
- **The QEMU change came first,** as C20a's first step: `iommu_platform=on` in [0036](0036-qemu-configuration-and-test-builds.md), rule 2 and `xtask/src/qemu.rs`, with `disable-legacy=on`, which QEMU 11.1.3 needs before it accepts the property on these devices. EDK2 still boots from virtio-blk with the feature offered. The SMMUv3 is in bypass while the firmware runs, so EDK2 only needs to accept the bit.
- **DMA memory can't be reclaimed while it is mapped.** Pinned pages count against the driver's job, so a driver's DMA buffers must fit its reservation.
- **One driver interface serves both kinds of platform.** On the Pi 4, which probably has no IOMMU ([0007](0007-initial-hardware-targets.md), Consequences), the same calls return bus addresses, and DMA-capable drivers run without isolation. The Pi 4's bus addresses come from the device tree's `dma-ranges`. Large contiguous buffers, and cache maintenance for devices that aren't coherent, are C63's.
- **The device capability serves later chunks too.** Hardware display drivers map client buffers through it, `virtio-gpu` first (C48; [0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 4). A driver that leaves the kernel steps for a panic names its device with it ([0042](0042-log-ring-and-panic-path.md), rule 7).
- **Who holds what below the root server.** The PCIe driver requests MSIs, and turns MSI off before deleting handlers (rule 5), so it needs each function's device capability. A function's driver needs one for DMA. The PCIe driver mints them, from a device-control capability narrowed to its host bridge's requester IDs, which the root server gives it at the device manager's request ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 6). It gives each function's driver a copy when the driver opens the function. The root server finds device control in root slot 35, as `device_control` in the startup block's CAPS record.
- **What C20a settled,** in the [kernel specification](../design/kernel-specification.md#dma-and-the-smmuv3):
  - the stream table is linear, for the stream IDs the host bridges can give, at most 2^16 ([K85](../design/kernel-specification.md#k85-the-smmuv3-stream-tables-size));
  - a device's I/O address space is 48 bits. Drivers map from 2^20 up, and the MSI doorbell's page is below, at 0x10000 ([K86](../design/kernel-specification.md#k86-a-devices-io-address-space));
  - a wait for the SMMUv3 is 2^20 reads. A failure while the SMMUv3 is being set up leaves it off, with every stream aborting, and a later one panics ([K87](../design/kernel-specification.md#k87-waiting-for-an-smmuv3-sync));
  - a device's translation faults are counted for it, and its driver reads them with `faults`. The kernel logs only the first of each device's life, so a driver can't fill the log ([K88](../design/kernel-specification.md#k88-smmuv3-event-queue-records));
  - mapping a page for DMA makes it resident and the object's own, and the rights are those of rule 4;
  - a requester that its host bridge's `iommu-map` leaves out is refused, not let past the SMMUv3;
  - a device capability's MSI handlers are children of an interrupt control the kernel keeps ([0055](0055-interrupt-objects.md), rule 1).
- **Still open, with the chunk that settles each:**
  - C63 and MH: the Pi 4's drivers, the contiguous property, and whether the Frame kind is kept; SMMUv3s and devices that aren't coherent with the caches; and the driver's first run on real hardware, with the time its waits take there. QEMU's SMMUv3 is the only one it has met.
  - C63 and C78: containing an SError from a driver's MMIO.
  - C65: reading the same translations from ACPI's I/O Remapping Table (IORT) instead of the device tree.

## References

- [0002](0002-capability-security-model.md), [0007](0007-initial-hardware-targets.md), [0009](0009-text-as-graphics-console.md), [0036](0036-qemu-configuration-and-test-builds.md), [0037](0037-initial-image-format-and-contents.md), [0047](0047-the-kernel-follows-sel4.md), [0048](0048-kernel-memory-and-address-spaces.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0050](0050-ids-for-kernel-objects.md), [0055](0055-interrupt-objects.md), [0057](0057-memory-objects-and-the-pager-protocol.md), [0058](0058-jobs-and-budgets.md), [0070](0070-the-object-id-format.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0080](0080-the-display-driver-interface-and-the-console-handoff.md), [0081](0081-shutdown-reboot-and-power.md), [0082](0082-supervision-of-system-servers.md)
- [Kernel specification](../design/kernel-specification.md): job memory and device pieces, MSI and the GICv3 ITS, DMA and the SMMUv3, K35, K39, K77 and K85 to K88
- [Design backlog](../design/design-backlog.md): D43, D157, D163; [build plan](../design/build-plan.md): C20a, C20b; [node view §2](../design/node-components.md#2-boot-time-core)
- [Arm System Memory Management Unit Architecture Specification, SMMU architecture version 3 (IHI 0070)](https://developer.arm.com/documentation/ihi0070/latest), issue H.a: 3.21, on structure updates; 4.7.3, `CMD_SYNC`; 5.2, the stream table entry; 6.3.9, `CR0`; 6.3.15, `GBPA`; 7.3, event records
- [VIRTIO 1.4, OASIS Committee Specification 01, 8 April 2026](https://docs.oasis-open.org/virtio/virtio/v1.4/virtio-v1.4.html): §2.7.8.2, the used ring; §4.1, virtio over PCI bus; §6, reserved feature bits, `VIRTIO_F_ACCESS_PLATFORM`. VIRTIO 1.3 never passed Committee Specification Draft 01.
- [Devicetree Specification v0.4](https://www.devicetree.org/specifications/), 28 June 2023: `dma-ranges`
- QEMU: [the `virt` board](https://www.qemu.org/docs/master/system/arm/virt.html) (`iommu=smmuv3`); [`hw/virtio/virtio-bus.c`](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/virtio/virtio-bus.c), `virtio_bus_device_plugged`
- Fuchsia: [the driver framework](https://fuchsia.dev/fuchsia-src/concepts/drivers/driver_framework); [`zx_bti_create`](https://fuchsia.dev/reference/syscalls/bti_create), [`zx_bti_pin`](https://fuchsia.dev/reference/syscalls/bti_pin), [`zx_iommu_create`](https://fuchsia.dev/reference/syscalls/iommu_create) and [the bus transaction initiator object](https://fuchsia.dev/fuchsia-src/reference/kernel_objects/bus_transaction_initiator)
- Genode: [release notes 23.11](https://genode.org/documentation/release-notes/23.11), the platform driver programs the IOMMU
- [seL4 reference manual, 17.0.0](https://docs.sel4.systems/releases/sel4/17.0.0): IOSpace capabilities, and the Arm SMMU version 2.0
- [seL4 Microkit manual](https://docs.sel4.systems/projects/microkit/manual/latest/); [the seL4 Device Driver Framework (sDDF)](https://github.com/au-ts/sDDF)
- Linux: `of_map_id` ([`drivers/of/base.c`](https://github.com/torvalds/linux/blob/master/drivers/of/base.c)) and `iommu_dma_prepare_msi` ([`drivers/iommu/dma-iommu.c`](https://github.com/torvalds/linux/blob/master/drivers/iommu/dma-iommu.c))
