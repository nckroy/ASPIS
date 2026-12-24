<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0036. QEMU configuration, the test framework and test builds

- **Status:** Accepted
- **Date:** 2026-11-25, updated 2026-12-24

## Context

[0007](0007-initial-hardware-targets.md), rule 1 makes QEMU `virt` with EDK2 the development and CI platform. The accepted records fix a few of its parts:

- an SMMUv3 for DMA isolation ([0007](0007-initial-hardware-targets.md), rule 1);
- `ramfb` for an early display ([0009](0009-text-as-graphics-console.md), rule 2);
- a virtio-rng device in every configuration ([0021](0021-entropy-before-keys.md), rule 12).

They leave open the CPU, the core counts, the memory, the GIC matrix and the test framework. They also leave open how test builds carry a seed hook that production builds can't contain ([0021](0021-entropy-before-keys.md), Consequences; [design backlog, D03](../design/design-backlog.md#m1-first-light)).

Facts checked on 2026-11-25:

- **QEMU.** The current stable release is 11.1.3 (28 October 2026). It bundles ArmVirtQemu EDK2 as `edk2-aarch64-code.fd`, built with `EFI_RNG_PROTOCOL` (from virtio-rng and from `RNDR`) and with TPM 2.0 support.
- **CPU limits.** `gic-version=2` allows at most 8 CPUs, and `gic-version=3` allows far more.
- **The `max` CPU** under TCG has FEAT_RNG (`RNDR`), pointer authentication, BTI and MTE (with `mte=on`). `cortex-a72`, the Raspberry Pi 4's core, also runs with a GICv3.
- **The SMMUv3** that `iommu=smmuv3` creates covers only devices in the PCIe topology, so virtio-mmio devices bypass it.
- **`ramfb`.** EDK2's driver gives a linear framebuffer in XRGB8888, at 800×600 by default, with 640×480 and 1024×768 also offered.
- **Ending a run.** Under TCG, a guest can end QEMU with an exit status through semihosting `SYS_EXIT`. PSCI `SYSTEM_OFF` ends it with status 0.
- **Firmware levels.** With `virtualization=off`, EDK2 enters the boot stub at EL1. With `virtualization=on`, it enters at EL2.
- **ACPI or the device tree.** EDK2's ArmVirtQemu firmware installs either the ACPI tables or the device tree in the UEFI configuration table, never both. `virt` has ACPI on by default, so the firmware withholds the device tree unless the machine sets `acpi=off`. M1's first boot (2026-11-25) found this: the kernel got no device tree, and so no UART ([0043](0043-qemu-boots-with-acpi-off.md)).
- **Test harnesses.** Rust's `custom_test_frameworks` is unstable.
- **The watchdog** (checked on 2026-12-14). QEMU 11.1.3 accepts `-device sbsa-gwdt` on `virt`, and describes it in the device tree as `arm,sbsa-gwdt`, on the platform bus. Its second timeout resets the machine, with QEMU's default action, and the RAM stays as it was (C73, tested on 2026-12-23).

The project owner decided on 2026-11-25: two configurations on every change and the full matrix nightly. The rules below spell that decision out.

## Decision

1. **The platform is pinned.** CI uses QEMU 11.1.3 with the EDK2 build it bundles, and GRUB 2.14 arm64-efi built from source. Moving to a newer version is a commit of its own.
2. **Every configuration is `virt` with these devices:**
   - `-machine virt,iommu=smmuv3,acpi=off` and a selected GIC version;
   - `sbsa-gwdt`, the generic watchdog of Arm's Server Base System Architecture (SBSA), which the root server pets through a user-space watchdog driver ([0082](0082-supervision-of-system-servers.md), rule 7);
   - `ramfb`, the PL011 UART and the PL031 real-time clock;
   - `virtio-rng-pci`, `virtio-blk-pci` and `virtio-net-pci`, all on PCIe so that the SMMUv3 covers them, and each with `disable-legacy=on,iommu_platform=on`. Without `iommu_platform=on`, QEMU's virtio devices bypass the SMMUv3, and QEMU 11.1.3 refuses it on a device that still has the legacy interface, as these do on the root bus by default. ASPIS uses no virtio-mmio devices.
   - with `cargo xtask run --window` alone, a USB keyboard (`qemu-xhci` and `usb-kbd`), which the firmware reads for the disk's passphrase. ASPIS has no driver for it yet, and no test uses it.
   - in the boot tests that use devices, a second `virtio-rng-pci`, which a test driver misuses, and a second `virtio-blk-pci` with a new and empty scratch disk of 16 MiB, so that no test writes to the boot disk. Both have the same two properties.

   - **One boot test has no `virtio-net-pci`,** since a node may have no network card (C75; rule 5). `cargo xtask run --network none` makes the same machine.
   - **One boot test has no `ramfb`,** since a node may have no screen (C24; [0080](0080-the-display-driver-interface-and-the-console-handoff.md)). `bootfb` must start and get ready without an output, and the boot must complete.
   - **Some boot tests set the real-time clock,** with `-rtc base=` (C34a; rule 5). The date is counted from the image's build date, never a fixed one, which would be in the past one day. Every other run has the host's date.

   The network card is plugged into QEMU's user network. In most of the network's boot tests it is plugged into the runner itself instead, through QEMU's `dgram` backend and two UNIX sockets in the run's directory, so that no frame gets onto the host's network (rule 5).

   With ACPI off, the firmware passes the device tree, which is the only hardware description on QEMU until a decision adds ACPI support (C65). A configuration that tests ACPI then turns ACPI on, and so gets no device tree.

   No configuration passes QEMU's `-seed` option, which makes virtio-rng and `RNDR` deterministic in a way no health test can see. A replayable run uses the seed hook instead (rule 7; [0076](0076-the-entropy-service.md), rule 13).
3. **Every change runs two configurations**, each with 4 cores and 1 GiB:
   - `cortex-a72` with a GICv2, which is close to the Raspberry Pi 4;
   - `max` with a GICv3, which exercises `RNDR` and newer features.

   A change that touches only documents, meaning Markdown files and anything under `docs/`, skips the host and QEMU tests, rustfmt and clippy, and the reproducibility check ([0038](0038-reproducible-builds-and-provenance.md), rule 1), since it can't change what they check (the project owner's rule, 2026-11-25). CI decides from the files the change touches, and runs them whenever it can't tell.
4. **The full matrix runs nightly:**
   - `cortex-a72` and `max`, each with a GICv2 and a GICv3;
   - 1, 4 and 8 cores;
   - 1 GiB and 3 GiB of memory, 3 GiB being the Pi 4 firmware's default limit;
   - one configuration with `virtualization=on`, so that the stub's path from EL2 to EL1 ([0006](0006-uefi-boot-image.md), rule 4) is tested;
   - one run on `max` with a GICv3 and no SMMUv3, an exception to rule 2's machine, as are the two boot tests that rule 2 names, so that the kernel's path for a platform without an IOMMU (input-output memory management unit) is tested: DMA by bus addresses, and MSIs through interrupt control ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 4). `cargo xtask test --no-iommu` runs the same on both configurations of rule 3, on demand.
5. **There are two kinds of test.**
   - **Host tests.** Code that doesn't depend on the hardware lives in `no_std` crates that also build for the host, and runs under `cargo test`. This covers parsers, formats, allocators and data structures.
   - **In-QEMU tests.** A test build of the kernel, or of a server, collects its tests through a linker section, which works on stable Rust. It runs them, reports each result on the UART in a line format the harness reads, and ends QEMU through semihosting with an exit status. A host-side runner starts QEMU, applies a timeout and collects the results.
   - **The boot test is an in-QEMU test of the root server** (C19). A test kernel in boot mode starts a test build of the root server, on a manifest whose entries all run one test program, `programs/test-entry`. The runner reads the log, types commands to the boot monitor in some of the runs, and looks for the lines that must and mustn't appear. `cargo xtask test` runs it on rule 3's configurations, and on 1 core of the first; `cargo xtask matrix` adds 1 core of the second, and 8 cores of both. C83 adds two manifests with the memory server: `memory`, whose entries borrow and give back, and `attack`, whose entries take what they can of its time and of the node's memory. Each change runs both on the first configuration, with 4 cores and with 1; `cargo xtask matrix` adds `memory` on the second, and both on 8 cores. `cargo xtask boot-test [NAME...]` runs the ones named, or all.
   - **The boot test covers the drivers too** (C20b), with production's device manager and drivers, and clients that all run `programs/test-device`. The device runs check each driver's work against what QEMU was given. Two boots share that work, so that neither comes near its time limit. The fault runs start each driver, the PCIe driver and the device manager again through the monitor, while clients keep them busy. A seed gives the order, which the runner prints. At the end the scratch disk must hold what was flushed, the source must give random octets, and each entry must be ready. A driver of a PCIe function may fault or panic only while the PCIe driver is being started again. `cargo xtask test` runs both on rule 3's configurations with 4 cores. `cargo xtask matrix` adds the device runs with 1 core of the first, and the fault runs with 1 and 8 cores of both.
   - **The boot test covers the storage server** (C22; [0077](0077-the-object-store-and-the-storage-servers.md)), with production's block driver, on a boot disk with a store partition. Its clients all run `programs/test-entry`, and each has a part of its own. `store-start` boots one disk twice: the second boot finds what was committed in the first, and the runner then opens the disk's lock with the passphrase and reads both root records. `store` changes objects in every way that the interface has, and starts the block driver and the storage server again meanwhile. `store-power` ends QEMU in a run of commits, and makes from QEMU's log of the disk's writes and flushes what 200 losses of power could have left. Each must mount and show every commit whole, and none that a client was told of may be missing. Each change runs these three on the first configuration with 4 cores. `cargo xtask matrix` adds `store` with a large object on 1 core and 8 cores of the first and on 4 cores of the second, one run with the memory server, which lends to the cache and has it give pages back, one on 4 cores and one on 1 in which memory runs short in the middle of a commit, one that boots two of the disks that a loss of power left, and one whose store partition holds something else.
   - **The boot test covers the disk's passphrase** (C22; [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). The runner types a fixed phrase at the boot stub's prompt, over the serial line, and never logs it. After each run it searches the whole log for the phrases and the disk's key.
     - `disk-first` makes a new disk, and starts it again with two wrong tries before the right one. Through QEMU, the runner copies the machine's whole memory, while the node runs and after a shutdown has cleared the key. It searches both copies for the phrases and what is derived from them, and the second for the volume's key too. It also looks for an object's ID on the raw disk.
     - `disk-restart` restarts the storage server twice in one boot, where nobody types again. It checks that no two blocks were ever encrypted under one number, and so does `disk-first`.
     - Each change runs these two on the first configuration with 4 cores. `cargo xtask matrix` adds `disk-first` on 1 and 8 cores, a cut of the power at three places of the first format, and disks that are old, newer, damaged, erased, two at once, or beside a second one that can't be read.
     - It also adds `production-prompt`: the production stub, kernel and root server, with the storage server and the client of a test build, a phrase of that run alone, and the real cost of a guess. The production stub refuses the weak lock of a test there. The production kernel takes no commands on the serial line, so the run ends by a power cut.
   - **The boot test covers the policy decision point as well** (C26a; [0090](0090-a-small-std-for-the-policy-engine.md), proposed). The run `pdp` starts its test build, which has a small `std` and Cedar in it. It must allow one question, deny one and refuse a policy that is too deep, each with its reason, and then end with status 0. Each change runs it on the first configuration with 4 cores, and the nightly on the second with one core as well.
Four more runs came with C26a's last steps:
     - `pdp-ends`, on each change, has seven entries, one for each way in which such a program ends (rule 7 of that record). One of them has two threads that hand a lock of `std`'s to one another.
     - `pdp-keys`, on each change on the second configuration, has the entropy service, with real randomness. The program must start after the gate, draw its key, allow one question and deny one. Then a restore is reported in the middle of a decision. There must be no answer, and the process must end with the status for it. The root server is told by an argument to start it again, and the second run must answer with another key. The runner compares a word that each run makes with its key, never a key. Then the entropy service is stopped, and the second run must end with the same status, since nobody can say any more whether a restore came. The nightly runs it on one core too.
     - `pdp-limits`, nightly, gives the program the worst inputs that are known, and holds its heap, stack and time to bounds.
     - `pdp-production`, nightly, boots the production build of the program, which has no test code to say anything. It must end with status 0.
   - **The boot test covers the network** (C75; [0089](0089-node-networking.md), rule 11, proposed), with the IP server as production has it, and two clients of `programs/test-device`. `net-user` runs on QEMU's user network, on both of rule 3's configurations: the node makes itself an address, a client's datagrams come back from an echo on the host's loopback, and then again after a restore, after the IP server is started again and after the card's driver is. `net-none` has no card, and shows that the boot goes on. In `net-plain` the runner plays two routers, a neighbor and a node behind one of the routers, and the node has an address and a gateway that an operator set. `net-none` and `net-plain` run on the first configuration, and so do the next two. In `net-peer` the runner lies on the wire, and in `net-dhcp` it is a DHCPv6 server, whose lease the node must renew. `cargo xtask matrix` adds `net-user` with 1 core, `net-peer` and `net-dhcp` with 1 core of the first and 8 of the second, and with 4 cores of the first: `net-peer-routers` and `net-dhcp-lies`, what takes a minute and more; `net-flood`, and `net-flood-third`, where the server has a third of its time; `net-restart`, which starts everything under the server again, and which runs with 1 core and with 8 as well; and `net-restart-load`, which starts the driver again 5 times while datagrams flow.
     - **The script speaks to the runner's end of the cable too.** It asks for a scene by its name and waits until that is done. A scene that can't be done, or that sees something it must not, fails the run at once.
     - **`net-load` runs only by its name,** `cargo xtask boot-test net-load`. It measures, and nothing judges its numbers, which are those of QEMU on the machine that it runs on.
   - **The boot test covers the time service** (C34a; [0088](0088-time-on-a-node-and-between-nodes.md), rule 10, proposed), as production has it, with clients that all run `programs/test-entry`. On the first configuration, unless said otherwise, with 4 cores:
     - `time`, on each change, has no hardware clock. Its clients play one, and the person who vouches for it, and one of them calls as fast as it can. `time-1-core`, nightly, does the same on one core, and then lets the clock fall silent.
     - `clock`, on each change, has the driver of the PL031, on a clock that says 30 days after the build. The driver and the service are started again, and each date that a client logs is held against the runner's own. In `clock-back`, nightly, on the second configuration, the clock says a day before the build, and a person puts it right.
     - `time-kept`, nightly, has the storage server too, and boots one disk three times. A person confirms the date in the first boot. In the second, a day later, it is there with nobody's help. In the third the clock was set back, and there is no date. The floor may not go down between them.
   - **A run may also end by a power-off or a reset** that the kernel makes (C72; [0081](0081-shutdown-reboot-and-power.md), rule 2). QEMU then ends by itself with status 0, for a reset because it runs with `-no-reboot`. The status alone doesn't tell that from a crash. So the run passes only if the kernel's last line names the power-off or the reset, with the reason the test gave, and no panic came before it. If the firmware's call returns, a test build ends QEMU with a status of its own. One run goes without `-no-reboot`, and passes when the machine has booted a second time after that line.
   - **The runner can press the power key** (C72), by QEMU's `system_powerdown`, and production's own driver hears it. QEMU only pulses the pin, so a key that is held is the host tests' alone.
     - The device runs and the fault runs end that way, and so do both production boots of `cargo xtask test`: once all else is checked the runner presses the key, and the kernel's last line must name the power-off by the key, after each server has said that it finished.
     - `power-key-twice` presses it again while a server holds the shutdown up, on each change. The power must go at once.
     - `cargo xtask matrix` adds `power-key`, with production's own table on 1 core, and `power-key-waits`: a critical entry fails in each boot before the device manager, the node stays as it is after its third reboot, and the key still turns it off ([0082](0082-supervision-of-system-servers.md), rule 1).
   - **The entropy service has a load test** (C21), of the nightly alone, on 1, 4 and 8 cores: eight clients at once, one of which has its requests cut. Each request of the others must be answered in 2 seconds, and the number of times that the service was taken back from a caller must fit the number of requests that were cut.
6. **Test builds are a separate build configuration.**
   - A test build is compiled with `--cfg aspis_test_build`, set only by the test runner's build, in a separate target directory. It is never a Cargo feature, because features unify across a workspace and could leak into a production build.
   - A test kernel is built with overflow checks and debug assertions. A production kernel has neither. The kernel interface library is one build for both ([0059](0059-the-kernel-interface-library.md), rule 3), so it has neither too.
   - Only test builds contain test-only code: the test runner, semihosting, the seed hook, the switch that waives the initial image's digest check ([0040](0040-the-stub-checks-the-initial-image.md)), the fixed key for the hash maps of a program with `std` ([0090](0090-a-small-std-for-the-policy-engine.md), rule 8, proposed), the root server's boot monitor with the kernel's UART read that feeds it ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 11), and the three below.
   - **The storage server's test start.** Until the entropy service gives the numbers, all of a storage server's random numbers, a new volume's key among them, follow from one kernel argument, `root.storage.test-random`. The runner types the disk's passphrase at the boot stub's prompt, and opens the disk's lock with it to read the disk afterwards. The storage server compiles in no other build so far.
   - **The weak cost of a passphrase.** A test build's boot stub makes a disk's lock at a cost of 256 KiB and one pass, and takes such a lock, so that a boot doesn't wait for Argon2id in an emulator. A production stub refuses it.
   - **The test authority.** M3 has no node authority, so nothing could mint an object's ID. A test build's storage server has a row for one fixed authority, whose octets spell out that it is a test's, and the boot test's clients mint under it. C23's tests may use the same one ([0077](0077-the-object-store-and-the-storage-servers.md), Consequences). A test build's time service stores its record under it.
   - **The time hook.** A test build's time service takes three kernel arguments (C34a; [0088](0088-time-on-a-node-and-between-nodes.md), rule 10, proposed). `root.time.trust` stands for the administrator who vouches for the hardware clock. `root.time.offset-ms` and `root.time.rate-ppm` make every date that it gives wrong, without its knowing. A production build ignores all three.
7. **The seed hook.** In a test build, the entropy service accepts a fixed seed from a kernel argument, and credits it, so that a test run can be replayed. With the hook set, nothing else is mixed in: not virtio-rng, `RNDRRS`, jitter, the firmware's seed or a persisted seed, and every reseed draws only on the hook's stream ([0076](0076-the-entropy-service.md), rule 13). Other test runs exercise the real sources. A production build doesn't recognize that argument.
8. **CI shows that a production build holds no test code.**
   - Every test-only module carries a marker in a section of its own. The root server's boot monitor carries a text marker instead, `ASPIS-BOOT-MONITOR`, which a production image may not hold and the boot test's image must. The storage server's test start has `ASPIS-TEST-DISKKEY` in the same way, and the test authority `ASPIS-TEST-AUTHORITY`. The fixed key has `ASPIS-PDP-FIXED-KEY`. The time hook has `ASPIS-TIME-HOOK!`. The weak cost of a passphrase has `ASPIS-TEST-WEAK-COST`, which the stub of a test build must hold. The phrases that the tests type may be in no image at all, a test's neither. The production `aspis.efi`, the kernel payload and every program in `initfs.img` are checked for that section and for semihosting instructions, and a hit fails the build.
   - Production images are only ever built by the reproducible release build ([0038](0038-reproducible-builds-and-provenance.md)), so anyone can rebuild them and check that they match.

## Consequences

- **The Pi 4's GICv2 is tested on every change to code.** Breakage that only the Pi 4 would see shows up before merging, not a day later.
- **DMA isolation can be developed from M2.** Every DMA device sits behind the SMMUv3 (rule 2).
- **The kernel finds its devices on QEMU.** The device tree reaches the kernel through the stub, as [0041](0041-boot-abi.md), rule 3 expects. ACPI paths aren't exercised on QEMU until C65 adds ACPI, and with it a configuration that runs with ACPI on.
- **The Pi 4 needs the same setting.** Its firmware defaults to ACPI only, and must be set to pass a device tree before ASPIS can find its devices there (C63).
- **A missing device tree shows only on screen.** Until it can read ACPI, a kernel that gets no device tree has no UART. It still draws its console, which reports "device tree: no", so a headless node with this fault is silent.
- **Semihosting works only under TCG**, so in-QEMU tests don't run under KVM or on hardware. Hardware tests (C63) report over the UART instead.
- **A test seed never reaches a real node.** A production build can't accept one, and CI checks for test code.
- **The nightly matrix is large**: 24 combinations, plus the EL2 run and the run with no IOMMU. Its cost is CI time, not developer time.

## References

- [QEMU `virt`](https://www.qemu.org/docs/master/system/arm/virt.html); [QEMU Arm CPU features](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/docs/system/arm/emulation.rst); [QEMU semihosting](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/semihosting/arm-compat-semi.c); [QEMU PSCI](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/target/arm/tcg/psci.c)
- [EDK2 `QemuRamfbDxe`](https://github.com/tianocore/edk2/blob/master/OvmfPkg/QemuRamfbDxe/QemuRamfb.c); [ArmVirtQemu firmware volume](https://github.com/tianocore/edk2/blob/master/ArmVirtPkg/ArmVirtQemuFvMain.fdf.inc); [EDK2 ArmVirtPkg](https://github.com/tianocore/edk2/tree/master/ArmVirtPkg) (`PlatformHasAcpiDtDxe` installs ACPI or the device tree)
- [pftf/RPi4](https://github.com/pftf/RPi4) (system table mode)
- [0007. Initial hardware targets](0007-initial-hardware-targets.md); [0021. Entropy](0021-entropy-before-keys.md); [0043. QEMU configurations turn ACPI off](0043-qemu-boots-with-acpi-off.md)
