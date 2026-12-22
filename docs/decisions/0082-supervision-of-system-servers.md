<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0082. Supervision of system servers

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-22

## Context

The root server starts the node's servers from the boot manifest ([0073](0073-the-root-server-and-the-boot-manifest.md), rules 1 to 4). It manages each one's job, and it is each one's manager and debugging manager ([0060](0060-processes-native-spawn-and-elf.md), rule 2; [0061](0061-debugging.md), rule 4). Nothing yet says what happens when one of those servers dies, or when the root server itself does. The [design backlog's D57](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) asks for the restart policy and state recovery of the entropy service, the key service, the network server, the PDP (policy decision point), pagers and the root server; for what a fault returns when an object's pager has died; for panic records that survive a reboot on headless nodes; and for a watchdog. C73 builds the answer in M3. This record settles D57 for M3, and leaves two mechanism questions to the [kernel specification](../design/kernel-specification.md): K89, re-driving the page requests a restarted pager had received, and K93, the persistent panic region.

What accepted records already fix:

- **How a server's end is seen.** A process exits or panics by a deliberate fault to its manager's badged fault endpoint ([kernel specification, K81](../design/kernel-specification.md#k81-how-a-process-ends-itself)). Any other fault goes there too. So the root server hears of every end of a server it started.
- **A thread with no fault endpoint is suspended**, and the kernel logs the fault ([0056](0056-faults-and-page-fetch-deadlines.md), rule 2). The root server's own threads have no fault endpoint ([kernel specification, "What the root server receives"](../design/kernel-specification.md#what-the-root-server-receives)). So today a fault in the root server leaves a silent node, with every server orphaned.
- **Every page wait ends.** A client of a pager that stops answering takes a page-deadline fault at the mapping's fetch timeout. Once the object's pager endpoint is gone, it takes a page-unavailable fault, `no_pager` ([0056](0056-faults-and-page-fetch-deadlines.md), rules 3 and 4; [0057](0057-memory-objects-and-the-pager-protocol.md), rule 6). A memory object's pager endpoint is a binding set when the object is made, and losing it is one-way ([kernel specification, "Losing the pager"](../design/kernel-specification.md#the-pager-protocol)). So a pager whose endpoint dies with it loses every object it backed.
- **Objects end with the job they were made from** ([0058](0058-jobs-and-budgets.md), rules 5 and 10). Anything a restarted server must find again has to live outside the job that a restart ends.
- **Once the entropy service's gate opens, ordinary output never pauses again**, but for a detected restore, resume or VM (virtual machine) generation change ([0021](0021-entropy-before-keys.md), rule 2). A restarted instance would have lost its generator's state, and its seed is gone, so it would close the gate again.
- **A panic always reaches the UART** (universal asynchronous receiver-transmitter, the serial port), the framebuffer unless it is retired, and the log ring ([0009](0009-text-as-graphics-console.md), rule 5; [0042](0042-log-ring-and-panic-path.md), rule 7). The kernel writes no crash dump, and keeping its report across a reboot was left to C73 ([0061](0061-debugging.md), rule 6). ASPIS calls no UEFI (Unified Extensible Firmware Interface) runtime service, so UEFI variables can't hold it ([0039](0039-no-uefi-runtime-services.md), rule 1).
- **The EFI system partition (ESP) has two slots**, `a` and `b`, and how a failed boot falls back is D146's ([0035](0035-toolchain-image-linkage-and-esp-layout.md), rule 6).
- **QEMU had no watchdog.** QEMU is the machine emulator ASPIS is tested on, and its configuration listed none until this record ([0036](0036-qemu-configuration-and-test-builds.md), rule 2). The pinned QEMU 11.1.3 offers `sbsa-gwdt`, the generic watchdog of Arm's Server Base System Architecture (SBSA). On 2026-12-14 its `-device help` listed it as "SBSA-compliant generic watchdog device".

The choices, and their precedents:

- **Restart policy.** A class per manifest entry, with bounded restarts and then escalation, follows Erlang/OTP's (Open Telecom Platform's) supervisors, whose children are `permanent`, `transient` or `temporary`, and which give up after more than `MaxR` restarts in `MaxT` seconds, by default 1 in 5. MINIX 3's reincarnation server restarts failed drivers and servers, and Fuchsia's component manager reboots the device when a component marked `on_terminate: "reboot"` ends, a mark that an allowlist restricts. The alternatives were no restarts in M3, so that every end reboots the node, or restarting everything, which [0021](0021-entropy-before-keys.md), rule 2 rules out for the entropy service.
- **What survives a restart.** MINIX 3 keeps state that must survive in a separate data store server. In ASPIS the lasting objects can live in an outer job of the server's own, so [0058](0058-jobs-and-budgets.md), rule 5 holds without an edit. Giving each instance new endpoints, as Genode and Fuchsia close a dead server's sessions, can't work for pagers, whose endpoint can't be replaced. Having the supervisor hold the lasting objects in its own job strains rule 5 and grows the root server with every service.
- **The memory server.** The memory topic of the research wanted its death to reboot the node, and the root-server topic wanted it restarted, with its state rebuilt from the kernel's job accounts. Restarting it needs managers and pagers to register again, which nothing builds yet.
- **The root server.** The kernel could panic when a root-server thread faults, as Fuchsia's kernel acts on its root job's end (`kernel.root-job.behavior`, by default a reboot). The seL4 Microkit instead runs a monitor at the highest priority as its system's fault handler, but a monitor inside the root server shares the crashed address space. A watchdog alone would reset the node with no record of why.
- **The watchdog.** systemd, as Linux's first process, pets the hardware watchdog only while it runs (`RuntimeWatchdogSec`), and Genode's init checks its children with heartbeats. A kernel that pets the watchdog from its timer would miss hangs in user space, and would add a device to the kernel ([0048](0048-kernel-memory-and-address-spaces.md), rule 1).
- **Panic records.** Linux's ramoops writes oopses and panics to RAM (random-access memory) that survives a restart, and Fuchsia's kernel stows its crashlog in RAM with checked headers for the next boot to recover. Shipping logs to storage as they are written loses exactly the panic, the last record. A record the boot stub copies to the ESP needs writes to a FAT (File Allocation Table) file system from the stub, which can corrupt on power loss.

Claude drafted this record from the project owner's answers to M3's design questions on supervision, on 2026-12-14. The owner accepted every recommendation in them.

## Decision

1. **Each manifest entry has a restart class.** The manifest names it with the entry ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 2). The root server applies it when the entry's process ends: when it exits, faults, or fails its liveness check (rule 7).
   - **reboot:** any end reboots the node.
   - **restart:** the root server starts the entry again after a backoff, up to a bound. Past the bound, it escalates.
   - **once:** a task that runs to its end, where a clean exit is success. It isn't started again.
   - **The default bound is 3 restarts in 60 seconds**, with a backoff that doubles from 100 milliseconds. Each entry may set its own. OTP's default of 1 in 5 seconds is too tight for servers that take seconds to start on the CI (continuous integration) runner.
   - **Critical entries.** An entry of class reboot is critical. An entry of class restart may be marked critical, and past its bound it reboots the node. What escalation does to a non-critical entry past its bound is C73's. The research proposed that it stays stopped and the root server reports it.
   - **A reboot goes through the orderly path where it can:** the root server starts the orderly reboot of [0081](0081-shutdown-reboot-and-power.md), rule 4, whose phases each have a deadline. When that path can't run, it resets the node through the power object directly ([0081](0081-shutdown-reboot-and-power.md), rule 1).
   - This record covers the manifest's entries. It doesn't cover the instances the process manager starts: the realm's scheduler restarts crashed app instances, with backoff ([0026](0026-realm-as-cloud-provider.md), rule 5), and how it does so is C54's.

   ```mermaid
   stateDiagram-v2
       [*] --> Starting
       Starting --> Running: reports ready
       Starting --> Ended: exits or faults
       Running --> Ended: exits, faults or fails its liveness check
       Ended --> Backoff: restart, within the bound
       Backoff --> Starting: after the backoff
       Ended --> Reboot: reboot, or critical restart past the bound
       Ended --> Stopped: once
       Ended --> Undecided: non-critical restart past the bound, C73 decides
       Reboot --> [*]
   ```

2. **M3's classes.**
   - **The entropy service reboots the node.** A restarted service would have lost its generator's state and closed the gate again ([0021](0021-entropy-before-keys.md), rule 2).
   - **The memory server reboots the node.** It holds the pool's RAM originals, which the root server moved into its keep capability node ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5; [0074](0074-the-memory-server.md), rule 2), and every job's registration, which nothing yet rebuilds. Its capabilities sit in a keep node from the start (rule 3), so C73 can move it to restart once managers and pagers can register again and that is tested.
   - **The PCIe (Peripheral Component Interconnect Express) driver, the RNG (random number generator) drivers and `bootfb` restart** ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6).
   - **Storage restarts, and is critical.** It relies on its crash consistency: a copy-on-write tree with two alternating roots, and commits acknowledged only after the device's flush ([0077](0077-the-object-store-and-the-storage-servers.md), rules 2 and 3).
   - **The classes of the device manager, the name service, and the block, network, power-key and watchdog drivers** aren't decided here. C73 sets them in the manifest, with C20b and C23.
   - **The key service, the network server and the PDP** get their classes in M4, from the chunks that build them: C25, C75 and C32.
   - **What a fault returns when an object's pager has died** is what [0056](0056-faults-and-page-fetch-deadlines.md), rules 3 and 4 already fix: a page-deadline fault at the fetch timeout, then `no_pager` once the endpoint is gone. Whether the kernel re-drives the page requests a restarted pager had received is the [kernel specification's K89](../design/kernel-specification.md#k89-re-driving-page-requests-after-a-pager-restarts), for C73.
3. **A restartable server has a service job and an instance job.**
   - **The service job** is the server's outer job. It lasts as long as the service. The server's lasting objects are made from its memory: the endpoints the server serves on, a keep capability node holding the capabilities the next instance needs, such as its pager capabilities, and, if the server asks for one, a keep memory object for state it chooses to carry across runs.
   - **The instance job** is a child of the service job, one per run. The server's process runs in it. If the root server may debug or dump the server, the process runs there alone, as [0060](0060-processes-native-spawn-and-elf.md), rule 7 asks: the spawn engine refuses a job that already holds a thread or a child job.
   - **A restart ends only the instance job** ([0058](0058-jobs-and-budgets.md), rule 10), and starts a new instance in a new instance job, with the keep objects. So clients' capabilities to the endpoints stay valid, and so do the kernel's bindings to them: a memory object's pager endpoint, and a job's memory endpoint. Requests the old instance hadn't received wait in the queue for the new one. Objects still belong to the server's own jobs, so [0058](0058-jobs-and-budgets.md), rule 5 holds.
   - **Calls the old instance had received end** when their reply objects are destroyed with its job. Their callers retry with the same request ID and deadline ([0071](0071-the-call-runtime.md), rule 5). Page requests a pager had received wait until the mapping's fetch timeout, unless the kernel re-drives them (K89).
   - **A server validates its keep memory before it trusts it**, since that state may be what crashed the last instance.
   - **The memory server's capabilities sit in a keep node from the start**, although its class is reboot (rule 2).
4. **A restarted manager starts with an empty session table.**
   - Its reply cache is empty too. A client's old session badge reaches the new instance, which answers it `session_ended`, so nothing runs twice, and the client binds again ([0071](0071-the-call-runtime.md)).
   - **This needs a new instance never to mint a session badge that an earlier instance minted on the same endpoint.** The endpoint outlives the instance (rule 3), and badge values are the minter's choice ([0049](0049-capability-spaces-rights-and-revocation.md), rule 3), so a reused value would let an old client's capability act as a new client's session. How a new instance avoids the old values is open, for C73 with C18: for example, a high-water mark kept in the keep memory, or one the root server passes on.
   - **The root server re-issues the manager's bootstrap grants** to the new instance from the manifest ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rules 4 and 5), so the grant capabilities its clients hold work again. How it hands them over is C73's.
5. **Before a driver restarts, its device is reset and its DMA (direct memory access) stopped.**
   - Ending the instance job ends the driver's DMA mappings, which the kernel removes from the SMMUv3 (Arm's System Memory Management Unit, version 3) before the memory is used again ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rules 2 and 4).
   - The PCIe driver disables the device's MSI (message-signaled interrupts) and bus mastering before its handlers are deleted ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 5).
   - How each kind of device is reset is C20b's, with C73.
6. **A fault in a root-server thread that no handler takes panics the kernel.** It is a departure from seL4, which leaves such a thread inactive ([0047](0047-the-kernel-follows-sel4.md), rule 3), and the one exception to [0056](0056-faults-and-page-fetch-deadlines.md), rule 2's suspend. A thread with a fault endpoint has its fault delivered there, as any thread's, so the root server must give its own threads none if their faults are to end the node. The root server holds originals that nothing else can recover, so its fault ends the node, and the panic path records why: on the UART, in the log ring and in the persistent panic region (rule 8). The watchdog is the backstop for hangs, which raise no fault (rule 7). C19a builds the panic, and the [kernel specification's "Fault delivery"](../design/kernel-specification.md#fault-delivery) gives its mechanism.
7. **A user-space watchdog driver resets a hung node.**
   - It is an ordinary driver ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6). On QEMU it drives `sbsa-gwdt` (with the edit of [0036](0036-qemu-configuration-and-test-builds.md), rule 2). On the Raspberry Pi 4, in MH, it drives the power-management block's watchdog, which Linux drives with `bcm2835_wdt.c`.
   - **The root server pets it only while every critical entry passes its liveness check.** So a hung root server, a hung critical server, or a kernel halted after a panic ends in a reset.
   - **An entry may have a liveness check.** Its form and its period are C73's. It may be a method of `aspis.lifecycle/1` (`0x0211`), the interface C73 shares with C72 ([0081](0081-shutdown-reboot-and-power.md), rule 4).
   - **The watchdog's timeout sits well above the liveness period**, calibrated on the CI runner with four vCPUs (virtual central processing units), which is two to three times slower than a developer's machine, so a slow run doesn't reset a healthy node.
   - The kernel doesn't drive the watchdog ([0048](0048-kernel-memory-and-address-spaces.md), rule 1 is unchanged).
8. **Panic records persist in a RAM region the stub reserves on every boot.**
   - The boot information gives the region's place and size in record 13, and the memory map types it as "persistent panic region", type 13, both from version 1.3 ([0041](0041-boot-abi.md), rules 2 and 3). So the kernel never hands the region out as usable memory.
   - The kernel's panic path writes its record there ([0042](0042-log-ring-and-panic-path.md), rule 7), in a form the next boot can check is whole.
   - The next boot's root server receives the region, reads the record, and logs it. Where the stub places the region, the record's format, and how the root server receives it are the [kernel specification's K93](../design/kernel-specification.md#k93-the-persistent-panic-region), for C73.
   - **The region can also count failed boots.** What to do about boot loops stays open for C72 and C73 ([design backlog, D165](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate)). Falling back to the other ESP slot would also need D146's slot fallback.
   - **Shipping logs to storage as they are written is C74's**, the log collector's, not this record's.

## Consequences

- **D57 is settled for M3.** Still open: the key service's, the network server's and the PDP's classes, which C25, C75 and C32 set in M4, and re-driving a restarted pager's received page requests (K89, C73).
- **[0021](0021-entropy-before-keys.md), rule 2 stays true.** An entropy service that dies takes the node with it, so the gate never closes again once open.
- **[0058](0058-jobs-and-budgets.md), rule 5 needs no edit.** The service job holds what must outlive a run, and its reservation must cover those objects. A restartable server costs two jobs.
- **Clients see a restart as a lost session, never as a call run twice.** A new instance has a new request ID prefix ([0071](0071-the-call-runtime.md), rule 1), an empty reply cache and an empty session table, and mints no badge an earlier instance minted (rule 4), so a retry on an old badge is refused before it runs.
- **A crash loop of a critical server reboots the node again and again** until C72 and C73 decide what acts on the boot count (D165).
- **The kernel holds a policy about one user process.** It already treats the root server apart at boot. The panic turns the worst failure into the best-recorded one.
- **After a kernel panic, the panic region is the lasting record.** Nothing pets the watchdog after a panic, so a node whose watchdog is armed resets (rule 7). The reset clears the framebuffer, and the UART's output lasts only where something outside the node records it. The next boot's root server reads the record from the region (rule 8), if the region survived the reset (below).
- **The panic region survives a warm reset only, not a power cut.** EDK2 (the UEFI firmware QEMU bundles) or the Pi 4's firmware may reuse or clear the range during its own boot. C73 checks both, and checks whether the power object's reset keeps the region's RAM or needs the warm reset that [0081](0081-shutdown-reboot-and-power.md), rule 2 leaves for later.
- **Whether QEMU's `sbsa-gwdt` resets the `virt` machine as expected** is C73's test.
- **Left to C73:** the restart bound's tuning; the liveness check's form and period; the watchdog's timeout; what escalation does to a non-critical entry; the classes of the device manager, the name service, and the block, network, power-key and watchdog drivers; how a new instance avoids its predecessors' session badges (rule 4); whether a server that misses its boot deadline ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 3) counts as an end under its class; how bootstrap grants are re-issued; and K89 and K93.

## References

- [0009](0009-text-as-graphics-console.md), [0021](0021-entropy-before-keys.md), [0026](0026-realm-as-cloud-provider.md), [0035](0035-toolchain-image-linkage-and-esp-layout.md), [0036](0036-qemu-configuration-and-test-builds.md), [0039](0039-no-uefi-runtime-services.md), [0041](0041-boot-abi.md), [0042](0042-log-ring-and-panic-path.md), [0047](0047-the-kernel-follows-sel4.md), [0048](0048-kernel-memory-and-address-spaces.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0056](0056-faults-and-page-fetch-deadlines.md), [0057](0057-memory-objects-and-the-pager-protocol.md), [0058](0058-jobs-and-budgets.md), [0060](0060-processes-native-spawn-and-elf.md), [0061](0061-debugging.md)
- The other M3 records: [0071](0071-the-call-runtime.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0074](0074-the-memory-server.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md)
- [Kernel specification](../design/kernel-specification.md): fault delivery, the pager protocol, what the root server receives, K81, K89 and K93; [design backlog](../design/design-backlog.md): D57, D146 and D165; [build plan](../design/build-plan.md): C19a, C73
- [Erlang/OTP 29.2, "Supervisor Behaviour"](https://www.erlang.org/doc/system/sup_princ.html): restart types, and the restart intensity and period
- J. N. Herder, H. Bos, B. Gras, P. Homburg and A. S. Tanenbaum, ["Failure Resilience for Device Drivers"](https://research.vu.nl/en/publications/failure-resilience-for-device-drivers/), the IEEE/IFIP International Conference on Dependable Systems and Networks (DSN) 2007: MINIX 3's reincarnation server
- [Fuchsia RFC-0110, "Reboot for termination of critical components"](https://fuchsia.dev/fuchsia-src/contribute/governance/rfcs/0110_reboot_for_critical_components) (accepted); [`zx_job_set_critical`](https://fuchsia.dev/reference/syscalls/job_set_critical); [boot options, `kernel.root-job.behavior`](https://fuchsia.googlesource.com/fuchsia/+/HEAD/docs/gen/boot-options.md); ["Why Fuchsia devices reboot"](https://fuchsia.googlesource.com/fuchsia/+/HEAD/docs/concepts/process/why_fuchsia_devices_reboot.md); [the kernel's `crashlog`](https://fuchsia.googlesource.com/fuchsia/+/HEAD/zircon/kernel/lib/crashlog), and [`ram-crashlog`](https://fuchsia.googlesource.com/fuchsia/+/6697568849879512cc8452e84c2db4c0da200466/zircon/system/ulib/ram-crashlog/), its checked RAM format, at a pinned revision, since it has left the tree's head
- [seL4 Microkit User Manual, v2.4.0](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) (30 October 2026): the monitor and fault handling
- [Genode Foundations 26.05, "The init component"](https://genode.org/documentation/genode-foundations/26.05/system_configuration/The_init_component.html): child exits and heartbeat monitoring
- [Linux, "Ramoops oops/panic logger"](https://docs.kernel.org/admin-guide/ramoops.html)
- [systemd 262, `systemd-system.conf(5)`](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html): `RuntimeWatchdogSec`
- [QEMU, the `virt` board](https://www.qemu.org/docs/master/system/arm/virt.html) (development documentation, 11.1.94): the optional SBSA generic watchdog; [Linux device tree binding, `arm,sbsa-gwdt`](https://kernel.org/doc/Documentation/devicetree/bindings/watchdog/arm%2Csbsa-gwdt.yaml): its two stages of timeout
- Linux [`drivers/watchdog/bcm2835_wdt.c`](https://github.com/torvalds/linux/blob/master/drivers/watchdog/bcm2835_wdt.c) and [`bcm2711.dtsi`](https://github.com/torvalds/linux/blob/master/arch/arm/boot/dts/broadcom/bcm2711.dtsi): the Pi 4's power-management watchdog
