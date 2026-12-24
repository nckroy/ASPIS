<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0081. Shutdown, reboot and power

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-24

## Context

[0039](0039-no-uefi-runtime-services.md), rule 3 sends reset and power-off through PSCI (the Power State Coordination Interface, Arm's firmware interface for core and system power): `SYSTEM_RESET` and `SYSTEM_OFF`. ASPIS calls no UEFI (Unified Extensible Firmware Interface) runtime service (rule 1). The rest of power management is the [design backlog's D56](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): how a node powers off, resets and idles, and what an orderly shutdown does. C72 builds it ([build plan](../design/build-plan.md)).

Accepted records and M2's code already settle part of it:

- **The kernel finds PSCI.** C12 reads the device tree's `psci` node and starts the secondary cores with `CPU_ON` ([0052](0052-smp-bring-up-and-the-kernel-lock.md), rule 1). Without usable PSCI, a reset or power-off request writes a log record and a UART (universal asynchronous receiver-transmitter, the serial port) line, stops the other cores, and halts ([kernel specification K21](../design/kernel-specification.md#k21-firmware-without-psci)).
- **The node already idles.** C12's scheduler runs WFI (wait for interrupt) when a core has nothing to run, and the kernel is tickless.
- **The cores can already be stopped.** SGI 2 (software-generated interrupt 2) is the panic stop, which halts every other core ([0052](0052-smp-bring-up-and-the-kernel-lock.md), rule 4; [kernel specification](../design/kernel-specification.md#starting-secondary-cores)).
- **The kernel never writes back.** Pages leave an object only when user space asks ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 8). So flushing dirty pages before a power-off is user space's job.
- **The Pi 4 can't cut its own power.** Its `SYSTEM_OFF` halts the board ([0039](0039-no-uefi-runtime-services.md), Consequences).
- **A resume matters to the entropy service.** The root DRBG (deterministic random bit generator) reseeds before any further output after a resume from suspend ([0021](0021-entropy-before-keys.md), rule 9).
- **The persisted seed is rewritten at shutdown.** [0076](0076-the-entropy-service.md), rule 11 rewrites it right after it is read, at orderly shutdown and after a detected restore, never periodically.

Three things were missing. No kernel call reaches `SYSTEM_OFF` or `SYSTEM_RESET`: no interface in `interfaces/aspis/kernel/` and no block in `kabi` names them. No record says who may ask for a shutdown. And nothing orders the servers' work before the power goes.

Other systems answer these questions this way:

- **seL4** has no power-off call. Its badged SMC (secure monitor call) capability lets user space make chosen firmware calls, with the function's identifier in the badge (RFC-0090, an seL4 request for comments). It covers SMC only, not HVC (the hypervisor call), which QEMU's PSCI uses. The call runs under the kernel lock for as long as the firmware takes, and the RFC leaves the feature off by default.
- **Fuchsia** needs a resource of kind `ZX_RSRC_KIND_SYSTEM` at `ZX_RSRC_SYSTEM_POWER_BASE` for `zx_system_powerctl`, a kernel authority apart from every other. Its component manager stops components in "target-to-source order" of their strong dependencies.
- **Linux on arm64** powers off by masking interrupts, stopping the other cores and calling the firmware (`machine_power_off`). A restart that returns prints "Reboot failed -- System halted" and spins. The reboot system call doesn't sync: "do that yourself before calling this".
- **systemd-random-seed** rewrites the seed file as soon as it has loaded it, and again at shutdown, and credits nothing by default.

The options considered:

- **The authority.** A new kernel object for power control (chosen). Methods on interrupt control or scheduling control would mix authorities: whoever starts drivers could power the node off. seL4's SMC capability misses HVC, doesn't stop the other cores first, and passes firmware calls through under the kernel lock. Reset only from the panic path would leave no orderly power-off.
- **Who asks.** The root server, for holders its manifest names (chosen). A separate power-manager server, as Fuchsia's shutdown shim is, adds a server before storage. Letting every holder of the power object call it directly skips the orderly phases.
- **The order.** Phases in reverse boot order, each with a deadline (chosen). A dependency graph, as Fuchsia has, needs routes that only the process manager (C49) will know. Broadcasting a stop and waiting a fixed time has no order, so storage could stop before its clients have written back.
- **Idle and suspend.** WFI only in M3 (chosen). PSCI idle states would gain nothing on QEMU, and their support on the Pi 4's firmware is unchecked. Core hotplug, suspend and hibernate need measurements on hardware.

Claude drafted this record from the options set out for the project owner, who accepted every recommendation on 2026-12-14. The edits of 2026-12-22 to rules 1, 3 and 4 and to the Consequences come from C72's plan and build. The project owner decided two of them on that day:

- **A shutdown commits nothing that no manager asked for** (rules 4.3, 4.4 and 4.6). It takes the place of the write-back and commit of everything that the project owner accepted on 2026-12-14, and settles a conflict with [0077](0077-the-object-store-and-the-storage-servers.md), rule 3.
- **A second press of the power key turns the power off right away** (rule 3). What wasn't saved is lost, and the disk stays consistent.

Everything else in those edits is Claude's default, the details of the second press included. So are the edits of 2026-12-24 to rules 3 and 4 and to the Consequences, which come from C72's last steps.

## Decision

1. **Power control is a kernel object.**
   - Its interface is `aspis.kernel.power/1`, one interface for the kind as for every kernel object ([0059](0059-the-kernel-interface-library.md), rule 1), at the held number `0x0116` ([0070](0070-the-object-id-format.md), rule 5), with `kabi` block `0x16`. It has two methods: `system_off(reason)` and `system_reset(reason)`. Per-core calls and suspend come in later minors.
   - It is a control capability, like interrupt control, which the kernel gives to the root server at boot. The root server keeps it, and it can't be copied, so every request goes through rule 3.
   - seL4 has no such object. This is a departure in [0047](0047-the-kernel-follows-sel4.md), rule 3.
   - Its slots, the form of the reason, and the calls' encoding are the [kernel specification](../design/kernel-specification.md#starting-secondary-cores)'s.
2. **The kernel takes the machine down in a fixed order.** On either call, the kernel:
   1. masks interrupts;
   2. stops the other cores with SGI 2, the panic stop's interrupt, and has each call PSCI `CPU_OFF`. A core whose `CPU_OFF` fails parks with every exception masked;
   3. logs the caller's reason in the log ring ([0042](0042-log-ring-and-panic-path.md)) and drains the UART;
   4. calls `SYSTEM_OFF` or `SYSTEM_RESET`;
   5. halts, with a log line, if the call returns.

   Without usable PSCI, K21's halt stands. A reset is a cold reset. C73 needs RAM (random-access memory) kept across a reset, for the persistent panic region ([0082](0082-supervision-of-system-servers.md), rule 8). On QEMU, `SYSTEM_RESET` keeps it, which a boot test shows on every change, so nothing there needs a warm reset, PSCI's `SYSTEM_RESET2`. If the Raspberry Pi 4's firmware doesn't keep it, a warm reset comes then (MH). How a stopped core tells a shutdown from a panic is the kernel specification's.
3. **A shutdown is asked of the root server, and only by the holders its manifest names.**
   - The request is `shutdown(kind, reason, within_ms)` on `aspis.root/1` (`0x0205`; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 6). The kind is off or reset. The reason is one of a short open list, for the log. `within_ms` is the most time the shutdown may take; left out, it is the manifest's.
   - An answer means that the shutdown has begun, and nothing takes it back. The first request wins. A later one changes nothing: its answer is the error `under_way`, with the kind and the reason of the shutdown that runs.
   - The root server gives `aspis.root/1` only to the holders its boot manifest names. In M3 they are the test harness, a test-build program, and the power-key driver ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6). A test build's boot monitor is part of the root server itself ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 11), so it holds no capability to `aspis.root/1` and starts the same orderly path directly. The root server's own supervision asks too, when it escalates to a reboot ([0082](0082-supervision-of-system-servers.md), rule 1).
   - **The power key's driver says each press, and the root server decides what it means.** Its method is `pressed(at)`, with the time of the press, in an action group of its own, which the manifest gives apart from `shutdown`. The driver keeps no state of a shutdown, and can't choose a kind, a reason or a time.
     - A press while no shutdown runs begins one: power off, in order.
     - **A second press while a shutdown runs turns the power off right away,** a reboot too. Nothing more is asked, stopped, cleared or logged by the root server first. It calls the power object with a reason of its own, and only rule 2's steps still run.
     - A press within one second after the first is the same press, reported twice or bounced. The time is the press's own, since the root server may hear of it late.
     - **The driver reports a press only once it has seen the key let go before,** and stay so for 50 ms. So a key that is held is one press, however long, and one that bounces as it is let go is none. The root server can't tell those from a second press, since only the driver sees the key let go.
     - **The driver tells each press once.** It logs the press, and then calls, with a deadline of 5 seconds. If the call fails, the driver logs that too and repeats nothing: whoever pressed sees that nothing happens, and presses again. Until the call returns the driver doesn't look at the key, so it takes an edge that comes meanwhile for a bounce, unless it had seen the key let go before.
     - The first press during a shutdown that something else began is only noted in the log. The next one turns the power off.
     - **No other holder can hold a press up.** Every call of `aspis.root/1` comes in on one endpoint, whose callers wait by priority. So the manifest's checks refuse a power key's driver that doesn't call above every thread of any entry that may ask for a shutdown.
   - Until a PDP (policy decision point) runs, that capability is the whole authority ([0018](0018-cedar-policy-language.md), rule 5). Later the PDP authorizes each request. Which chunk adds that check is not decided.
4. **An orderly shutdown runs in phases, in reverse boot order.** Each phase has a deadline that the boot manifest sets, and the manifest names the phase that stops each entry. Within a phase, entries stop in the reverse of the manifest's order, since a restart changes the order in which they started. The manifest's checks see to it that no entry stops after one that it uses. The root server runs the phases in this order:
   1. **Announce.** Log the request, its kind, its reason and its requester, and start no more manifest entries. The thread that starts and restarts them is suspended, wherever it was.
   2. **Stop workloads.** In M3 these are test programs. From C49, the process manager stops its instances. Each workload's manager then stops its job's threads ([0058](0058-jobs-and-budgets.md), rule 9), so nothing dirties more pages.
   3. **Stop the servers that no later phase uses**: in M3, the name service and `bootfb`, and in M4 the IP server and the time service too. Storage, the drivers, the device manager and the entropy service stay until the later phases that use them are done.
      - A server that would lose something by its end gets `stop()` on `aspis.lifecycle/1` (`0x0211`), which asks it to finish its work. The deadline is the call's own. An answer means that the server may be ended, and it doesn't exit by itself. The same holds in the later phases. Its manifest entry says that it has such a session, which it gives the root server before it is ready. The manifest's checks refuse to give that session to any other entry, which could then stop a server that others use. A server that has the session only for supervision's question whether it still takes calls answers at once. Any other server is stopped without being asked. If a server ends while it is asked, by a fault too, the question ends with it, and the shutdown goes on at once. Supervision shares this interface ([0082](0082-supervision-of-system-servers.md)).
      - A manager that has changes to keep commits them in its `stop`, while storage still serves.
   4. **Finish storage's work.** The storage servers finish the request under way. They write back and commit nothing that no manager has committed: the next mount would drop such pages, and committing them could make half an update durable ([0077](0077-the-object-store-and-the-storage-servers.md), rule 3).
   5. **Rewrite the persisted seed** ([0076](0076-the-entropy-service.md), rule 11).
   6. **Checkpoint.** Storage takes a checkpoint and flushes the device's caches, so the next mount has nothing to replay. A checkpoint makes no uncommitted change durable ([0077](0077-the-object-store-and-the-storage-servers.md), rule 3). One `stop` of each storage server covers phases 4 to 6, with the sum of their times.
   7. **Quiesce devices.** Drivers stop DMA (direct memory access) and disable MSIs (message-signaled interrupts). The PCIe driver does it for every function at once, in its `stop`: it turns off bus mastering, MSI-X and then memory decoding, and reads back whether they are off. It resets nothing, since a reset may take a second, and says how many functions didn't confirm it. No function opens again after that.
   8. **Zero secrets.** The entropy service, and from M4 the key service, zero their generators' state and keys. A reset may leave RAM readable by the next boot's code. From its `stop` on the entropy service gives no output in this boot, and refuses each request as it does before the gate ([0076](0076-the-entropy-service.md), rule 4). The key service, a client of storage, clears its keys in phase 3. Then the root server ends the job of every entry that may hold secrets, which the manifest marks `never_debug`, whether it answered or not, so the kernel clears its memory ([0058](0058-jobs-and-budgets.md), rule 10). Last, it writes zeros over the page with the disk's key and reads them back ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 8). A page that it can't clear is logged, and the shutdown goes on. It warns if a job takes long to end: more than half a second, and 1 ms for each page that the entry may hold.
   9. **Power.** The root server calls the power object (rule 1). Before a reset, if the boot stub handed over a page with the disk's key in this boot, its last line is "This node starts again only when somebody types its passphrase". A node whose stub asked nobody starts again by itself ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 9).

   A server that misses its phase's deadline is logged, and the shutdown goes on. Every other job is stopped, not ended ([0058](0058-jobs-and-budgets.md), rule 9), since the power goes next. A request's `within_ms` shortens phases 1 to 6 alone. Phases 7 to 9 keep their times whatever the request says, so devices are quiet and secrets are cleared before the power goes.
5. **M3 idles with WFI.**
   - `CPU_OFF` is used only on the shutdown path (rule 2).
   - PSCI idle states, core hotplug, suspend, hibernate and the Pi 4's thermal throttling are MH's ([design backlog, D164](../design/design-backlog.md#mh-hardware-and-hardening)).
   - When suspend comes, a resume advances the entropy service's restore eventcount ([0076](0076-the-entropy-service.md), rule 9), so ordinary output pauses until a full reseed ([0021](0021-entropy-before-keys.md), rule 9; [0076](0076-the-entropy-service.md), rule 10).

## Consequences

- **D56 is settled for M3.** Rules 1 and 2 settle how a node powers off and resets, rules 3 and 4 who asks and what an orderly shutdown does, and rule 5 how it idles. Suspend, resume, hibernate, idle states, core hotplug and thermal throttling move to D164, in MH. D49's timing of the seed rewrite is [0076](0076-the-entropy-service.md)'s; this record only places the rewrite in the shutdown's order.
- **The kernel gains a kind.** [0047](0047-the-kernel-follows-sel4.md), rule 3 lists it as a departure, [0070](0070-the-object-id-format.md)'s table holds `0x0116` for it, and C72 has published its IDL (interface definition language) file and added `kabi` block `0x16`. The [kernel specification](../design/kernel-specification.md#starting-secondary-cores) writes out "Reset and power-off".
- **The watchdog guards a shutdown too** ([0082](0082-supervision-of-system-servers.md), rule 7). Before the first phase, the root server arms it so that the hardware resets the node once the longest that the shutdown may take has passed, and 30 s more (times the deadline scale), and nobody pets it from then on. Its driver has no phase, so it is there to the end. A shutdown that hangs so ends in a reset, for a power-off too. The call to the driver may take 1.5 s, times the deadline scale, which the promised time doesn't count. A second press of the power key goes without it.
- **One path, one log.** Every orderly shutdown goes through the root server, so every one is logged with its reason and requester. A kernel panic, a watchdog reset ([0082](0082-supervision-of-system-servers.md), rule 7) or a power cut skips every phase. A node whose watchdog is armed resets after a kernel panic, since nothing pets the watchdog then (0082, rule 7). Storage then relies on its crash consistency ([0077](0077-the-object-store-and-the-storage-servers.md), rules 2 and 3), the seed was already rewritten after it was read ([0076](0076-the-entropy-service.md), rule 11), and nothing was zeroed: the page with the disk's key keeps it until the memory loses it or something else is written there ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 8).
- **An orderly shutdown keeps what managers committed, and nothing else** (rules 4.3 to 4.6). A manager that never commits loses its changes at a shutdown, as it does at a power cut. In return no shutdown leaves half of an update behind, which a commit of every dirty page could: phase 2 stops programs at any instruction. If uncommitted changes should survive, their manager has to say when they are consistent, and its `stop` is the place.
- **A second press is a power cut** (rule 3). What no manager has committed is lost, and so are the seed's rewrite and the checkpoint. The store is crash-consistent, so the next mount replays its journal ([0077](0077-the-object-store-and-the-storage-servers.md), rules 2 and 3). **Secrets aren't cleared from RAM,** the disk's key included, since going at once and first walking over up to 64 MiB exclude each other: code that runs after it may read them, if the memory kept its content. A driver that lies can do no more than cut the power: it can't reboot the node, or stop or delay a shutdown. A holder that may ask for a shutdown could still slow the driver's calls down by handing its session to an entry that runs higher, which the manifest's checks don't see.
- **Two threads of the root server share the work** ([0073](0073-the-root-server-and-the-boot-manifest.md), Consequences). One serves `aspis.root/1` for good, and so hears a second press. The other runs the one shutdown, and may wait a minute for storage's answer. It has no share of the boot core until the shutdown begins, and then takes most of the suspended boot thread's. So a shutdown takes nothing that wasn't promised to the root server before.
- **The memory of a job that is only stopped isn't cleared.** Code that runs after a reset may read it. Only the jobs that the manifest marks `never_debug` are ended, and so cleared.
- **The memory server has no phase.** It serves every other phase's memory, and the power call ends it. So the manifest's checks refuse to mark an entry with no phase `never_debug`: rule 4.8 would end its job while others still use it.
- **Continuous integration (CI) can test the orderly path on QEMU.** With ACPI (Advanced Configuration and Power Interface) off ([0036](0036-qemu-configuration-and-test-builds.md), rule 2), QEMU's `virt` board describes a `gpio-keys` power key on its PL061 GPIO (general-purpose input/output) controller. The QMP (QEMU Machine Protocol) command `system_powerdown` raises it, and the power-key driver asks for a shutdown. Both production boots of `cargo xtask test` end so. On QEMU, `SYSTEM_OFF` ends the QEMU process. How a run tells that from a crash is [0036](0036-qemu-configuration-and-test-builds.md), rule 5's.
- **The order is static.** Reverse boot order is all M3's static manifest can give. A dependency order, as Fuchsia's, needs the routes that the process manager (C49) keeps. Moving to one is an edit to this record.
- **The Pi 4 halts at power-off** ([0039](0039-no-uefi-runtime-services.md), Consequences). Its driver list is C63's and MH's.
- **Still open, each with its owner:**
  - the phases' default times on the CI runner with 4 virtual CPUs (central processing units). C72 measured them in QEMU on the development machine, on 1, 4 and 8 cores: the longest `stop` took 1.1 seconds, the storage server's in a test image on 1 core, and 0.6 in a production image, `bootfb`'s took 0.5 with its 1% of a core, and clearing the memory of the two jobs with secrets took up to 0.7 together, on 8 cores. The phases have 85 seconds in all, and the root server's own work 3, so a shutdown whose servers all hang ends after 88 at the latest;
  - a warm reset, if the Raspberry Pi 4 doesn't keep RAM across `SYSTEM_RESET` (MH; rule 2);
  - the PDP's check on shutdown requests (not yet assigned to a chunk);
  - everything D164 holds (MH).

## References

- [0018](0018-cedar-policy-language.md), [0021](0021-entropy-before-keys.md), [0036](0036-qemu-configuration-and-test-builds.md), [0039](0039-no-uefi-runtime-services.md), [0042](0042-log-ring-and-panic-path.md), [0047](0047-the-kernel-follows-sel4.md), [0052](0052-smp-bring-up-and-the-kernel-lock.md), [0057](0057-memory-objects-and-the-pager-protocol.md), [0058](0058-jobs-and-budgets.md), [0059](0059-the-kernel-interface-library.md), [0070](0070-the-object-id-format.md); [0073](0073-the-root-server-and-the-boot-manifest.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md) and [0082](0082-supervision-of-system-servers.md)
- [Kernel specification](../design/kernel-specification.md): [starting secondary cores](../design/kernel-specification.md#starting-secondary-cores) (reset and power-off), [K21](../design/kernel-specification.md#k21-firmware-without-psci)
- [Key flows §12, shutting down a node](../design/key-flows.md#12-shutting-down-a-node)
- [Design backlog](../design/design-backlog.md): [D56](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate), [D164](../design/design-backlog.md#mh-hardware-and-hardening)
- [Arm Power State Coordination Interface 1.3 (DEN 0022), issue F.b](https://developer.arm.com/documentation/den0022/latest): `CPU_OFF`, `SYSTEM_OFF`, `SYSTEM_RESET` and `SYSTEM_RESET2`
- [seL4 RFC-0090, the SMC capability](https://sel4.github.io/rfcs/implemented/0090-smc-cap.html)
- [Fuchsia, `zx_system_powerctl`](https://fuchsia.dev/reference/syscalls/system_powerctl); [Fuchsia, component lifecycle](https://fuchsia.dev/docs/concepts/components/v2/lifecycle) (shutdown order)
- Linux: [`arch/arm64/kernel/process.c`](https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/process.c) (`machine_power_off`, `machine_restart`); [`kernel/reboot.c`](https://github.com/torvalds/linux/blob/master/kernel/reboot.c)
- [QEMU 11.1.3, `hw/arm/virt.c`](https://gitlab.com/qemu-project/qemu/-/blob/v11.1.3/hw/arm/virt.c): `create_gpio_keys` and `virt_powerdown_req`
- [systemd-random-seed.service](https://www.freedesktop.org/software/systemd/man/latest/systemd-random-seed.service.html)
