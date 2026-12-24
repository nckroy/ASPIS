<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0073. The root server and the boot manifest

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-24

## Context

The root server is the first user-space process and the most trusted one. The kernel hands it every boot capability, and it starts the node's first servers from the initial image. The [design backlog's D40](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) asks for its design: its interface, the boot manifest's format, how it starts the servers it starts, and its relation to the process manager. Four more questions hang on it:

- **D44:** whether bring-up and CI (continuous integration) get a command interpreter on the serial console before dm, the display manager ([0011](0011-dm-window-system.md)), exists.
- **D161** ([kernel specification K12](../design/kernel-specification.md#k12-naming-objects-made-after-the-entropy-gate-but-before-storage)): how processes made before storage are named.
- **K16's second half** ([kernel specification](../design/kernel-specification.md#k16-priority-bands); D153's C19 part): how a shared server's starter learns its callers' highest priority.
- **C17b's leftovers:** the boot capabilities' names, whether a production image must carry a root server, and how the root server learns the physical address of each untyped piece.

A gap sits beside them. As accepted, [0042](0042-log-ring-and-panic-path.md), rule 5 made the kernel log ring read-only to user space, and the log collector comes with C74, in M4. So an M3 server that fails has nowhere to say why.

Accepted records already fix much of the root server:

- **What it carries and starts.** The initial image carries the root server and everything it starts before storage runs ([0006](0006-uefi-boot-image.md), rule 2; [0037](0037-initial-image-format-and-contents.md), rule 5). The boot manifest is one of the image's entries (rule 3), and the root server checks each entry's digest before it uses the entry (rule 7). The stub places the `root-server` entry ([0041](0041-boot-abi.md), rule 3).
- **What it receives.** The kernel gives it the boot objects, the root job, interrupt control, scheduling control for each core, the rest of RAM (random-access memory) as untyped memory, and the MMIO (memory-mapped input/output) ranges the kernel doesn't drive, as device untyped memory ([0048](0048-kernel-memory-and-address-spaces.md), rule 2; [0055](0055-interrupt-objects.md), rule 1; [kernel specification, "What the root server receives"](../design/kernel-specification.md#what-the-root-server-receives)). Interrupt control doesn't copy, and device untyped originals can't be recovered once destroyed.
- **What it does.** It spawns with the same code as the process manager until that runs ([0060](0060-processes-native-spawn-and-elf.md), rule 2). It names the processes it starts ([0050](0050-ids-for-kernel-objects.md), rule 3) and holds their jobs ([0058](0058-jobs-and-budgets.md), rule 9). It holds the node's memory pool until it starts the memory server ([0058](0058-jobs-and-budgets.md), rule 4).
- **Order and priority.** The entropy service starts first and the memory server second, before any driver ([0021](0021-entropy-before-keys.md), rule 1; [0058](0058-jobs-and-budgets.md), rule 4). The manifest assigns priorities ([0051](0051-scheduling-timers-and-deadlines.md), rule 2), and a shared server runs at least as high as any caller (rule 3).
- **Authority and names.** Until the first PDP (policy decision point) runs, authority comes only from the capabilities the root server hands out ([0018](0018-cedar-policy-language.md), rule 5). No process mints or presents an ID before the entropy gate ([0021](0021-entropy-before-keys.md), rule 3), and per-boot processes take no well-known number ([0001](0001-object-identifiers.md), rule 4; [0050](0050-ids-for-kernel-objects.md), rule 6).
- **Other limits.** Kernel arguments under `root.` reach the root server unread ([0041](0041-boot-abi.md), rule 5). ABNF (Augmented Backus–Naur Form) is never an interpreter's language ([0031](0031-abnf-is-not-a-command-language.md)). Test-only code stays out of production builds ([0036](0036-qemu-configuration-and-test-builds.md), rules 6 and 8).

The M3 research found five things the records don't say:

- **The boot order skips the bus.** On QEMU, virtio-rng is a PCIe (Peripheral Component Interconnect Express) device ([0036](0036-qemu-configuration-and-test-builds.md), rule 2). So the device manager and the PCIe driver must run before the RNG (random-number generator) drivers. The build plan's order left them out.
- **The root server has no fault handler.** A fault in one of its threads would leave it suspended, and the node silent. [0082](0082-supervision-of-system-servers.md), rule 6 makes such a fault panic the kernel.
- **Serving spawn for others would expose it.** A spawn caller that revokes the executable or the memory faults the spawner's own thread ([kernel specification K83](../design/kernel-specification.md#k83-spawn-callers-a-spawner-doesnt-trust)).
- **`root.` arguments carry no authority.** Anyone who can edit the boot entry can change them, and the stub's digest covers the initial image, not the command line ([0040](0040-the-stub-checks-the-initial-image.md)).
- **The store takes only an original.** The kernel's store of fault pages takes only a root of the derivation tree, and every copy or transfer sits below its source. So RAM that reaches the memory server by IPC (inter-process communication) can never feed the store ([0074](0074-the-memory-server.md), rule 2).

The options, with their precedents:

- **The manifest's format.**
  - An IDL (interface definition language) record, encoded on the host, as Microkit compiles its system description file and capDL (the capability distribution language) describes a whole system for a generic loader.
  - A bespoke little-endian format, like `initfs`'s. That is another hand-written parser, and the ABNF tools read constraints big-endian, which left the startup block with no grammar.
  - A text format, as Genode's init and Microkit read, parsed at boot. That puts a text parser in the most trusted process.
- **The start model.**
  - An ordered list with explicit waits, as a QNX buildfile's script uses `waitfor`. Domain/OS started its servers in order from `/etc/rc`, with a presence file in `/etc/daemons` for each.
  - A dependency graph from the capability routes, as Genode's init in effect has, since a session request waits for its server.
  - Lazy start on first use, Fuchsia's default.
  - The records already fix most of the order, and M3 starts a handful of servers, so readability beats parallel start.
- **Handing out boot capabilities.**
  - Static routes in the manifest, with the root server keeping every original it can't recover. Genode routes sessions this way: "If there exists no valid route to a requested service, the service is denied."
  - Whole classes delegated to the device manager. Its crash would then lose interrupt control until a reboot.
  - A run-time registry. That is authority by lookup, not by holding a capability.
- **Its interfaces.** Several small ones, each on its own badged endpoint, or one gated by the badge, which is easier to get wrong. With capabilities as authority ([0002](0002-capability-security-model.md)), each capability should grant one interface.
- **Shared servers' priorities.**
  - Microkit's static call graph obeys one rule: "A protected call is only possible if the callee has strictly higher priority than the caller." ASPIS asks for "at least as high" ([0051](0051-scheduling-timers-and-deadlines.md), rule 3).
  - The alternatives were an unchecked ceiling that each entry declares, or a bind that carries the caller's priority, which is protocol work with no M3 need.
- **Naming early processes.**
  - Name them once they can be named normally.
  - A random per-boot authority. That edits 0001, rules 3 and 6, and 0070, rule 9.
  - A sequence block recorded on the EFI (Extensible Firmware Interface) system partition, which needs the node authority that storage itself provides.
  - Volatile numbers, which reuse IDs and break [0001](0001-object-identifiers.md), rule 4.
- **A serial interpreter.**
  - None.
  - A test-build-only monitor reading through a test-build-only kernel call. Fuchsia's `zx_debug_read` reads the kernel's debug serial port this way.
  - A second PL011 UART (universal asynchronous receiver-transmitter) owned by a user-space driver.
  - A production interpreter switched on by a `root.` argument, like Domain/OS's service mode, where a front-panel switch was the authority. Here anyone who can edit the boot entry would get the root server's authority.
- **Logs before C74.**
  - A write right on the log ring, as Fuchsia's `zx_debuglog_write` needs a log handle with the write right.
  - Records sent to the root server, which would sit on every log line.
  - No logs, only status methods.

The project owner accepted every recommendation on 2026-12-14. One of them changes the split chosen on 2026-12-12 for [kernel specification K62](../design/kernel-specification.md#k62-how-a-spawner-knows-the-job): the process manager's child-job request and badged handle no longer come with C19. They move wholly to C49, which the owner confirmed. Claude drafted this record from those answers.

## Decision

1. **The boot manifest is an IDL record.** It is an `initfs` entry holding a record that the IDL defines, in the IDL wire encoding ([0067](0067-the-aspis-idl.md)). `cargo xtask` builds it from a typed Rust table. The root server decodes it with the generated decoder, so no text is parsed on the node.
2. **What an entry names:**
   - its executable, and an optional reserved role ID;
   - its job's reservation, limit and per-core share ([0058](0058-jobs-and-budgets.md), rules 2, 3 and 8);
   - its main thread's core, priority, maximum controlled priority, budget and period, and whether it is passive ([0051](0051-scheduling-timers-and-deadlines.md), rules 2 and 3). For a passive entry, it is the entry's worker that is passive: its main thread is the active guardian, which runs at the entry's priority on its share, and the share leaves room for the guardian's spare context;
   - its capability routes and its bind grants ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4);
   - its namespace: at most 8 path prefixes, each with the bind grant of this entry's that leads there, and the value of `SYSTYPE` for variant links ([0078](0078-the-realm-namespace-and-path-resolution.md), rules 9 and 10). An entry that names no path has none;
   - its environment;
   - `fewest_cores`, the fewest cores of a node on which it starts: 1, unless it doesn't fit beside the others on fewer. A node with fewer cores leaves the entry out, goes on without it, and logs why. The checks count its share only where it starts, refuse the mark for a critical entry, and want at least as many of each entry that can't start without it;
   - its restart class, whether it is critical, and, if it doesn't take the default, its restart bound: how many restarts, in what window, after what first wait, whose waits take at most half of the window ([0082](0082-supervision-of-system-servers.md), rule 1). A grant can say `restart_with`: the entry's run ends with its manager's, and starts again once the manager is up. An offered session has the same effect if the entry has no grant of the server that offers it;
   - `liveness_ms`, the longest it may take to answer the root server's liveness check, if it has one ([0082](0082-supervision-of-system-servers.md), rule 7). It is at least 4,000, and the entry offers a session of `aspis.lifecycle/1`, on which the question comes;
   - whether it is `never_debug`: it may never be debugged or dumped, and an orderly shutdown ends its job, so that its memory is cleared. The entropy service and the storage server are, and so is the key service. In the boot tests with the key service the boot disk's driver is too, since the genesis slot goes through its memory in the open ([0086](0086-key-records-and-the-key-service.md), rules 6 and 16, proposed). An image with the key service needs that mark on its driver. C49 must honor it;
   - its readiness condition (rule 3);
   - the phase of an orderly shutdown that stops it, how long it may take, and whether it offers the root server a session of `aspis.lifecycle/1` ([0081](0081-shutdown-reboot-and-power.md), rule 4).

   Beside the entries, the manifest names the watchdog, if there is one: the entry of its driver, and its timeout ([0082](0082-supervision-of-system-servers.md), rule 7). The driver offers a session of `aspis.watchdog/1` before it is ready, and the root server arms and pets the watchdog on it. An image whose manifest names none has a node that nothing resets when it hangs.

   It also names the trusted core, `trusted_core`, if an entry asks for one: no untrusted program may get a share of it. The key service asks for core 3, where it searches for primes ([0069](0069-cryptography-libraries.md), rule 3). A node with fewer cores has none. Nothing enforces it before C49.

   An entry carries the reserved role ID exactly when its role is one that [0070](0070-the-object-id-format.md), rule 5 lists as a node service.

   **Every entry has two jobs,** a service job and an instance job ([0082](0082-supervision-of-system-servers.md), rule 3), which the root server makes (C19). The entry gives the pages the instance job reserves, the limit it may borrow up to, its share of each core, and the size of each job's piece of untyped memory. The root server makes every service job, with its reservation, before it starts the first entry, so no early entry can borrow what a later one was promised.

   A storage server also keeps a cache job for the objects it backs ([0077](0077-the-object-store-and-the-storage-servers.md), rule 7). The root server makes it for each run, as a child of the entry's service job beside the instance job, and ends it after the instance job (C22's default). The entry gives the pages it reserves, `cache_pages`, the most it may hold, `cache_limit_pages`, and the size of its piece of untyped memory as a power of two, `cache_piece_bits`. All three are 0 in an entry without a cache job. Only a manager can register a job with the memory server ([0074](0074-the-memory-server.md), rule 6). The root server registers each entry's instance job, right before the run's spawn, and takes it off the list when the job has ended (C83). It registers the cache job in the same way, right after it, and gives the process what it needs of the cache job as `cache_memory` and `cache_pager`: its piece of untyped memory, and the session by which the process registers as the pager of the job's pages. An entry with a cache job comes after the memory server in the manifest, since a process that runs already can't be given that session. The manifest's check refuses any other order. In a boot without a memory server there is no `cache_pager`.

   A server that the root server may debug or dump runs in a job made for it alone ([0060](0060-processes-native-spawn-and-elf.md), rule 7; [0061](0061-debugging.md), rule 4). For a restartable server, the instance job is that job.
3. **Entries start in manifest order.** Each starts when the entry before it reports ready, through `aspis.manager/1`'s `ready` ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5), or when a named condition holds, such as "gate open". Each wait has a boot deadline.
   - **A named condition** is one entry's report of `running` with a certain detail, through `aspis.manager/1`'s `report`. Once met, it holds until that run of the entry ends. "Gate open" is such a report by the entropy service. An entry that runs once and ends can't make a condition, nor be the manager of a grant or of an offered session.
   - **No entry starts before a condition it waits for.** If the entry that makes the condition has ended for good, the waiting entry isn't started, and a log line says why.
   - **One entry isn't needed in every boot** (C22): the one that gets the page with the disk's key (rule 5), if the boot stub handed no page on. The boot goes on without it, critical or not, in two cases. Nobody asked for the block driver that it waits for, and that driver's deadline is over: then it isn't started, and starts after all if the driver comes up. Or its run ends with exit status 3, "nothing for me to do", before it was ready: then it stays stopped, and nothing counts as a failure. From any other entry, or with a page, that status is an exit like any other. [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2 says which nodes that is for.
   - **An entry waits for the managers of its grants and of its offered sessions** ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5), whether or not the manifest lists the wait. If one of them never comes up, the entry isn't started. All that one start asks of such a manager shares the manager's own deadline. One that doesn't answer within it has failed: the root server ends it, and doesn't start the entry.
   - **The root server asks for a grant at the priority of the endpoint that the grant names,** and to end a grant's sessions too. Its boot thread's own priority is lower. An endpoint takes its callers by their priority, no entry may call there at more, and callers of one priority take turns. So the root server waits for the calls that came before its own, and no more. At its own priority, a client with a few threads could keep a manager busy past that deadline, and the root server would end the manager for it.
   - **Deadlines** are 5 seconds for an entry and 30 seconds for a condition, unless the manifest says otherwise. The kernel argument `root.deadline-scale` multiplies them, for a slow machine. Each entry says what a missed deadline means: `hold` keeps waiting, with a warning, and starts nothing more until the entry is ready; `go_on` starts the next entry.
   - **A late `go_on` entry is given up on by what needs it.** An entry that has a grant on it, expects a session from it, or waits for a condition that it makes isn't started, and a log line says why. It gets its turn when what it lacked is there after all: the late entry is ready, or the condition holds. An entry that only waits for the late one to be ready starts without it. So `go_on` suits an entry that nothing else depends on, not a manager that is merely slow: that one needs a longer deadline. An entry that starts on request is the exception. It has no turn and so holds nothing up, and it waits for its manager as long as that one runs or is to start, with a line every 30 seconds. An entry that waits for it is held, or goes on, as if it were the late one itself.
   - **A run that isn't ready at 4 times its deadline ends,** under its class, unless it reports that it waits, or is of class once ([0082](0082-supervision-of-system-servers.md), rule 1).
   - **Driver entries** start when the device manager asks for them (rule 7), not by their place in the list. The manifest marks them "on request". A later entry that isn't a driver waits for the drivers that its place in rule 4 needs, each with a boot deadline, so steps 4 and 7 of rule 4 are waits. The boot disk's driver holds the boot of an entry that waits for it, if it is late. The other drivers don't. A driver has 20 seconds to get ready, since its share of a core is small and it calls the PCIe driver on the way. The PCIe driver has 30, since it scans the bus and reports while the others start. If it is later still, its functions' drivers wait for it, as above.
4. **The M3 boot order:**
   1. the entropy service;
   2. the memory server;
   3. the device manager ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 1);
   4. the PCIe driver, then the RNG drivers;
   5. `bootfb`;
   6. the entropy gate opens;
   7. the block driver, then storage, which mixes in the persisted seed ([0076](0076-the-entropy-service.md), rule 11);
   8. the name service.

   No process mints or presents an ID before the gate ([0021](0021-entropy-before-keys.md), rule 3; [0050](0050-ids-for-kernel-objects.md), rule 6). Processes may start before it, as the root server and the entries of steps 1 to 5 do. They are named later (rule 9).
5. **The root server keeps what it can't recover, and routes the rest.**
   - It keeps every original it can't recover: interrupt control, the device untyped originals, from C20a the device-control capability over every requester ID ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 3), and from C72 the power capability, which can't be copied ([0081](0081-shutdown-reboot-and-power.md), rule 1). It hands out narrowed copies and derived objects along the manifest's routes.
   - At boot it gives the kernel's store of fault pages what the manifest's entries reserve, plus a stated headroom ([0074](0074-the-memory-server.md), rule 2). A manifest whose headroom is under 1,088 pages is refused: the root server keeps 1,024 for itself, and lends 64 at once. With a memory server, the low watermark must be at least 3,072 pages and the headroom at least the low watermark ([0074](0074-the-memory-server.md), rule 2).
   - The seed's capability goes only to the entropy service, unread, and the root server deletes its own copy ([0076](0076-the-entropy-service.md), rule 1).
   - **The page with the disk's key goes to the storage server alone** (C22; [0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 6), by the route `disk_key`, to read and write. The root server keeps its own copy, since each run of that server gets the same page. It maps the page only in a shutdown, to clear it once that server's job has ended ([0081](0081-shutdown-reboot-and-power.md), rule 4). If the boot stub handed no page on, the storage server starts without one, writes nothing, and ends. On a node that has no place for a store that is no failure (rule 3).
   - The root server makes the eventcount that says the machine was restored ([0076](0076-the-entropy-service.md), rule 9). A route to the resource `restore_signal` gives the right to advance it: to the entropy service, and to one other entry at most, only where the manifest has that service. No production entry has the second route yet.
   - It has one grant on the entropy service itself, with the group `draw`, which counts with the manifest's grants there. It draws the request-ID prefixes of the processes that it starts after the gate ([0071](0071-the-call-runtime.md), rule 1), a stock of 64 at a time. While 32 or fewer are left, it asks again 5 seconds after a request that brought nothing. When the stock is used up in a pause, a start fails, and is tried again as any that failed is.
   - The framebuffer's memory object goes to `bootfb`, by the route `framebuffer`, and the boot framebuffer's kernel object with it, by the route `boot_framebuffer`, to read and write ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 5).
   - **A resource that the machine lacks is left out** of the entry's startup block. A log line says so, and the entry starts. So it is with those two routes on a machine whose firmware set up no framebuffer, and with the device tree on one that has none. One manifest then serves every machine, and the entry decides what it does without: `bootfb` runs with no output.
   - The device tree goes to the device manager, read-only.
   - Copies of scheduling control go to whoever configures scheduling contexts.
   - The log ring's capability stays with the root server until the log collector runs (C74). Rule 12 gives out write-right copies.
   - **The exception is the pool's free RAM originals.** The root server moves them into the memory server's keep capability node ([0082](0082-supervision-of-system-servers.md), rule 3) when it spawns the memory server. It never copies or transfers them, because the store takes only a root of the derivation tree ([0074](0074-the-memory-server.md), rule 2).
   - **One entry at most gets the pool** (C83): the one with the route `pool`. The route itself gives it the root job's job-memory capability, by which it lends and gives originals to the store. A page of its keep memory says where the originals lie. Such an entry has the restart class `reboot`, and serves on endpoints of at least the priority of every other entry's calls, since each of them may call it without a grant. `aspis-boot` checks this, with the settings above (rule 8). And it must offer the root server a session of `aspis.memory.manage/1`, as number 1: its `ready` is refused before that ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5).
6. **The root server serves three interfaces**, each on its own badged endpoint:
   - `aspis.manager/1` to the processes it starts ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 5);
   - `aspis.root/1` (`0x0205`) to the holders the manifest names, for shutdown: the entries with a route for it. The resource `root_interface` lets an entry ask for a shutdown, and `power_key` lets it say that the power key was pressed, and nothing else. In production's manifest the power key's driver has the second, and no entry has the first. There are at most 4 such routes in all, and an entry with `power_key` calls at a higher priority than any thread of another one with `root_interface` (C72's defaults; [0081](0081-shutdown-reboot-and-power.md), rule 3);
   - `aspis.device_authority/1` (`0x0208`) to the device manager. Its one method, `start`, names a driver entry, with the device pieces and the interrupts that it needs, or the requester IDs that the PCIe driver has device control over. The root server makes the capabilities, and gives them to the driver at each of its starts.

   The root server also answers the memory requests of each job that isn't registered with the memory server, on the existing interfaces ([0058](0058-jobs-and-budgets.md), rule 4): of every job until the memory server is ready, of an entry that is starting, since the root server's own boot thread is what then needs the job's memory, and of every job of a manifest without a memory server. While the memory server serves, that lending leaves it the pages it promises to the jobs it knows ([0074](0074-the-memory-server.md), rule 10), but for the few that an entry in the middle of its start can't do without.
7. **The root server spawns only manifest entries.** This holds until the process manager runs. Drivers are manifest entries, which the device manager asks it to start. The child-job request and the badged handle are C49's ([kernel specification K62](../design/kernel-specification.md#k62-how-a-spawner-knows-the-job)).
8. **Priorities are checked twice.** `cargo xtask` at build time, and the root server again at boot, check that each server's priority is at least that of every caller its routes allow. Both run the same code, `aspis-boot`'s, with the manifest's other checks. A passive endpoint serves below its entry's main thread, which guards it, and at or above every caller. The manifest is refused otherwise, or when the entry's share has no room for the guardian's spare context. Five of those are supervision's (C73): the liveness limits, that a critical entry depends only on critical ones, which entries may restart with a manager, the restart bounds, and the watchdog's entry and timeout. Another is the disk key's (C22): one entry at most gets it, and only one whose executable is `storage-server`. That entry must be marked `never_debug` and stop in the phase `storage`, and no entry may run that program without the key. `cargo xtask build` also refuses an image that has the program and no such entry, or the entry and not the program. The manifest's routes are the call graph. Servers that the process manager starts later are C49's.
9. **Early processes are named late.**
   - Processes started before the node authority exists stay unnamed, and are reached by capability.
   - Once the ID allocator has a durably recorded block, they are named through the startup block's ID record ([kernel specification K67](../design/kernel-specification.md#k67-a-process-named-after-it-starts); [0050](0050-ids-for-kernel-objects.md), rule 6).
   - Until then, logs name each one by its manifest entry and a per-boot spawn counter, which isn't an object ID.
10. **A production image must carry a `root-server` entry.** The image builder refuses a production image without one. A production kernel that finds none panics with a clear message, rather than idling silently.
    - No `root.` kernel argument grants authority.
    - `root.<entry>.<key>=v` becomes `key=v` in that entry's environment, and `root.<key>` is the root server's own.
11. **A boot monitor, in test builds only.**
    - The root server of a test build has a boot monitor. It reads the kernel's UART through a kernel call that exists in test builds only ([kernel specification K92](../design/kernel-specification.md#k92-the-test-build-uart-read)).
    - It has a fixed handful of commands: `help`, `entries` (the entries and their states), `jobs` (their job accounts), `log` (the end of the log ring), `start`, `stop` and `restart` an entry, `fault` (make an entry's main thread fault), `press` (say that the power key was pressed), `panic` (have the kernel panic), `hang` (have one of the root server's own threads hang), and `poweroff` and `reboot`, which end the node by an orderly shutdown ([0081](0081-shutdown-reboot-and-power.md), rule 4).
    - It is a thread of the lowest priority, and uses no capability of an entry. What a command asks for, the thread that runs the boot does.
    - Its commands use a word syntax of its own, which is neither ABNF nor D102's language ([0031](0031-abnf-is-not-a-command-language.md)).
    - Production builds hold neither the monitor nor the kernel call ([0036](0036-qemu-configuration-and-test-builds.md), rules 6 and 8).
12. **Servers log through the kernel log ring until C74.**
    - A server writes records through a write-right copy of the ring's capability, at a level it gives. The ring's usual rules then send them to the UART, but not to the framebuffer, which shows the kernel's own records only ([0042](0042-log-ring-and-panic-path.md), rule 4). The root server gives copies to the entries its manifest names.
    - The kernel tags each such record as from user space, with the writer's badge, so a server can't pose as the kernel.
    - The kernel rate-limits each badge, which its copies share, so a noisy server can't flood out the kernel's own records. All of the root server's lines share one badge, so it logs only a few about what a process may do as often as it likes, for each of the process's runs.
    - [0042](0042-log-ring-and-panic-path.md), rules 2, 3 and 5, and [0049](0049-capability-spaces-rights-and-revocation.md), rule 3, which lets a log-ring capability carry a badge, are edited to match.

## Consequences

- **D40 is settled.** The format by rule 1, the entries and the start model by rules 2 to 4, the boot capabilities' holders by rule 5, the interfaces by rule 6, and the relation to the process manager by rule 7. How the root server watches what it starts is [0082](0082-supervision-of-system-servers.md)'s.
- **D44 is settled for test builds** (rule 11). Whether production ever gets an interpreter stays open, with D102. A second PL011 UART owned by a user-space driver is the option kept for that, and nothing about it is decided. No M3 driver reads the UART ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6).
- **D161 and K12 are settled** by rule 9 and the edit of [0050](0050-ids-for-kernel-objects.md), rule 6. M3 has no node authority (the genesis key is C25's), so no M3 process is named at all. Early processes can't be found by ID until storage and the key service run.
- **K16's second half is settled** for servers the manifest starts (rule 8), and so is D153's C19 part. The dynamic case moves to C49.
- **K62 moves wholly to C49** (rule 7). This keeps K83's open problem out of the most trusted process. The cost: a driver that isn't in the image can't start before C49. Whether the process manager's spawn interface replaces the device-authority interface's "start a driver entry" method is C49's.
- **C17b's leftovers are settled:**
  - CAPS keeps its 13 names. C20a added `device_control`, in root slot 35 ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 3). C24 added `boot_framebuffer`, in root slot 15 ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 5), C72 `power`, the power capability, in root slot 36 ([0081](0081-shutdown-reboot-and-power.md), rule 1), and C73 `panic_region`, the persistent panic region, in root slot 37 ([0082](0082-supervision-of-system-servers.md), rule 8), and C22 `disk_key`, the page with the disk's key, in root slot 38 ([0097](0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md)). **The block has no room for another name:** at its largest it has 4,080 of its 4,096 octets. Whoever adds the next root slot with a name must make room first.
  - The root server's image pages are boot objects, and are never reclaimed.
  - No untyped capability nodes are recorded for `copy_table`, since the root server never copies its own table.
  - A production image must carry a root server (rule 10). A test image's `root-server` entry is the test root program, as in C17b.
  - **Piece addresses.** The root server learns each untyped piece's physical base from the startup block's RANGES record (type 11, minor 1.1). It lists the RAM and device ranges in piece order, and the kernel and the root server split each range with one shared `kmem` function. A kernel call that reports a piece's base stays a candidate for C49's K83 work.
- **M3 servers can say what went wrong** (rule 12). The user-space tag and the rate limit keep the kernel's own records trustworthy. C74 collects every record from one ring.
- **The root server carries more code.** It serves three interfaces and checks priorities. In return, nothing it can't recover ever sits in a server that restarts.
- **A dead memory server reboots the node in M3.** Only the memory server holds the moved RAM originals, in its keep node, and no new instance takes them over until a later chunk can restart it safely ([0082](0082-supervision-of-system-servers.md), rules 2 and 3).
- **Boot is sequential.** Entries start one after another, with no parallel start. M3 starts few servers, so the cost is small.
- **Chunks.** C19a builds the kernel's parts:
  - rule 10's kernel panic;
  - rule 11's UART read;
  - rule 12's write right and tag;
  - the startup block's minor 1.1 with the RANGES record;
  - the panic on a root-server thread fault ([0082](0082-supervision-of-system-servers.md), rule 6).

  C19 built the root server, `programs/root-server`, and the manifest, and needed C09, C17b, C18 and C19a.
  - The manifest's record is `aspis.boot.manifest/1` (`interfaces/aspis/boot/manifest/v1.idl`), which stays unpublished through M3, since an image and its root server are built together. `tools/boot-manifest` holds the typed table, one file for each chunk's servers. Production's table starts with C21's entropy service and C83's memory server, and then has C20b's: the device manager, the PCIe driver and the drivers. After them come C24's `bootfb`, C22's storage server and C23's name service, and then M4's: C34a's time service and its driver of the hardware clock, and C75's IP server. The later chunks add theirs. The storage server waits for the condition "gate open" and for the block driver, has one grant on the entropy service for both of its interfaces, in the role of a persisted seed, is of class restart and critical, and has the page with the disk's key. Production's table has 15 entries: M3's 12, and M4's three.
  - The root server has six threads. One runs the boot, one serves `aspis.manager/1`, one takes the kernel's faults and memory requests, one serves `aspis.device_authority/1` (C20b), one serves `aspis.root/1`, and one runs a shutdown, and does nothing before ([0081](0081-shutdown-reboot-and-power.md), Consequences). The four in the middle wait for nobody, so a server that is slow, or that the boot thread is calling, can't stop them. The boot thread alone makes a driver's capabilities. A test build's monitor is a seventh.
  - At the boot the root server gives the SMMUv3 a piece of its own memory for its tables, once: 8 MiB, which QEMU's need, or as much as the kernel asks for. The kernel keeps the piece for good, and nothing else is ever made from it. If the machine has no SMMUv3, the piece stays unused. If the SMMUv3 already has its tables, that is no failure, and the root server doesn't ask again. If they can't be made, the boot goes on, and a device behind the SMMUv3 is refused.
  - `aspis.root/1` (rule 6) has its first methods, from C72, and `aspis.device_authority/1` its one, from C20b.
- **In M4** the manifest gains the key service, the IP server and the network server (C25, C75, C29). The key service has its entry, `keys`, after the storage server's, in the boot test's tables alone. Production's table has the storage server, and not yet the key service, since nothing seals the genesis slot so far ([0086](0086-key-records-and-the-key-service.md), rule 6, proposed). C75's IP server is there, last in the table for now. Before it are the time service and the driver of the hardware clock (C34a; [0088](0088-time-on-a-node-and-between-nodes.md), proposed), which wait for nothing of the network's. The network driver came with C20b. The IP server is ready before its network works, so a node with no network finishes its boot. On a node with no network card, or whose driver is late, the root server doesn't start it, says so, and goes on ([0089](0089-node-networking.md), rules 1 and 9, proposed).
- **Still open, each with its owner:**
  - the environment's lasting format ([design backlog, D107](../design/design-backlog.md#m7-workloads-and-discovery)). Until then it is `NAME=value` with a zero octet after each, one page at most, and names that start with `ASPIS_` are the root server's;
  - the headroom's value on the Raspberry Pi 4 ([0074](0074-the-memory-server.md), rule 10). On QEMU it is measured;
  - the restart class of each entry that a later chunk adds, which that chunk sets ([0082](0082-supervision-of-system-servers.md), rule 2);
  - priorities of callers the process manager starts (C49).

## References

- [0001](0001-object-identifiers.md), [0002](0002-capability-security-model.md), [0006](0006-uefi-boot-image.md), [0011](0011-dm-window-system.md), [0018](0018-cedar-policy-language.md), [0021](0021-entropy-before-keys.md), [0031](0031-abnf-is-not-a-command-language.md), [0036](0036-qemu-configuration-and-test-builds.md), [0037](0037-initial-image-format-and-contents.md), [0040](0040-the-stub-checks-the-initial-image.md), [0041](0041-boot-abi.md), [0042](0042-log-ring-and-panic-path.md), [0048](0048-kernel-memory-and-address-spaces.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0050](0050-ids-for-kernel-objects.md), [0051](0051-scheduling-timers-and-deadlines.md), [0055](0055-interrupt-objects.md), [0058](0058-jobs-and-budgets.md), [0060](0060-processes-native-spawn-and-elf.md), [0067](0067-the-aspis-idl.md), [0070](0070-the-object-id-format.md)
- [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0074](0074-the-memory-server.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), [0076](0076-the-entropy-service.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0080](0080-the-display-driver-interface-and-the-console-handoff.md), [0081](0081-shutdown-reboot-and-power.md), [0082](0082-supervision-of-system-servers.md)
- [Kernel specification](../design/kernel-specification.md): [What the root server receives](../design/kernel-specification.md#what-the-root-server-receives), [Priorities and bands](../design/kernel-specification.md#priorities-and-bands), [The startup block](../design/kernel-specification.md#the-startup-block), [The log ring](../design/kernel-specification.md#the-log-ring), [K12](../design/kernel-specification.md#k12-naming-objects-made-after-the-entropy-gate-but-before-storage), [K16](../design/kernel-specification.md#k16-priority-bands), [K62](../design/kernel-specification.md#k62-how-a-spawner-knows-the-job), [K67](../design/kernel-specification.md#k67-a-process-named-after-it-starts), [K83](../design/kernel-specification.md#k83-spawn-callers-a-spawner-doesnt-trust)
- [Design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): D40, D44, D153, D159, D161
- [Node view §2: the boot-time core](../design/node-components.md#2-boot-time-core); [build plan, M3](../design/build-plan.md#m3-node-user-space-and-the-entropy-gate)
- [seL4 Microkit User Manual, v2.4.0](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) (30 October 2026): protected calls and the call graph
- [capDL, the capability distribution language, and its loader](https://docs.sel4.systems/projects/capdl/)
- [Genode Foundations 26.05, "The init component"](https://genode.org/documentation/genode-foundations/26.05/system_configuration/The_init_component.html)
- Fuchsia: [`zx_debug_read`](https://fuchsia.dev/reference/syscalls/debug_read), [`zx_debuglog_write`](https://fuchsia.dev/reference/syscalls/debuglog_write), and [component manifests' `startup`](https://fuchsia.dev/reference/cml)
- [QNX Software Development Platform 8.0, the buildfile's script file](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_script.html) (`waitfor`)
- [The comp.sys.apollo FAQ](https://jk.kom.tuwien.ac.at/Software/Apollo/FAQ.html), §4.16 and §4.24 (`/etc/rc`, `/etc/daemons` and service mode)
