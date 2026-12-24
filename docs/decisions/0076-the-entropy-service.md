<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0076. The entropy service

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-24

## Context

[0021](0021-entropy-before-keys.md) decides what the node's random generator must do: no key before the generator is seeded. It fixes behavior, not mechanism. C21 builds the entropy service that carries it out ([build plan](../design/build-plan.md)), and the [design backlog](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) lists what C21 needs settled first:

- D42, how the seed reaches the entropy service and how each copy is erased;
- D45, the credit rate of each source and the reseed interval;
- D46, the service's interface, its health tests, and what "never blocks again" means;
- D47, where each process's child generator lives, and what `fork` does to it;
- D48, detecting a restore, a clone, a resume or a new virtual machine (VM) generation, for C21's part;
- D49, when the persisted seed is read and rewritten (where it lives is [0077](0077-the-object-store-and-the-storage-servers.md)'s);
- the conflict "An entropy service that never blocks again" ([Conflicts](../design/design-backlog.md#conflicts-between-accepted-adrs)).

Acronyms used here:

- DRBG, a deterministic random bit generator, and RBG, a random bit generator.
- HMAC, a hash-based message authentication code, and SHA, the Secure Hash Algorithm.
- NIST, the US National Institute of Standards and Technology, and SP, its Special Publication series.
- ID, an identifier; CI, continuous integration; IPC, inter-process communication.
- POSIX, the Portable Operating System Interface.
- CPU, a central processing unit; EL0, exception level 0, user space; SoC, a system on a chip; DRAM, dynamic random-access memory.
- ACPI, the Advanced Configuration and Power Interface; PCIe, Peripheral Component Interconnect Express.
- QEMU, the Quick Emulator, and TCG, its Tiny Code Generator, which emulates the CPU in software.
- ESP, the EFI system partition, where EFI is the Extensible Firmware Interface. FAT (File Allocation Table) is its file system.
- SD, Secure Digital, whose cards are the Pi 4's usual disk.
- vDSO, Linux's virtual dynamic shared object.

What accepted records already settle:

- **One generator per node, in user space.** The entropy service holds the node's root DRBG, HMAC_DRBG with SHA-512 at a strength of 256 bits. The kernel holds none ([0021](0021-entropy-before-keys.md), rules 1 and 8).
- **The gate.** No output until the DRBG holds 384 credited bits (3*s*/2), and each reseed adds at least 256 ([0021](0021-entropy-before-keys.md), rule 2). Which sources are physical, and which are never credited, is [0021](0021-entropy-before-keys.md), rule 4. Every platform gets a physical source (rule 12).
- **The seed's first steps.** The boot stub puts the firmware's seed in a page of its own. The kernel never reads that page, and gives the root server a capability to it, with the read and write rights, among its boot objects ([0041](0041-boot-abi.md), rule 4; [0048](0048-kernel-memory-and-address-spaces.md), rule 2).
- **A passive server.** The entropy service runs on its callers' scheduling contexts and "answers every call without waiting for an event" ([0051](0051-scheduling-timers-and-deadlines.md), rule 3). Waiting is done on eventcounts ([0053](0053-eventcounts.md)), as stream clients do ([0066](0066-capability-parameters-and-server-streams.md), rule 8).
- **The seed hook.** Only test builds can take a fixed seed from a kernel argument ([0036](0036-qemu-configuration-and-test-builds.md), rules 6 and 7).
- **Numbers.** `0x0203` is held for the service's interface, and the node service `0x8001` names the service ([0070](0070-the-object-id-format.md), rule 5).
- **Randomness is an input to the libraries.** `aspis-crypto` draws none of its own ([0069](0069-cryptography-libraries.md), rule 3). It already has the generator, HMAC_DRBG with SHA-512, for the root and the child generators alike (rule 2). Its caller gives it the seed.
- **Disk restores and clones are C25's.** Detecting one, and what a node's authority becomes after it, belong to the key service ([0001](0001-object-identifiers.md), rule 5; [0070](0070-the-object-id-format.md), rule 10).

What the research found:

- **The hardware sources are conditioned.** virtio-rng, `RNDRRS` (Arm's reseeded random-number register) and the Pi 4's RNG200 generator all condition their output in hardware. ASPIS never sees their raw noise. SP 800-90B's health tests "shall be performed on the noise source samples before any conditioning is done" (§4.3, item 6), and its estimators measure raw noise too. So no rate for these sources can be measured from inside ASPIS. Linux credits them at the full rate by default.
- **QEMU's sources are the host's generator.** QEMU's `RNDR` and `RNDRRS` both read the host's generator ("We do not support re-seeding, so the two registers operate the same"), and so does virtio-rng's default backend. QEMU's `-seed` switch makes the guest's generator deterministic, which no health test can see.
- **Jitter is weak on both first platforms.** Under TCG the counter follows the host's clock, and `-icount` makes it deterministic. The Pi 4's counter runs at 54 MHz, and EL0 has no cycle counter.
- **SP 800-90C** (Final, 25 September 2025) separates RBG2(P), which counts only validated physical sources toward a seed (§5.3, Method 1), from RBG2(NP), which counts non-physical ones too (Method 2). Its Appendix A.3.2 allows an RBGC construction, its construction for trees of DRBGs, to be copied by `fork` only if the original or the copy reseeds before it answers any request.
- **QEMU's Arm `virt` machine can't report a new VM generation.** QEMU builds its `vmgenid` and `vmclock` devices only for PC machines, and both need ACPI, which ASPIS turns off ([0043](0043-qemu-boots-with-acpi-off.md)). VIRTIO 1.4's entropy device has no feature bits, so it can't signal one either. Elsewhere, the device tree's `microsoft,vmgenid` and `amazon,vmclock` bindings, and ACPI's VM generation ID, carry one.
- **User space can't tell whether a CPU has FEAT_RNG**, the Arm feature that provides `RNDR` and `RNDRRS`. Reading the ID registers from EL0 traps, and reading `RNDRRS` without the feature is undefined. CI runs both a CPU without it (`cortex-a72`) and one with it (`max`) ([0036](0036-qemu-configuration-and-test-builds.md), rule 3).
- **EL0 can't clean a cache line to memory.** The kernel leaves `SCTLR_EL1.UCI` clear, so zeros a user process writes reach DRAM only when the line is evicted.
- **Prior art.** Linux reseeds every 60 seconds, and early in boot at half the uptime, but never more often than every second, until the uptime reaches two minutes. Linux 6.11's vDSO `getrandom` keeps each thread's generator state in memory that `fork` wipes, with a generation word that forces a re-key. OpenBSD's `minherit(2)` with `MAP_INHERIT_ZERO` does the same for `arc4random`. glibc 2.36 dropped its buffered user-space generator, because `fork` and VM clones were hard to get right. systemd loads its persisted seed late in boot, once the disk is writable, and immediately writes a new one.

The options, and why each was chosen:

- **The seed's handoff.** The root server can pass the seed's capability on unread (chosen); map the page into the service itself, which leaves the service a mapping it didn't make and can't account for; or read the seed and send it over IPC, which leaves copies in its memory, the IPC buffer and registers.
- **Credit for conditioned sources.** Full rate, as Linux gives; one fixed fraction for every source ASPIS can't see into (chosen); or each vendor's claim, which doesn't exist for the Pi 4.
- **Jitter and the firmware seed.** Credit 0 on QEMU and the Pi 4 for now (chosen). A measured rate on QEMU would depend on the host. Credit for the firmware's seed would let the gate open on bytes nobody tested, and gains almost nothing where a fast tested source exists.
- **Waiting in a passive server.** The service never waits, and refuses what it can't answer yet, naming what to wait for (chosen; it keeps [0051](0051-scheduling-timers-and-deadlines.md), rule 3 as written). An active service that holds reply capabilities would need that rule edited, and one slow consumer would pin its budget. A passive service with an active thread for some calls has two models in one server.
- **Health tests.** In the service (chosen), so that the process that credits is the one that tests; in each driver, which the service would then have to trust; or split between them.
- **Interfaces.** One interface, with the source methods allowed by badge; or two (chosen), so that a consumer's session can't even name a source method.
- **Child generators.** One per process inside the service, which costs an IPC per request and service memory per process; in the process, in memory `fork` never copies (chosen); or a reseed hook after `fork`, which misses paths such as a raw clone and process-ID reuse.
- **After a detected restore.** Pause ordinary output until a full reseed (chosen); or reseed at once from whatever the pool holds, as Linux does, which breaks [0021](0021-entropy-before-keys.md), rule 2's "each reseed adds at least 256 bits".
- **The persisted seed.** In the store, read after the gate (chosen); a file on the ESP that the stub reads and rewrites, as systemd-boot does, which would write the ESP's FAT on every boot, give cloned SD cards one shared file, and need stub and boot-information changes; or a storage mode before the gate that mints nothing, which is a second mode to build only to read an input that is never credited. The seed is rewritten after it is read, at shutdown and after a restore (chosen), not also on a timer, which wears SD cards for little gain.
- **FEAT_RNG.** A feature word in the startup block (chosen); a kernel-interface call; probing `RNDRRS` and catching the fault, which gives one core's answer; or the boot manifest, which can't know the CPU, since every node of a release boots the same image ([0037](0037-initial-image-format-and-contents.md), rule 6).
- **The test seed hook.** The hook replaces every other input (chosen); or the other sources are mixed in too, with QEMU's `-seed` to make them repeat, which still leaves jitter varying.

Claude drafted this record from the project owner's decisions of 2026-12-14.

## Decision

1. **The seed passes to the entropy service unread.**
   - The root server copies its capability to the seed's page into the entropy service when it spawns it, and then deletes its own copy. It never maps the page ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5).
   - The service maps the page, absorbs the seed, overwrites the page with zeros, unmaps it and deletes the capability. It also zeroizes its own working copies ([0069](0069-cryptography-libraries.md), rule 5).
   - The zeros reach DRAM when the cache line is evicted, since EL0 can't clean cache lines. The page stays reserved, zeroed, for the rest of the boot.
2. **The credit table.**

   | Source | Credit |
   |---|---|
   | Conditioned hardware sources: virtio-rng, `RNDRRS`, the Pi 4's SoC generator | 1 bit per octet |
   | CPU timing jitter | 0 on QEMU. On the Pi 4, a third of the min-entropy rate that C63 measures, and 0 until then |
   | The firmware's seed | 0 on QEMU and the Pi 4 |
   | The persisted seed, and entropy an operator supplies | Never credited ([0021](0021-entropy-before-keys.md), rule 4) |

   - The conditioned sources are neither validated nor measurable from inside ASPIS. So their rate is a stated level of trust, not a measurement.
   - Sources credited 0 are still mixed in and still tested, except a seed that is too short to test: the firmware's, a persisted one, or an operator's.
   - [0021](0021-entropy-before-keys.md), rule 4's per-platform limit for the firmware's seed stays as a mechanism, for later platforms whose only tested sources are slow.
3. **The service runs the health tests.**
   - It tests each source separately, on that source's output. The tests are modeled on SP 800-90B's: the repetition count and adaptive proportion tests (§4.4), with their cutoffs computed from the source's credited rate at a false-alarm rate α = 2^-40, and a test of ASPIS's own that refuses a repeated 64-bit word (§4.3, item 1c and §4.5 allow such tests).
   - At 1 bit an octet the cutoffs are 41 repetitions and 336 equal octets in a window of 512. Jitter is tested as a source of 1/4 bit an octet, 161 and 483, though it is credited 0. The word test looks back 128 words, and jitter doesn't take it: at so low a rate, words may repeat.
   - They run on conditioned output, so they aren't SP 800-90B health tests, which run on raw noise (§4.3, item 6). They catch gross failures, such as stuck output.
   - A source starts with a start-up test over at least 1,024 samples, and earns no credit before it passes.
   - An intermittent failure takes back what the source has earned since the last reseed, and stops its credit until the start-up test passes again. A persistent failure stops the source for the rest of the boot, and `status` reports it. The third failure in a boot is persistent. So is a stream that starts over: a new session, or a start-up test that began again, gives a word from the source's first 16.
   - A source's kind comes from the badge of the grant it bound on. A compiled-in table fixes each kind's credit and cutoffs. A driver can't claim credit.
   - The service advances a "demand" eventcount when it wants entropy, so drivers sample only then.
4. **The service never waits.**
   - Before the gate it gives no random output, and no request gets weaker output instead. It accepts source input and binds, and answers `status` and `wait_points`.
   - A request it can't answer yet is refused at once. The refusal is a typed error ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 1) that names what the request waits for: the gate, fresh physical entropy, or the reseed after a restore. Each has an eventcount, which the caller gets from `wait_points` and reads before it calls, so it misses no wakeup ([0066](0066-capability-parameters-and-server-streams.md), rule 8).
   - Callers' runtimes wait on that eventcount and call again, so callers still block ([0021](0021-entropy-before-keys.md), rules 2 and 10). A caller's deadline bounds its wait ([0053](0053-eventcounts.md), rule 7).
   - [0021](0021-entropy-before-keys.md), rule 2's "no random output" before the gate and "never pauses again" after it mean this: the service always answers at once, and after the gate ordinary output stops only for rule 10's pause, and for good at the end of the node. In an orderly shutdown the service gets `stop` once every client that the root server knows has stopped ([0081](0081-shutdown-reboot-and-power.md), rule 4). It then zeroes its generator and its pools, refuses every request as before the gate, and tells its sources that they are stopped. A client needn't tell that from a gate that never opened: it waits in both, until the power goes.
5. **Two interfaces, reached by a bind.**
   - `aspis.entropy/1` (`0x0203`) is for consumers: `generate`, which gives at most 512 octets a call in 1.0, since more comes from a child generator; `generate_pr`, a reseed from physical sources and then a generate (SP 800-90C now defines prediction resistance as a reseed and then a generate, and the choice of physical sources for the reseed is ASPIS's); `instantiate_child`; `status`, which reports the gate, the credited bits, each source's health and what a waiting request waits for; `wait_points`, which returns copies of rule 4's three eventcounts; and `watch_points`, which returns a copy of rule 9's eventcount and the generation word's page (rule 8). The copies have the read right only, and the page is read-only. They are two methods because one answer carries at most three capabilities ([0054](0054-ipc-endpoints.md), rule 7).
   - `aspis.entropy.source/1` (`0x0207`) is for sources: `submit`, which hands in samples, and `demand`, which returns the demand eventcount.
   - Consumers and sources reach the service by a bind on a bootstrap grant that the root server hands out from the boot manifest ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4). A bind works before the gate. The client's runtime, `aspis-random`, binds on a process's first request for randomness, and again when its session is gone.
   - C21 binds `0x0203` by editing [0070](0070-the-object-id-format.md), rule 5's table. C20b bound `0x0207` with a first draft of `aspis.entropy.source`, which C21 completed and published. The methods' exact parameters and error keys are C21's interface files.
6. **The root DRBG reseeds on a timer.**
   - As Linux does: every second early in boot, the interval growing with the uptime to every 60 seconds after the first two minutes. Rule 9's events add reseeds.
   - A due reseed waits until 256 fresh credited bits exist, and never holds up output.
   - SP 800-90A's limit of 2^48 requests between reseeds stays the hard bound.
   - A generation word counts the root's reseeds and the restores that the service noticed, so child generators stop at a restore too (rule 8).
   - A timed reseed leaves the bits to a client that waits for physical entropy (rule 7), for at most 5 seconds from its request and 5 from when they are there.
7. **A long-lived key needs physical entropy alone.**
   - A reseed before a long-lived key ([0021](0021-entropy-before-keys.md), rule 5) needs at least 256 bits credited from healthy physical sources alone. This is modeled on SP 800-90C's RBG2(P), Method 1.
   - ASPIS doesn't claim RBG2(P): its sources aren't validated, and its tests aren't SP 800-90B's.
   - The gate's 384-bit instantiation counts every credited source, as Method 2 does.
   - A composite key takes 80 octets: 32 for its ML-DSA-65 half, and 48 that seed the search for its RSA-3072 half's primes ([0069](0069-cryptography-libraries.md), rule 3). For a long-lived key, all of them come from the root under this rule. The search can fail, and the caller then asks again, under this rule again ([0021](0021-entropy-before-keys.md), rule 5).
   - The storage server asks under this rule too, once, for the key of a volume that it formats ([0077](0077-the-object-store-and-the-storage-servers.md), rule 9). It also watches rule 8's generation word and rule 9's restore eventcount, through the read-only copies of rule 5, to know when the numbers of its blocks need a new prefix. After a restore it waits for the reseed (rule 10).
8. **Each process's child generator lives in the process, in memory `fork` never copies.**
   - The client's runtime, `aspis-random`, keeps the child DRBG's state in a memory object of its own. `fork` gives the child process a zeroed object in its place, never a copy.
   - Before each output the runtime compares the root's generation word, from the read-only page that `watch_points` returns, with the word its state was instantiated under, and rule 9's restore eventcount with its count from before that. If its state is zero or either has changed, it clears the state and calls `instantiate_child` again. The word alone moves only once the service has noticed a restore, which takes somebody's request. The eventcount moves at the restore.
   - After each output it compares them again, and gives no output that is old by then: a restore can come while the seed is on its way, and a copy of the machine then has the same seed. Whoever draws from the root and keeps the octets, as for a long-lived key (rule 7), compares the eventcount from before the request with the one after the answer. An output in several parts has none from before a restore that came between them.
   - It never goes on with an old state. If the service refuses the new seed until the caller's deadline, the caller gets an error and no output.
   - This meets SP 800-90C's condition for a forked DRBG (Appendix A.3.2) by construction, and makes children follow the root's reseeds.
9. **Restores, resumes and new VM generations.**
   - The service detects a new VM generation from the hypervisor's generation ID, where the platform offers one: the device tree's `microsoft,vmgenid` or `amazon,vmclock`, or ACPI's VM generation ID once C65 brings ACPI. It checks the ID before each output of the root DRBG.
   - The node's power code reports a resume by advancing the service's restore eventcount ([0081](0081-shutdown-reboot-and-power.md), rule 5). The write right on that eventcount stays with the service and the one holder the boot manifest names for resumes (MH's power management, D164), and no consumer or source gets it, since each advance pauses every client's output (rule 10). The service reads that eventcount before each output of the root DRBG, so it never has to wait on it.
   - QEMU's Arm `virt` machine offers no generation ID, so a snapshot of a running ASPIS node under QEMU isn't detected.
   - When the service detects a new VM generation, it mixes the new generation ID in, uncredited, and advances the restore eventcount itself. `status` reports how often the eventcount moved for a resume and for a new machine, and whether the platform can tell a new machine at all. The key service (C25) watches the restore eventcount, and decides under [0001](0001-object-identifiers.md), rule 5 whether the node takes a new authority. That decision stays C25's.
10. **After a detected restore, output pauses until a full reseed.**
    - After a detected restore, resume or VM-generation change, ordinary output is refused, naming the restore, until a reseed of 256 freshly credited bits.
    - Every bit credited before the restore was noticed is dropped, and each source that earns credit goes back to its start-up test. A driver may still hold samples from before a snapshot, and two copies of the machine would then hand in the same ones. So what comes first after a restore is mixed in and earns nothing.
    - It is the only pause of ordinary output after the gate. Requests for long-lived keys still wait under rule 7.
11. **The persisted seed is read after the gate, and rewritten at once.**
    - It lives in the store ([0077](0077-the-object-store-and-the-storage-servers.md), rule 4). Storage starts after the gate ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 4), and hands the seed in through a source session of the kind "persisted seed", which is credited 0.
    - Once it is mixed in, the seed is replaced at once with DRBG output drawn after it was mixed in, so a crash never reuses it.
    - It is rewritten again at an orderly shutdown ([0081](0081-shutdown-reboot-and-power.md), rule 4) and after a detected restore or resume, with output drawn after the latest reseed. It is never rewritten on a timer.
    - At a shutdown the storage server makes the rewrite, in its `stop`. It leaves it out when too little time is left, since the boot has rewritten the seed already (C72's default).
    - The exchange: the storage server has one grant, with the role of a persisted seed, for both of rule 5's interfaces. After the gate it reads the seed from the store and calls `submit` with it. The answer says that the seed is mixed into the root DRBG already. It is never credited, and one session gives one seed. Then the storage server calls `generate` for 64 octets, and puts them in the old seed's place. A store without a seed begins there. The storage server does that second half again at an orderly shutdown, and shall do it when the eventcount `reseeded` of `wait_points` advances after a restore.
    - **Built (C21 and C22, December 2026),** in production images too, but for the rewrite after a restore, which waits for something that signals one: nothing does in M3. The two calls of a start share 5 s, so that a slow entropy service can't make a start late. The root server starts the storage server only once the gate is open, so that time isn't spent on waiting for it. The rewrite at a shutdown may take 10 s. (The times are C22's defaults.)
    - **An exchange that is late or fails does no harm.** The storage server logs that the seed wasn't exchanged, keeps the old one, and goes on.
    - A crash between the two halves leaves the old seed on the disk, and the next boot hands it in again. That costs nothing, since it is only ever added to a generator that has its full entropy.
12. **User space learns FEAT_RNG from the startup block.** The CPU_FEATURES record (type 12, minor 1.1, which C19a builds) carries a feature word that holds for every core, FEAT_RNG first. Its layout, and how a spawner passes it on, is [K90](../design/kernel-specification.md#k90-the-cpu_features-record) in the kernel specification.
13. **With the test seed hook set, nothing else is mixed in.**
    - The service then mixes in no other source, and reseeds only from the hook's deterministic stream, so a run really replays. Other test runs exercise the real sources.
    - No QEMU configuration passes `-seed` ([0036](0036-qemu-configuration-and-test-builds.md), rules 2 and 7).

The service's output, as rules 4, 7 and 10 shape it:

```mermaid
stateDiagram-v2
    [*] --> Sealed
    Sealed --> Open: 384 credited bits instantiate the root DRBG
    Open --> Paused: restore, resume or new VM generation detected
    Paused --> Open: reseed with 256 fresh credited bits
    Open --> Open: timed reseed, never holding up output
    note right of Sealed
        No random output.
        Accepts source input and binds.
        Refuses output, naming the gate.
    end note
    note right of Paused
        Ordinary output refused, naming the restore.
    end note
```

In every state, a request for a long-lived key waits for 256 bits from physical sources alone (rule 7).

## Consequences

- **What this settles.** D42 (rule 1, with [0073](0073-the-root-server-and-the-boot-manifest.md), rule 5), D46 (rules 3 to 5), D47 (rule 8) and D45 apart from the Pi 4's rates (rules 2 and 6). It settles D48's part for C21, reseeding and publishing the event (rule 9), and D49's timing (rule 11), and answers the conflict "An entropy service that never blocks again" (rule 4).
- **Accepted records change with it.** [0021](0021-entropy-before-keys.md), rules 1, 2, 4, 5, 7, 9 and 10 and its Consequences, [0036](0036-qemu-configuration-and-test-builds.md), rules 2 and 7, [0041](0041-boot-abi.md), rule 4 and [0048](0048-kernel-memory-and-address-spaces.md), rule 2 are edited in place to match this record.
- **How fast the gate opens depends on the CPU.** On QEMU's `max` CPU, `RNDRRS` opens the gate with no PCIe at all, so C21's service can be integrated there before C20b's drivers exist. On `cortex-a72`, virtio-rng is the only credited source, so the gate waits for C20b's PCIe and virtio-rng drivers. A QEMU guest whose CPU lacks FEAT_RNG and that has no virtio-rng never opens the gate. That is the failure [0021](0021-entropy-before-keys.md) intends.
- **A rate of 1 bit per octet is a policy.** It leaves a margin against a degraded but honest source. It doesn't stop a malicious host, which can read the guest's memory anyway; SP 800-90C (Appendix A.3.3) accepts seeding a VM from its hypervisor.
- **Two steps for clients.** A client waits, then calls again. `aspis-random` hides that, and must loop correctly. Refusals are never kept in a manager's reply cache ([0071](0071-the-call-runtime.md), rule 2).
- **The fork convention is a duty.** Every `fork`, and anything else that makes a second running copy of a process's memory, such as a later checkpoint, must leave the child generator's object out. A debugger's private clone already does: it covers only the process's code ([0061](0061-debugging.md), rule 4). C41's POSIX process server builds `fork` ([K10](../design/kernel-specification.md#k10-what-fork-copies)). Between a restore and the service noticing it there is a window, as in Linux's design.
- **M3 detects no restore.** Neither QEMU's `virt` machine nor the Pi 4 offers a generation ID, and M3 doesn't suspend ([0081](0081-shutdown-reboot-and-power.md), rule 5). C21 builds the restore eventcount and the pause; the sources come with the chunks that bring them: C65 for ACPI, MH's power management for resume (D164), and a later chunk, not yet named, for the device-tree bindings.
- **The persisted seed doesn't help the first output after the gate.** It joins once storage starts. The key service needs storage before it mints the genesis key anyway ([0021](0021-entropy-before-keys.md), rule 5), so the seed is mixed in before the most important key. Long-lived keys wait longer on a node whose only physical source is slow.
- **The seed's page costs 4 KiB** of RAM for the boot, and its zeros reach DRAM only on eviction. The seed in DRAM is no worse than any other secret the service holds.
- **A crash of the entropy service reboots the node** ([0082](0082-supervision-of-system-servers.md), rule 2). A restarted service would have lost its state and closed the gate again.
- **The service reads `RNDRRS` itself,** in a thread of its own, the sampler, which also gives it the jitter. That thread hands its samples in through `aspis.entropy.source/1`, as every driver does, and rule 3 tests them alike. So the service has threads with budgets of their own beside the passive one that rule 4 describes, and none of them gives any output.
- **A process that starts before the gate has request IDs with a number, not random octets.** After the gate the root server draws the prefixes of the processes it starts from the service, a stock of 64 at a time, and never gives a number again. A pause so doesn't hold up a start until the stock is used up ([0071](0071-the-call-runtime.md), rule 1).
- **Under load the service answers in time** (C21's load test, in QEMU on the development machine, on 1, 4 and 8 cores). Eight clients ask at once, 200 requests each, on 5 ms of processor time in 100 each. The longest request took 0.54 seconds, most of it the wait for the client's own next budget. The test's limit is 2 seconds. One client in the eight asks with deadlines that are too short, so its requests are cut in the middle, and the service is taken back from it. That made no other client late. **Requests for a long-lived key were often refused:** two clients made 25 each among their 200, and 11 to 25 of a client's 25 got `not_yet` at once, since there wasn't enough fresh physical entropy (rule 7). The test takes such a refusal for an answer. It doesn't wait on the eventcount and ask again, as a real client would, so how long a key takes under load isn't shown.
- **Still open:**
  - whether `status` also gives the machine's generation ID, so that C25's key service can tell at its next start a machine that was copied while it was off. `aspis.entropy/1` stays unpublished until that is decided;
  - the Pi 4's rates for its SoC generator and for jitter, and how the service learns that it runs on one (C63). Until then the table's rows are the same on every platform, so the service needn't know;
  - whether a crash dump, which holds a dead process's resident memory ([0061](0061-debugging.md), rule 5), leaves out its child generator's state ([K72](../design/kernel-specification.md#k72-crash-dump-contents), M4);
  - rewriting the persisted seed after a detected restore (rule 11), with the first chunk that brings a source of restores;
  - whether a VM-generation change means a new authority, and how disk restores and clones are detected (C25, D48).

## References

- [0001](0001-object-identifiers.md), [0021](0021-entropy-before-keys.md), [0036](0036-qemu-configuration-and-test-builds.md), [0037](0037-initial-image-format-and-contents.md), [0041](0041-boot-abi.md), [0043](0043-qemu-boots-with-acpi-off.md), [0048](0048-kernel-memory-and-address-spaces.md), [0051](0051-scheduling-timers-and-deadlines.md), [0053](0053-eventcounts.md), [0061](0061-debugging.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0066](0066-capability-parameters-and-server-streams.md), [0069](0069-cryptography-libraries.md), [0070](0070-the-object-id-format.md)
- [0071](0071-the-call-runtime.md), [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0077](0077-the-object-store-and-the-storage-servers.md), [0081](0081-shutdown-reboot-and-power.md) and [0082](0082-supervision-of-system-servers.md)
- [Entropy and the first keys: design note](../design/entropy-and-first-keys.md); [design backlog](../design/design-backlog.md); [build plan](../design/build-plan.md); [kernel specification](../design/kernel-specification.md)
- [NIST SP 800-90A Rev. 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final) (June 2015). [Rev. 2](https://csrc.nist.gov/pubs/sp/800/90/a/r2/iprd) is only a pre-draft call for comments (4 September 2025), with no draft text.
- [NIST SP 800-90B](https://csrc.nist.gov/pubs/sp/800/90/b/final) (January 2018), §4.3, §4.4 and §4.5
- [NIST SP 800-90C](https://csrc.nist.gov/pubs/sp/800/90/c/final) (Final, 25 September 2025), §5.3, Appendix A.3.2 and A.3.3
- [VIRTIO 1.4, Committee Specification 01](https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html) (8 April 2026), §5.4, the entropy device
- [UAPI.14 VMGenID](https://uapi-group.org/specifications/specs/vmgenid/); Linux's device-tree bindings [`microsoft,vmgenid`](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/rng/microsoft,vmgenid.yaml) and [`amazon,vmclock`](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/ptp/amazon,vmclock.yaml)
- Linux [`drivers/char/random.c`](https://github.com/torvalds/linux/blob/master/drivers/char/random.c) (`crng_reseed_interval`); [LWN, "Another try for getrandom() in the vDSO"](https://lwn.net/Articles/980447/) (Linux 6.11)
- [OpenBSD `minherit(2)`](https://man.openbsd.org/minherit.2)
- [jitterentropy](https://github.com/smuellerDD/jitterentropy-library)
- [systemd-random-seed.service](https://www.freedesktop.org/software/systemd/man/latest/systemd-random-seed.service.html)
- QEMU: [`-seed`](https://www.qemu.org/docs/master/system/invocation.html) and [`target/arm/helper.c`](https://github.com/qemu/qemu/blob/master/target/arm/helper.c) (`rndr_readfn`)
