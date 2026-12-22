<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0074. The memory server

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-22

## Context

[0058](0058-jobs-and-budgets.md) makes the memory server a user-space node server, C83 in M3. It holds the node's pool: the root job's memory that no child's reservation holds and the root server doesn't use (rule 4). The root server starts it second, right after the entropy service. It holds a job-memory capability to each job it lends to. That capability lends, takes back, reads the job's accounts, lists its pieces and answers its memory requests, "and does nothing else" (rule 9). The kernel asks it for memory with one-way memory requests on each job's memory endpoint (rule 6). It runs on its own scheduling context, since memory requests donate none ([0051](0051-scheduling-timers-and-deadlines.md), rule 3). It frees memory before it refuses, in a fixed order, and it never takes a reservation or kills a job (rule 7). A runtime whose explicit call failed with "no memory" asks it for more through `aspis.memory/1`, whose methods and errors 0058 leaves to C83. C16 built the kernel's half ([kernel specification, Memory requests and reclaim](../design/kernel-specification.md#memory-requests-and-reclaim)).

This record settles what 0058 and the kernel specification leave to C19 and C83:

- the rest of the boot split, the last open item of [D150](../design/design-backlog.md#m2-kernel-objects) ([K03](../design/kernel-specification.md#k03-the-index-of-a-jobs-pieces) and [K04](../design/kernel-specification.md#k04-piece-sizes));
- C83's parts of [D158](../design/design-backlog.md#m2-kernel-objects): how pagers register for reclaim ([K54](../design/kernel-specification.md#k54-reclaim-at-a-limit)'s other half), how evictions are ordered by least recent use ([K48](../design/kernel-specification.md#k48-telling-a-pager-which-pages-are-least-recently-used)), and whose pages go first under an ancestor's limit ([K55](../design/kernel-specification.md#k55-reclaim-under-an-ancestors-limit));
- `aspis.memory/1`'s methods, which the call-language specification's [L45](../design/call-language.md#l45-the-memory-servers-answers) leaves to C83;
- how the memory server tops up a process's untyped memory after spawn ([K64](../design/kernel-specification.md#k64-what-a-runtime-needs-to-make-its-own-threads)).

The M3 research, read against main on 2026-12-14, found that the records and the code leave several gaps:

- **The boot split moves one way, in coarse steps.** The kernel's store of fault pages takes only a whole, untouched boot original through JOB_GIVE_ROOT, into 128 slots, and never gives pages back as untyped memory ([Job memory](../design/kernel-specification.md#job-memory), "The boot split moves one way only"). Boot originals are the largest power-of-two pieces that fit, up to 2^47 octets. So the split's granularity is whatever staircase of originals the memory map produces. On QEMU, with one large original, the root server can't split RAM (random-access memory) at all. And an original that was ever split and reclaimed can never feed the store.
- **The memory server lacks the authority it is assigned.** K04 and the build plan give it "giving whole unused boot pieces to the store later". But JOB_GIVE_ROOT needs the root job's capability with the write right, and 0058, rule 9 limits the memory server to job-memory capabilities.
- **A copy can't feed the store.** JOB_GIVE_ROOT takes only a root of the derivation tree. Every copy or transfer sits one level below its source, so no capability that reaches the memory server by IPC (inter-process communication) can ever be given to the store.
- **The memory server can't read accessed bits.** K48 says the memory server orders its evictions with Query's accessed bits. But Query is a call on the pager capability, which only the pager holds ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 5).
- **No runtime can reach the memory-pressure eventcount.** 0058, rule 7, step 3 and the kernel specification's [Decommit](../design/kernel-specification.md#decommit) have runtimes wait on it, but nothing gives a runtime a capability to it.
- **Memory requests can be forged.** The startup block's MEMORY_ENDPOINT gives a process a send capability to the same endpoint copy the kernel sends on, with the same badge. The only mark of a kernel-sent message is an all-zero request ID (identifier) ([0064](0064-the-call-header-and-wire-encoding.md), rule 9), which any sender can write.
- **The memory server's state grows with its jobs.** It never borrows (0058, rule 7), so its reservation must cover its peak, and nothing bounds how many jobs register with it.

Prior art agrees on most of the shape:

- **seL4** leaves memory management to user-level allocators, such as `seL4_libs`' allocman, which split untyped memory into power-of-two pieces, as 0058, rule 4 already has the memory server do. seL4 resets an untyped capability that has no children before it retypes it (`resetUntypedCap`), which is the model for resetting an original before the store takes it.
- **Genode's resource trading.** "By issuing a resource request to its parent, a child applies for an upgrade of its resources." The parent may send a yield request, and "it is up to the child to comply with a yield request or not". That is `aspis.memory/1`, and the pressure eventcount followed by a take-back. Genode's yield is per child and names an amount; ASPIS's pressure eventcount is node-wide and names none.
- **Fuchsia** signals memory-pressure levels to the holder of the root job, through `zx_system_get_event`, and a user-space service re-exports three levels (normal, warning and critical) through `fuchsia.memorypressure`.
- **Linux cgroup v2** (control groups, version 2) protects usage with `memory.low`, as a reservation does, and reclaims above it "proportionally to the overage". Its memory controller charges in batches of `MEMCG_CHARGE_BATCH`, 64 pages, so it doesn't pass through its accounting on every page.

The options weighed, briefly:

- **The boot split.** Reset on give; cap boot RAM originals at 64 MiB (mebibytes, 2^26 octets); give the store a part of an original as a kept descendant, a second exception to revocation beside the interrupt translation service's tables ([0047](0047-the-kernel-follows-sel4.md), rule 3); or no change. The first two together give a usable granularity with no new exception to revocation.
- **How much the store gets.** A generous store at boot can never give memory back. A split fixed in the manifest is the static partition 0058's Context rejected. Lazy growth keeps memory as untyped memory until the store needs it, since untyped memory can always move into the store but fault pages never move out.
- **Who gives the store more.** The root job's full capability would also let the memory server stop every thread and make jobs. The root server giving on request would put it on the out-of-memory path. A give-to-store call on the root job's job-memory capability is the least authority.
- **How pagers register.** The manager naming pagers at registration misses pagers that a runtime hands memory to later. Making a cache job's memory endpoint its own pager's works only for cache jobs. A kernel call that proves which job owns memory would be a kernel change and a search over every job. A per-job registration capability covers every pager.
- **Whose pages go first under an ancestor's limit.** The faulting job's punishes whoever happens to fault. Least recently used across the subtree needs clocks that pagers don't share. The largest excess first is K55's default. In proportion to each job's excess is cgroup v2's rule, and reduces to the largest first when only one job is over.

On 2026-12-14 the project owner accepted the recommendations for each of these. With this record, the same change edits [0058](0058-jobs-and-budgets.md), rules 6, 7 and 9 and its Consequences; [0047](0047-the-kernel-follows-sel4.md), rule 3's list of what the job-memory capability does; [0057](0057-memory-objects-and-the-pager-protocol.md), rule 5; and [0070](0070-the-object-id-format.md), rules 3 and 5. The kernel specification, the call-language specification, the build plan and the design backlog follow.

Claude drafted this record from the project owner's decisions.

## Decision

1. **Boot RAM originals are at most 64 MiB, and the store takes an original only whole.**
   - The kernel cuts usable RAM into boot originals of at most 2^26 octets. That is the largest untyped piece whose job fits in its capability ([K04](../design/kernel-specification.md#k04-piece-sizes)), so the root server and the memory server can apportion RAM in steps of 64 MiB.
   - **Reset on give.** JOB_GIVE_ROOT accepts a root of the derivation tree with no children and any watermark, and resets it first, as seL4 resets untyped memory. So an original that was split, and whose pieces have all come back, can feed the store again.
   - **The store's slots grow** as a list of slot pages, so its first 128 slots, 8 GiB (gibibytes) at 64 MiB each, aren't a ceiling.
   - The piece the kernel gives the store before the root server runs, for its first page tables and mapping records, stays as C17b built it: the smallest RAM piece of at least 8 MiB ([0048](0048-kernel-memory-and-address-spaces.md), rule 1).
   - The [kernel specification](../design/kernel-specification.md#job-memory) holds the mechanism, and C19a builds it.
2. **The store grows lazily.**
   - At boot the root server gives the store what the boot manifest's entries reserve, plus a stated headroom ([0073](0073-the-root-server-and-the-boot-manifest.md)). The rest of RAM stays root-job untyped memory.
   - The root server moves the pool's free RAM originals, never copying or transferring them, into the memory server's keep capability node when it spawns the memory server ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5; [0082](0082-supervision-of-system-servers.md), rule 3). A copy is never a root of the derivation tree, and the store refuses it.
   - When the pool's free pages fall below a low watermark, the memory server gives the store one whole free original, before any step of reclaim ([0058](0058-jobs-and-budgets.md), rule 7). The pool isn't short while it holds a whole free original.
   - The memory server's allocator packs pieces into originals already in use, so that whole originals stay free for the store.
   - The headroom and the low watermark are boot-manifest settings. Their values are C19's and C83's, measured on QEMU and the Raspberry Pi 4.
3. **The job-memory capability on the root job can give whole free RAM originals to the store** (with the edits of [0058](0058-jobs-and-budgets.md), rule 9 and [0047](0047-the-kernel-follows-sel4.md), rule 3).
   - It is `give_root`, from minor 1.1 of `aspis.kernel.job_memory` (C19a). The piece must be one JOB_GIVE_ROOT accepts: a RAM original with nothing derived from it, at any watermark, which the call resets first, as JOB_GIVE_ROOT does (rule 1). So the memory server can give back an original it has lent from, once every piece of it has come back. On any other job's job-memory capability, the call is refused.
   - So the memory server needs neither the root job's full capability nor the root server on the out-of-memory path. The root job's full capability stays with the root server.
   - The moved originals live only in the memory server's keep node, which sits in its service job from the start ([0082](0082-supervision-of-system-servers.md), rule 3). In M3 a dead memory server reboots the node, so no new instance ever takes them over ([0082](0082-supervision-of-system-servers.md), rule 2).
4. **`aspis.memory/1` serves runtimes.** Its number is `0x0202` ([0070](0070-the-object-id-format.md), rule 5). The job is named by the caller's badge (rule 5). Its methods:
   - `pages(count)` lends whole pages;
   - `piece(number, size_bits)`, with `size_bits` from 12 to 26, lends an untyped piece, which the reply carries as a capability ([0066](0066-capability-parameters-and-server-streams.md), rule 1). The kernel puts a lent piece's copy in the space of whoever lends it, the memory server, so it must travel back in the reply. `number` is the caller's own name for the piece. The method is idempotent, so no answer is kept for a retry ([0071](0071-the-call-runtime.md), rule 2): a kept answer would need a second copy of the piece, and untyped memory that something derives from can't be copied. So a caller that lost an answer asks for the same number again. Once that piece is certainly empty, the server takes it back and lends a new one, and any copy that an earlier answer brought is dead;
   - `release(number)` says a piece is empty, so the server takes it back now. It names the piece by its number, not by its capability, since no kernel call says which memory an untyped capability names. A piece that isn't certainly empty stays lent;
   - `info()` returns the job's reserved, borrowed and free memory, its limit, its subtree's total, and the node's pressure level, so a runtime can size itself, as Go's `SetMemoryLimit` lets a program do;
   - `pressure()` returns a copy of the node's memory-pressure eventcount with the read right only;
   - `registration()` returns the job's pager registration capability (rule 7).

   Its typed errors ([0065](0065-typed-errors-and-minor-versions-on-the-wire.md), rule 1) are:
   - `at_limit`, which says how many generations up the limit binds, 0 for the job's own. Only a memory request carries the kernel's exact answer, and a job-memory capability lists no ancestors. So when the job's own limit doesn't bind, the error names the nearest generation that the server can't rule out;
   - `exhausted`, with a time to retry after. Either reclaim found too little, or it is still at work and the caller asks again. No method waits for reclaim, so a slow pager holds up no other caller. Only the kernel's memory requests wait for it;
   - `piece_in_use` and `no_such_piece`, for a number whose piece isn't certainly empty and for one that names none;
   - `too_large` and `not_registered`.

   The interface's `too_large` is its own typed error, apart from `aspis.rpc`'s system error of the same name ([the system errors](../design/call-language.md#the-system-errors)), since it is about a piece and not about a message. This is how the memory server tops up a process's untyped memory after spawn ([K64](../design/kernel-specification.md#k64-what-a-runtime-needs-to-make-its-own-threads)). The eventcount is one for the node, as 0058, rule 7 names it, made from the memory server's own job's memory. The IDL (interface definition language) file is `interfaces/aspis/memory/v1.idl` (C83).
5. **The memory server has two endpoints, and each registered job has a badge on each.**
   - **The first is for the kernel and for managers.** The copy given to the kernel with `set_memory_endpoint` is on it, and the kernel sends memory requests on that copy. `aspis.memory.manage/1` (rule 6) is served on it too. No job ever holds a capability to it.
   - **The second is for what jobs' own threads send:** `aspis.memory/1` and `aspis.memory.pager/1` (rule 7). The runtime's copy, which the startup block's MEMORY_ENDPOINT record carries, is on it ([0058](0058-jobs-and-budgets.md), rule 6, with its edit).
   - **Why two.** An endpoint's queue is in priority order. On one endpoint, a job that floods the server from high-priority threads would hold up every quieter job's page faults and each new job's registration, for as long as it likes. On the first endpoint the kernel has at most one request out for each job, so what waits there is bounded, whatever any job does.
   - The memory server treats a memory request on the runtime's badge or on any other badge of the second endpoint, or anything else on the kernel's badge, as a protocol error. So a process can't forge what only the kernel sends.
   - Badges are per copy ([0049](0049-capability-spaces-rights-and-revocation.md), rule 3), so the kernel needs no change. The memory server never hands out an unbadged capability to either endpoint ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 2).
   - The runtime's badge reaches a process without a bind, because every process needs it before it can allocate ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
6. **Managers register jobs through `aspis.memory.manage/1`** (`0x0209`).
   - The manager derives a job-memory capability from the job's capability and calls `register` with it. The reply gives the kernel's endpoint copy and the runtime's (rule 5), the job's pager registration capability (rule 7), and the job's number, which is the payload of the badge on the kernel's copy. The manager then sets the job's memory endpoint to the kernel's copy itself. `unregister` names the job by that number.
   - `register` also says which registered job the new one is inside: `within`, that job's number, or 0 for none. Rule 9 shares by subtree, and a job-memory capability lists no children, so the memory server can't find it out.
   - The memory server refuses a registration past the number of jobs its own reservation covers, with a typed error, `full`. It never borrows, so its per-job state needs that bound.
   - The root server is its first client, for the entries of its manifest (C19). The process manager follows (C49). A runtime can't register jobs: it holds no capability to this interface.
7. **Pagers register for reclaim with a per-job registration capability**, through `aspis.memory.pager/1` (`0x020a`).
   - Whoever gives a pager a job's untyped memory, for the objects the pager backs, passes it that job's registration capability too ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 5, with its edit). The pager calls `register` on it with an endpoint of its own.
   - The memory server asks a registered pager to evict through `aspis.memory.reclaim/1` (`0x020b`), which pagers serve. A request names the job by its number (rule 6), how many pages, and the phase, clean or dirty, and carries a deadline ([0058](0058-jobs-and-budgets.md), rule 7; [0054](0054-ipc-endpoints.md), rule 5).
   - The request, `evict`, is one-way, so the memory server never waits for a pager. A pager says that it is done with `done` on its registration capability, which only makes the memory server look sooner.
   - The memory server checks what was freed through the job's accounts, never by what `done` says. A pager that lies, or stays silent, costs only the deadline.
   - One path covers a cache job's pager and the pagers an app's runtime hands memory to. A runtime gets its job's registration capability, to pass to such a pager, from `aspis.memory/1`'s `registration` (rule 4), since its badge names its job already.
8. **Pagers order evictions themselves.** Only a pager can call Query, so the memory server decides only which jobs lose pages, how many, and in which phase.
   - A pager evicts by a second-chance sweep (the CLOCK algorithm) over Query's accessed bits. Its hand moves only when reclaim asks: it Queries with clear, and evicts pages not accessed since its last pass.
   - The sweep lives in a shared pager library, `aspis-pager` (`crates/pager`), so every pager behaves alike. For one request, the hand goes at most two turns over a job's objects, since after one turn every accessed bit is clear.
   - Clearing an accessed bit costs a fault on the next touch, and reclaim is rare, so nothing ages pages in the background. Periodic aging can come later, behind a measurement or with hardware management of the access flag (FEAT_HAFDBS), which K48 allows.
9. **Under an ancestor's limit, jobs lose pages in proportion to their excess above their reservations**, least recently used first within each job. When only one job is over its reservation, that is K55's default, the largest excess first.
10. **The tuning values are boot-manifest settings with measured defaults**:
    - the bound on reclaim's four steps before the memory server turns to the job's own pages ([0058](0058-jobs-and-budgets.md), rule 7);
    - how long it waits after advancing the pressure eventcount;
    - the deadline it gives pagers;
    - the lending batch: it lends max(asked, 64 pages), within the headroom the job's limits leave. Free pages it lent too many are the first it takes back (step 1 of reclaim), so batching costs little.

    C83 measures the defaults on QEMU and the Pi 4. Values per job, set at registration, can come later with the realm's sizes (C54).
11. **The memory server presents no objects with IDs in M3.** It names jobs by badge. Before the gate only reserved IDs exist ([0021](0021-entropy-before-keys.md), rule 3), and the node's authority waits for M4. Whether memory objects and jobs get classes moves to C22, which presents stored objects, and C49, which may present jobs ([0070](0070-the-object-id-format.md), rule 3, with its edit).

## Consequences

- **D150 is settled, and D158's C83 parts with it**: the boot split (K03 and K04) by rules 1 to 3; pager registration (K54's other half) by rule 7; the eviction order (K48, corrected: the order is the pagers') by rule 8; and whose pages go first (K55) by rule 9. The call-language specification's L45 gains `aspis.memory/1`'s methods (rule 4), and K64's top-up is rule 4's. The conflict between 0058, rule 9 and K04 is resolved by rule 3.
- **RAM moves into the store in 64 MiB steps, at boot and later.** Fault pages still never turn back into untyped memory. Lazy growth keeps that from stranding memory early.
- **Whole originals become rarer over time**, as pieces in use scatter across them. The packing allocator slows that, but doesn't stop it. A node whose untyped memory is fragmented can be short of fault pages while it holds untyped memory. C83 measured it in a simulation of a million steps for each setting, over 64 originals and with nothing given to the store. With pieces of up to 1 MiB, 63 originals were whole each time it looked. With sizes up to 64 MiB and 24 jobs, 51 to 56 were, while the pieces lent would have filled 5 to 8. Real programs may ask in other patterns, so C83's program is to be measured too.
- **64 MiB originals bound the RAM a node can use at boot.** The boot capability space holds 2048 untyped capabilities, RAM and device together, so a node can use at most 128 GiB of RAM at boot, less what its device ranges take. That is ample for QEMU and the Pi 4, which has at most 8 GiB. Large servers need it lifted, in an MH (hardware and hardening) chunk not yet named. The root server also handles more boot capabilities than before.
- **A dead memory server reboots the node in M3** ([0082](0082-supervision-of-system-servers.md), rule 2). It holds the moved originals, every job's registration and the pressure eventcount, which ends with its job. Its capabilities sit in a keep node from the start, so that C73 can switch it to restart once managers and pagers re-register and a new eventcount reaches the runtimes. That switch is C73's.
- **Forged memory requests are gone** (rule 5), at the cost of a second endpoint copy per job.
- **A job that floods the memory server delays no page fault and no registration** (rule 5). It can still delay other jobs' calls of `aspis.memory/1`. C83's policy gives each job an account of the memory server's time, and cuts off a job that goes on calling after it was told to wait: its two sessions end, and its memory requests are still answered. Stopping such a job is its manager's.
- **A full memory server refuses new jobs** (rule 6). The root server and the process manager must handle `full`, and the memory server's reservation must be sized for the jobs a node runs.
- **Runtimes can act on pressure** (rule 4), but only on one node-wide signal with no amount. Per-job eventcounts, like cgroup v2's `memory.high` events, could come later for garbage-collected runtimes. No chunk owns that yet.
- **Until C83's program is built, the root server holds the pool** and plays the memory server's part ([0058](0058-jobs-and-budgets.md), rule 4). C19's root server does little of it. It gives the store what the manifest's entries reserve plus a headroom of 16 MiB. A thread of its own answers each memory request at once: it lends 64 pages, or what is asked if that is more, up to the job's limit, and refuses when the root job would keep fewer than 1,024 free pages (4 MiB), which its own page faults need. So the manifest's checks refuse a headroom under 1,088 pages. It reclaims nothing, and serves none of the four memory interfaces. The other RAM originals stay whole, for C83 to move.
- **Still open, each with its owner:**
  - publishing `aspis.memory/1`, `aspis.memory.manage/1`, `aspis.memory.pager/1` and `aspis.memory.reclaim/1`, which stay unpublished while only the root server and tests use them (C83, with the first other user);
  - whether two turns of the pager library's sweep (rule 8) suit C22's storage server, which is the first pager (C22);
  - the tuning values of rules 2 and 10 (C83). The boot manifest holds each one, set to a placeholder: a headroom of 16 MiB, a low watermark of 1,024 pages, and for rule 10, 1 second for reclaim, 100 milliseconds after the pressure eventcount, 5 seconds for a pager and 64 pages at once;
  - classes for memory objects and jobs (C22 and C49);
  - restarting the memory server instead of rebooting (C73);
  - what happens to an entry started before the memory server, such as the entropy service ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 4), once the memory server runs. Its job's memory endpoint names the root server, and its startup block has no MEMORY_ENDPOINT, since nothing serves `aspis.memory/1` yet and the runtime's badge reaches a process only there (rule 5). So such an entry can borrow for its page faults, but can't call `aspis.memory/1` (C19). Whether the root server keeps answering that job, or registers it and re-points it, is C83's.

## References

- [0021](0021-entropy-before-keys.md), [0047](0047-the-kernel-follows-sel4.md), [0048](0048-kernel-memory-and-address-spaces.md), [0049](0049-capability-spaces-rights-and-revocation.md), [0051](0051-scheduling-timers-and-deadlines.md), [0054](0054-ipc-endpoints.md), [0056](0056-faults-and-page-fetch-deadlines.md), [0057](0057-memory-objects-and-the-pager-protocol.md), [0058](0058-jobs-and-budgets.md), [0064](0064-the-call-header-and-wire-encoding.md), [0065](0065-typed-errors-and-minor-versions-on-the-wire.md), [0066](0066-capability-parameters-and-server-streams.md), [0070](0070-the-object-id-format.md), [0071](0071-the-call-runtime.md)
- The M3 records it works with: [0072](0072-the-bind-interface-and-bootstrap-binding.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0082](0082-supervision-of-system-servers.md)
- [Kernel specification](../design/kernel-specification.md): [Job memory](../design/kernel-specification.md#job-memory), [Decommit](../design/kernel-specification.md#decommit), [Memory requests and reclaim](../design/kernel-specification.md#memory-requests-and-reclaim), [The startup block](../design/kernel-specification.md#the-startup-block), and K03, K04, K48, K53 to K55 and K64
- [Call-language specification, L45](../design/call-language.md#l45-the-memory-servers-answers)
- [Design backlog](../design/design-backlog.md#m2-kernel-objects): D150, D158; [build plan](../design/build-plan.md): C19a, C83
- [seL4 reference manual, 17.0.0](https://docs.sel4.systems/releases/sel4/17.0.0): untyped memory; [`resetUntypedCap` in `src/object/untyped.c`](https://github.com/seL4/seL4/blob/master/src/object/untyped.c); [`seL4_libs`' allocman](https://github.com/seL4/seL4_libs/tree/master/libsel4allocman)
- [Genode Foundations 26.05, "Resource trading"](https://genode.org/documentation/genode-foundations/26.05/architecture/Resource_trading.html)
- [Fuchsia, `zx_system_get_event`](https://fuchsia.dev/reference/syscalls/system_get_event); [`fuchsia.memorypressure`](https://fuchsia.dev/reference/fidl/fuchsia.memorypressure)
- [Linux, Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html): `memory.low` and `memory.high`; [`include/linux/memcontrol.h`](https://github.com/torvalds/linux/blob/master/include/linux/memcontrol.h): `MEMCG_CHARGE_BATCH`
- [Go, `runtime/debug.SetMemoryLimit`](https://pkg.go.dev/runtime/debug#SetMemoryLimit)
